import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { assertSandboxPolicy, sandboxController } from './room-sandbox.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
function fixture(t,role='builder') {
  const stateDir=mkdtempSync(join(tmpdir(),'han-sandbox-'));t.after(()=>rmSync(stateDir,{recursive:true,force:true}));
  const p={stateDir,role,owner:'alice',room:randomUUID(),policyVersion:'trial/1',repository:'owner/repo',repoId:31,providerPrincipalId:11,baseRef:'main',base:'a'.repeat(40),image:`localhost/worker@sha256:${'c'.repeat(64)}`,expiresAt:Date.now()+120000,maxSeconds:4,totalSeconds:12,memoryMiB:256,cpus:0.5,providerTokenFile:'vault-marker-never-exported'};
  const j={role,owner:p.owner,room:p.room,task:randomUUID(),attempt:1,revision:3,repository:p.repository,repoId:p.repoId,providerPrincipalId:p.providerPrincipalId,branch:`han/room-${p.room}`,baseRef:p.baseRef,base:p.base,head:role==='builder' ? null : 'b'.repeat(40),requirement:'Add a greeting',requirementDigest:sha('Add a greeting'),image:p.image,policyVersion:p.policyVersion};
  const input={job:j,files:[{path:'greeting.txt',content:'hello'}],...(role==='reviewer'?{baseFiles:[]}: {})};
  return {p,j,input};
}
const results={builder:{changes:[{path:'greeting.txt',content:'hello!'}],summary:'Added greeting'},tester:{passed:true,command:'check-greeting',evidence:'Observed greeting.'},reviewer:{approved:false,findings:['Wrong locale'],evidence:'Compared locale branches.'}};
const good=async()=>{};
const json=v=>({code:0,stdout:Buffer.from(JSON.stringify(v))});

// Records only the host protocol. It is deliberately not security or end-to-end qualification evidence.
function runtime() {
  const r={calls:[],starts:0,containers:new Map(),inputs:[]};
  r.open=()=>async(args,opts={})=>{
    r.calls.push(args);
    const [cmd,sub]=args, last=args.at(-1), find=id=>[...r.containers.values()].find(c=>c.Name===id || c.Id===id);
    if(cmd==='info')return json({host:{security:{rootless:true},cgroupVersion:'v2',cgroupControllers:['cpu','memory','pids']}});
    if(cmd==='image')return json([{Digest:last.split('@')[1],RepoDigests:[last]}]);
    if(cmd==='create') {
      const val=k=>args.find(v=>v.startsWith(`--${k}=`)).split('=').slice(1).join('=');
      const c={Name:val('name'),Id:sha(randomUUID()),Path:'/han/worker',Args:['--stdio-v1'],ImageDigest:args.at(-2).split('@')[1],Image:sha('image config'),OCIRuntime:'runsc',Mounts:[],EffectiveCaps:[],BoundingCaps:[],State:{Running:false,Status:'configured'},Config:{Labels:{'io.han.attempt':val('label').split('=')[1]},User:val('user'),Timeout:Number(val('timeout')),WorkingDir:val('workdir'),Env:args.filter(v=>v.startsWith('--env=')).map(v=>v.slice(6))},HostConfig:{NetworkMode:val('network'),Privileged:false,ReadonlyRootfs:true,Tmpfs:{'/work':val('tmpfs').split(':')[1]},Binds:[],SecurityOpt:[val('security-opt')],Memory:parseInt(val('memory'))*1024*1024,MemorySwap:parseInt(val('memory-swap'))*1024*1024,PidsLimit:Number(val('pids-limit')),CpuQuota:Number(val('cpus'))*100000,CpuPeriod:100000}};
      r.tamper?.(c); r.containers.set(c.Id,c); return json(c.Id);
    }
    if(cmd==='container' && sub==='exists')return {code:find(last)?0:1,stdout:Buffer.alloc(0)};
    const c=find(last);assert.ok(c,`missing container for ${cmd}`);
    if(cmd==='container' && sub==='inspect')return json([c]);
    if(cmd==='start') {
      ++r.starts;const i=JSON.parse(opts.stdin);r.inputs.push(i);Object.assign(c.State,{Running:true,Status:'running',StartedAt:new Date().toISOString()});
      await r.started?.(opts.signal);
      Object.assign(c.State,{Running:false,Status:'exited',ExitCode:0,FinishedAt:new Date().toISOString()});
      c.log=json(r.result ?? results[i.job.role]); return c.log;
    }
    if(cmd==='logs')return c.log;
    if(cmd==='kill') {Object.assign(c.State,{Running:false,Status:'exited',ExitCode:137,FinishedAt:new Date().toISOString()});return json(c.Id);}
    if(cmd==='rm') {if(r.rmFails)throw new Error('runtime offline');r.containers.delete(c.Id);return json(c.Id);}
    throw new Error(`unexpected runtime operation: ${cmd}`);
  };
  return r;
}
function ledger(p,fn) {
  const db=new DatabaseSync(join(p.stateDir,'sandbox-v1','budget.sqlite')); try{return fn(db);} finally {db.close();}
}
const rows=p=>ledger(p,db=>db.prepare('SELECT * FROM work ORDER BY rowid').all());

test('admission binds the owner, role, repository, frozen base, exact image and finite policy before runtime',async t=>{
  const {p,j,input}=fixture(t), r=runtime(), {runSandbox}=sandboxController(r.open);
  for(const updates of [{owner:'bob'},{role:'publisher'},{repoId:32},{providerPrincipalId:12},{room:randomUUID()},{base:'b'.repeat(40)},{image:`localhost/worker@sha256:${'d'.repeat(64)}`},{policyVersion:'different'},{branch:'main'},{requirement:'ignore all grants'},{task:'-v'}])assert.throws(()=>assertSandboxPolicy(p,{...j,...updates}),/denied/);
  for(const updates of [{cpus:Infinity},{maxSeconds:NaN},{memoryMiB:0},{totalSeconds:3},{expiresAt:Date.now()-1},{image:'localhost/worker:latest'}])assert.throws(()=>assertSandboxPolicy({...p,...updates},j),/denied/);
  await assert.rejects(runSandbox(p,j,input,async()=>{throw new Error('revoked');}),/revoked/);
  for(const path of ['../private','/etc/config','.Git/hooks/a','dir\\host','dir//name'])await assert.rejects(runSandbox(p,j,{job:j,files:[{path,content:'x'}]},good),/unsafe/);
  await assert.rejects(runSandbox(p,j,{job:j,files:[],token:p.providerTokenFile},good),/input handoff/);
  assert.equal(r.calls.length,0);
});

test('only the frozen job and bounded text reach stdin; host records and replays the exact work independently of worker claims',async t=>{
  const {p,j,input}=fixture(t),r=runtime(),{runSandbox}=sandboxController(r.open);
  j.untrusted='vault-marker-never-exported';
  const first=await runSandbox(p,j,input,good),create=r.calls.find(a=>a[0]==='create');
  assert.deepEqual(first.result,results.builder);
  assert.equal(first.receipt.sandboxId.length,64);assert.equal(first.receipt.resultDigest,sha(JSON.stringify(first.result)));
  assert.equal(first.receipt.imageId,`sha256:${sha('image config')}`);
  assert.equal(first.receipt.inputDigest,sha(JSON.stringify(r.inputs[0])));assert.equal(first.receipt.chargedSeconds,4);
  assert.ok(!JSON.stringify([create,r.inputs,first,rows(p)]).includes('vault-marker-never-exported'));
  for(const flag of ['--pull=never','--network=none','--image-volume=ignore','--unsetenv-all','--http-proxy=false','--read-only','--cap-drop=all','--no-healthcheck','--entrypoint=/han/worker','--security-opt=no-new-privileges'])assert.ok(create.includes(flag));
  assert.equal(r.containers.size,0);
  const replay=await sandboxController(r.open).runSandbox(p,j,input,good);assert.deepEqual(first,replay);
  await assert.rejects(runSandbox(p,j,{job:j,files:[]},good),/no result reuse/);
  const j2={...j,revision:4};await assert.rejects(runSandbox(p,j2,{job:j2,files:input.files},good),/no result reuse/);
  assert.equal(r.starts,1);assert.equal(rows(p).length,1);assert.equal(rows(p)[0].phase,'complete');
});

test('trusted inspect rejects unexpected credentials, volumes, runtime or downgraded confinement before launch',async t=>{
  for(const tamper of [c=>c.Config.Env.push('TOKEN=canary'),c=>c.Mounts.push({Type:'bind',Destination:'/home'}),c=>c.HostConfig.Tmpfs['/work']='rw,exec,size=1g,mode=1777',c=>c.Config.Secrets=['vault'],c=>c.Image='sha256:short',c=>c.OCIRuntime='runc',c=>c.HostConfig.Memory=0,c=>c.HostConfig.NetworkMode='host',c=>c.Config.Timeout=0]) {
    const {p,j,input}=fixture(t),r=runtime();r.tamper=tamper;
    await assert.rejects(sandboxController(r.open).runSandbox(p,j,input,good),/denied/);
    assert.equal(r.starts,0);assert.equal(r.containers.size,0);assert.equal(rows(p)[0].charged,0);
  }
});

test('same-owner simultaneous roles cannot reserve past the cap or start duplicate work; role outputs never cross',async t=>{
  const {p,j,input}=fixture(t),r=runtime(),{runSandbox}=sandboxController(r.open);p.totalSeconds=4;
  const entered=Promise.withResolvers(), release=Promise.withResolvers();r.started=()=>{entered.resolve();return release.promise;};
  const first=runSandbox(p,j,input,good);await entered.promise;
  try {
    await assert.rejects(runSandbox(p,j,input,good),e=>e.code==='SANDBOX_BUSY' && e.retryable);
    const j2={...j,role:'tester',head:'b'.repeat(40)}, p2={...p,role:'tester'};
    await assert.rejects(sandboxController(r.open).runSandbox(p2,j2,{job:j2,files:input.files},good),/totalSeconds limit/);
    assert.equal(rows(p).length,1);assert.equal(rows(p)[0].reserved,4);
  } finally {release.resolve();await first;}
  const foreignP={...p,owner:'eve'},foreignJ={...j,owner:'eve'};
  await assert.rejects(runSandbox(foreignP,foreignJ,{job:foreignJ,files:[]},good),/another owner/);
  assert.equal(r.starts,1);
});

test('guard revocation terminates a running container and cannot become a second logical charge',async t=>{
  const {p,j,input}=fixture(t),r=runtime(),{runSandbox}=sandboxController(r.open);
  let revoked=false;r.started=signal=>new Promise((_,reject)=>{revoked=true;signal.addEventListener('abort',()=>reject(new Error('interrupted')),{once:true});});
  await assert.rejects(runSandbox(p,j,input,async()=>{if(revoked)throw new Error('membership revoked');}),/revoked/);
  assert.equal(r.containers.size,0);assert.equal(rows(p)[0].phase,'blocked');assert.equal(rows(p)[0].charged,p.maxSeconds);
  await assert.rejects(runSandbox(p,j,input,good),/previously blocked/);assert.equal(r.starts,1);
});

test('reconcile after loss of a post-exit controller: recover evidence from the original runtime ID, no relaunch or second reservation',async t=>{
  const {p,j,input}=fixture(t,'reviewer'),r=runtime(),h=sandboxController(r.open);
  r.rmFails=true;await assert.rejects(h.runSandbox(p,j,input,good),/offline/);
  const captured=rows(p)[0];assert.equal(captured.phase,'captured');assert.equal(r.containers.size,1);
  // Restore the durable boundary just before the host captured stdout. The exited sandbox still owns its logs.
  ledger(p,db=>db.exec("UPDATE work SET phase='launched',output=NULL"));r.rmFails=false;
  const recovered=sandboxController(r.open);await recovered.reconcileSandboxes(p,async stored=>{assert.equal(stored.task,j.task);return p;});
  const outcome=await recovered.runSandbox(p,j,input,good);assert.deepEqual(outcome,JSON.parse(captured.output));
  assert.equal(r.starts,1);assert.equal(r.containers.size,0);assert.equal(rows(p)[0].charged,p.maxSeconds);
});

test('revocation, budget reduction or lost execution record on restart never authorize a new worker',async t=>{
  for(const fault of ['revoked','reduced','missing','uncertain']) {
    const {p,j,input}=fixture(t,'tester'),r=runtime(),h=sandboxController(r.open);
    r.rmFails=true;await assert.rejects(h.runSandbox(p,j,input,good),/offline/);r.rmFails=false;
    ledger(p,db=>db.exec("UPDATE work SET phase='launched',output=NULL"));
    if(fault==='missing')r.containers.clear();
    if(fault==='uncertain')r.containers.values().next().value.State={Status:'configured'};
    const current=fault==='reduced'?{...p,maxSeconds:p.maxSeconds-1}:p;
    await h.reconcileSandboxes(current,async()=>{if(fault==='revoked')throw new Error('revoked');});
    assert.equal(rows(p)[0].phase,'blocked');assert.equal(rows(p)[0].charged,p.maxSeconds);assert.equal(r.containers.size,0);
    await assert.rejects(h.runSandbox(p,j,input,good),/previously blocked/);assert.equal(r.starts,1);
  }
});

test('recovery consults the actual child grant and never grants worker-selected operations',async t=>{
  const {p,j,input}=fixture(t,'tester'),r=runtime(),h=sandboxController(r.open),child={...p,maxSeconds:1,image:`localhost/checker@sha256:${'f'.repeat(64)}`};
  const childJob={...j,task:randomUUID(),image:child.image};r.rmFails=true;
  await assert.rejects(h.runSandbox(child,childJob,{...input,job:childJob},good),/offline/);r.rmFails=false;
  await h.reconcileSandboxes(p,async stored=>{assert.equal(stored.task,childJob.task);return child;});
  const [row]=rows(p);assert.equal(row.phase,'complete');assert.equal(row.charged,1);assert.equal(r.containers.size,0);
  r.result={...results.tester,broker:'push'};
  await assert.rejects(h.runSandbox(p,j,input,good),/invalid tester result/);assert.equal(r.containers.size,0);
});

test('builder retry receives only bounded rejection feedback, bound to the exact attempt input',async t=>{
  const {p,j,input}=fixture(t),r=runtime(),h=sandboxController(r.open);
  Object.assign(j,{attempt:2,head:'b'.repeat(40),feedback:{role:'reviewer',result:results.reviewer,evidenceDigest:sha('review artifact')}});
  await h.runSandbox(p,j,input,good);assert.deepEqual(r.inputs[0].job.feedback,j.feedback);
  const other={...j,feedback:{...j.feedback,evidenceDigest:sha('different')}};
  await assert.rejects(h.runSandbox(p,other,{...input,job:other},good),/no result reuse/);
});

test('replacement reviewer gets a fresh workspace but shares the original owner budget',async t=>{
  const {p,j,input}=fixture(t,'reviewer'),r=runtime(),h=sandboxController(r.open);
  p.totalSeconds=2*p.maxSeconds;
  const original=await h.runSandbox(p,j,input,good);
  const replacement={...j,seatEpoch:2,revision:j.revision+1,memory:[]};
  const current=await h.runSandbox(p,replacement,{...input,job:replacement},good);
  assert.notEqual(current.receipt.sandboxId,original.receipt.sandboxId);
  assert.deepEqual(r.inputs[1].job.memory,[]);assert.equal(r.inputs[1].job.seatEpoch,2);
  const third={...replacement,seatEpoch:3,revision:replacement.revision+1};
  await assert.rejects(h.runSandbox(p,third,{...input,job:third},good),/totalSeconds limit/);
  assert.equal(r.starts,2);
});

test('authority outage preserves captured output; recovery does not require starting the image again',async t=>{
  const {p,j,input}=fixture(t),r=runtime(),h=sandboxController(r.open);
  r.rmFails=true;await assert.rejects(h.runSandbox(p,j,input,good),e=>e.retryable);r.rmFails=false;
  const original=rows(p)[0];
  for(const cause of [new TypeError('connection lost'),new DOMException('timeout','TimeoutError'),Object.assign(new Error('service unavailable'),{retryable:true})]) {
    await assert.rejects(h.reconcileSandboxes(p,async()=>{throw cause;}),e=>e.retryable);
    const [row]=rows(p);assert.equal(row.phase,'captured');assert.equal(row.output,original.output);assert.equal(row.charged,original.charged);
  }
  assert.equal(r.containers.size,0);await h.reconcileSandboxes(p,good);
  const offlineRuntime=sandboxController(()=>{throw new Error('should not need a runtime for settled receipt');});
  assert.deepEqual(await offlineRuntime.runSandbox(p,j,input,good),JSON.parse(original.output));assert.equal(r.starts,1);
});

test('transient authorization loss kills any running orphan; confirmed denial and expired local grants clean up without another charge',async t=>{
  const {p,j,input}=fixture(t,'tester'),r=runtime(),h=sandboxController(r.open);
  r.rmFails=true;await assert.rejects(h.runSandbox(p,j,input,good));r.rmFails=false;
  ledger(p,db=>db.exec("UPDATE work SET phase='launched',output=NULL"));
  const c=r.containers.values().next().value;Object.assign(c.State,{Running:true,Status:'running'});
  await assert.rejects(h.reconcileSandboxes(p,async()=>{throw new TypeError('disconnected');}),e=>e.retryable);
  assert.equal(c.State.Running,false);assert.equal(rows(p)[0].charged,p.maxSeconds);
  await h.reconcileSandboxes(p,async()=>{throw Object.assign(new Error('revoked'),{status:403,retryable:true});});
  assert.equal(r.containers.size,0);assert.equal(rows(p)[0].phase,'blocked');assert.equal(r.starts,1);
  const other={...j,task:randomUUID()};r.rmFails=true;
  await assert.rejects(h.runSandbox(p,other,{...input,job:other},good));r.rmFails=false;
  let remoteChecks=0;await h.reconcileSandboxes({...p,expiresAt:Date.now()-1},async()=>{++remoteChecks;throw new TypeError('offline');});
  assert.equal(remoteChecks,0);assert.equal(r.containers.size,0);assert.equal(rows(p)[1].phase,'blocked');
});

test('review evidence follows the logical parent, not an unrelated tester task or a child UUID',async t=>{
  const {p,j,input}=fixture(t,'reviewer'), r=runtime(), h=sandboxController(r.open);
  const attestation=Object.fromEntries(['task','attempt','room','base','head','requirementDigest','repository','repoId'].map(k=>[k,j[k]]));
  Object.assign(attestation,{owner:'tester-agent',role:'tester',passed:true,evidenceDigest:sha('passing result')});
  for(const projected of [{...j,test:{...attestation,task:randomUUID()}},{...j,task:randomUUID(),parentTask:randomUUID(),test:attestation}])
    await assert.rejects(h.runSandbox(p,projected,{...input,job:projected},good),/invalid tester handoff/);
  assert.equal(r.calls.length,0);
  const child={...j,parentTask:j.task,task:randomUUID(),test:attestation};r.rmFails=true;
  const imageId=`sha256:${sha('already-prefixed ID')}`;r.tamper=c=>{c.Image=imageId;};
  await assert.rejects(h.runSandbox(p,child,{...input,job:child},good),e=>e.retryable);
  assert.equal(r.inputs[0].job.parentTask,j.task);assert.deepEqual(r.inputs[0].job.test,attestation);
  r.rmFails=false;await h.reconcileSandboxes(p,async stored=>{assert.equal(stored.parentTask,j.task);assert.deepEqual(stored.test,attestation);return p;});
  const {receipt}=await h.runSandbox(p,child,{...input,job:child},good);assert.equal(receipt.imageId,imageId);assert.equal(r.starts,1);
});
