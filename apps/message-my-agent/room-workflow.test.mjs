import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID, sign, verify } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import express from 'express';
import { openStore } from './store.mjs';
import { roomsFor } from './rooms.mjs';
import { installWorkflow, managedRoom } from './room-workflow.mjs';

const roles = ['builder', 'tester', 'reviewer', 'publisher'];
const hash = s => createHash('sha256').update(s).digest('hex');
const jsonHash = v => hash(JSON.stringify(v));
const msg = (op,e) => Buffer.from(JSON.stringify([op,e.room,e.role,e.owner,e.policyVersion,e.timestamp,e.nonce,e.data]));
const publicPem = key => key.publicKey.export({format:'pem',type:'spki'});
const scope = ({task,attempt,revision}) => ({task,attempt,revision});
const outputFor = (job, options = {}) => {
  const {base,head,role,room} = job;
  const binding = Object.fromEntries(['room','task','attempt','role','owner','policyVersion','revision','repository','repoId','providerPrincipalId',
    'baseRef','base','head','branch','requirementDigest'].map(k=>[k,job[k]]));
  if (role === 'publisher') {
    const prNumber = 17, url = `https://github.com/${job.repository}/pull/${prNumber}`;
    return {head,url,receipt:{...binding,operation:'publish',targetRef:job.branch,at:Date.now(),prNumber,url}};
  }
  const result = role === 'builder' ? {summary:'Candidate is ready to exercise.'} : role === 'tester'
    ? {passed:options.ok ?? true,command:'node acceptance.mjs',evidence:'Observed fixture result.'}
    : {approved:options.ok ?? true,findings:options.findings ?? (options.ok === false ? ['Violates the second requirement.'] : []),
      evidence:options.evidence ?? 'Independently inspected both trees.'};
  const receipt = {...binding,sandboxId:hash(randomUUID()),image:job.image,imageId:`sha256:${hash(role)}`,runtime:'runsc',user:'65532:65532',network:'none',workspace:'/work',
    memoryMiB:256,cpus:1,pidsLimit:128,startedAt:Date.now()-20,finishedAt:Date.now(),maxSeconds:5,reservedSeconds:5,chargedSeconds:5,exitCode:0,
    inputDigest:hash('isolated fixture'),resultDigest:jsonHash(role === 'builder' ? {changes:[{path:'output',content:'fixed'}],...result} : result)};
  if (role !== 'builder') return {result,receipt};
  const next = options.head ?? hash(randomUUID()).slice(0,40);
  return {head:next,result,receipt:{sandbox:receipt,provider:{...binding,head:next,operation:'push',targetRef:`han/build-${room}`,
    tree:hash(next).slice(0,40),parent:head ?? base,at:Date.now()}}};
};

async function fixture(t, {joined=true, modify} = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'han-authority-')), file = join(dir, 'public-grants.json'), database = join(dir, 'fixture.sqlite');
  const origin = 'https://fixture.invalid', keys = Object.fromEntries(roles.map(r => [r,generateKeyPairSync('ed25519')]));
  const f = {keys,file}, connect = () => {
    f.store = openStore(database);
    f.rooms = roomsFor(f.store, origin, id => managedRoom(f.store,id));
  };
  connect();
  for (const handle of ['alice','bravo','other']) f.store.run("INSERT INTO accounts(id,handle,visible,entitled,box_state) VALUES(?,?,1,1,'running')",`acct-${handle}`,handle);
  const {id:room} = f.rooms.create('acct-bravo',{project:'Disposable',goal:'Implement two independent requirements.',repository:'bravo/fixture',invitees:[`${origin}/a/alice`]});
  f.room=room;
  f.join = () => f.rooms.decide('acct-alice',{room_id:room,version:f.store.get("SELECT version FROM room_members WHERE room=? AND account='acct-alice'",room).version,decision:'join'});
  if (joined) f.join();
  f.grants=roles.map(role=>{
    const a=['builder','tester'].includes(role);
    return {room,role,owner:a?'alice':'bravo',policyVersion:`p-${role}`,publicKey:publicPem(keys[role]),
      repository:'bravo/fixture',repoId:77,providerPrincipalId:a?10:20,baseRef:'main',base:'1'.repeat(40),requirementDigest:hash('Implement two independent requirements.'),expiresAt:Date.now()+600_000,
      ...(role==='publisher'?{}:{image:`registry.invalid/${role}@sha256:${hash(role)}`})};
  });
  modify?.(f.grants);
  f.configure = grants => writeFileSync(file,JSON.stringify(grants));
  f.configure(f.grants);
  let server;
  async function start() {
    const app = express();
    f.workflow=installWorkflow(app,{store:f.store,rooms:f.rooms,origin,keysFile:file});
    app.use((err,_req,res,_next)=>res.status(err.status || 500).json({error:err.message}));
    server=app.listen(0,'127.0.0.1'); await once(server,'listening');
    f.url=`http://127.0.0.1:${server.address().port}`;
  }
  async function stop() {
    if(server){const done=once(server,'close');server.close();server.closeAllConnections();await done;server=null;}
    f.store.db.close();
  }
  t.after(async()=>{await stop();rmSync(dir,{recursive:true,force:true});});
  await start();
  f.restart=async()=>{await stop();connect();await start();};
  f.start=(account='acct-bravo')=>f.workflow.start(account,room);
  f.envelope=(op,role,data={},override={},key=keys[role])=>{
    const {owner,policyVersion} = f.grants.find(g=>g.role===role);
    const e={room,role,owner,policyVersion,timestamp:Date.now(),nonce:randomUUID(),data,...override};
    return {...e,signature:sign(null,msg(op,e),key.privateKey).toString('base64url')};
  };
  f.request=(op,e,signal)=>fetch(`${f.url}/worker/${op}`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(e),signal:signal??AbortSignal.timeout(4000)});
  f.call=async(op,role,data={},status=200)=>{
    const res=await f.request(op,f.envelope(op,role,data)); const body=await res.json();assert.equal(res.status,status,JSON.stringify(body));return body;
  };
  f.claim=async role=>{const {job}=await f.call('next',role);assert.ok(job);assert.deepEqual((await f.call('claim',role,scope(job))).job,job);return job;};
  f.finish=(job,output,status)=>f.call('finish',job.role,{...scope(job),output},status);
  return f;
}

test('real signed HTTP and file-backed SQLite: atomic handoff, recovery, role isolation and one PR',async t=>{
  const f=await fixture(t,{joined:false});
  assert.equal(managedRoom(f.store,f.room),true);
  await f.call('next','builder',{},403);
  await f.call('briefing','reviewer',{},403);
  assert.equal(f.store.get('SELECT count(*) n FROM workflow_tasks').n,0);
  assert.throws(()=>f.rooms.trackPr('acct-bravo',{room_id:f.room,url:'https://github.com/bravo/fixture/pull/1'}),/Managed/);
  assert.throws(()=>f.start());
  f.join();
  assert.equal((await f.call('next','builder')).job,null);
  assert.equal((await f.call('briefing','reviewer')).nextAction,'wait_for_start');
  assert.throws(()=>f.start('acct-alice'));
  await f.call('claim','builder',{task:randomUUID(),attempt:1,revision:1},409);
  assert.equal(f.store.get('SELECT count(*) n FROM workflow_tasks').n,0);
  const started=f.start();assert.deepEqual(f.start(),started);
  const first=f.envelope('next','builder'), r=await f.request('next',first), {job}=await r.json(); assert.equal(r.status,200);
  assert.equal(job.requirementDigest,hash(job.requirement));assert.equal(job.head,null);assert.equal(job.revision,1);assert.equal(job.attempt,1);
  assert.deepEqual(started,{room:f.room,task:job.task,state:'ready',revision:1});
  assert.equal((await f.request('next',first)).status,403);
  assert.equal((await f.request('guard',f.envelope('claim','builder',scope(job)))).status,403);
  assert.equal((await f.request('next',f.envelope('next','builder',{}, {timestamp:Date.now()-120_000}))).status,403);
  assert.equal((await f.request('next',f.envelope('next','builder',{}, {owner:'bravo'}))).status,403);
  const forged=f.envelope('next','tester');forged.signature=sign(null,msg('next',forged),f.keys.builder.privateKey).toString('base64url');
  assert.equal((await f.request('next',forged)).status,403);
  await f.call('guard','builder',scope(job),409);await f.call('claim','reviewer',scope(job),409);
  assert.equal((await f.call('next','reviewer')).job,null);
  const built=outputFor(job);
  await f.finish(job,built,409);
  await Promise.all([f.call('claim','builder',scope(job)),f.call('claim','builder',scope(job))]);
  await f.restart();
  assert.deepEqual((await f.call('guard','builder',scope(job))).job,job);
  assert.equal((await f.request('next',first)).status,403,'nonce survived restart');
  for(const [field,value] of [['base','2'.repeat(40)],['targetRef',job.branch],['providerPrincipalId',20]]){
    const bad=structuredClone(built);bad.receipt.provider[field]=value;await f.finish(job,bad,409);
  }
  assert.deepEqual(await f.finish(job,built),{ok:true,state:'ready',revision:2});
  await f.call('guard','builder',scope(job),409);
  const tester=await f.claim('tester');assert.equal(tester.head,built.head);
  const tested=outputFor(tester);
  for(const [field,value] of [['task',randomUUID()],['base','2'.repeat(40)],['head','2'.repeat(40)],['resultDigest',hash('another result')],['sandboxId',built.receipt.sandbox.sandboxId]]){
    const bad=structuredClone(tested);bad.receipt[field]=value;await f.finish(tester,bad,409);
  }
  await f.finish(tester,tested);
  const reviewer=await f.claim('reviewer');assert.equal(reviewer.test.evidenceDigest,jsonHash(tested));
  const reviewed=outputFor(reviewer);await f.finish(reviewer,reviewed);
  const publisher=await f.claim('publisher');assert.equal(publisher.review.evidenceDigest,jsonHash(reviewed));
  assert.equal(publisher.test.owner,'alice');assert.equal(publisher.review.owner,'bravo');assert.equal(publisher.review.head,publisher.head);
  await f.call('claim','builder',scope(publisher),409);
  const published=outputFor(publisher);
  for(const [field,value] of [['head','3'.repeat(40)],['targetRef',`han/build-${publisher.room}`],['prNumber',18]]){
    const bad=structuredClone(published);bad.receipt[field]=value;await f.finish(publisher,bad,409);
  }
  const responses=await Promise.all([f.finish(publisher,published),f.finish(publisher,published)]);
  assert.deepEqual(responses,[{ok:true,state:'complete',revision:5},{ok:true,state:'complete',revision:5}]);
  assert.deepEqual(await f.finish(job,built),{ok:true,state:'ready',revision:2});
  await f.finish(job,{...built,result:{summary:'Replace the old evidence.'}},409);
  for(const role of roles)assert.equal((await f.call('next',role)).job,null);
  const history=account=>f.rooms.get(account,{room_id:f.room});
  assert.equal(history('acct-bravo').pr,published.url);assert.deepEqual(history('acct-alice').events,history('acct-bravo').events);
  const events=history('acct-alice').events;
  assert.deepEqual(events.filter(e=>e.kind==='workflow_started').map(e=>e.actor),['bravo']);
  const firstAssignment=events.find(e=>e.kind==='workflow_assigned');
  assert.equal(firstAssignment.actor,'alice');assert.ok(firstAssignment.id>events.find(e=>e.kind==='workflow_started').id);
  assert.equal(history('acct-alice').events.filter(e=>e.kind==='workflow_claimed').length,4);
  assert.equal(history('acct-alice').events.filter(e=>e.kind==='pull_request').length,1);
  assert.throws(()=>history('acct-other'));
  const finishes=f.store.all('SELECT * FROM workflow_finishes ORDER BY revision');assert.equal(finishes.length,4);
  for(const row of finishes){
    const grant=f.store.get('SELECT registration,pin FROM workflow_grants WHERE room=? AND role=?',f.room,row.role);
    assert.equal(grant.pin,hash(grant.registration));assert.equal(row.digest,hash(row.output));
    const proof=JSON.parse(row.proof);assert.equal(JSON.stringify(proof.data.output),row.output);
    assert.ok(verify(null,msg('finish',proof),JSON.parse(grant.registration).publicKey,Buffer.from(proof.signature,'base64url')));
  }
});

test('a replacement reviewer recovers the candidate, rejection and fresh claim without chat',async t=>{
  const f=await fixture(t);
  const reviewer=f.grants.find(g=>g.role==='reviewer'), oldKey=f.keys.reviewer;
  const oldProof=(op,data={})=>f.envelope(op,'reviewer',data,{},oldKey);
  const configure=grant=>f.configure(f.grants.map(g=>g.role==='reviewer'?grant:g));
  f.start();
  const builderA=await f.claim('builder'), a=outputFor(builderA,{head:'a'.repeat(40)});await f.finish(builderA,a);
  const testerA=await f.claim('tester'), testA=outputFor(testerA);await f.finish(testerA,testA);
  const first=await f.claim('reviewer');
  const finding='Equal-priority records emerge in reverse order.';
  const example='Input: p1(first), p1(second); observed: second, first.';
  const rejected=outputFor(first,{ok:false,findings:[finding],evidence:example});
  await f.finish(first,rejected);

  const builderB=await f.claim('builder');
  assert.equal(builderB.feedback.evidenceDigest,jsonHash(rejected));
  const b=outputFor(builderB,{head:'b'.repeat(40)});await f.finish(builderB,b);
  assert.equal((await f.call('next','reviewer')).job,null,'A’s test cannot unblock B');
  const testerB=await f.claim('tester'), testB=outputFor(testerB);await f.finish(testerB,testB);
  const stale=await f.claim('reviewer');
  const staleApproval=outputFor(stale);
  const oldWatch=f.workflow.authenticateWatch(oldProof('watch',{method:'GET',session:'old-occupant',bodyHash:hash('')}));
  const pin=() => f.store.get("SELECT pin FROM workflow_grants WHERE room=? AND role='reviewer'",f.room).pin;
  const originalPin=pin();
  oldWatch.guard();
  const newKey=generateKeyPairSync('ed25519'), publicKey=publicPem(newKey);
  const replacement={...reviewer,publicKey,rotation:{epoch:2,previousPublicKey:reviewer.publicKey}};
  f.keys.reviewer=newKey;
  for(const candidate of [
    {...reviewer,publicKey},
    {...replacement,rotation:{...replacement.rotation,epoch:3}},
    {...replacement,rotation:{...replacement.rotation,previousPublicKey:publicKey}},
    {...replacement,expiresAt:reviewer.expiresAt+1},
    {...replacement,policyVersion:'changed-policy'},
  ]){
    configure(candidate);
    await f.call('briefing','reviewer',{},403);
    assert.equal(pin(),originalPin);
  }
  assert.deepEqual({...f.store.get('SELECT claimed,revision FROM workflow_tasks')},{claimed:1,revision:stale.revision});

  configure(replacement);
  assert.equal((await f.request('finish',oldProof('finish',{...scope(stale),output:staleApproval}))).status,403);
  assert.throws(()=>oldWatch.guard(),{status:403});
  assert.notEqual(pin(),originalPin);
  assert.deepEqual({...f.store.get("SELECT epoch,pin,untilRevision FROM workflow_grant_history WHERE role='reviewer'")},
    {epoch:1,pin:originalPin,untilRevision:stale.revision});
  await f.restart();
  assert.throws(()=>f.workflow.authenticateWatch(oldProof('watch',{method:'GET',session:'old-occupant',bodyHash:hash('')})),{status:403});
  assert.equal((await f.request('events',oldProof('events'))).status,403);
  assert.equal((await f.request('finish',oldProof('finish',{...scope(first),output:rejected}))).status,403);
  assert.equal((await f.request('briefing',oldProof('briefing'))).status,403);
  assert.equal((await f.request('briefing',f.envelope('next','reviewer'))).status,403);
  await f.call('briefing','reviewer',{role:'publisher'},400);

  const briefing=await f.call('briefing','reviewer');
  assert.equal(briefing.goal,builderB.requirement);
  assert.equal(briefing.head,b.head);
  assert.equal(briefing.nextAction,'claim');
  const rejection=briefing.rejections.find(entry=>entry.evidenceDigest===jsonHash(rejected));
  assert.equal(rejection.head,a.head);
  assert.deepEqual(rejection.findings,[finding]);
  assert.equal(rejection.evidence,example);
  assert.equal(briefing.evidence.find(entry=>entry.role==='tester').evidenceDigest,jsonHash(testB));
  assert.ok(!briefing.evidence.some(entry=>entry.evidenceDigest===jsonHash(testA)));
  await f.finish(first,rejected,409);
  await f.call('claim','reviewer',scope(stale),409);
  await f.finish(stale,staleApproval,409);
  const {job:ready}=await f.call('next','reviewer');
  assert.deepEqual(scope(ready),{task:stale.task,attempt:stale.attempt,revision:stale.revision+1});
  assert.equal(ready.seatEpoch,2);
  assert.equal(ready.test.evidenceDigest,jsonHash(testB));
  assert.ok(ready.memory.some(entry=>entry.evidenceDigest===jsonHash(rejected)));
  await f.call('guard','reviewer',scope(ready),409);
  await f.call('claim','reviewer',scope(ready));
  const approved=outputFor(ready);await f.finish(ready,approved);

  // A second replacement cannot reinstall a retired key. Even after a valid
  // rotation, both historical signers' evidence stays separately attributable.
  configure(reviewer);
  assert.equal((await f.request('next',oldProof('next'))).status,403);
  configure({...reviewer,rotation:{epoch:3,previousPublicKey:publicKey}});
  await f.call('next','publisher',{},403);
  const thirdKey=generateKeyPairSync('ed25519');
  configure({...replacement,publicKey:publicPem(thirdKey),rotation:{epoch:3,previousPublicKey:publicKey}});
  f.keys.reviewer=thirdKey;
  await f.restart();
  const current=await f.call('briefing','reviewer');
  assert.deepEqual(current.rejections,[rejection]);
  assert.equal(current.evidence.find(entry=>entry.role==='reviewer').evidenceDigest,jsonHash(approved));
  const publisher=await f.claim('publisher');
  assert.equal(publisher.review.evidenceDigest,jsonHash(approved));
  assert.equal(publisher.review.head,b.head);
  assert.equal(publisher.review.approved,true);
  assert.equal(publisher.test.evidenceDigest,jsonHash(testB));
  const published=outputFor(publisher), completed=await f.finish(publisher,published);
  await f.restart();
  assert.deepEqual(await f.finish(publisher,published),completed);
  const history=f.rooms.get('acct-bravo',{room_id:f.room});
  assert.equal(history.pr,published.url);
  assert.deepEqual(history.events.filter(e=>e.kind==='workflow_seat_rotated').map(e=>JSON.parse(e.text).epoch),[2,3]);
  assert.equal(history.events.filter(e=>e.kind==='pull_request').length,1);
  assert.ok(history.events.filter(e=>e.kind==='workflow_assigned').every(e=>!Object.hasOwn(JSON.parse(e.text),'memory')));
});

test('rotating a retrying builder preserves feedback across the extra revision',async t=>{
  const f=await fixture(t);f.start();
  const first=await f.claim('builder');await f.finish(first,outputFor(first));
  const tester=await f.claim('tester'), failure=outputFor(tester,{ok:false});await f.finish(tester,failure);
  const stale=await f.claim('builder'), key=generateKeyPairSync('ed25519');
  f.configure(f.grants.map(g=>g.role==='builder'?{...g,publicKey:publicPem(key),rotation:{epoch:2,previousPublicKey:g.publicKey}}:g));
  f.keys.builder=key;
  const job=await f.claim('builder');
  assert.equal(job.attempt,2);
  assert.equal(job.revision,stale.revision+1);
  assert.equal(job.feedback.evidenceDigest,jsonHash(failure));
  assert.equal(job.seatEpoch,2);
});

test('failed acceptance and independent rejection invalidate prior evidence; retry cap stops the room',async t=>{
  const f=await fixture(t);let previousHead=null, oldTest, priorFeedback;
  f.start();
  for(let attempt=1;attempt<=3;attempt++){
    const b=await f.claim('builder');assert.equal(b.head,previousHead);assert.equal(b.attempt,attempt);
    if(priorFeedback)assert.equal(b.feedback.evidenceDigest,jsonHash(priorFeedback));
    const built=outputFor(b);await f.finish(b,built);previousHead=built.head;
    const tester=await f.claim('tester');if(oldTest)await f.finish(tester,oldTest,409);
    const tested=outputFor(tester,{ok:attempt===2});await f.finish(tester,tested);oldTest=tested;priorFeedback=tested;
    if(attempt===2){const rev=await f.claim('reviewer');assert.equal(rev.test.evidenceDigest,jsonHash(tested));
      priorFeedback=outputFor(rev,{ok:false});await f.finish(rev,priorFeedback);}
    assert.equal((await f.call('next','publisher')).job,null);
  }
  await f.restart();assert.equal((await f.call('next','builder')).job,null);
  assert.deepEqual({...f.store.get('SELECT state,attempt FROM workflow_tasks')},{state:'blocked',attempt:3});
  assert.equal(f.store.get('SELECT count(*) n FROM workflow_finishes').n,7);
  assert.equal(f.store.get('SELECT pr FROM rooms').pr,null);
});

test('infra block is durable and idempotent, not a new billed reservation',async t=>{
  const f=await fixture(t);f.start();const j=await f.claim('builder'),failure={blocked:true,reason:'execution_refused'};
  await f.finish(j,{blocked:true,reason:'raw log or possible credential'},400);
  const response=await f.finish(j,failure);assert.equal(response.state,'blocked');await f.restart();
  assert.deepEqual(await f.finish(j,failure),response);await f.call('claim','builder',scope(j),409);await f.call('guard','builder',scope(j),409);
  assert.equal((await f.call('next','builder')).job,null);assert.equal(f.store.get('SELECT count(*) n FROM workflow_tasks').n,1);
});

test('live grant reduction, removed registration, lost entitlement and changed membership epoch deny recovery',async t=>{
  const f=await fixture(t);f.start();const job=await f.claim('builder');
  const session=f.workflow.authenticateWatch(f.envelope('watch','reviewer',{method:'GET',session:'fixture',bodyHash:hash('')}));
  assert.equal(session.account,'acct-bravo');session.guard();
  for(const updates of [{expiresAt:Date.now()-1},{policyVersion:'new'}, {base:'2'.repeat(40)}, {repoId:78}, {image:`r.invalid/tester@sha256:${hash('changed')}`}]){
    f.configure(f.grants.map(g=>g.role==='tester'?{...g,...updates}:g));
    await f.call('guard','builder',scope(job),403);assert.throws(()=>session.guard());
  }
  f.configure([]);assert.equal(managedRoom(f.store,f.room),true);await f.call('next','builder',{},403);
  f.configure(f.grants);session.guard();
  f.store.run("UPDATE accounts SET entitled=0 WHERE handle='bravo'");await f.call('guard','builder',scope(job),403);assert.throws(()=>session.guard());
  f.store.run("UPDATE accounts SET entitled=1 WHERE handle='bravo'");session.guard();
  f.rooms.revoke('acct-bravo',{room_id:f.room,handle:'alice'});assert.throws(()=>session.guard());
  await f.call('finish','builder',{...scope(job),output:{blocked:true,reason:'revoked'}},403);await f.call('next','reviewer',{},403);
  f.rooms.invite('acct-bravo',{room_id:f.room,invitees:['https://fixture.invalid/a/alice']});f.join();await f.restart();
  await f.call('guard','builder',scope(job),403);assert.equal(f.store.get('SELECT count(*) n FROM workflow_finishes').n,0);
});

test('pre-admission registry must bind distinct owners, keys, rooms, principals and consistent repository identity',async t=>{
  for(const [name,modify] of [
    ['owner',g=>{g[2].owner=g[3].owner='alice';}],['principal',g=>{g[2].providerPrincipalId=g[3].providerPrincipalId=10;}],
    ['repository',g=>{g[1].repoId++;}],['wrong room',g=>{g[0].room=randomUUID();}],['expired',g=>{g[2].expiresAt=Date.now()-1;}],
    ['requirement',g=>{for(const grant of g)grant.requirementDigest=hash('different goal');}],
    ['reviewer aliases builder digest',g=>{g[2].image=`another.invalid/elsewhere@sha256:${hash('builder')}`;}],
    ['reviewer aliases tester digest',g=>{g[2].image=`another.invalid/elsewhere@sha256:${hash('tester')}`;}],
  ])await t.test(name,async t=>{const f=await fixture(t,{modify});await f.call('next','builder',{},403);assert.equal(f.store.get('SELECT count(*) n FROM workflow_tasks').n,0);});
  await t.test('same key for two roles',async t=>{const f=await fixture(t),bad=structuredClone(f.grants);bad[1].publicKey=bad[0].publicKey;f.configure(bad);
    await f.call('next','builder',{},503);assert.equal(managedRoom(f.store,f.room),true);assert.throws(()=>f.start());
    assert.ok(f.rooms.get('acct-bravo',{room_id:f.room}).events.length);assert.equal(f.store.get('SELECT count(*) n FROM workflow_tasks').n,0);});
});

test('SSE wakes contain no work; reconnect reads the current revision and revocation closes the stream',async t=>{
  const f=await fixture(t);
  async function open(){
    const abort=new AbortController(); t.after(()=>abort.abort());
    const res=await f.request('events',f.envelope('events','reviewer'),AbortSignal.any([abort.signal,AbortSignal.timeout(4000)]));
    assert.equal(res.status,200);assert.match(res.headers.get('content-type'),/^text\/event-stream/);
    const reader=res.body.getReader();
    const line=async()=>{const {done,value}=await reader.read();assert.equal(done,false);const s=new TextDecoder().decode(value);
      assert.match(s,/^id: \d+\nevent: wake\ndata: \{\}\n\n$/);return Number(s.match(/^id: (\d+)/)[1]);};
    return {line,reader,abort};
  }
  const first=await open(),rev=await first.line();assert.equal((await f.call('next','builder')).job,null);
  f.start();assert.ok(await first.line()>rev);first.abort.abort();
  const b=await f.claim('builder');await f.finish(b,outputFor(b));const second=await open();assert.ok(await second.line()>rev);
  const before=(await f.call('next','reviewer')).job;assert.equal(before,null);
  const tester=await f.claim('tester');await second.line();await f.finish(tester,outputFor(tester));await second.line();
  assert.equal((await f.call('next','reviewer')).job.head,tester.head);
  f.rooms.revoke('acct-bravo',{room_id:f.room,handle:'alice'});assert.equal((await second.reader.read()).done,true);
  await f.call('events','reviewer',{},403);
});
