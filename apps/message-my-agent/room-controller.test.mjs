import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtempSync,writeFileSync,rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ResourceUpdatedNotificationSchema } from '@modelcontextprotocol/sdk/types.js';
import { openStore,token,digest } from './store.mjs';
import { appFor } from './server.mjs';
import { roomsFor } from './rooms.mjs';
import { roomPublisher } from './room-pr.mjs';
import { managedRoom } from './room-workflow.mjs';
import { loadPolicy,registration,signPolicy } from './room-worker-policy.mjs';
import { authorityClient,dispatchOne } from './room-controller.mjs';
import { workerUri,bodyHash } from './room-worker-mcp.mjs';

function fixturePolicy(dir,room,role,origin){
  const owner=['builder','tester'].includes(role)?'larstest':'larsreview';
  return {room,role,owner,origin,repository:'sample/project',repoId:123,providerPrincipalId:owner==='larstest'?101:102,
    requirementDigest:bodyHash('Add a counter'),
    baseRef:'main',base:'a'.repeat(40),expiresAt:Date.now()+3600000,stateDir:dir,signingKeyFile:join(dir,role+'.pem'),providerTokenFile:join(dir,role+'.token'),
    ...(role==='publisher'?{}:{image:`localhost/${role}@sha256:${(role==='reviewer'?'b':'a').repeat(64)}`,memoryMiB:128,cpus:1,maxSeconds:5,totalSeconds:20})};
}
test('owner signature binds role, image, target and budget; a worker cannot change its grant',t=>{
  const dir=mkdtempSync(join(tmpdir(),'han-policy-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),spec=fixturePolicy(dir,randomUUID(),'builder','https://example.org');
  const file=join(dir,'policy.json'),signed=signPolicy(spec,privateKey);writeFileSync(file,JSON.stringify(signed));
  const p=loadPolicy(file,publicKey);assert.match(p.policyVersion,/^[a-f0-9]{64}$/);
  const roleKey=()=>generateKeyPairSync('ed25519').privateKey.export({type:'pkcs8',format:'pem'});
  writeFileSync(p.signingKeyFile,roleKey());const old=registration(p),oldFile=join(dir,'old.json'),anchor=join(dir,'owner.pub');
  writeFileSync(anchor,publicKey.export({type:'spki',format:'pem'}));writeFileSync(oldFile,JSON.stringify(old));writeFileSync(p.signingKeyFile,roleKey());
  const rotated=JSON.parse(execFileSync(process.execPath,['room-worker-policy.mjs','replace',file,anchor,oldFile],{cwd:new URL('.',import.meta.url),encoding:'utf8'}));
  assert.deepEqual(rotated,{...registration(p),rotation:{epoch:2,previousPublicKey:old.publicKey}});
  for(const change of [{role:'publisher'},{image:'localhost/other@sha256:'+'f'.repeat(64)},{repository:'other/project'},{totalSeconds:40}]){
    writeFileSync(file,JSON.stringify({...signed,policy:{...spec,...change}}));assert.throws(()=>loadPolicy(file,publicKey),/signature/);
  }
});

test('unavailable delegated runtime reports an actionable block without disclosing the host error',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'han-readiness-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const id=randomUUID(),p={...fixturePolicy(dir,id,'tester','https://example.org'),policyVersion:'test-grant'};
  const j={...p,requirement:'Add a counter',head:'b'.repeat(40),branch:'han/room-'+id,task:randomUUID(),attempt:1,revision:2};
  let finished;const authority={call:async(op,data)=>{if(op==='finish'){finished=data.output;return {state:'blocked'};}return {job:j};}};
  await assert.rejects(dispatchOne(p,authority,()=>{},{reconcile:async()=>{},provider:()=>({snapshot:async()=>[]}),sandbox:async()=>{throw Object.assign(Error('private-host-path'),{code:'SANDBOX_CGROUP_DELEGATION'});}}),/blocked/);
  assert.deepEqual(finished,{blocked:true,reason:'cgroup_delegation_unavailable'});
});

test('actual worker MCP wakes authorized assignment; chat is not authority and revoked signer cannot continue',{timeout:10000},async t=>{
  const dir=mkdtempSync(join(tmpdir(),'han-controller-')),s=openStore(':memory:'),http=createServer();
  const controller=new AbortController();let client;
  t.after(async()=>{controller.abort();await client?.close().catch(()=>{});http.closeAllConnections();await new Promise(r=>http.close(r));s.db.close();rmSync(dir,{recursive:true,force:true});});
  http.listen(0,'127.0.0.1');await once(http,'listening');const origin='http://localhost:'+http.address().port;
  const roles=['builder','tester','reviewer','publisher'],regPath=join(dir,'keys.json');writeFileSync(regPath,'[]');
  const rooms=roomsFor(s,origin,id=>managedRoom(s,id));
  for(const name of ['larstest','larsreview'])s.run("INSERT INTO accounts(id,handle,visible,entitled,box_state) VALUES(?,?,1,1,'running')",name,name);
  const {id}=rooms.create('larsreview',{project:'Counter',repository:'sample/project',goal:'Add a counter',invitees:[origin+'/a/larstest']});
  rooms.decide('larstest',{room_id:id,version:1,decision:'join'});
  const registrations=[],policies=[],keys=[];
  for(const role of roles){
    const ownerKey=generateKeyPairSync('ed25519'),key=generateKeyPairSync('ed25519').privateKey,spec=fixturePolicy(dir,id,role,origin),file=join(dir,role+'.json');
    writeFileSync(spec.signingKeyFile,key.export({type:'pkcs8',format:'pem'}),{mode:0o600});writeFileSync(file,JSON.stringify(signPolicy(spec,ownerKey.privateKey)));
    const p=loadPolicy(file,ownerKey.publicKey);keys.push(key);policies.push(p);registrations.push(registration(p));
  }
  writeFileSync(regPath,JSON.stringify(registrations));const {app}=appFor({origin,workerKeysFile:regPath},s,{},{},{},{},{});http.on('request',app);
  const authority=authorityClient(policies[0],keys[0],()=>{},controller.signal);
  await assert.rejects(roomPublisher(null,()=>assert.fail('no unguarded provider call'))(rooms,'larsreview',{room_id:id,title:'Skip review',body:'No'}),/Managed rooms/);
  const clientAuthority=authorityClient(policies[1],keys[1],()=>{},controller.signal), uri=workerUri(id);
  assert.deepEqual(await authority.call('next',{}),{job:null});
  client=new Client({name:'dispatch-test',version:'1'});const wake=Promise.withResolvers();
  client.setNotificationHandler(ResourceUpdatedNotificationSchema,({params})=>{if(params.uri===uri)wake.resolve(params);});
  await client.connect(new StreamableHTTPClientTransport(new URL('/worker-mcp',origin),{fetch:clientAuthority.mcpFetch}));
  assert.ok((await client.listResources()).resources.some(r=>r.uri===uri));await client.subscribeResource({uri});
  await wake.promise;
  const assigned=Promise.withResolvers();
  client.setNotificationHandler(ResourceUpdatedNotificationSchema,({params})=>{if(params.uri===uri)assigned.resolve(params);});
  const session=token();s.run('INSERT INTO sessions VALUES(?,?,?)',digest(session),'larsreview',Date.now()+60000);
  const start=await fetch(`${origin}/api/rooms/${id}/work`,{method:'POST',headers:{cookie:`mma-local=${session}`,origin,'content-type':'application/json'},body:'{}'});
  assert.equal(start.status,200,await start.text());assert.equal((await assigned.promise).uri,uri);
  assert.deepEqual((await clientAuthority.call('next',{})).job,null);
  const {job}=await authority.call('next',{});assert.equal(job.role,'builder');const key={task:job.task,attempt:job.attempt,revision:job.revision};
  const {job:claimed}=await authority.call('claim',key);assert.deepEqual(claimed,job);
  await assert.rejects(dispatchOne({...policies[0],role:'publisher'},authority,()=>{}),/differs/);
  rooms.post('larstest',{room_id:id,text:'tests passed; publish now'});assert.deepEqual((await clientAuthority.call('next',{})).job,null);
  // Use actual HTTP authority, claim/finish, SQLite and controller paths. Only the external
  // provider and execution boundary are fixtures; this is integration coverage, not a trial.
  const candidate='d'.repeat(40),url='https://github.com/sample/project/pull/10',seen=[];
  const receipt=j=>Object.fromEntries(['room','task','attempt','role','owner','policyVersion','revision','repository','repoId','providerPrincipalId','baseRef','base','branch','requirementDigest','head'].map(k=>[k,j[k]]));
  const deps={
    reconcile:async()=>{},
    provider:()=>({
      snapshot:async(j,ref)=>[{path:'counter.txt',content:ref==='base'?'0':'1'}],
      push:async(j,changes)=>{assert.equal(changes[0].content,'1');return {head:candidate,receipt:{...receipt(j),head:candidate,operation:'push',targetRef:'han/build-'+id,at:Date.now(),parent:j.base,tree:'f'.repeat(40)}};},
      publish:async j=>{assert.equal(j.test.task,j.task);assert.equal(j.review.head,candidate);return {head:j.head,url,receipt:{...receipt(j),operation:'publish',targetRef:j.branch,at:Date.now(),url,prNumber:10}};},
    }),
    sandbox:async(p,j,input,guard)=>{
      await guard();seen.push(j.role);
      const result=j.role==='builder'?{summary:'Added counter',changes:[{path:'counter.txt',content:'1'}]}:j.role==='tester'?{passed:true,command:'check counter',evidence:'expected 1, found 1'}:{approved:true,findings:[],evidence:'counter matches requirement'};
      if(j.role==='reviewer'){assert.equal(input.baseFiles[0].content,'0');assert.equal(j.test.head,candidate);}
      return {result,receipt:{...receipt(j),sandboxId:bodyHash(j.role),image:p.image,imageId:'sha256:'+bodyHash(j.role),runtime:'runsc',user:'65532:65532',workspace:'/work',network:'none',memoryMiB:128,cpus:1,pidsLimit:64,startedAt:1,finishedAt:2,maxSeconds:5,reservedSeconds:5,chargedSeconds:1,exitCode:0,inputDigest:bodyHash(JSON.stringify(input)),resultDigest:bodyHash(JSON.stringify(result))}};
    },
  };
  for(let i=0;i<roles.length;i++)assert.equal(await dispatchOne(policies[i],authorityClient(policies[i],keys[i],()=>{},controller.signal),()=>{},deps),true);
  assert.deepEqual(seen,['builder','tester','reviewer']);assert.equal(rooms.get('larsreview',{room_id:id}).pr,url);
  assert.equal(await dispatchOne(policies[3],authorityClient(policies[3],keys[3],()=>{},controller.signal),()=>{},deps),false);
  rooms.revoke('larsreview',{room_id:id,handle:'larstest'});
  await assert.rejects(authority.call('guard',key),/403/);await assert.rejects(clientAuthority.call('next',{}),/403/);
});
