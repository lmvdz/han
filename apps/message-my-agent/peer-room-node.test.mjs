import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {randomUUID,generateKeyPairSync,createHash} from 'node:crypto';
import {tmpdir} from 'node:os';
import {roomNode} from './peer-room-node.mjs';
import {dispatchOne} from './room-controller.mjs';
import {charterDigest,signCharter} from './peer-room-store.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const gen=()=>generateKeyPairSync('ed25519'),pem=k=>k.publicKey.export({format:'pem',type:'spki'});
const fields='room task attempt role owner policyVersion revision repository repoId providerPrincipalId baseRef base branch requirementDigest'.split(' ');
const bound=j=>Object.fromEntries(fields.map(k=>[k,j[k]]));
// Real dispatch, certified transitions and two independent stores. The runtime and provider are fixtures.
test('peer-only dispatch publishes one tested and reviewed head; a replaced seat cannot act',async t=>{
  const room=randomUUID(),roleNames=['builder','tester','reviewer','publisher'],goal='Preserve an empty document.';
  const founders={alice:gen(),bravo:gen()},seats=Object.fromEntries(roleNames.map(role=>[role,gen()]));
  const grants=roleNames.map((role,i)=>({room,repository:'organization/disposable',repoId:40,role,owner:i<2?'alice':'bravo',
    publicKey:pem(seats[role]),policyVersion:hash(role),baseRef:'main',base:'a'.repeat(40),requirementDigest:hash(goal),
    expiresAt:Date.now()+600_000,providerPrincipalId:i<2?11:12,...(i===3?{}:{image:`ghcr.io/owner/${role}@sha256:${hash(role)}`})}));
  const charter={version:1,room,goal,repository:grants[0].repository,founders:Object.entries(founders).map(([id,k],i)=>({id,key:pem(k),node:Buffer.alloc(32,i+20).toString('base64url')})),grants};
  const expectedDigest=charterDigest(charter),signatures=Object.entries(founders).map(([id,k])=>signCharter(charter,id,k.privateKey)),nodes={};
  for(const [owner,k] of Object.entries(founders)){
    const db=new DatabaseSync(':memory:');t.after(()=>db.close());nodes[owner]=roomNode({db,charter,expectedDigest,signatures,owner,key:k.privateKey,
      send:m=>queueMicrotask(()=>nodes[owner==='alice'?'bravo':'alice'].receive(JSON.parse(JSON.stringify(m))))});
  }
  for(const n of Object.values(nodes))n.sync.connected();await new Promise(r=>setImmediate(r));
  for(const n of Object.values(nodes))await n.command('membership',{decision:'join',version:1,note:''});
  await nodes.bravo.command('start',{task:randomUUID()});const head='b'.repeat(40),published=[];
  for(const g of grants){
    const p={...g,stateDir:tmpdir(),maxSeconds:3,totalSeconds:30,memoryMiB:32,cpus:1},node=nodes[g.owner],worker=()=>node.worker(p,seats[g.role].privateKey,()=>{});
    if(g.role==='reviewer'){
      const retired=worker();seats.reviewer=gen();await node.command('rotate',{role:'reviewer',epoch:2,publicKey:pem(seats.reviewer)});
      await assert.rejects(retired.call('next',{}),/unauthorized/);
    }
    assert.equal(await dispatchOne(p,worker(),()=>{},{reconcile:async()=>{},
      sandbox:async(_p,j,input)=>{
        const result=g.role==='builder'?{summary:'Preserve empty files',changes:[{path:'fix.txt',content:'ok'}]}:g.role==='tester'?{passed:true,command:'check',evidence:'empty case passed'}:{approved:true,findings:[],evidence:'verified empty case and frozen base'};
        if(g.role==='reviewer')assert.deepEqual(input.baseFiles,[{path:'seed',content:'base'}]);
        const receipt={...bound(j),head:j.head,sandboxId:hash(j.role),image:j.image,imageId:`sha256:${hash(j.image)}`,runtime:'runsc',user:'65532:65532',workspace:'/work',network:'none',memoryMiB:32,cpus:1,pidsLimit:128,startedAt:1,finishedAt:2,maxSeconds:3,reservedSeconds:2,chargedSeconds:2,exitCode:0,inputDigest:hash('input'),resultDigest:hash(JSON.stringify(result))};
        return {result,receipt};
      },provider:(_p,guard)=>({snapshot:async(_j,which)=>{await guard();return [{path:'seed',content:which??'candidate'}];},push:async j=>{await guard();return {head,receipt:{...bound(j),head,operation:'push',targetRef:`han/build-${room}`,at:1,parent:j.base,tree:'e'.repeat(40)}};},publish:async j=>{await guard();assert.equal(j.test.head,head);assert.equal(j.review.head,head);published.push(j.head);const url=`https://github.com/${j.repository}/pull/1`;return {head,url,receipt:{...bound(j),head,url,at:2,prNumber:1,operation:'publish',targetRef:j.branch}};}})}),true);
  }
  assert.deepEqual(published,[head]);assert.deepEqual(nodes.alice.state(),nodes.bravo.state());assert.equal(nodes.alice.state().pr,'https://github.com/organization/disposable/pull/1');
});
