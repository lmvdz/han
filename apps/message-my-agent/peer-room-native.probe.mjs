// Local two-process smoke, not a two-owner qualification. Neither process has an authority URL.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {spawn,execFileSync} from 'node:child_process';
import {randomUUID,createHash,generateKeyPairSync} from 'node:crypto';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';
import {charterDigest} from './peer-room-store.mjs';
const carrier=resolve(process.env.HAN_ROOM_CARRIER??fileURLToPath(new URL(`../../target/debug/han-room-carrier${process.platform==='win32'?'.exe':''}`,import.meta.url)));
const sha=x=>createHash('sha256').update(x).digest('hex'),keys=()=>generateKeyPairSync('ed25519'),pem=k=>k.publicKey.export({type:'spki',format:'pem'});
function launch(file,config){
  writeFileSync(file,JSON.stringify(config));const child=spawn(process.execPath,[fileURLToPath(new URL('./peer-room.mjs',import.meta.url)),'serve',file],{stdio:'pipe',windowsHide:true});
  const queue=[],waiters=[];let err='',ended=false;child.stderr.setEncoding('utf8').on('data',s=>{err=(err+s).slice(-4000);});
  const exit=new Promise(done=>child.once('exit',(code)=>{ended=true;for(const w of waiters.splice(0))w.reject(Error('Peer stopped '+code+' '+err));done(code);}));
  createInterface({input:child.stdout}).on('line',line=>{const m=JSON.parse(line);const i=waiters.findIndex(w=>w.p(m));if(i>=0)waiters.splice(i,1)[0].resolve(m);else queue.push(m);});
  function wait(p){const i=queue.findIndex(p);if(i>=0)return Promise.resolve(queue.splice(i,1)[0]);if(ended)return Promise.reject(Error('Peer already stopped: '+err));return new Promise((resolve,reject)=>waiters.push({p,resolve,reject}));}
  return {wait,async command(op,data={}){const id=randomUUID(),result=wait(m=>m.id===id);child.stdin.write(JSON.stringify({id,op,...data})+'\n');const m=await result;if(m.error)throw Error(m.error);return m.value;},async stop(){if(!ended)child.stdin.end();return exit;},kill(){child.kill();}};
}
test('direct-only owner nodes: independent durable briefings, revoked access, signed recovery without hosted registry',{timeout:30000},async t=>{
  const root=mkdtempSync(join(tmpdir(),'han-native-room-')),children=[];
  t.after(async()=>{for(const c of children){c.kill();await c.stop();}rmSync(root,{recursive:true,force:true,maxRetries:3});});
  const room=randomUUID(),goal='Review stable ordering',repository='local-proof/disposable',owners=['alice','blake'],founderKeys=owners.map(keys);
  const cli=(...args)=>JSON.parse(execFileSync(process.execPath,[fileURLToPath(new URL('./peer-room.mjs',import.meta.url)),...args],{encoding:'utf8'}));
  const founders=owners.map((id,i)=>{const dir=join(root,id);mkdirSync(dir,{mode:0o700});const {node}=cli('device-keygen',join(dir,'device'));
    writeFileSync(join(dir,'founder.pem'),founderKeys[i].privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});return {id,key:pem(founderKeys[i]),node};});
  const grants=['builder','tester','reviewer','publisher'].map((role,i)=>({owner:owners[i<2?0:1],role,room,policyVersion:sha(role),expiresAt:Date.now()+300000,providerPrincipalId:i<2?11:22,repository,repoId:13,baseRef:'main',base:'a'.repeat(40),requirementDigest:sha(goal),...(i===3?{}:{image:`localhost/${role}@sha256:${sha(role)}`}),publicKey:pem(keys())}));
  const charter={version:1,room,goal,repository,founders,grants},expectedDigest=charterDigest(charter),publicCharter=join(root,'public-charter.json');writeFileSync(publicCharter,JSON.stringify(charter));
  assert.equal(cli('digest',publicCharter).digest,expectedDigest);
  const signatures=owners.map(id=>cli('endorse',publicCharter,expectedDigest,id,join(root,id,'founder.pem')));
  const configs=owners.map(owner=>{const p=n=>join(root,owner,n);writeFileSync(p('charter.json'),JSON.stringify({charter,signatures}));return {owner,expectedDigest,carrier,bundle:p('charter.json'),database:p('peer.sqlite'),signerFile:p('founder.pem'),deviceFile:p('device'),bind:'127.0.0.1:0'};});
  const start=i=>{const c=launch(join(root,owners[i],'config.json'),configs[i]);children.push(c);return c;};
  const a=start(0),ready=await a.wait(x=>x.type==='ready');configs[1].peerDirect=ready.addrs.find(x=>x.startsWith('127.0.0.1:'));assert.ok(configs[1].peerDirect);
  let b=start(1);await Promise.all([a,b].map(c=>c.wait(x=>x.type==='synchronized')));
  const joinRoom=c=>c.command('membership',{payload:{version:1,decision:'join',note:'Direct invitation accepted'}});
  await joinRoom(a);await joinRoom(b);const original=await b.command('briefing');assert.equal(original.goal,goal);
  const bytes=Buffer.from('public test evidence'),ref=await a.command('put',{bytes:bytes.toString('base64url')});await b.command('fetch',{digest:ref.digest});assert.equal((await b.command('get',{digest:ref.digest})).bytes,bytes.toString('base64url'));
  assert.equal(await b.stop(),0);await a.wait(x=>x.type==='disconnected');
  const local=await a.command('draft',{payload:{kind:'finding',text:'Unpublished private scratchpad'}});
  const shared=await a.command('draft',{payload:{kind:'note',text:'Retest the empty case after reconnect'}});
  await a.command('share-draft',{draft:shared.id});
  await assert.rejects(a.command('rotate',{payload:{role:'tester',epoch:2,publicKey:pem(keys())}}),/synchronized/);
  b=start(1);await b.wait(x=>x.type==='synchronized');assert.deepEqual(await b.command('briefing'),original);
  await b.wait(x=>x.type==='notes-updated');const inbox=await b.command('notes',{page:{author:owners[0]}});
  assert.deepEqual(inbox.streams.flatMap(s=>s.notes.map(n=>n.text)),['Retest the empty case after reconnect']);
  assert.ok((await a.command('drafts')).some(d=>d.id===local.id));
  await b.command('start',{task:randomUUID()});await b.command('rotate',{payload:{role:'reviewer',epoch:2,publicKey:pem(keys())}});
  const left=await a.command('briefing'),right=await b.command('briefing');assert.equal(left.roomHead,right.roomHead);assert.equal(right.activeRole,'builder');
  await b.command('membership',{payload:{decision:'revoke',note:'Close the project',version:2}});
  await assert.rejects(b.command('briefing'),/unauthorized/);await assert.rejects(b.command('get',{digest:ref.digest}));
});
