import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { verifyDevice } from './room-device.mjs';
import { roomPublisher } from './room-pr.mjs';
import { roomsFor } from './rooms.mjs';
import { openStore } from './store.mjs';

const hash=(b,alg='sha256')=>createHash(alg).update(b).digest();
const uint=n=>{const out=Buffer.alloc(4);out.writeUInt32BE(n);return out;};
const field=b=>Buffer.concat([uint(Buffer.byteLength(b)),Buffer.from(b)]);
const cat=(...args)=>Buffer.concat(args.map(v=>Buffer.from(v)));
test('inline room approval rejects changed intent and keys without user verification',()=>{
 const ns='messagemyagent.ai/room-decision', alg='sk-ssh-ed25519@openssh.com',app='ssh:han-room-decisions';
 const {privateKey,publicKey}=generateKeyPairSync('ed25519');const blob=cat(field(alg),field(Buffer.from(publicKey.export({format:'jwk'}).x,'base64url')),field(app));
 const message='decision:join room:xyz version:1';
 function signature(flags){const header=cat(field(ns),field(''),field('sha512'));const payload=cat('SSHSIG',header,field(hash(message,'sha512')));
   const value=sign(null,cat(hash(app),[flags],uint(4),hash(payload)),privateKey);
   const sshsig=cat('SSHSIG',uint(1),field(blob),header,field(cat(field(alg),field(value),[flags],uint(4))));
   return `-----BEGIN SSH SIGNATURE-----\n${sshsig.toString('base64')}\n-----END SSH SIGNATURE-----`;
 }
 verifyDevice(blob,message,signature(5));
 assert.throws(()=>verifyDevice(blob,'decision:decline room:xyz version:1',signature(5)));
 assert.throws(()=>verifyDevice(blob,message,signature(1)));
 assert.throws(()=>verifyDevice(blob,message,signature(4)));
});
test('two independently hosted accounts coordinate publication, replay cannot open a second PR',async(t)=>{
 const s=openStore(':memory:');t.after(()=>s.db.close());const root='https://rooms.example', rooms=roomsFor(s,root);
 for(const h of ['alice','other'])s.run("INSERT INTO accounts(id,handle,visible,entitled,box_state) VALUES(?,?,1,1,'running')",h,h);
 const {id}=rooms.create('alice',{project:'Export',goal:'Fix export',repository:'alice/export',invitees:[`${root}/a/other`]});
 let calls=0;const stop=rooms.subscribe('alice',()=>calls++);
 rooms.decide('other',{room_id:id,version:1,decision:'counter',note:'Limit this to CSV.'});
 assert.throws(()=>rooms.post('other',{room_id:id,text:'Counter is not consent.'}));
 rooms.invite('alice',{room_id:id,invitees:[`${root}/a/other`]});
 assert.throws(()=>rooms.decide('other',{room_id:id,version:1,decision:'join'}));
 rooms.decide('other',{room_id:id,version:3,decision:'join'});stop();assert.equal(calls,3);
 const dir=await mkdtemp(join(tmpdir(),'han-room-test-'));t.after(()=>rm(dir,{recursive:true,force:true}));
 const config=join(dir,'grants'),key=join(dir,'token');await writeFile(key,'isolated-test-only');await writeFile(config,JSON.stringify([{owner:'alice',repository:'alice/export',tokenFile:key}]));
 let published=0;const publisher=roomPublisher(config,async(url,options)=>{
   assert.ok(url.startsWith('https://api.github.com/repos/alice/export'));assert.equal(options.headers.Authorization,'Bearer isolated-test-only');
   if(options.method==='POST'){assert.equal(url,'https://api.github.com/repos/alice/export/pulls');assert.equal(JSON.parse(options.body).head,`han/room-${id}`);published++;return Response.json({number:17});}
   return Response.json(url.includes('/pulls?')?[]:{default_branch:'main'});
 });const params={room_id:id,title:'Fix CSV export',body:'Reviewed and checked.'};
 await assert.rejects(publisher(rooms,'other',params),/Only the room publisher/);
 assert.equal((await publisher(rooms,'alice',params)).room.pr,'https://github.com/alice/export/pull/17');
 await publisher(rooms,'alice',params);assert.equal(published,1);assert.equal(rooms.get('other',params).pr,'https://github.com/alice/export/pull/17');
});
