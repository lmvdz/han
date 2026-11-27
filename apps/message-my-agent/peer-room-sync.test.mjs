import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import test from 'node:test';
import {definition,storage,joinBoth} from './peer-room-disclosure.fixture.mjs';
import {signedProposal} from './peer-room-controller.mjs';
import {peerSync} from './peer-room-sync.mjs';

// Lose the resolution packet, not just a regular event. The reopened peer has
// both conflicting issuer statements; a bare tip must not remove that fence.
test('reconnect carries the signed resolution without rewinding a retired reviewer',t=>{
  const def=definition('partition'),open=storage(t),locals=[open('a',def),open('b',def)];joinBoth(def,...locals);
  let replicas=locals.map(l=>l.replicas.get(def.room));const ids=def.charter.founders.map(f=>f.id),issuer=ids[1];
  const candidate=()=>signedProposal(replicas[1],'rotate',issuer,{role:'reviewer',epoch:2,publicKey:generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'})},def.keys.get(issuer));
  const keep=candidate(),other=candidate();
  for(const r of replicas){r.observeRotation(keep);r.observeRotation(other);assert.equal(r.status().conflicted,true);}
  const votes=replicas.map((r,i)=>r.voteFrozenRotation(keep,ids[i],def.keys.get(ids[i])));const cert={event:keep,votes};
  for(const r of replicas){r.ingest(cert);assert.equal(r.status().conflicted,true);}
  const resolution=replicas[0].proposeResolution();replicas[0].resolveRotation({resolution,votes:replicas.map((r,i)=>r.voteResolution(resolution,ids[i],def.keys.get(ids[i])))});
  locals[1].close();locals[1]=open('b',def);replicas=locals.map(l=>l.replicas.get(def.room));const q=[],wire=[];
  const peers=replicas.map((replica,i)=>peerSync({replica,charter:def.charter,charterId:def.digest,owner:ids[i],key:def.keys.get(ids[i]),send:m=>q.push([1-i,m]),beforeVote:()=>{}}));
  peers.forEach(p=>p.connected());while(q.length){assert.ok(wire.length<50,'bounded recovery exchange');const [i,m]=q.shift();wire.push(m.type);try{peers[i].receive(m);}catch(e){assert.match(e.message,/Conflicting seat transfers/);}}
  assert.ok(wire.includes('resolution-request'));assert.ok(wire.includes('resolution'));assert.ok(peers.every(p=>p.ready()));assert.deepEqual(replicas[0].status(),replicas[1].status());
  assert.equal(locals[1].state(def).seats.reviewer.publicKey,keep.data.payload.publicKey);
});
