import { createHash, createPublicKey, verify } from 'node:crypto';
import { digest, token } from './store.mjs';
import { RoomError } from './rooms.mjs';

const algorithm = 'sk-ssh-ed25519@openssh.com';
const namespace = 'messagemyagent.ai/room-decision';
const application = 'ssh:han-room-decisions';
const hash = (v) => createHash('sha256').update(v).digest();
const invalid = () => { throw new RoomError(400, 'Invalid security key or decision signature.'); };
function reader(bytes) {
  let offset = 0;
  function take(n) { if (n < 0 || n > bytes.length-offset) invalid(); const v=bytes.subarray(offset,offset+n); offset+=n; return v; }
  function uint() {return take(4).readUInt32BE();}
  return {take,uint,field:()=>take(uint()),end:()=>{if(offset!==bytes.length)invalid();}};
}
function pack(b) {b=Buffer.from(b);const n=Buffer.alloc(4);n.writeUInt32BE(b.length);return Buffer.concat([n,b]);}
function unpackKey(blob) {const r=reader(blob);if(r.field().toString()!==algorithm)invalid();const pub=r.field();if(pub.length!==32 || r.field().toString()!==application)invalid();r.end();return pub;}
function keyBlob(line) {if(typeof line!=='string'||line.length>2048)invalid();const [type,b64]=line.trim().split(/\s+/);if(type!==algorithm || !b64)invalid();const blob=Buffer.from(b64,'base64');unpackKey(blob);return blob;}
export function verifyDevice(blob,message,armored) {
  if(typeof armored!=='string'||armored.length>4096)invalid();
  const match=/^-----BEGIN SSH SIGNATURE-----\s+([a-zA-Z0-9+/=\r\n]+)\s+-----END SSH SIGNATURE-----\s*$/.exec(armored);
  if(!match)invalid();const r=reader(Buffer.from(match[1],'base64'));
  if(r.take(6).toString()!=='SSHSIG'||r.uint()!==1||!r.field().equals(blob)||r.field().toString()!==namespace||r.field().length)invalid();
  const alg=r.field().toString();if(!['sha256','sha512'].includes(alg))invalid();
  const sig=reader(r.field());r.end();if(sig.field().toString()!==algorithm)invalid();
  const signature=sig.field(), flags=sig.take(1), counter=sig.take(4);sig.end();
  if((flags[0]&5)!==5||signature.length!==64)invalid();
  const data=Buffer.concat([Buffer.from('SSHSIG'),pack(namespace),pack(''),pack(alg),pack(createHash(alg).update(message).digest())]);
  const key=createPublicKey({format:'jwk',key:{kty:'OKP',crv:'Ed25519',x:unpackKey(blob).toString('base64url')}});
  if(!verify(null,Buffer.concat([hash(application),flags,counter,hash(data)]),key,signature))invalid();
}
export function roomDevices(app,store,rooms,accountFor,attest) {
  const {db,all,run,get}=store;
  db.exec(`CREATE TABLE IF NOT EXISTS room_devices(id TEXT PRIMARY KEY,account TEXT NOT NULL REFERENCES accounts,key BLOB NOT NULL) STRICT;
    CREATE TABLE IF NOT EXISTS room_challenges(id TEXT PRIMARY KEY,device TEXT NOT NULL REFERENCES room_devices ON DELETE CASCADE,intent TEXT NOT NULL,expires INTEGER NOT NULL) STRICT;`);
  app.get('/api/room-devices',(req,res)=>res.json({devices:all('SELECT id FROM room_devices WHERE account=?',accountFor(req))}));
  attest('/api/room-devices/pair',(a,b)=>{const key=keyBlob(b.public_key);return {public_key:key.toString('base64')};},(a,intent)=>{
    const b=Buffer.from(intent.public_key,'base64'), id=digest(b);
    if(get('SELECT 1 FROM room_devices WHERE id=?',id)) throw new RoomError(409,'Key already paired.');
    run('INSERT INTO room_devices VALUES(?,?,?)',id,a,b);return {id};
  });
  app.delete('/api/room-devices/:id',(req,res)=>{run('DELETE FROM room_devices WHERE id=? AND account=?',req.params.id,accountFor(req));res.sendStatus(204);});
  app.use('/room-device',(req,res,next)=>req.get('origin')?res.sendStatus(403):next());
  app.post('/room-device/challenge',(req,res)=>{
    const b=req.body??{}, id=typeof b.device==='string'&&b.device;
    const device=id&&get('SELECT id FROM room_devices WHERE id=?',id);if(!device)throw new RoomError(404,'Unknown device.');
    if(typeof b.room_id!=='string'||b.room_id.length!==36||!['join','decline','counter'].includes(b.decision)||!Number.isSafeInteger(b.version)||typeof b.note!=='string'||b.note.length>1000)invalid();
    const nonce=token(),intent=JSON.stringify({purpose:namespace,device:id,nonce,room_id:b.room_id,decision:b.decision,note:b.note,version:b.version});
    run('DELETE FROM room_challenges WHERE expires<=?',Date.now());if(get('SELECT count(*) AS n FROM room_challenges WHERE device=?',id).n>=12)throw new RoomError(429,'Too many outstanding challenges.');
    run('INSERT INTO room_challenges VALUES(?,?,?,?)',digest(nonce),id,intent,Date.now()+120000);res.json({intent,nonce});
  });
  app.post('/room-device/finish',(req,res)=>{
    const b=req.body??{};if(typeof b.nonce!=='string'||b.nonce.length!==43)invalid();
    const c=get('SELECT c.*,d.key,d.account FROM room_challenges c JOIN room_devices d ON d.id=c.device WHERE c.id=? AND c.expires>?',digest(b.nonce),Date.now());if(!c)invalid();
    verifyDevice(Buffer.from(c.key),c.intent,b.signature);run('DELETE FROM room_challenges WHERE id=?',c.id);res.json({room:rooms.decide(c.account,JSON.parse(c.intent))});
  });
}
