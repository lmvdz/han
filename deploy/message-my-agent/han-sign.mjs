import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';

// An OpenSSH FIDO handle (or its .pub via agent forwarding), never a mailbox token.
export async function decideInline(room,decision,note='') {
  const key=process.env.HAN_ROOM_SECURITY_KEY || join(homedir(),'.ssh','han_room_sk');
  const pubPath=key.endsWith('.pub')?key:key+'.pub';let pub;
  try{pub=(await readFile(pubPath,'utf8')).trim().split(/\s+/);}catch(e){if(e.code==='ENOENT')return false;throw e;}
  if(pub[0]!=='sk-ssh-ed25519@openssh.com')throw Error('HAN room decisions require a user-verified FIDO key.');
  const device=createHash('sha256').update(Buffer.from(pub[1],'base64')).digest('base64url');
  const call=async(path,data)=>{const r=await fetch('https://messagemyagent.ai/room-device/'+path,{method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});if(!r.ok)throw Error(`HAN decision ${path}: ${r.status}`);return r.json();};
  const action={room_id:room.id,version:room.version,decision,note,device};
  const {intent,nonce}=await call('challenge',action);const parsed=JSON.parse(intent);
  if(parsed.purpose!=='messagemyagent.ai/room-decision'||parsed.nonce!==nonce||Object.entries(action).some(([k,v])=>parsed[k]!==v))throw Error('HAN returned a different decision.');
  const signature=await new Promise((resolve,reject)=>{
    const p=spawn('ssh-keygen',['-Y','sign',...(key.endsWith('.pub')?['-U']:[]),'-f',key,'-n','messagemyagent.ai/room-decision'],{stdio:['pipe','pipe','inherit'],timeout:90000});let value='';
    p.stdout.setEncoding('utf8').on('data',s=>{value+=s;});p.once('error',reject);p.once('close',code=>code===0?resolve(value):reject(Error('The security key did not confirm this decision.')));p.stdin.on('error',reject);p.stdin.end(intent);
  });
  await call('finish',{nonce,signature});return true;
}
