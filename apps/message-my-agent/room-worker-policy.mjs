import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { readFileSync, writeFileSync, unlinkSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { assertSandboxLimits } from './room-sandbox.mjs';
const roles=new Set(['builder','tester','reviewer','publisher']);
const digest=b=>createHash('sha256').update(b).digest('hex');
const string=(x,n)=>typeof x==='string'&&x.length>0&&x.length<=n;
function assertPolicy(p,allowExpired=false) {
  if(!p||!roles.has(p.role)||!/^[a-z][a-z0-9-]{2,23}$/.test(p.owner)||!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(p.room))throw Error('Invalid policy identity');
  const origin=new URL(p.origin);
  if(origin.origin!==p.origin || !(origin.protocol==='https:' || origin.protocol==='http:' && ['localhost','127.0.0.1'].includes(origin.hostname)))throw Error('Expected HTTPS authority origin');
  if(!/^[a-z0-9][a-z0-9-]*\/[a-z0-9][a-z0-9_.-]*$/.test(p.repository)||!Number.isSafeInteger(p.repoId)||p.repoId<=0||!Number.isSafeInteger(p.providerPrincipalId)||p.providerPrincipalId<=0||!string(p.baseRef,200)||!/^([0-9a-f]{40})$/.test(p.base))throw Error('Invalid repository grant');
  if(!/^[0-9a-f]{64}$/.test(p.requirementDigest))throw Error('Pin the exact room requirement digest');
  if(!Number.isSafeInteger(p.expiresAt)||p.expiresAt<=0||(!allowExpired&&p.expiresAt<=Date.now()))throw Error('Policy expired');
  if(![p.signingKeyFile,p.providerTokenFile,p.stateDir].every(v=>string(v,2048)&&isAbsolute(v)))throw Error('Use absolute, host-owned policy paths');
  if(p.role!=='publisher')assertSandboxLimits(p);
  if(p.child!==undefined){
    const c=p.child;
    if(!['tester','reviewer'].includes(p.role)||!c||Object.keys(c).sort().join(',')!=='cpus,image,maxSeconds,memoryMiB'||
      typeof c.image!=='string'||!/^\S+@sha256:[a-f0-9]{64}$/.test(c.image)||
      !['maxSeconds','memoryMiB'].every(k=>Number.isSafeInteger(c[k])&&c[k]>0&&c[k]<=p[k])||
      !Number.isFinite(c.cpus)||c.cpus<=0||c.cpus>p.cpus)throw Error('Child exceeds signed parent limits');
    assertSandboxLimits({...p,...c});
  }
}
const policyBytes=p=>Buffer.from('HAN/owner-policy/v1\n'+JSON.stringify(p),'utf8');
function edKey(key){if(key.asymmetricKeyType!=='ed25519')throw Error('Use an Ed25519 key');return key;}
export function signPolicy(policy,key) {
  assertPolicy(policy);if(Object.hasOwn(policy,'policyVersion'))throw Error('policyVersion is derived, not user input');
  return {policy,signature:sign(null,policyBytes(policy),edKey(key)).toString('base64url')};
}
export function loadPolicy(file,anchor,{cleanupOnly=false}={}) {
  const {policy,signature}=JSON.parse(readFileSync(file,'utf8'));assertPolicy(policy,cleanupOnly);
  const bytes=policyBytes(policy);if(Object.hasOwn(policy,'policyVersion')||typeof signature!=='string'||!verify(null,bytes,edKey(anchor),Buffer.from(signature,'base64url')))throw Error('Invalid owner signature');
  return Object.freeze({...policy,policyVersion:digest(bytes)});
}
export function registration(policy) {
  const {room,owner,role,policyVersion,repository,repoId,baseRef,base,expiresAt,providerPrincipalId,image,requirementDigest}=policy;
  const credential=edKey(createPrivateKey(readFileSync(policy.signingKeyFile)));
  return {room,owner,role,policyVersion,repository,repoId,baseRef,base,requirementDigest,expiresAt,providerPrincipalId,...(role==='publisher'?{}:{image}),publicKey:createPublicKey(credential).export({type:'spki',format:'pem'})};
}
const help='Usage: node room-worker-policy.mjs keygen NEW_PRIVATE_FILE | sign POLICY.json OWNER_PRIVATE.pem | register SIGNED.json OWNER_PUBLIC.pem | replace SIGNED.json OWNER_PUBLIC.pem OLD_REGISTRATION.json';
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
  const [cmd,a,b,oldFile]=process.argv.slice(2);
  try{
    if(cmd==='keygen'&&a&&!b){
      const {privateKey,publicKey}=generateKeyPairSync('ed25519');writeFileSync(a,privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600,flag:'wx'});
      try{writeFileSync(a+'.pub',publicKey.export({type:'spki',format:'pem'}),{mode:0o644,flag:'wx'});}catch(e){unlinkSync(a);throw e;}
    }else if(cmd==='sign'&&a&&b)console.log(JSON.stringify(signPolicy(JSON.parse(readFileSync(a,'utf8')),createPrivateKey(readFileSync(b))),null,2));
    else if(cmd==='register'&&a&&b)console.log(JSON.stringify(registration(loadPolicy(a,createPublicKey(readFileSync(b)))),null,2));
    else if(cmd==='replace'&&a&&b&&oldFile){
      const next=registration(loadPolicy(a,createPublicKey(readFileSync(b)))),old=JSON.parse(readFileSync(oldFile,'utf8'));
      if(Object.keys(next).some(k=>k!=='publicKey'&&next[k]!==old[k]))throw Error('Seat replacement must preserve the existing grant');
      const previousPublicKey=edKey(createPublicKey(old.publicKey)).export({type:'spki',format:'pem'});
      const epoch=(old.rotation?.epoch??1)+1;
      if(previousPublicKey===next.publicKey||!Number.isSafeInteger(epoch)||epoch<2)throw Error('Expected new occupant key and valid previous epoch');
      console.log(JSON.stringify({...next,rotation:{epoch,previousPublicKey}},null,2));
    }
    else throw Error(help);
  }catch(e){console.error(e.message);process.exitCode=1;}
}
