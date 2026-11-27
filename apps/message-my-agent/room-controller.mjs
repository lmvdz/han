import { createPrivateKey, createPublicKey, randomUUID, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ResourceUpdatedNotificationSchema } from '@modelcontextprotocol/sdk/types.js';
import { workerUri,bodyHash } from './room-worker-mcp.mjs';
import { loadPolicy } from './room-worker-policy.mjs';
import { runSandbox,reconcileSandboxes,assertSandboxPolicy } from './room-sandbox.mjs';
import { providerFor } from './room-provider.mjs';

export function signedEnvelope(p,key,op,data){
  const {room,role,owner,policyVersion}=p,timestamp=Date.now(),nonce=randomUUID();
  const signature=sign(null,Buffer.from(JSON.stringify([op,room,role,owner,policyVersion,timestamp,nonce,data])),key).toString('base64url');
  return {room,role,owner,policyVersion,timestamp,nonce,data,signature};
}
class AuthorityError extends Error{
  constructor(status){super(`Assignment authority: HTTP ${status}`);this.status=status;this.retryable=status>=500||[408,429].includes(status);}
}
export function authorityClient(policy,key,checkLocal,signal){
  const envelope=(op,data)=>{checkLocal();return signedEnvelope(policy,key,op,data);};
  return {
    async call(op,data){
      const response=await fetch(`${policy.origin}/worker/${op}`,{method:'POST',redirect:'error',signal:AbortSignal.any([signal,AbortSignal.timeout(15000)]),headers:{'content-type':'application/json'},body:JSON.stringify(envelope(op,data))});
      if(!response.ok){await response.body?.cancel();throw new AuthorityError(response.status);}return response.json();
    },
    mcpFetch:async(url,init={})=>{
      if(String(url)!==`${policy.origin}/worker-mcp`)throw Error('Unexpected dispatch endpoint');
      const headers=new Headers(init.headers);const data={method:init.method??'GET',session:headers.get('mcp-session-id')??'',bodyHash:bodyHash(init.body??'')};
      headers.set('x-han-proof',Buffer.from(JSON.stringify(envelope('watch',data))).toString('base64url'));
      const signals=[signal];if(init.signal)signals.push(init.signal);
      if(data.method==='DELETE')signals.push(AbortSignal.timeout(3000));
      return fetch(url,{...init,headers,redirect:'error',signal:AbortSignal.any(signals)});
    },
  };
}
const keyOf=j=>({task:j.task,attempt:j.attempt,revision:j.revision});
const bindingFields=['task','parentTask','seatEpoch','attempt','revision','room','role','owner','repository','repoId','baseRef','base','head','branch','requirementDigest','policyVersion','image','providerPrincipalId'];
const sameBinding=(a,b)=>a&&b&&bindingFields.every(k=>a[k]===b[k])&&['test','review','feedback'].every(k=>a[k]?.evidenceDigest===b[k]?.evidenceDigest)&&JSON.stringify(a.memory??[])===JSON.stringify(b.memory??[]);
function childOf(p,job){
  const h=bodyHash(JSON.stringify(['HAN/child/v1',p.policyVersion,job.room,job.task,job.attempt,job.role]));
  const task=`${h.slice(0,8)}-${h.slice(8,12)}-4${h.slice(13,16)}-8${h.slice(17,20)}-${h.slice(20,32)}`;
  return {policy:{...p,...p.child,child:undefined},job:{...job,parentTask:job.task,task,image:p.child.image}};
}
async function reconcileRole(p,authority,checkLocal,reconcile){
  if(p.role==='publisher')return;
  await reconcile(p,async stored=>{
    checkLocal();
    const {job}=await authority.call('next',{});matches(p,job);
    const child=p.child&&childOf(p,job);
    const grant=sameBinding(stored,job)?p:child&&sameBinding(stored,child.job)?child.policy:null;
    if(!grant)throw Error('No current grant for this sandbox');
    const guarded=await authority.call('guard',keyOf(job));if(!sameBinding(guarded.job,job))throw Error('Assignment replaced');
    return grant;
  });
}
function matches(p,j){
  if(!j || ['room','role','owner','repoId','repository','baseRef','base','requirementDigest','policyVersion','providerPrincipalId'].some(k=>j[k]!==p[k]) || j.branch!==`han/room-${p.room}` || (p.role!=='publisher'&&j.image!==p.image))throw Error('Job differs from signed local grant');
}
// Only the authenticated assignment is used as work. Notifications and chat never supply inputs.
export async function dispatchOne(p,authority,checkLocal,{sandbox=runSandbox,provider=providerFor,reconcile=reconcileSandboxes,audit=()=>{}}={}){
  async function guardFor(job){checkLocal();matches(p,job);const reply=await authority.call('guard',keyOf(job));if(!sameBinding(reply.job,job))throw Error('Assignment replaced');}
  await reconcileRole(p,authority,checkLocal,reconcile);
  const {job:next}=await authority.call('next',{});if(!next)return false;
  matches(p,next);if(p.role!=='publisher')assertSandboxPolicy(p,next);
  const {job}=await authority.call('claim',keyOf(next));matches(p,job);
  if(!sameBinding(job,next))throw Error('Claim does not match assignment');
  audit('task_claimed',keyOf(job));
  const guard=()=>guardFor(job),broker=provider(p,guard);
  let output;
  try{
    await guard();
    if(job.role==='publisher')output=await broker.publish(job);
    else{
      const files=await broker.snapshot(job);
      const input={job,files};if(job.role==='reviewer')input.baseFiles=await broker.snapshot(job,'base');
      if(p.child){
        const child=childOf(p,job);await guard();
        const helper=await sandbox(child.policy,child.job,{...input,job:child.job},guard);
        if(!(job.role==='tester'?helper.result.passed:helper.result.approved))throw Error('Delegated safety check rejected the candidate');
      }
      const {result,receipt}=await sandbox(p,job,input,guard);await guard();
      if(job.role==='builder'){
        const pushed=await broker.push(job,result.changes);
        output={head:pushed.head,result:{summary:result.summary},receipt:{sandbox:receipt,provider:pushed.receipt}};
      }else output={result,receipt};
    }
  }catch(error){
    // Transient transport failures replay the SAME claim, never allocate another attempt.
    if(error instanceof AuthorityError || error instanceof TypeError || ['AbortError','TimeoutError'].includes(error.name))throw error;
    await guard();
    if(error.retryable===true)throw error;
    // Never upload a provider response, worker output, host path or credential as an error.
    const reason=error.code==='SANDBOX_CGROUP_DELEGATION'?'cgroup_delegation_unavailable':'execution_refused';
    await authority.call('finish',{...keyOf(job),output:{blocked:true,reason}});
    throw Error(`Role ${job.role} blocked: ${error.code??error.name}`);
  }
  await guard();const recorded=await authority.call('finish',{...keyOf(job),output});
  audit('outcome_recorded',{...keyOf(job),state:recorded.state});return true;
}

// Connect first, reconcile second. A dirty bit coalesces wakeups without losing one during work.
export async function runController(file,publicKeyFile,signal,log=console.log){
  const anchor=createPublicKey(readFileSync(publicKeyFile)),policy=loadPolicy(file,anchor,{cleanupOnly:true});
  const cleanup=async()=>{if(policy.role!=='publisher')await reconcileSandboxes(policy,async()=>{throw Error('Controller grant ended');});};
  if(policy.expiresAt<=Date.now()){await cleanup();return;}
  const checkLocal=()=>{signal.throwIfAborted();if(loadPolicy(file,anchor).policyVersion!==policy.policyVersion)throw Error('Local grant changed; restart with the new grant');};
  const key=createPrivateKey(readFileSync(policy.signingKeyFile));if(key.asymmetricKeyType!=='ed25519')throw Error('Expected Ed25519 workload key');
  const authority=authorityClient(policy,key,checkLocal,signal),uri=workerUri(policy.room);
  const audit=(event,data)=>log(JSON.stringify(signedEnvelope(policy,key,'audit',{event,...data})));
  let failures=0;
  try{while(!signal.aborted){
    checkLocal();let dirty=true,waker,broken=false,wakeRevision=null;
    const wake=()=>{dirty=true;waker?.();};const disconnect=()=>{broken=true;wake();};
    const client=new Client({name:'han-owner-controller',version:'1.0.0'});
    const transport=new StreamableHTTPClientTransport(new URL('/worker-mcp',policy.origin),{fetch:authority.mcpFetch,reconnectionOptions:{maxRetries:0}});
    client.onclose=disconnect;client.onerror=disconnect;
    client.setNotificationHandler(ResourceUpdatedNotificationSchema,({params})=>{
      const n=params._meta?.['ai.messagemyagent/revision'];
      if(params.uri===uri&&Number.isSafeInteger(n)&&n>0){
        wakeRevision=n;audit('notification_received',{roomRevision:n});wake();
      }
    });
    signal.addEventListener('abort',disconnect,{once:true});
    try{
      await client.connect(transport,{timeout:15000});await client.subscribeResource({uri});
      while(!signal.aborted&&!broken){
        if(!dirty){
          // A proxy may silently lose a quiet stream. Force a fresh attachment rather
          // than trusting an indefinitely silent socket or periodically starting work.
          let heartbeat;await new Promise(resolveWake=>{waker=resolveWake;heartbeat=setTimeout(disconnect,60000);});
          clearTimeout(heartbeat);waker=undefined;continue;
        }
        dirty=false;const roomRevision=wakeRevision;
        const worked=await dispatchOne(policy,authority,checkLocal,{audit:(event,data)=>audit(event,{roomRevision,...data})});
        if(worked)wake();failures=0;
      }
    }catch(e){if(!signal.aborted)log(JSON.stringify({room:policy.room,role:policy.role,event:'controller_interrupted',error:e instanceof AuthorityError?e.message:e.name}));}
    finally{signal.removeEventListener('abort',disconnect);await transport.terminateSession().catch(()=>{});await client.close().catch(()=>{});}
    if(signal.aborted)break;
    try{await reconcileRole(policy,authority,checkLocal,reconcileSandboxes);}
    catch(e){if(!e.retryable && !(e instanceof TypeError) && !['TimeoutError','AbortError'].includes(e.name))throw e;}
    await delay(Math.min(30000,500*2**Math.min(failures++,6)),undefined,{signal}).catch(()=>{});
  }}finally{
    // On ordinary shutdown the ledger may contain a captured success awaiting a
    // fresh authority check. Never convert a transient outage into revocation.
    let stillGranted=false;
    try{stillGranted=loadPolicy(file,anchor).policyVersion===policy.policyVersion;}catch{}
    if(!stillGranted)await cleanup();
  }
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
  const [file,anchor]=process.argv.slice(2);if(!file||!anchor){console.error('Usage: node room-controller.mjs SIGNED_POLICY.json OWNER_PUBLIC.pem');process.exitCode=2;}
  else{const stop=new AbortController();for(const sig of ['SIGTERM','SIGINT'])process.once(sig,()=>stop.abort());
    try{await runController(file,anchor,stop.signal);}catch(e){if(!stop.signal.aborted){console.error(e.message);process.exitCode=1;}}}
}
