import {randomUUID} from 'node:crypto';
import {signPeerAction,signPeerAccess,verifyPeerAccess,peerWorkerBriefing} from './peer-room-state.mjs';

export function signedProposal(replica,kind,actor,payload,key){
  return signPeerAction(replica.propose(kind,{actor,payload}),key);
}
// There is no service URL or hosting token. Fresh guards require the other founder's live
// participation, including its acknowledgement of this exact request. A historical guard is not a lease.
export function peerAuthority({replica,sync,state,policy,key,checkLocal}){
  const actor=policy.role;
  function current(){
    checkLocal();if(replica.status().conflicted)throw Error('Conflicting room history');
    const s=state(),scope='job',nonce=randomUUID();
    const req=signPeerAccess(s,{actor,scope,nonce},key);if(verifyPeerAccess(s,req)===false)throw Error('Current seat proof refused');
    return s;
  }
  return {async call(op,data){
    const s=current(),job=s.job?.role===actor?s.job:null;
    if(op==='briefing')return peerWorkerBriefing(s,actor);
    if(op==='next')return {job};
    if(!job||!['claim','guard','finish'].includes(op)||['room','owner','policyVersion'].some(k=>job[k]!==policy[k])||['task','attempt','revision'].some(k=>data[k]!==job[k]))throw Error('Stale or unauthorized peer assignment');
    const payload={task:job.task,attempt:job.attempt,revision:job.revision,seatEpoch:job.seatEpoch??1};
    if(op==='guard')payload.nonce=randomUUID();
    if(op==='finish')payload.output=data.output;
    if(op==='claim'&&s.task.claim)return {job}; // original durable claim; first effect still needs a new guard
    const e=signedProposal(replica,op,actor,payload,key);
    await sync.submit(e);
    const after=current();
    if(op==='finish')return {state:after.task.state,revision:after.task.revision};
    if(!after.job||after.job.revision!==job.revision||after.job.role!==actor||!sync.ready()||(op==='guard'&&after.task.guard!==payload.nonce))throw Object.assign(Error('Peer state changed'),{retryable:true});
    return {job:after.job};
  }};
}
