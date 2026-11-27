import { isDeepStrictEqual } from 'node:util';
import {eventDigest} from './peer-room-store.mjs';

const retry = message => Object.assign(new Error(message),{retryable:true});
const validTip = tip => tip && Number.isSafeInteger(tip.seq) && tip.seq>=0 && /^[0-9a-f]{64}$/.test(tip.head) && typeof tip.conflicted==='boolean';

// Two independently held replicas, one deterministic proposal order and two votes. The first
// founder orders contending proposals but cannot accept one alone. Its uncommitted vote is
// durable. No fork choice by arrival time, and no authority is delegated to the carrier.
export function peerSync({replica, charter, charterId, owner, key, send, beforeVote, onAdvance=()=>{},timeoutMs=15000}) {
  const leader=charter.founders[0].id===owner, peer=charter.founders.find(f=>f.id!==owner).id;
  let online=false,remote=null,awaiting=null,reportedConflict='',sentCert=null;
  function tx(type,data){if(!online)throw retry('Peer disconnected');send({version:1,room:charterId,type,data});}
  const tip=()=>tx('tip',replica.status());
  function failPending(error){if(awaiting){const a=awaiting;awaiting=null;clearTimeout(a.timer);a.reject(error);}}
  function equalTips(){if(!remote||remote.conflicted)return false;const local=replica.status();return !local.conflicted&&remote.seq===local.seq&&remote.head===local.head;}
  function witness(event){
    if(event?.kind!=='rotate')return;
    if(replica.observeRotation(event).conflicted){reportConflict();failPending(Error('Conflicting seat transfers'));throw Error('Conflicting seat transfers');}
  }
  function reportConflict(){
    const conflicts=replica.rotationConflicts().slice(0,4);
    const body=JSON.stringify(conflicts);
    if(body!==reportedConflict){
      reportedConflict=body;
      for(const c of conflicts){
        for(const e of c.events.slice(0,3))tx('rotation-witness',e);
        if(c.events.length===2)tx('resolution-request',c.events.map(eventDigest).sort());
      }
      tip();
    }
  }
  function offer(event){
    beforeVote(event);
    const pending=replica.pending(owner);
    if(pending && !isDeepStrictEqual(pending.event,event)){tx('offer',pending);return false;}
    tx('offer',pending??{event,vote:replica.vote(event,owner,key)});return true;
  }
  function catchUp(cursor,head){
    const marker=`${cursor}:${head}`;
    if(sentCert===marker)return;
    const [cert]=replica.exportSince(cursor,1);
    if(cert){tx('cert',cert);sentCert=marker;}
  }
  function reconcile(){
    if(!remote)return;
    const local=replica.status();
    if(local.conflicted||remote.conflicted){
      if(local.conflicted)reportConflict();
      // A durable certificate may predate the conflict. Transfer it, but never
      // vote or grant a fresh effect; the store independently admits or fences it.
      if(local.seq>remote.seq)catchUp(remote.seq,remote.head);
      failPending(Error('Room history conflict'));return;
    }
    if(local.seq>remote.seq){catchUp(remote.seq,remote.head);return;}
    if(local.seq<remote.seq)return; // The higher peer sends one certificate at a time.
    if(local.head!==remote.head){if(local.seq)catchUp(local.seq-1,remote.head);failPending(Error('Divergent peer history'));return;}
    if(awaiting && local.seq>=awaiting.event.seq){
      const a=awaiting,cert=replica.exportSince(a.event.seq-1,1)[0];awaiting=null;clearTimeout(a.timer);
      if(cert && isDeepStrictEqual(cert.event,a.event))a.resolve(cert);else a.reject(retry('Proposal superseded; refresh room'));}
    if(leader){const pending=replica.pending(owner);if(pending)tx('offer',pending);}
  }
  return {
    connected(){online=true;remote=null;reportedConflict='';sentCert=null;tip();},
    disconnected(){online=false;remote=null;failPending(retry('Peer disconnected'));},
    ready:()=>online&&equalTips(),
    ratifySelection(cert){
      if(!replica.status().conflicted||cert?.event?.kind!=='rotate')throw Error('No frozen rotation to ratify');
      const result=replica.ingest(cert);reportedConflict='';sentCert=null;
      if(online){tx('cert',cert);tip();}onAdvance();return result;
    },
    resolve(packet){const result=replica.resolveRotation(packet);reportedConflict='';if(online){tx('resolution',packet);tip();}onAdvance();return result;},
    receive(m){
      if(!online||m?.version!==1||m.room!==charterId)return;
      const d=m.data;
      if(m.type==='rotation-witness'){witness(d);return;}
      if(m.type==='resolution-request'){const packet=replica.exportResolution(d);if(packet)tx('resolution',packet);return;}
      if(m.type==='resolution'){replica.resolveRotation(d);reportedConflict='';sentCert=null;tip();onAdvance();return;}
      if(m.type==='tip'){
        if(!validTip(d))throw Error('Invalid peer tip');const before=equalTips();remote=d;reconcile();if(!before&&equalTips())onAdvance();return;
      }
      if(m.type==='cert'){
        const before=replica.status();if(d?.event?.seq>before.seq+1){tip();return;}
        replica.ingest(d);tip();if(replica.status().seq!==before.seq)onAdvance();return;
      }
      if(m.type==='propose'&&leader){
        witness(d);
        if(!equalTips()||d?.seq!==replica.status().seq+1||d.prev!==replica.status().head){tip();return;}
        offer(d);return;
      }
      if(m.type==='offer'&&!leader){
        if(d?.vote?.id!==peer||!replica.verifyVote(d.event,d.vote))throw Error('Invalid ordering vote');
        witness(d.event);
        if(d.event.seq!==replica.status().seq+1||d.event.prev!==replica.status().head){tip();return;}
        beforeVote(d.event);
        const cert={event:d.event,votes:[d.vote,replica.vote(d.event,owner,key)]};
        replica.ingest(cert);tx('cert',cert);tip();onAdvance();return;
      }
      throw Error('Unexpected peer protocol message');
    },
    submit(event){
      if(event.kind==='rotate'&&online)witness(event);
      if(!online||!equalTips()||awaiting) return Promise.reject(retry('No synchronized proposal slot'));
      if(event.seq!==replica.status().seq+1||event.prev!==replica.status().head)return Promise.reject(retry('Stale proposal'));
      return new Promise((resolve,reject)=>{
        const timer=setTimeout(()=>failPending(retry('Peer confirmation timeout')),timeoutMs);awaiting={event,resolve,reject,timer};
        try{if(leader){if(!offer(event))failPending(retry('Prior proposal pending'));}else tx('propose',event);}catch(e){failPending(e);}
      });
    },
  };
}
