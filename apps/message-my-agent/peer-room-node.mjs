import {randomUUID,createHash} from 'node:crypto';
import {canonicalJson,createReplica} from './peer-room-store.mjs';
import {createPeerProjector,peerState,peerMemberBriefing} from './peer-room-state.mjs';
import {openPeerRoomDisclosure} from './peer-room-disclosure.mjs';
import {signedProposal,peerAuthority} from './peer-room-controller.mjs';
import {peerSync} from './peer-room-sync.mjs';

import {openPeerRoomNotes} from './peer-room-notes.mjs';
export function roomNode({db,charter,signatures,expectedDigest,owner,key,send,wake=()=>{},onNotes=()=>{},timeoutMs}){
  // Keep the installed charter and the reducer's trust inputs detached from caller mutations.
  charter=JSON.parse(canonicalJson(charter),(_key,value)=>value&&typeof value==='object'?Object.freeze(value):value);
  const me=charter.founders.find(f=>f.id===owner),peer=charter.founders.find(f=>f.id!==owner);if(!me||!peer)throw Error('Unknown local founder');
  const validate=(event,history)=>{peerState(charter,[...history,event]);};
  const replica=createReplica(db,charter,signatures,expectedDigest,validate,{projection:createPeerProjector(charter)});
  const {state}=replica;
  let fetching;
  function beforeVote(event){
    if(['start','claim','guard','finish'].includes(event.kind)&&charter.grants.some(g=>g.expiresAt<=Date.now()))throw Error('Peer room grant expired');
  }
  const sync=peerSync({replica,charter,charterId:expectedDigest,owner,key,send,beforeVote,onAdvance:wake,timeoutMs});
  const notes=openPeerRoomNotes(db,{charter,owner,key,replica,state,ready:sync.ready,send,onChange:onNotes});
  function member(id){peerMemberBriefing(state(),id);return charter.founders.find(f=>f.id===id);}
  const disclosure=openPeerRoomDisclosure(db,{roomAuthority:room=>{
    if(room!==charter.room)throw Error('Room scope mismatch');return {charter,members:charter.founders.filter(f=>{try{return !!member(f.id);}catch{return false;}})};
  }});
  function artifactRequest(digest){
    member(owner);if(!sync.ready()||fetching||!/^[0-9a-f]{64}$/.test(digest))throw Error('Artifact request unavailable');
    const request=randomUUID();return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{fetching=null;reject(Error('Artifact request timed out'));},timeoutMs??15000);
      fetching={request,digest,resolve,reject,timer};
      try{send({version:1,room:expectedDigest,type:'artifact-request',data:{request,digest}});}catch(e){clearTimeout(timer);fetching=null;reject(e);}
    });
  }
  function receive(m){
    if(m?.room!==expectedDigest||m.version!==1)throw Error('Wrong peer room');
    if(['note-tip','note-request','note-page'].includes(m.type)){notes.receive(m);return;}
    if(m.type==='artifact-request'){
      const {request,digest}=m.data;if(typeof request!=='string'||request.length!==36)return;
      let bytes;try{if(sync.ready())bytes=disclosure.getArtifact({room:charter.room,member:member(peer.id),digest});}catch{/* identical response for absent and not entitled */}
      send({version:1,room:expectedDigest,type:'artifact-response',data:{request,bytes:bytes?Buffer.from(bytes).toString('base64url'):null}});return;
    }
    if(m.type==='artifact-response'){
      if(!fetching||fetching.request!==m.data.request)return;
      const f=fetching;fetching=null;clearTimeout(f.timer);
      try{if(!sync.ready()||typeof m.data.bytes!=='string')throw Error('Artifact unavailable');
        const bytes=Buffer.from(m.data.bytes,'base64url');if(createHash('sha256').update(bytes).digest('hex')!==f.digest)throw Error('Artifact digest mismatch');
        f.resolve(disclosure.putArtifact({room:charter.room,member:member(owner),digest:f.digest,bytes}));}catch(e){f.reject(e);}return;
    }
    sync.receive(m);
    notes.onTip();
  }
  return {state,sync,receive,me,replica,disclosure,artifactRequest,notes,briefing:()=>peerMemberBriefing(state(),owner),
    command(kind,payload,expectedHead){
      if(!['membership','start','rotate'].includes(kind))throw Error('Not an owner action');
      const event=signedProposal(replica,kind,owner,payload,key);
      if(expectedHead!==undefined&&event.prev!==expectedHead)throw Error('Stale owner decision');
      return sync.submit(event);
    },
    worker(policy,workKey,checkLocal){if(policy.owner!==owner||policy.room!==charter.room)throw Error('Worker outside local room');return peerAuthority({replica,sync,state,policy,key:workKey,checkLocal});},
    disconnected(){sync.disconnected();notes.disconnected();if(fetching){clearTimeout(fetching.timer);fetching.reject(Error('Peer disconnected'));fetching=null;}}};
}
