import { readFile } from 'node:fs/promises';
import { RoomError } from './rooms.mjs';

// Operator-owned file, never supplied through a room. A grant binds the publisher
// account AND repository; mailbox membership does not create a GitHub credential.
export function roomPublisher(grantsPath, request = fetch) {
  return async (rooms,account,{room_id,title,body,url}) => {
    if(rooms.isManaged(room_id))throw new RoomError(403,'Managed rooms publish only through the assigned reviewer broker.');
    const {room,members}=rooms.get(account,{room_id});
    if(room.role!=='owner'||room.state!=='joined')throw new RoomError(403,'Only the room publisher can open the pull request.');
    if(room.pr){
      if(url && url!==room.pr)throw new RoomError(409,'A different pull request is already linked.');
      return {room};
    }
    if(!members.some(m=>m.role==='member'&&m.state==='joined'))throw new RoomError(409,'Waiting for a collaborator to join.');
    const grants=grantsPath?JSON.parse(await readFile(grantsPath,'utf8')):[];
    const grant=grants.find(g=>g.owner===room.owner&&g.repository===room.repository);
    if(!grant && url===undefined)throw new RoomError(403,'No publication grant for this owner and repository. Link the PR from your repository executor instead.');
    const headers={Accept:'application/vnd.github+json','User-Agent':'HAN-room-publisher','X-GitHub-Api-Version':'2022-11-28'};
    if(grant)headers.Authorization=`Bearer ${(await readFile(grant.tokenFile,'utf8')).trim()}`;
    const repo=room.repository, branch=`han/room-${room_id}`, root=`https://api.github.com/repos/${repo}`;
    const ensureUnmanaged=()=>{if(rooms.isManaged(room_id))throw new RoomError(409,'Room transferred to the worker workflow.');};
    const api=(path,options={})=>request(root+path,{redirect:'error',signal:AbortSignal.timeout(15000),...options,headers:{...headers,...options.headers}});
    async function existing() {
      const r=await api(`/pulls?state=all&head=${encodeURIComponent(`${repo.split('/')[0]}:${branch}`)}`);
      if(!r.ok)throw new RoomError(409,'Cannot verify existing pull requests. Nothing was created.');
      return (await r.json()).find(p=>p.head?.ref===branch && p.head?.repo?.full_name?.toLowerCase()===repo && p.base?.repo?.full_name?.toLowerCase()===repo);
    }
    let pr=await existing();
    if(url!==undefined && (!pr || url!==`https://github.com/${repo}/pull/${pr.number}`))throw new RoomError(409,'The URL does not match a verified PR from the room branch.');
    if(!pr){
      const info=await api('');if(!info.ok)throw new RoomError(409,'Repository unavailable to the PR publisher.');
      const base=(await info.json()).default_branch;
      ensureUnmanaged();
      const create=await api('/pulls',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title,body,base,head:branch,maintainer_can_modify:false})});
      if(create.ok)pr=await create.json();else if(create.status===422)pr=await existing();
      if(!pr)throw new RoomError(409,'Could not open the PR. Check that the room branch was pushed and differs from the base.');
    }
    return {room:rooms.trackPr(account,{room_id,url:`https://github.com/${repo}/pull/${pr.number}`})};
  };
}
