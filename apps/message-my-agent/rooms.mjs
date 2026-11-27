import { randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { handlePattern } from './store.mjs';

export class RoomError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const fail = (status, message) => { throw new RoomError(status, message); };
const field = (value, max, label) => typeof value === 'string' && value.trim() && value.length <= max
  ? value.trim() : fail(400, `Invalid ${label}.`);
export function roomsFor(store, origin, isManaged = () => false) {
  const { db, get, all, run, transaction } = store;
  db.exec(`CREATE TABLE IF NOT EXISTS rooms (id TEXT PRIMARY KEY, project TEXT NOT NULL, goal TEXT NOT NULL, repository TEXT NOT NULL,
    owner TEXT NOT NULL REFERENCES accounts, pr TEXT, revision INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL) STRICT;
    CREATE TABLE IF NOT EXISTS room_members (room TEXT NOT NULL REFERENCES rooms, account TEXT NOT NULL REFERENCES accounts,
    state TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, note TEXT NOT NULL DEFAULT '', PRIMARY KEY(room,account)) STRICT;
    CREATE INDEX IF NOT EXISTS rooms_by_member ON room_members(account,state);
    CREATE TABLE IF NOT EXISTS room_events (id INTEGER PRIMARY KEY, room TEXT NOT NULL REFERENCES rooms, actor TEXT NOT NULL REFERENCES accounts,
    kind TEXT NOT NULL, text TEXT NOT NULL, at INTEGER NOT NULL) STRICT;
    CREATE INDEX IF NOT EXISTS events_by_room ON room_events(room,id);`);
  const changes = new EventEmitter(); changes.setMaxListeners(0);
  const summaries = `SELECT r.id,r.project,r.goal,r.repository,o.handle AS owner,CASE WHEN m.state='joined' THEN r.pr END AS pr,r.revision,r.updated,m.version,m.state,
    CASE WHEN m.state='joined' THEN (SELECT e.id FROM room_events e WHERE e.room=r.id AND e.actor<>m.account ORDER BY e.id DESC LIMIT 1) END AS peer_event,
    CASE WHEN m.state='joined' THEN e.kind END AS last_kind, CASE WHEN m.state='joined' THEN a.handle END AS last_actor,
    CASE WHEN m.state='joined' THEN e.text END AS last_text,
    CASE WHEN r.owner=m.account THEN 'owner' ELSE 'member' END AS role FROM rooms r JOIN accounts o ON o.id=r.owner JOIN room_members m ON m.room=r.id
    LEFT JOIN room_events e ON e.id=(SELECT id FROM room_events WHERE room=r.id ORDER BY id DESC LIMIT 1) LEFT JOIN accounts a ON a.id=e.actor`;
  const withMode = room => ({...room,managed:isManaged(room.id)});
  const summary = (a,id) => withMode(get(`${summaries} WHERE m.account=? AND r.id=?`, a,id) ?? fail(404,'Room unavailable.'));
  function requireJoined(a,id,ownerOnly=false) {
    const r=summary(a,id);
    if (r.state!=='joined' || (ownerOnly && r.role!=='owner')) fail(403,'This action is not permitted.');
    return r;
  }
  function event(a,id,kind,text) {
    const at=Date.now(); run('INSERT INTO room_events(room,actor,kind,text,at) VALUES(?,?,?,?,?)',id,a,kind,text,at);
    run('UPDATE rooms SET revision=revision+1,updated=? WHERE id=?',at,id);
  }
  function notify(id) {
    for (const row of all('SELECT account FROM room_members WHERE room=?',id)) changes.emit(row.account,id);
  }
  function change(a,id,fn) {
    transaction(fn);
    notify(id);
    return summary(a,id);
  }
  function peers(a,invitees) {
    if (!Array.isArray(invitees) || !invitees.length || invitees.length>16) fail(400,'Invite 1–16 exact published mailbox URLs.');
    return [...new Set(invitees)].map(url=>{
      const prefix=`${origin}/a/`; const h=typeof url==='string' && url.startsWith(prefix) && url.slice(prefix.length);
      const p=h && handlePattern.test(h) && get("SELECT id,handle FROM accounts WHERE handle=? AND visible=1 AND entitled=1 AND box_state='running'",h);
      if (!p || p.id===a) fail(400,'Use another published mailbox address.');
      return p;
    });
  }
  function invite(a,id,invitees) {
    for (const p of peers(a,invitees)) {
      const old=get('SELECT state FROM room_members WHERE room=? AND account=?',id,p.id);
      if (old?.state==='joined' || old?.state==='pending') continue;
      if (!old && get('SELECT count(*) AS n FROM room_members WHERE room=?',id).n>=32) fail(409,'Room membership limit reached.');
      run(`INSERT INTO room_members(room,account,state) VALUES(?,?,'pending') ON CONFLICT(room,account) DO UPDATE SET state='pending',note='',version=version+1`,id,p.id);
      event(a,id,'invited',`@${p.handle}`);
    }
  }
  return {
    isManaged, record: event, notify,
    revision(a,id) { return requireJoined(a,id).revision; },
    subscribe(a,fn) { changes.on(a,fn); return ()=>changes.off(a,fn); },
    list(a) {return {rooms:all(`${summaries} WHERE m.account=? AND m.state NOT IN ('left','revoked','declined') ORDER BY r.updated DESC`,a).map(withMode)};},
    get(a,{room_id:id,before}) {return transaction(()=>{
      const room=summary(a,id); const joined=room.state==='joined';
      const members=joined ? all(`SELECT a.handle,m.state,m.note,CASE WHEN r.owner=m.account THEN 'owner' ELSE 'member' END AS role FROM room_members m JOIN accounts a ON a.id=m.account JOIN rooms r ON r.id=m.room WHERE m.room=? ORDER BY a.handle`,id) : [];
      const events=joined ? all(`SELECT e.id,e.kind,a.handle AS actor,e.text,e.at FROM room_events e JOIN accounts a ON a.id=e.actor WHERE e.room=? AND e.id<? ORDER BY e.id DESC LIMIT 100`,id,before??Number.MAX_SAFE_INTEGER).reverse() : [];
      if (!joined && !['pending','countered'].includes(room.state)) fail(403,'You no longer have access to this room.');
      return {room,members,events,pr:joined?room.pr:null};
    });},
    create(a,{project,goal,repository,invitees}) {
      const id=randomUUID(); project=field(project,120,'project'); goal=field(goal,4000,'goal'); repository=field(repository,200,'repository').toLowerCase();
      if (!/^[a-z0-9][a-z0-9-]*\/[a-z0-9_.-]+$/.test(repository) || ['.','..'].includes(repository.split('/')[1])) fail(400,'Use a GitHub owner/repository.');
      return change(a,id,()=>{
        run('INSERT INTO rooms(id,project,goal,repository,owner,updated) VALUES(?,?,?,?,?,?)',id,project,goal,repository,a,Date.now());
        run("INSERT INTO room_members(room,account,state) VALUES(?,?,'joined')",id,a); event(a,id,'created',goal); invite(a,id,invitees);
      });
    },
    invite(a,{room_id:id,invitees}) {return change(a,id,()=>{requireJoined(a,id,true);invite(a,id,invitees);});},
    decide(a,{room_id:id,decision,note='',version}) {
      const state=({join:'joined',decline:'declined',counter:'countered'})[decision];
      if (!['joined','declined','countered'].includes(state) || typeof note!=='string' || note.length>1000 || (state==='countered'&&!note.trim())) fail(400,'Invalid invitation response.');
      return change(a,id,()=>{
        const n=run("UPDATE room_members SET state=?,note=?,version=version+1 WHERE account=? AND room=? AND state='pending' AND version=?",state,note.trim(),a,id,version);
        if (!n.changes) fail(409,'Invitation changed. Refresh before deciding.'); event(a,id,state,note.trim());
      });
    },
    post(a,{room_id:id,text}) {return change(a,id,()=>{requireJoined(a,id);event(a,id,'message',field(text,4000,'message'));});},
    leave(a,{room_id:id}) {return change(a,id,()=>{if(requireJoined(a,id).role==='owner')fail(409,'The owner cannot leave the room.');run("UPDATE room_members SET state='left',version=version+1 WHERE room=? AND account=?",id,a);event(a,id,'left','');});},
    revoke(a,{room_id:id,handle}) {return change(a,id,()=>{requireJoined(a,id,true);const n=run("UPDATE room_members SET state='revoked',version=version+1 WHERE room=? AND account!=? AND account=(SELECT id FROM accounts WHERE handle=?) AND state NOT IN ('revoked','left')",id,a,field(handle,24,'handle'));if(!n.changes)fail(409,'Member unavailable.');event(a,id,'revoked',handle);});},
    trackPr(a,{room_id:id,url}) {return change(a,id,()=>{const r=requireJoined(a,id,true);const prefix=`https://github.com/${r.repository}/pull/`;
      if(isManaged(id))fail(403,'Managed rooms require a verified workflow publication.');
      if (typeof url!=='string' || !url.startsWith(prefix) || !/^[1-9][0-9]{0,11}$/.test(url.slice(prefix.length))) fail(400,'Use a pull request from this room’s repository.');
      if(r.pr===url)return;if(r.pr)fail(409,'A different pull request is already linked.');
      run('UPDATE rooms SET pr=? WHERE id=?',url,id);event(a,id,'pull_request',url);});},
  };
}
