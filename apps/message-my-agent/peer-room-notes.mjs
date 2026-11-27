import { createHash, createPrivateKey, createPublicKey, KeyObject, randomUUID, sign, verify } from 'node:crypto';
import { canonicalJson, charterDigest, eventDigest } from './peer-room-store.mjs';

const domain = 'HAN/peer-room/project-note/v1';
const maxText = 4096, maxDrafts = 64, maxOwnerDrafts = 512, maxNotes = 4096, pageSize = 8, maxList = 32;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const kinds = new Set(['note', 'finding']);
const noteTypes = ['note-tip', 'note-request', 'note-page'];
const bodyFields = ['room', 'author', 'seq', 'prev', 'anchor', 'kind', 'text'];
const exact = (value, fields) => value !== null && typeof value === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(value))
  && Reflect.ownKeys(value).length === fields.length && fields.every(k => {
    const field = Object.getOwnPropertyDescriptor(value, k);
    return field?.enumerable && Object.hasOwn(field, 'value');
  });
const matches = (pattern, value) => typeof value === 'string' && pattern.exec(value)?.[0] === value;
const hex = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const index = (seq, max = maxNotes) => Number.isSafeInteger(seq) && seq >= 0 && seq <= max;
const check = (ok, why) => { if (!ok) throw new Error(`Peer notes: ${why}`); };
const textOK = text => typeof text === 'string' && text.length <= maxText && Buffer.byteLength(text) <= maxText
  && text.isWellFormed() && !!text.trim() && !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(text);
const noteDigest = body => createHash('sha256').update(domain).update('\n').update(canonicalJson(body)).digest();
const empty = Object.freeze({ seq: 0, digest: null });

function transaction(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try { const result = fn(); db.exec('COMMIT'); return result; }
  catch (error) { db.exec('ROLLBACK'); throw error; }
}

// Local project communications: never a room event, a task input, or a grant.
// `replica`, `state`, and `ready` describe the same certified authority; `send`
// reaches only the other charter founder over the authenticated peer session.
export function openPeerRoomNotes(db, { charter, owner, key, replica, state, ready, send, onChange = () => {} }) {
  const room = charterDigest(charter);
  const peer = charter.founders.find(f => f.id !== owner)?.id;
  const keys = new Map(charter.founders.map(f => [f.id, createPublicKey(f.key)]));
  const signer = key instanceof KeyObject ? key : createPrivateKey(key);
  check(keys.has(owner) && signer.type === 'private' && signer.asymmetricKeyType === 'ed25519'
    && createPublicKey(signer).equals(keys.get(owner)), 'local founder key does not match charter');
  db.exec(`CREATE TABLE IF NOT EXISTS peer_room_note_drafts (
      room TEXT NOT NULL, owner TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL,
      PRIMARY KEY(room,owner,id)) STRICT;
    CREATE INDEX IF NOT EXISTS peer_room_note_drafts_by_owner ON peer_room_note_drafts(owner);
    CREATE TABLE IF NOT EXISTS peer_room_notes (
      room TEXT NOT NULL, owner TEXT NOT NULL, author TEXT NOT NULL, seq INTEGER NOT NULL CHECK(seq BETWEEN 1 AND ${maxNotes}),
      digest TEXT NOT NULL, packet TEXT NOT NULL, PRIMARY KEY(room,owner,author,seq)) STRICT;
    CREATE TABLE IF NOT EXISTS peer_room_note_forks (
      room TEXT NOT NULL, owner TEXT NOT NULL, author TEXT NOT NULL, seq INTEGER NOT NULL,
      other TEXT NOT NULL, packet TEXT NOT NULL, PRIMARY KEY(room,owner,author)) STRICT;`);
  const ownerDraftCount = db.prepare('SELECT count(*) AS n FROM peer_room_note_drafts WHERE owner=?');
  const draftCount = db.prepare('SELECT count(*) AS n FROM peer_room_note_drafts WHERE room=? AND owner=?');
  const drafts = db.prepare('SELECT id,kind,text FROM peer_room_note_drafts WHERE room=? AND owner=? ORDER BY rowid');
  const oneDraft = db.prepare('SELECT id,kind,text FROM peer_room_note_drafts WHERE room=? AND owner=? AND id=?');
  const insertDraft = db.prepare('INSERT INTO peer_room_note_drafts VALUES (?,?,?,?,?)');
  const deleteDraft = db.prepare('DELETE FROM peer_room_note_drafts WHERE room=? AND owner=? AND id=?');
  const last = db.prepare('SELECT seq,digest FROM peer_room_notes WHERE room=? AND owner=? AND author=? ORDER BY seq DESC LIMIT 1');
  const bySeq = db.prepare('SELECT digest FROM peer_room_notes WHERE room=? AND owner=? AND author=? AND seq=?');
  const since = db.prepare('SELECT packet FROM peer_room_notes WHERE room=? AND owner=? AND author=? AND seq>? ORDER BY seq LIMIT ?');
  const insertNote = db.prepare('INSERT INTO peer_room_notes VALUES (?,?,?,?,?,?)');
  const oneFork = db.prepare('SELECT seq,other FROM peer_room_note_forks WHERE room=? AND owner=? AND author=?');
  const insertFork = db.prepare('INSERT OR IGNORE INTO peer_room_note_forks VALUES (?,?,?,?,?,?)');
  const cursor = author => last.get(room, owner, author) ?? empty;
  const fork = author => oneFork.get(room, owner, author);
  const scoped = (snapshot, id) => Object.hasOwn(snapshot.members, id) && snapshot.members[id].state === 'joined';
  let joinedFrom, sessionHead = null, announced = null, remote = null, pending = null;

  function authority() {
    const tip = replica.status();
    if (tip.conflicted) return null;
    const snapshot = state();
    check(snapshot.room === charter.room && snapshot.seq === tip.seq && snapshot.head === tip.head, 'authority snapshot does not match certified tip');
    return snapshot;
  }

  function disconnected() { sessionHead = announced = remote = pending = null; }
  function delivery() {
    const snapshot = ready() ? authority() : null;
    if (!snapshot || !scoped(snapshot, owner) || !scoped(snapshot, peer)) { disconnected(); return null; }
    if (sessionHead !== snapshot.head) { disconnected(); sessionHead = snapshot.head; }
    return snapshot;
  }
  function emit(type, data) {
    try { send({ version: 1, room, type, data }); return true; }
    catch (error) { if (!error.retryable) throw error; return false; }
  }

  function bothJoinedSince() {
    if (joinedFrom !== undefined) return joinedFrom;
    const joined = new Set();
    let after = 0;
    // Only the certified pre-start consent prefix is inspected, once, without
    // reading or replaying the full worker history for each delivered note.
    while (joined.size < keys.size) {
      const page = replica.exportSince(after, 32);
      check(page.length > 0, 'no certified mutual membership');
      for (const { event } of page) {
        if (event.kind === 'membership' && event.data.payload.decision === 'join') joined.add(event.data.actor);
        if (joined.size === keys.size) { joinedFrom = event.seq; return joinedFrom; }
        after = event.seq;
      }
    }
  }

  function checkAnchor(anchor, snapshot) {
    check(anchor.seq >= bothJoinedSince(), 'note anchor lacks certified membership');
    // A joined founder can only revoke, never rejoin under this charter. With
    // both now joined, an accepted prefix at/after the later join is in scope.
    const known = anchor.seq === snapshot.seq ? snapshot.head : replica.exportSince(anchor.seq - 1, 1)[0]?.event;
    check(typeof known === 'string' ? known === anchor.head : known?.seq === anchor.seq && eventDigest(known) === anchor.head,
      'note anchor does not match certified history');
  }

  function packetBody(packet, author) {
    check(exact(packet, [...bodyFields, 'digest', 'signature']) && packet.room === room && packet.author === author
      && index(packet.seq) && packet.seq > 0 && (packet.seq === 1 ? packet.prev === null : hex(packet.prev))
      && kinds.has(packet.kind) && textOK(packet.text) && hex(packet.digest)
      && matches(/^[A-Za-z0-9_-]{86}$/, packet.signature), 'invalid signed note');
    return Object.fromEntries(bodyFields.map(k => [k, packet[k]]));
  }
  function verifyPacket(packet, author, snapshot, anchors) {
    const body = packetBody(packet, author), { anchor } = body;
    check(exact(anchor, ['seq', 'head']) && index(anchor.seq, snapshot.seq) && hex(anchor.head), 'invalid note anchor');
    const digest = noteDigest(body), sig = Buffer.from(packet.signature, 'base64url');
    check(digest.toString('hex') === packet.digest && sig.toString('base64url') === packet.signature
      && verify(null, digest, keys.get(author), sig), 'note signature or digest does not match');
    // Cache only within a bounded page; a historical lookup is at most one
    // certificate, and identical anchors need not repeatedly decode it.
    const anchorKey = `${anchor.seq}:${anchor.head}`;
    if (!anchors.has(anchorKey)) { checkAnchor(anchor, snapshot); anchors.add(anchorKey); }
  }

  function draft(input) {
    check(exact(input, ['kind', 'text']) && kinds.has(input.kind) && textOK(input.text), 'invalid draft');
    return transaction(db, () => {
      check(ownerDraftCount.get(owner).n < maxOwnerDrafts && draftCount.get(room, owner).n < maxDrafts, 'private draft storage limit reached');
      const { kind, text } = input, id = randomUUID();
      insertDraft.run(room, owner, id, kind, text);
      return { id, kind, text };
    });
  }
  function listDrafts() { return drafts.all(room, owner).map(({ id, kind, text }) => ({ id, kind, text })); }
  function discardDraft(id) {
    check(matches(uuid, id), 'invalid draft identifier');
    return deleteDraft.run(room, owner, id).changes === 1;
  }
  function shareDraft(id) {
    check(matches(uuid, id), 'invalid draft identifier');
    const packet = transaction(db, () => {
      const snapshot = authority();
      check(snapshot && scoped(snapshot, owner) && scoped(snapshot, peer) && !fork(owner), 'publication requires locally certified mutual membership');
      const d = oneDraft.get(room, owner, id);
      check(d, 'private draft does not exist');
      const prev = cursor(owner);
      check(prev.seq < maxNotes, 'author note storage limit reached');
      const body = { room, author: owner, seq: prev.seq + 1, prev: prev.digest,
        anchor: { seq: snapshot.seq, head: snapshot.head }, kind: d.kind, text: d.text };
      const digest = noteDigest(body);
      const note = { ...body, digest: digest.toString('hex'), signature: sign(null, digest, signer).toString('base64url') };
      insertNote.run(room, owner, owner, note.seq, note.digest, JSON.stringify(note));
      deleteDraft.run(room, owner, id);
      return note;
    });
    // The local share is already durable. Transport backpressure cannot roll it
    // back or duplicate it; future peer tip messages drive the same suffix.
    try { onTip(); } finally { onChange(); }
    return packet;
  }

  function listNotes({ author, after = 0, limit = maxList } = {}) {
    const snapshot = authority();
    check(snapshot && scoped(snapshot, owner), 'read requires current local membership');
    check((author === undefined || keys.has(author)) && index(after) && index(limit, maxList) && limit > 0, 'invalid note list bounds');
    return { trust: 'untrusted', streams: (author === undefined ? [...keys.keys()] : [author]).map(id => {
      const conflict = fork(id);
      return { author: id, after, notes: since.all(room, owner, id, after, limit).map(({ packet }) => JSON.parse(packet)),
        conflict: conflict ? { seq: conflict.seq, competingDigest: conflict.other } : null };
    }) };
  }

  function request(snapshot) {
    if (!remote || pending || fork(peer)) return;
    const saved = cursor(peer);
    if (remote.seq === 0) return;
    const comparable = remote.seq < saved.seq ? bySeq.get(room, owner, peer, remote.seq) : remote.seq === saved.seq ? saved : null;
    if (comparable?.digest === remote.digest) return;
    // One signed overlap detects a fork rather than relying on an unproven
    // advertised digest or silently following a different author chain.
    const d = { head: snapshot.head, request: randomUUID(), after: Math.max(0, Math.min(saved.seq, remote.seq) - 1) };
    pending = d;
    if (!emit('note-request', d) && pending === d) pending = null;
  }
  function onTip() {
    const snapshot = delivery();
    if (!snapshot) return;
    const { seq, digest } = cursor(owner);
    if (announced?.seq !== seq || announced?.digest !== digest) {
      const d = { head: snapshot.head, seq, digest };
      announced = d;
      if (!emit('note-tip', d) && announced === d) announced = null;
    }
    request(snapshot);
  }

  function installPage(notes) {
    return transaction(db, () => {
      if (fork(peer)) return { changed: false, conflict: true };
      let latest = cursor(peer), changed = false;
      for (const note of notes) {
        const old = note.seq <= latest.seq ? bySeq.get(room, owner, peer, note.seq) : null;
        if (old) {
          if (old.digest !== note.digest) {
            insertFork.run(room, owner, peer, note.seq, note.digest, JSON.stringify(note));
            return { changed: true, conflict: true }; // Commit evidence before refusing this stream.
          }
          continue;
        }
        check(note.seq === latest.seq + 1 && note.prev === latest.digest, 'note chain has a gap or wrong predecessor');
        insertNote.run(room, owner, peer, note.seq, note.digest, JSON.stringify(note));
        latest = note;
        changed = true;
      }
      return { changed, conflict: false };
    });
  }

  function receive(m) {
    check(exact(m, ['version', 'room', 'type', 'data']) && m.version === 1 && m.room === room && noteTypes.includes(m.type), 'invalid room note frame');
    const snapshot = delivery(), d = m.data;
    if (!snapshot || d?.head !== snapshot.head) return false;
    if (m.type === 'note-tip') {
      check(exact(d, ['head', 'seq', 'digest']) && index(d.seq) && (d.seq === 0 ? d.digest === null : hex(d.digest)), 'invalid note tip');
      if (!remote || d.seq >= remote.seq) remote = d;
      request(snapshot);
    } else if (m.type === 'note-request') {
      check(exact(d, ['head', 'request', 'after']) && matches(uuid, d.request) && index(d.after), 'invalid note request');
      const own = cursor(owner);
      if (!announced || !own.seq || d.after >= own.seq) return false;
      const notes = since.all(room, owner, owner, d.after, pageSize).map(({ packet }) => JSON.parse(packet));
      const anchors = new Set();
      for (const note of notes) verifyPacket(note, owner, snapshot, anchors);
      emit('note-page', { head: d.head, request: d.request, after: d.after, notes });
    } else {
      if (!pending || d.request !== pending.request) return false;
      const outstanding = pending;
      pending = null;
      check(exact(d, ['head', 'request', 'after', 'notes']) && d.after === outstanding.after && Array.isArray(d.notes)
        && d.notes.length > 0 && d.notes.length <= pageSize, 'invalid requested note page');
      const anchors = new Set();
      for (let i = 0; i < d.notes.length; i++) {
        verifyPacket(d.notes[i], peer, snapshot, anchors);
        check(d.notes[i].seq === d.after + i + 1, 'unexpected note sequence');
      }
      const result = installPage(d.notes);
      if (result.changed) onChange();
      check(!result.conflict, 'signed author equivocation; note stream fenced');
      // No progress and no fork means the peer sent back only the expected
      // overlap. Fail rather than spin on a tip that it won't substantiate.
      check(result.changed || (remote.seq === cursor(peer).seq && remote.digest === cursor(peer).digest), 'note page does not advance advertised tip');
      request(snapshot);
    }
    return true;
  }

  return { draft, listDrafts, discardDraft, shareDraft, listNotes, onTip, receive, disconnected };
}
