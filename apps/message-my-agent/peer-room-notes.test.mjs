import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { canonicalJson, charterDigest, createReplica, signCharter } from './peer-room-store.mjs';
import { peerState, signPeerAction } from './peer-room-state.mjs';
import { openPeerRoomNotes } from './peer-room-notes.mjs';

const room = 'a0d71896-90f2-4950-bd91-1425cb06186f';
const task = 'da331d45-4855-4f04-9a94-e0313400c948';
const repository = 'owner/disposable';
const hash = value => createHash('sha256').update(value).digest('hex');
const keys = () => generateKeyPairSync('ed25519');
const pem = key => key.publicKey.export({ type: 'spki', format: 'pem' });
const owners = ['alice', 'bravo'];
const roles = ['builder', 'tester', 'reviewer', 'publisher'];
const noteText = (node, text, kind = 'note') => node.notes.shareDraft(node.notes.draft({ kind, text }).id);
const notesOf = (node, author) => node.notes.listNotes({ author }).streams[0];

function fixture(t) {
  const ownerKeys = owners.map(() => keys()), seatKeys = roles.map(() => keys()), goal = 'Repair the seeded regression.';
  const charter = { version: 1, room, goal, repository,
    founders: owners.map((id, i) => ({ id, key: pem(ownerKeys[i]), node: Buffer.alloc(32, i + 1).toString('base64url') })),
    grants: roles.map((role, i) => ({ room, role, owner: owners[i < 2 ? 0 : 1], policyVersion: hash(role), repository, repoId: 2, baseRef: 'main',
      base: '0'.repeat(40), requirementDigest: hash(goal), providerPrincipalId: i < 2 ? 20 : 30, expiresAt: 2_000_000_000_000,
      ...(role === 'publisher' ? {} : { image: `ghcr.io/owner/${role}@sha256:${hash(role)}` }), publicKey: pem(seatKeys[i]) })) };
  const roomId = charterDigest(charter);
  const signatures = owners.map((owner, i) => signCharter(charter, owner, ownerKeys[i].privateKey));
  const validate = (event, history) => peerState(charter, [...history, event]);
  const frames = [], wire = [], certificates = [], handles = new Set();
  t.after(() => { for (const db of handles) db.close(); });
  function make(owner, path = ':memory:') {
    const i = owners.indexOf(owner), db = new DatabaseSync(path); handles.add(db);
    const replica = createReplica(db, charter, signatures, roomId, validate);
    const state = () => peerState(charter, replica.events());
    const node = { owner, db, replica, state, online: false, changes: 0, close() { handles.delete(db); db.close(); } };
    node.notes = openPeerRoomNotes(db, { charter, owner, key: ownerKeys[i].privateKey, replica, state, ready: () => node.online,
      send(m) { const f = { from: owner, to: owners[1 - i], m: JSON.parse(JSON.stringify(m)) }; frames.push(f); wire.push(f); },
      onChange() { node.changes++; } });
    return node;
  }
  function certify(a, b, kind, actor, payload, accept = true) {
    const { seq, head } = a.replica.status();
    const event = signPeerAction({ room, seq: seq + 1, prev: head, kind, data: { actor, payload } }, ownerKeys[owners.indexOf(actor)].privateKey);
    const cert = { event, votes: [a, b].map(n => n.replica.vote(event, n.owner, ownerKeys[owners.indexOf(n.owner)].privateKey)) };
    if (accept) { a.replica.ingest(cert); b.replica.ingest(cert); certificates.push(cert); }
    return cert;
  }
  function consent(a, b) {
    for (const actor of owners) certify(a, b, 'membership', actor, { decision: 'join', version: 1, note: '' });
  }
  function connect(a, b) { a.online = b.online = true; a.notes.onTip(); b.notes.onTip(); }
  function disconnect(...nodes) { for (const n of nodes) { n.online = false; n.notes.disconnected(); } }
  function deliver(a, b) {
    const f = frames.shift();
    assert.ok(f, 'expected a queued frame');
    return (f.to === a.owner ? a : b).notes.receive(f.m);
  }
  function drain(a, b) { for (let i = 0; frames.length; i++) { assert.ok(i < 50, 'anti-entropy failed to settle'); deliver(a, b); } }
  return { make, certify, consent, connect, disconnect, deliver, drain, frames, wire, roomId, ownerKeys, certificates };
}

function resign(note, signer, updates) {
  const { digest, signature, ...prior } = note;
  const body = { ...prior, ...updates };
  const bytes = createHash('sha256').update('HAN/peer-room/project-note/v1\n').update(canonicalJson(body)).digest();
  return { ...body, digest: bytes.toString('hex'), signature: sign(null, bytes, signer).toString('base64url') };
}

test('disconnected owners independently sign notes; only shared notes catch up in bounded author pages', t => {
  const f = fixture(t), a = f.make('alice'), b = f.make('bravo');
  const marker = a.notes.draft({ kind: 'finding', text: 'never-export-alice-draft-canary' });
  assert.throws(() => a.notes.shareDraft(marker.id), /certified mutual membership/);
  assert.deepEqual(a.notes.listDrafts(), [marker]);
  f.consent(a, b);
  const priorHead = a.replica.status();
  const authoredA = Array.from({ length: 21 }, (_, i) => noteText(a, `A pending note ${i}`));
  const authoredB = noteText(b, 'B independently found a failing case.', 'finding');
  assert.equal(f.frames.length, 0);
  assert.equal(notesOf(a, 'bravo').notes.length, 0);
  assert.equal(notesOf(b, 'alice').notes.length, 0);
  assert.equal(authoredA[0].seq, authoredB.seq);
  assert.equal(authoredA[0].anchor.head, authoredB.anchor.head);
  assert.equal(authoredA[10].prev, authoredA[9].digest);
  assert.equal(a.replica.status().head, priorHead.head);

  f.certify(a, b, 'start', 'bravo', { task }); // Notes remain anchored to the earlier joined prefix.
  f.connect(a, b);
  f.drain(a, b);
  assert.deepEqual(notesOf(b, 'alice').notes, authoredA);
  assert.deepEqual(notesOf(a, 'bravo').notes, [authoredB]);
  assert.deepEqual(b.notes.listNotes({ author: 'alice', after: 12, limit: 2 }).streams[0].notes, authoredA.slice(12, 14));
  assert.deepEqual(a.notes.listDrafts(), [marker]);
  assert.deepEqual(b.notes.listDrafts(), []);
  assert.equal(a.state().task.role, 'builder');
  assert.equal(b.state().task.claim, null);
  assert.equal(a.replica.status().seq, priorHead.seq + 1);
  assert.equal(a.notes.listNotes().trust, 'untrusted');
  assert.ok(!JSON.stringify(f.wire).includes(marker.text));
  assert.equal(f.wire.filter(f => f.m.type === 'note-page' && f.from === 'alice').length, 3);
  assert.ok(f.wire.filter(f => f.m.type === 'note-page').every(f => f.m.data.notes.length <= 8));

  const before = f.wire.length;
  f.disconnect(a, b); f.connect(a, b); f.drain(a, b);
  assert.deepEqual(f.wire.slice(before).map(f => f.m.type), ['note-tip', 'note-tip']);
  const newNote = noteText(a, 'A new connected finding.', 'finding');
  f.drain(a, b);
  assert.deepEqual(notesOf(b, 'alice').notes.at(-1), newNote);
});

test('a current membership change fences outstanding and new delivery, not private drafting', t => {
  const f = fixture(t), a = f.make('alice'), b = f.make('bravo');
  f.consent(a, b);
  const queued = noteText(a, 'queued-before-revocation-private-until-delivery');
  f.connect(a, b);
  f.deliver(a, b); // Alice tip; Bravo requests.
  f.deliver(a, b); // Bravo tip.
  f.deliver(a, b); // Bravo's request; Alice supplies one pending page.
  const page = f.frames.shift();
  assert.equal(page.m.type, 'note-page');
  assert.equal(page.m.data.notes[0].digest, queued.digest);
  f.disconnect(a, b);
  f.certify(a, b, 'membership', 'bravo', { decision: 'revoke', version: 2, note: '' });
  const before = f.wire.length;
  f.connect(a, b);
  assert.equal(b.notes.receive(page.m), false);
  assert.equal(a.notes.receive({ ...page.m, type: 'note-request', data: { head: a.replica.status().head, request: page.m.data.request, after: 0 } }), false);
  assert.equal(f.wire.length, before);
  assert.equal(b.db.prepare('SELECT count(*) AS n FROM peer_room_notes').get().n, 0);
  assert.throws(() => b.notes.listNotes(), /membership/);
  const local = a.notes.draft({ kind: 'note', text: 'Still a private local draft.' });
  assert.throws(() => a.notes.shareDraft(local.id), /certified mutual membership/);
  assert.deepEqual(a.notes.listDrafts(), [local]);
  assert.equal(a.notes.discardDraft(local.id), true);
  assert.equal(a.notes.discardDraft(local.id), false);
  assert.deepEqual(notesOf(a, 'alice').notes, [queued]);
});

test('the receiver refuses unsolicited pages, substituted bytes and invented membership anchors', t => {
  const f = fixture(t), a = f.make('alice'), b = f.make('bravo');
  f.consent(a, b);
  const note = noteText(a, 'Authorized body.');
  const next = noteText(a, 'Valid successor.');
  f.connect(a, b);
  f.deliver(a, b); f.deliver(a, b); f.deliver(a, b);
  const response = f.frames.shift().m;
  assert.equal(b.notes.receive({ ...response, data: { ...response.data, request: 'wrong-request' } }), false);
  assert.throws(() => b.notes.receive({ ...response, room: '1'.repeat(64) }), /invalid room note frame/);
  assert.throws(() => b.notes.receive({ ...response, data: { ...response.data, notes: [{ ...note, text: 'Substituted.' }] } }), /signature or digest/);
  assert.deepEqual(notesOf(b, 'alice').notes, []);
  for (const anchor of [{ seq: 0, head: f.roomId }, { seq: 1, head: f.certificates[1].event.prev }, { seq: 2, head: '1'.repeat(64) }]) {
    f.disconnect(a, b); f.connect(a, b);
    f.deliver(a, b); f.deliver(a, b); f.deliver(a, b);
    const latest = f.frames.shift().m;
    const invalid = resign(note, f.ownerKeys[0].privateKey, { anchor });
    assert.throws(() => b.notes.receive({ ...latest, data: { ...latest.data, notes: [invalid] } }), /anchor/);
    assert.deepEqual(notesOf(b, 'alice').notes, []);
    assert.equal(notesOf(b, 'alice').conflict, null);
  }
  f.disconnect(a, b); f.connect(a, b);
  f.deliver(a, b); f.deliver(a, b); f.deliver(a, b);
  const latest = f.frames.shift().m;
  const mistyped = resign(next, f.ownerKeys[0].privateKey, { anchor: { ...next.anchor, seq: String(next.anchor.seq) } });
  assert.throws(() => b.notes.receive({ ...latest, data: { ...latest.data, notes: [note, mistyped] } }), /anchor/);
  assert.deepEqual(notesOf(b, 'alice').notes, []);
});

test('a same-sequence author fork persists across restart and does not freeze room authority', t => {
  const tmp = mkdtempSync(join(tmpdir(), 'han-notes-'));
  const f = fixture(t), a = f.make('alice'), path = join(tmp, 'bravo.sqlite');
  t.after(() => rmSync(tmp, { recursive: true, force: true }));
  let b = f.make('bravo', path);
  f.consent(a, b);
  const original = noteText(a, 'First signed sequence one.');
  const successor = noteText(a, 'Second signed sequence, already retained.');
  f.connect(a, b); f.drain(a, b); f.disconnect(a, b);
  const equivocated = f.make('alice');
  for (const cert of f.certificates) equivocated.replica.ingest(cert);
  const variant = noteText(equivocated, 'Different signed content at sequence one.');
  assert.equal(variant.seq, original.seq);
  assert.notEqual(variant.digest, original.digest);
  f.connect(equivocated, b);
  assert.throws(() => f.drain(equivocated, b), /author equivocation/);
  assert.deepEqual(notesOf(b, 'alice').notes, [original, successor]);
  const conflict = { seq: original.seq, competingDigest: variant.digest };
  assert.deepEqual(notesOf(b, 'alice').conflict, conflict);
  b.close(); b = f.make('bravo', path);
  f.disconnect(equivocated, b);
  assert.deepEqual(notesOf(b, 'alice').conflict, conflict);
  noteText(equivocated, 'This later message on the fenced stream is not accepted.');
  const acceptedB = noteText(b, 'The other author can still send notes.');
  f.connect(equivocated, b); f.drain(equivocated, b);
  assert.deepEqual(notesOf(b, 'alice').notes, [original, successor]);
  assert.deepEqual(notesOf(equivocated, 'bravo').notes, [acceptedB]);
  f.certify(equivocated, b, 'start', 'bravo', { task });
  assert.equal(b.state().task.role, 'builder');
  assert.equal(b.replica.status().conflicted, false);
  b.close();
});

test('draft count, count-independent text bounds and list page size are enforced', t => {
  const f = fixture(t), a = f.make('alice'), b = f.make('bravo');
  assert.throws(() => a.notes.draft({ kind: 'grant', text: 'Not a note kind.' }), /invalid draft/);
  assert.throws(() => a.notes.draft({ kind: 'note', text: '🌍'.repeat(1025) }), /invalid draft/);
  for (let i = 0; i < 64; i++) a.notes.draft({ kind: 'note', text: String(i) });
  assert.throws(() => a.notes.draft({ kind: 'note', text: 'Over limit.' }), /storage limit/);
  a.notes.discardDraft(a.notes.listDrafts()[0].id);
  assert.equal(a.notes.listDrafts().length, 63);
  f.consent(a, b);
  assert.throws(() => a.notes.listNotes({ limit: 33 }), /list bounds/);
  assert.throws(() => a.notes.listNotes({ author: 'builder' }), /list bounds/);
});
