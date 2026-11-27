import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { canonicalJson, charterDigest, createReplica, eventDigest, signCharter } from './peer-room-store.mjs';
import { createPeerProjector, peerState, signPeerAction } from './peer-room-state.mjs';

const pem = key => key.export({ type: 'spki', format: 'pem' });
const pair = () => generateKeyPairSync('ed25519');
const hash = s => createHash('sha256').update(s).digest('hex');
const roleNames = ['builder', 'tester', 'reviewer', 'publisher'];
const allow = () => true;

function fixture(room = randomUUID(), goal = 'Review a disposable change independently.') {
  const owners = [['alice', pair()], ['bravo', pair()]];
  const ownerKey = new Map(owners.map(([id, keys]) => [id, keys.privateKey]));
  const repository = 'disposable/review';
  const charter = {
    version: 1, room, goal, repository,
    founders: owners.map(([id, keys]) => ({
      id, key: pem(keys.publicKey), node: createHash('sha256').update(`node:${id}`).digest('base64url'),
    })),
    grants: roleNames.map((role, i) => ({
      room, owner: owners[i < 2 ? 0 : 1][0], role, policyVersion: hash(`policy:${role}`), repository,
      repoId: 173, baseRef: 'main', base: 'a'.repeat(40), requirementDigest: hash(goal), expiresAt: 4_000_000_000_000,
      providerPrincipalId: i < 2 ? 21 : 64, publicKey: pem(pair().publicKey),
      ...(role === 'publisher' ? {} : { image: `local/test@sha256:${hash(`image:${role}`)}` }),
    })),
  };
  const pin = charterDigest(charter);
  const signatures = owners.map(([id]) => signCharter(charter, id, ownerKey.get(id)));
  return {
    charter, pin, signatures, ownerKey,
    open: (db, validate = allow) => createReplica(db, charter, signatures, pin, validate),
    certify: (replica, event) => ({ event, votes: owners.map(([id]) => replica.vote(event, id, ownerKey.get(id))) }),
  };
}

function dbFor(t) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  return db;
}

function restartable(t) {
  const dir = mkdtempSync(join(tmpdir(), 'peer-room-store-'));
  const path = join(dir, 'replica.sqlite');
  const connections = [];
  t.after(() => {
    for (const db of connections) if (db.isOpen) db.close();
    rmSync(dir, { force: true, recursive: true });
  });
  return () => {
    const db = new DatabaseSync(path);
    connections.push(db);
    return db;
  };
}

const reversed = object => Object.fromEntries(Object.entries(object).reverse());

test('genesis is unanimous, independently pinned and immutable for the same room', t => {
  const f = fixture(), db = dbFor(t);
  const amended = fixture(f.charter.room, 'A different pinned goal.');
  const unrelated = fixture();
  assert.throws(() => createReplica(db, f.charter, f.signatures, undefined, allow), /independently pinned/);
  assert.throws(() => createReplica(db, unrelated.charter, unrelated.signatures, f.pin, allow), /independently pinned/);
  assert.throws(() => createReplica(db, f.charter, [f.signatures[0]], f.pin, allow), /both founders/);
  assert.throws(() => createReplica(db, f.charter, [f.signatures[0], f.signatures[0]], f.pin, allow), /distinct founders/);
  assert.throws(() => createReplica(db, f.charter, unrelated.signatures, f.pin, allow), /signature/);
  assert.throws(() => signCharter(f.charter, 'alice', f.ownerKey.get('bravo')), /does not match/);
  assert.throws(() => createReplica(db, f.charter, f.signatures, f.pin), /synchronous/);
  assert.throws(() => createReplica(db, f.charter, f.signatures, f.pin, async () => true), /synchronous/);
  assert.equal(db.prepare('SELECT count(*) AS total FROM sqlite_master WHERE name = ?').get('peer_room_genesis').total, 0);

  const reordered = reversed({ ...f.charter, grants: f.charter.grants.map(reversed) });
  assert.equal(charterDigest(reordered), f.pin);
  const replica = createReplica(db, reordered, f.signatures.toReversed(), f.pin, allow);
  assert.deepEqual(replica.status(), { seq: 0, head: f.pin, conflicted: false });
  assert.throws(() => amended.open(db), /already pins/);
  assert.deepEqual(f.open(db).status(), replica.status());
  assert.equal(unrelated.open(db).status().head, unrelated.pin);
  assert.notEqual(charterDigest({ ...f.charter, founders: f.charter.founders.toReversed() }), f.pin);
});

test('charter validates current public registrations and independently controlled seats', () => {
  const f = fixture();
  const bad = (mutate, pattern) => {
    const charter = structuredClone(f.charter);
    mutate(charter);
    assert.throws(() => charterDigest(charter), pattern);
  };
  bad(c => { c.founders[1].node = c.founders[0].node; }, /founder/);
  bad(c => { c.founders[1].node += '='; }, /founder/);
  bad(c => { c.founders[1].id += '\n'; }, /founder/);
  bad(c => { c.founders[1].key = c.founders[0].key.replaceAll('\n', '\r\n'); }, /public key/);
  bad(c => { c.founders[0].key = f.ownerKey.get('alice').export({ type: 'pkcs8', format: 'pem' }); }, /public key/);
  bad(c => { c.grants[0].signingKeyFile = '/private/key'; }, /grant/);
  bad(c => { c.grants[3].image = null; }, /grant/);
  bad(c => { c.grants[1].baseRef = 'heads//main'; }, /grant/);
  bad(c => { c.grants[0].requirementDigest = hash('wrong goal'); }, /grant/);
  bad(c => { c.grants[1].publicKey = c.grants[0].publicKey; }, /public key/);
  bad(c => { c.grants[3].publicKey = c.founders[0].key; }, /public key/);
  bad(c => { c.grants[3].providerPrincipalId += 1; }, /Inconsistent/);
  bad(c => { c.grants[2].providerPrincipalId = c.grants[3].providerPrincipalId = c.grants[1].providerPrincipalId; }, /Inconsistent/);
  bad(c => { c.grants[2].image = c.grants[0].image; }, /Inconsistent/);
  bad(c => { c.grants[3].owner = c.grants[0].owner; }, /Inconsistent/);
  bad(c => { c.grants[2].base = 'b'.repeat(40); }, /Inconsistent/);
});

test('canonical event voting is key-bound, detached and durable across restart', t => {
  const f = fixture(), connect = restartable(t);
  const first = connect(), leader = f.open(first), contender = f.open(connect());
  const data = { value: 1, nested: { z: 3, a: true } };
  const event = leader.propose('note', data);
  data.nested.z = 99;
  assert.equal(event.data.nested.z, 3);
  assert.equal(eventDigest(event), eventDigest(reversed({ ...event, data: reversed(event.data) })));
  const signed = leader.vote(event, 'alice', f.ownerKey.get('alice'));
  const alternate = contender.propose('note', { value: 2 });
  assert.throws(() => contender.vote(alternate, 'alice', f.ownerKey.get('alice')), /already voted/);
  assert.deepEqual(contender.status(), { seq: 0, head: f.pin, conflicted: false });
  first.close();

  const next = f.open(connect());
  assert.deepEqual(next.pending('alice'), { event, vote: signed });
  assert.equal(next.pending('bravo'), null);
  assert.throws(() => next.pending('other'), /Unknown/);
  assert.deepEqual(next.vote(reversed(event), 'alice', f.ownerKey.get('alice')), signed);
  assert.throws(() => next.vote(alternate, 'alice', f.ownerKey.get('alice')), /already voted/);
  assert.throws(() => next.vote(event, 'alice', f.ownerKey.get('bravo')), /does not match/);
  assert.equal(next.verifyVote(event, signed), true);
  assert.equal(next.verifyVote(alternate, signed), false);
  assert.equal(next.verifyVote(event, { ...signed, id: 'bravo' }), false);
  const signedByOther = next.vote(event, 'bravo', f.ownerKey.get('bravo'));
  assert.throws(() => next.ingest({ event, votes: [signed] }), /both founders/);
  assert.deepEqual(next.ingest({ event, votes: [signedByOther, signed] }), { seq: 1, head: eventDigest(event), conflicted: false });
  assert.equal(next.pending('alice'), null);
  assert.throws(() => next.vote(event, 'alice', f.ownerKey.get('alice')), /stale/);
  assert.deepEqual(f.open(connect()).events(), [event]);
});

test('replication rejects wrong-room, gaps, and tampered or stale suffixes; duplicates are harmless', t => {
  const f = fixture(), from = f.open(dbFor(t)), to = f.open(dbFor(t));
  const chain = [1, 2, 3].map(value => {
    const cert = f.certify(from, from.propose('note', { value }));
    from.ingest(cert);
    return cert;
  });
  assert.throws(() => to.ingest(chain[1]), /missing predecessor/);
  assert.equal(to.status().seq, 0);
  assert.throws(() => to.vote({ ...chain[0].event, seq: 2 }, 'alice', f.ownerKey.get('alice')), /missing predecessor/);
  const wrongRoom = { ...chain[0].event, room: randomUUID() };
  assert.throws(() => to.vote(wrongRoom, 'alice', f.ownerKey.get('alice')), /different peer room/);
  assert.throws(() => to.ingest({ ...chain[0], event: wrongRoom }), /different peer room/);
  assert.equal(to.verifyVote(wrongRoom, chain[0].votes[0]), false);
  assert.throws(() => to.ingest({ ...chain[0], event: { ...chain[0].event, data: { value: 0 } } }), /signature/);
  assert.throws(() => to.ingest({ ...chain[0], votes: [chain[0].votes[0], chain[0].votes[0]] }), /distinct founders/);
  for (const cert of from.exportSince(0, 2)) to.ingest(cert);
  assert.equal(to.status().seq, 2);
  assert.deepEqual(to.ingest(chain[0]), to.status());
  for (const cert of from.exportSince(2, 2)) to.ingest(cert);
  assert.deepEqual(to.status(), from.status());
  assert.deepEqual(to.events(), chain.map(c => c.event));
  assert.deepEqual(to.exportSince(2), chain.slice(2));
  assert.deepEqual(to.exportSince(3), []);
  for (const [seq, limit] of [[-1, 1], [0, 0], [0, 65], [0.5, 1]]) assert.throws(() => to.exportSince(seq, limit), /bounds/);
});

test('even an old valid fork weighs against its exact accepted prefix and freezes only its room', t => {
  const f = fixture(), connect = restartable(t), db = connect();
  const accepted = f.open(db, (event, prior) => {
    assert.equal(prior.length, event.seq - 1);
    assert.equal(prior.at(-1)?.data.value ?? 0, event.seq - 1);
  });
  const isolated = f.open(dbFor(t)), unrelated = fixture();
  unrelated.open(db);
  const first = f.certify(accepted, accepted.propose('note', { value: 1 }));
  const competing = f.certify(isolated, isolated.propose('note', { value: -1 }));
  isolated.ingest(competing);
  const divergentSuffix = f.certify(isolated, isolated.propose('note', { value: -2 }));
  accepted.ingest(first);
  const second = f.certify(accepted, accepted.propose('note', { value: 2 }));
  accepted.ingest(second);
  const staleUnauthenticated = { ...competing, votes: first.votes };
  assert.throws(() => accepted.ingest(staleUnauthenticated), /signature/);
  assert.throws(() => accepted.ingest(divergentSuffix), /missing predecessor/);
  assert.equal(accepted.status().conflicted, false);
  assert.deepEqual(accepted.ingest(competing), { seq: 2, head: eventDigest(second.event), conflicted: true });
  db.close();

  const restarted = connect(), frozen = f.open(restarted);
  const other = unrelated.open(restarted);
  assert.deepEqual(frozen.events(), [first.event, second.event]);
  assert.deepEqual(frozen.exportSince(0), [first, second]);
  assert.equal(frozen.ingest(first).conflicted, true);
  assert.throws(() => frozen.vote(isolated.propose('note', {}), 'alice', f.ownerKey.get('alice')), /frozen/);
  assert.throws(() => frozen.propose('note', {}), /frozen/);
  assert.throws(() => frozen.pending('alice'), /frozen/);
  assert.throws(() => frozen.ingest(competing), /frozen/);
  const witness = restarted.prepare('SELECT event, votes FROM peer_room_forks WHERE room = ?').get(f.charter.room);
  assert.deepEqual({ event: JSON.parse(witness.event), votes: JSON.parse(witness.votes) }, competing);
  const otherHead = other.status();
  assert.equal(otherHead.conflicted, false);
  assert.equal(other.propose('note', {}).prev, otherHead.head);
});

test('unstored but durably voted proposals cannot be replaced by an equivocal unanimous certificate', t => {
  const f = fixture(), connect = restartable(t), db = connect();
  const original = f.open(db), isolated = f.open(dbFor(t));
  const voted = original.propose('note', { value: 1 });
  original.vote(voted, 'alice', f.ownerKey.get('alice'));
  const competing = f.certify(isolated, isolated.propose('note', { value: 2 }));
  db.close();

  const restarted = connect(), replica = f.open(restarted);
  assert.deepEqual(replica.ingest(competing), { seq: 0, head: f.pin, conflicted: true });
  assert.deepEqual(replica.events(), []);
  assert.deepEqual(replica.exportSince(0), []);
  const { event } = restarted.prepare('SELECT event FROM peer_room_votes WHERE room = ? AND id = ?').get(f.charter.room, 'alice');
  assert.deepEqual(JSON.parse(event), voted);
});

test('semantic validation sees the frozen canonical transition on both voting and import', t => {
  const f = fixture(), signaturesOnly = f.open(dbFor(t));
  const state = (event, prior) => {
    assert.ok(Object.isFrozen(prior));
    assert.ok(prior.every(Object.isFrozen));
    assert.ok(Object.isFrozen(event.data));
    assert.deepEqual(Object.keys(event.data), ['a', 'z']);
    if (event.data.a !== event.seq) throw new Error('invalid lifecycle transition');
  };
  const checked = f.open(dbFor(t), state);
  const wrong = f.certify(signaturesOnly, signaturesOnly.propose('note', { z: 2, a: 3 }));
  assert.throws(() => checked.vote(wrong.event, 'alice', f.ownerKey.get('alice')), /invalid lifecycle/);
  assert.equal(checked.pending('alice'), null);
  assert.throws(() => checked.ingest(wrong), /invalid lifecycle/);
  assert.deepEqual(checked.status(), { seq: 0, head: f.pin, conflicted: false });
  const valid = f.certify(checked, checked.propose('note', { z: 2, a: 1 }));
  checked.ingest(valid);
  assert.throws(() => checked.ingest(wrong), /invalid lifecycle/);
  assert.equal(checked.status().conflicted, false);
  const allowed = f.certify(checked, checked.propose('note', { z: 1, a: 2 }));
  checked.ingest(allowed);

  for (const validator of [() => false, () => Promise.resolve(true)]) {
    const rejects = f.open(dbFor(t), validator);
    assert.throws(() => rejects.vote(valid.event, 'alice', f.ownerKey.get('alice')), /synchronously approve/);
    assert.throws(() => rejects.ingest(valid), /synchronously approve/);
    assert.equal(rejects.status().seq, 0);
  }
});

test('canonical JSON and suffix transport are bounded', t => {
  assert.equal(canonicalJson({ z: 0, a: [{ y: false, b: [2, 1] }] }), '{"a":[{"b":[2,1],"y":false}],"z":0}');
  assert.throws(() => canonicalJson({ x: Number.NaN }), /plain peer room JSON/);
  assert.throws(() => canonicalJson({ x: undefined }), /plain peer room JSON/);
  assert.throws(() => canonicalJson([, 1]), /plain peer room JSON/);
  assert.throws(() => canonicalJson({ get x() { assert.fail('must not execute getters'); } }), /accessor/);
  const cycle = {};
  cycle.x = cycle;
  assert.throws(() => canonicalJson(cycle), /structure limit/);
  assert.throws(() => canonicalJson('x'.repeat(3 * 1024 * 1024)), /byte limit/);

  const f = fixture(), replica = f.open(dbFor(t));
  const payload = 'x'.repeat(2 * 1024 * 1024);
  for (let count = 0; count < 2; count++) replica.ingest(f.certify(replica, replica.propose('note', { payload })));
  const first = replica.exportSince(0, 64);
  const second = replica.exportSince(first[0].event.seq, 64);
  assert.deepEqual([first.length, second.length], [1, 1]);
  assert.equal(second[0].event.seq, 2);
  assert.equal(second[0].event.data.payload, payload);
  assert.deepEqual(replica.exportSince(2, 64), []);
});

const lifecycle = f => (event, prior) => peerState(f.charter, [...prior, event]);

function joined(f, replica) {
  for (const [actor, key] of f.ownerKey) {
    const unsigned = replica.propose('membership', { actor, payload: { decision: 'join', version: 1, note: '' } });
    const action = signPeerAction(unsigned, key);
    replica.ingest(f.certify(replica, action));
  }
}

function rotate(f, replica, role = 'reviewer', epoch = 2, actor = 'bravo') {
  const body = { actor, payload: { role, epoch, publicKey: pem(pair().publicKey) } };
  return signPeerAction(replica.propose('rotate', body), f.ownerKey.get(actor));
}

function resolutionCertificate(f, replica) {
  const resolution = replica.proposeResolution();
  return { resolution, votes: [...f.ownerKey].map(([id, key]) => replica.voteResolution(resolution, id, key)) };
}

test('authenticated stale seat proposals freeze the accepted seat until both founders affirm its existing history', t => {
  const f = fixture(), connect = restartable(t), db = connect(), validate = lifecycle(f);
  const local = f.open(db, validate), remote = f.open(dbFor(t), validate);
  joined(f, local);
  const accepted = rotate(f, local), rejected = rotate(f, local);
  assert.throws(() => remote.observeRotation(rejected), /predecessor/);
  assert.equal(remote.status().conflicted, false);

  const impostor = rotate(f, local, 'reviewer', 2, 'alice');
  assert.throws(() => local.observeRotation(impostor), /seat issuer/);
  assert.throws(() => local.observeRotation({ ...rejected, data: { ...rejected.data, signature: accepted.data.signature } }), /actor signature/);
  assert.throws(() => local.observeRotation(rotate(f, local, 'reviewer', 3)), /epoch/);
  assert.equal(local.status().conflicted, false);

  local.ingest(f.certify(local, accepted));
  for (const cert of local.exportSince(0)) remote.ingest(cert);
  const before = local.status();
  assert.equal(local.observeRotation(rejected).conflicted, true);
  assert.equal(remote.observeRotation(rejected).conflicted, true);
  assert.throws(() => local.propose('start', {}), /frozen/);
  assert.deepEqual(local.rotationConflicts(), remote.rotationConflicts());
  const [{ events, accepted: selected }] = remote.rotationConflicts();
  const forks = [accepted, rejected].map(eventDigest).sort();
  assert.deepEqual(events.map(eventDigest), forks);
  assert.equal(selected, eventDigest(accepted));
  assert.equal(local.exportResolution(forks), null);
  db.close();

  const restored = f.open(connect(), validate);
  assert.deepEqual(restored.status(), { ...before, conflicted: true });
  const cert = resolutionCertificate(f, restored);
  assert.deepEqual(cert.resolution, { room: f.charter.room, head: before.head, forks, selected });
  assert.throws(() => restored.voteResolution({ ...cert.resolution, selected: eventDigest(rejected) }, 'alice', f.ownerKey.get('alice')), /already accepted/);
  assert.throws(() => restored.voteResolution({ ...cert.resolution, head: f.pin }, 'alice', f.ownerKey.get('alice')), /stale head/);
  assert.throws(() => restored.resolveRotation({ ...cert, votes: cert.votes.slice(0, 1) }), /both founders/);
  assert.throws(() => restored.resolveRotation({ ...cert, votes: [cert.votes[0], cert.votes[0]] }), /distinct founders/);
  assert.throws(() => restored.resolveRotation({ ...cert, resolution: { ...cert.resolution, selected: eventDigest(rejected) } }), /signature/);
  assert.deepEqual(restored.resolveRotation(cert), before);
  assert.deepEqual(restored.observeRotation(rejected), before);
  assert.deepEqual(restored.resolveRotation(cert), before);
  const proof = f.open(connect(), validate).exportResolution(forks);
  assert.deepEqual(proof, cert);
  assert.deepEqual(remote.resolveRotation(proof), before);
  assert.deepEqual(remote.events(), restored.events());
  assert.equal(peerState(f.charter, remote.events()).seats.reviewer.publicKey, accepted.data.payload.publicKey);

  const third = signPeerAction({ ...accepted, data: { actor: 'bravo',
    payload: { role: 'reviewer', epoch: 2, publicKey: pem(pair().publicKey) } } }, f.ownerKey.get('bravo'));
  assert.equal(restored.observeRotation(third).conflicted, true);
  assert.equal(restored.rotationConflicts()[0].events.length, 3);
  assert.throws(() => restored.proposeResolution(), /requires two/);
  assert.equal(restored.resolveRotation(cert).conflicted, true);
  assert.deepEqual(f.open(connect(), validate).exportResolution(forks), cert);
});

test('two unaccepted proposals deny new votes and resolution, but a preexisting quorum certificate can be imported without unfreezing', t => {
  const f = fixture(), validate = lifecycle(f);
  const local = f.open(dbFor(t), validate), other = f.open(dbFor(t), validate);
  joined(f, local);
  for (const cert of local.exportSince(0)) other.ingest(cert);
  const accepted = rotate(f, local), rejected = rotate(f, local);
  const cert = f.certify(other, accepted);
  local.vote(accepted, 'alice', f.ownerKey.get('alice'));
  assert.throws(() => local.vote(rejected, 'alice', f.ownerKey.get('alice')), /frozen/);
  assert.deepEqual(local.status(), { seq: 2, head: accepted.prev, conflicted: true });
  assert.equal(local.rotationConflicts()[0].accepted, null);
  assert.throws(() => local.proposeResolution(), /already accepted/);
  assert.throws(() => local.vote(accepted, 'bravo', f.ownerKey.get('bravo')), /frozen/);
  assert.deepEqual(local.ingest(cert), { seq: 3, head: eventDigest(accepted), conflicted: true });
  assert.equal(local.exportSince(2)[0].event.data.payload.publicKey, accepted.data.payload.publicKey);
  assert.deepEqual(local.resolveRotation(resolutionCertificate(f, local)), { seq: 3, head: eventDigest(accepted), conflicted: false });
});

test('seat governance cannot clear a fully certified fork', t => {
  const f = fixture(), validate = lifecycle(f);
  const local = f.open(dbFor(t), validate), other = f.open(dbFor(t), validate);
  joined(f, local);
  for (const cert of local.exportSince(0)) other.ingest(cert);
  const accepted = rotate(f, local), competing = rotate(f, local);
  local.ingest(f.certify(local, accepted));
  local.observeRotation(competing);
  const attempted = resolutionCertificate(f, local);
  const fork = f.certify(other, competing);
  assert.equal(local.ingest(fork).conflicted, true);
  assert.throws(() => local.proposeResolution(), /certified peer room fork/);
  assert.throws(() => local.resolveRotation(attempted), /certified peer room fork/);
  assert.equal(local.status().head, eventDigest(accepted));
});

test('startup verifies stored pin, history, votes and replay before allowing authority', t => {
  const f = fixture();
  function committedDb() {
    const db = dbFor(t), r = f.open(db);
    for (const value of [1, 2]) r.ingest(f.certify(r, r.propose('note', { value })));
    return db;
  }
  const observed = [];
  const restored = f.open(committedDb(), (event, prior) => observed.push([event, ...prior]));
  assert.deepEqual(observed, [[restored.events()[1], restored.events()[0]]]);
  assert.throws(() => f.open(committedDb(), () => { throw Error('history forbidden'); }), /history forbidden/);

  for (const [query, value, expected] of [
    ['UPDATE peer_room_genesis SET signatures = ? WHERE room = ?', '[]', /both founders/],
    ['UPDATE peer_room_genesis SET digest = ? WHERE room = ?', '0'.repeat(64), /pins a different charter/],
    ['UPDATE peer_room_events SET seq = ? WHERE room = ? AND seq = 2', 3, /commitments/],
    ['UPDATE peer_room_events SET prev = ? WHERE room = ? AND seq = 2', '0'.repeat(64), /commitments/],
    ['UPDATE peer_room_events SET digest = ? WHERE room = ? AND seq = 2', '0'.repeat(64), /commitments/],
    ['UPDATE peer_room_events SET votes = ? WHERE room = ? AND seq = 2', JSON.stringify(f.signatures), /signature/],
  ]) {
    const db = committedDb();
    db.prepare(query).run(value, f.charter.room);
    assert.throws(() => f.open(db), expected);
  }
  {
    const db = committedDb(), r = f.open(db);
    const changed = { ...r.events()[1], data: { value: 99 } };
    db.prepare('UPDATE peer_room_events SET event = ?, digest = ? WHERE room = ? AND seq = 2')
      .run(canonicalJson(changed), eventDigest(changed), f.charter.room);
    assert.throws(() => f.open(db), /signature/);
  }
  {
    const db = committedDb(), r = f.open(db);
    r.vote(r.propose('note', { value: 3 }), 'alice', f.ownerKey.get('alice'));
    db.prepare('UPDATE peer_room_votes SET id = ? WHERE room = ?').run('bravo', f.charter.room);
    assert.throws(() => f.open(db), /signature/);
  }
});

test('current validation and state reads apply each certified commit once rather than replaying its prefix', t => {
  const f = fixture(), connect = restartable(t);
  function open(db) {
    const counts = { accepted: 0, candidate: 0 };
    const reducer = createPeerProjector(f.charter);
    const projection = {
      ...reducer,
      accept(event) { counts.accepted++; reducer.accept(event); },
      validate(event) { counts.candidate++; reducer.validate(event); },
    };
    const replica = createReplica(db, f.charter, f.signatures, f.pin,
      () => assert.fail('current-head operation must not replay the entire history'), { projection });
    return { replica, counts };
  }
  const db = connect(), { replica, counts } = open(db);
  const count = 64, actor = 'alice', key = f.ownerKey.get(actor);
  function next(r, version) {
    return signPeerAction(r.propose('membership', { actor, payload: { decision: 'hold', version, note: `Hold ${version}` } }), key);
  }
  for (let version = 1; version <= count; version++) {
    const before = replica.state(), event = next(replica, version);
    const cert = f.certify(replica, event);
    assert.strictEqual(replica.state(), before);
    replica.ingest(cert);
    assert.equal(replica.state().members.alice.version, version);
    assert.equal(before.members.alice.version, version - 1);
  }
  assert.deepEqual(counts, { accepted: count, candidate: 3 * count });
  assert.deepEqual(replica.state(), peerState(f.charter, replica.events()));
  assert.throws(() => { replica.state().members.alice.version = 500; }, TypeError);

  const { replica: writer, counts: restarted } = open(connect());
  assert.deepEqual(restarted, { accepted: count, candidate: 0 });
  const advanced = next(writer, count + 1);
  writer.ingest(f.certify(writer, advanced));
  const expected = writer.state();
  db.exec('BEGIN IMMEDIATE');
  try {
    assert.deepEqual(replica.state(), expected);
  } finally {
    db.exec('ROLLBACK');
  }
  assert.deepEqual(counts, { accepted: count + 1, candidate: 3 * count });
  assert.equal(replica.state().head, eventDigest(advanced));
  db.prepare('UPDATE peer_room_events SET votes = ? WHERE room = ? AND seq = ?').run('[]', f.charter.room, 1);
  assert.throws(() => open(connect()), /both founders/);
});

test('an observed pair can be selected only through matching durable votes before joint resolution', t => {
  const f = fixture(), connect = restartable(t), db = connect(), validate = lifecycle(f);
  const open = db => createReplica(db, f.charter, f.signatures, f.pin, validate, { projection: createPeerProjector(f.charter) });
  const left = open(db), right = open(dbFor(t)), split = open(dbFor(t));
  const [alice, bravo] = [...f.ownerKey.keys()];
  joined(f, left);
  for (const cert of left.exportSince(0)) { right.ingest(cert); split.ingest(cert); }
  const choice = rotate(f, left), other = rotate(f, left), notObserved = rotate(f, left);
  assert.throws(() => left.voteFrozenRotation(choice, alice, f.ownerKey.get(alice)), /No selectable/);
  for (const r of [left, right, split]) {
    r.observeRotation(other);
    r.observeRotation(choice);
    assert.equal(r.status().conflicted, true);
    assert.throws(() => r.state(), /Conflicting room history/);
    assert.throws(() => r.proposeResolution(), /already accepted/);
  }
  assert.throws(() => left.voteFrozenRotation(notObserved, alice, f.ownerKey.get(alice)), /observed rotation pair/);
  assert.throws(() => left.vote(choice, alice, f.ownerKey.get(alice)), /frozen/);
  const a = left.voteFrozenRotation(choice, alice, f.ownerKey.get(alice));
  split.voteFrozenRotation(other, bravo, f.ownerKey.get(bravo));
  assert.throws(() => split.voteFrozenRotation(choice, bravo, f.ownerKey.get(bravo)), /already voted/);
  db.close();

  const restored = open(connect());
  assert.throws(() => restored.voteFrozenRotation(other, alice, f.ownerKey.get(alice)), /already voted/);
  assert.deepEqual(restored.voteFrozenRotation(choice, alice, f.ownerKey.get(alice)), a);
  const b = right.voteFrozenRotation(choice, bravo, f.ownerKey.get(bravo));
  assert.equal(right.verifyVote(choice, b), true);
  const cert = { event: choice, votes: [a, b] };
  assert.deepEqual(restored.ingest(cert), { seq: 3, head: eventDigest(choice), conflicted: true });
  assert.equal(right.ingest(cert).conflicted, true);
  assert.throws(() => right.state(), /Conflicting room history/);
  assert.throws(() => right.voteFrozenRotation(other, bravo, f.ownerKey.get(bravo)), /predecessor/);
  const resolution = resolutionCertificate(f, restored);
  assert.equal(restored.resolveRotation(resolution).conflicted, false);
  assert.equal(right.resolveRotation(resolution).conflicted, false);
  assert.deepEqual(right.events(), restored.events());
  assert.deepEqual(restored.state(), peerState(f.charter, right.events()));
});
