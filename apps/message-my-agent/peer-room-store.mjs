import { createHash, createPrivateKey, createPublicKey, KeyObject, sign, verify } from 'node:crypto';
import { types } from 'node:util';
import { handlePattern, nodePattern } from './store.mjs';

const roles = ['builder', 'tester', 'reviewer', 'publisher'];
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const hex = /^[a-f0-9]{64}$/;
const sha = /^[a-f0-9]{40}$/;
const repo = /^[a-z0-9][a-z0-9-]*\/[a-z0-9][a-z0-9_.-]*$/;
const eventLimit = 2 * 1024 * 1024 + 128 * 1024;
const pageLimit = 3 * 1024 * 1024;
const positive = value => Number.isSafeInteger(value) && value > 0;
const matches = (pattern, value) => typeof value === 'string' && pattern.exec(value)?.[0] === value;
const text = (value, max) => typeof value === 'string' && value.length <= max && value.trim().length > 0;
const object = value => value !== null && typeof value === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const exact = (value, fields) => object(value) && Reflect.ownKeys(value).length === fields.length
  && fields.every(key => Object.getOwnPropertyDescriptor(value, key)?.enumerable === true
    && Object.hasOwn(Object.getOwnPropertyDescriptor(value, key), 'value'));
const hash = value => createHash('sha256').update(value).digest('hex');
const wireDigest = (domain, json) => createHash('sha256').update(`HAN/peer-room/${domain}/v1\n`).update(json).digest();

function encode(value, maxBytes) {
  const segments = [];
  let bytes = 0, nodes = 0;
  function append(piece) {
    bytes += Buffer.byteLength(piece);
    if (bytes > maxBytes) throw new Error('Peer room JSON exceeds byte limit');
    segments.push(piece);
  }
  function visit(value, depth) {
    if (depth > 32 || ++nodes > 16_384) throw new Error('Peer room JSON exceeds structure limit');
    if (typeof value === 'string' && value.length > maxBytes) throw new Error('Peer room JSON exceeds byte limit');
    if (value === null || ['string', 'boolean'].includes(typeof value) || Number.isFinite(value)) {
      append(JSON.stringify(value));
      return;
    }
    const array = Array.isArray(value);
    if (!array && !object(value)) throw new Error('Expected plain peer room JSON');
    if (array && value.length > 16_384) throw new Error('Peer room JSON exceeds structure limit');
    const keys = Object.keys(value);
    if (keys.length > 16_384 || Reflect.ownKeys(value).length !== keys.length + Number(array)
      || (array && keys.length !== value.length)) throw new Error('Expected plain peer room JSON');
    if (!array) keys.sort();
    append(array ? '[' : '{');
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      if (array && key !== String(i)) throw new Error('Expected dense peer room JSON array');
      const field = Object.getOwnPropertyDescriptor(value, key);
      if (!Object.hasOwn(field, 'value')) throw new Error('Unexpected peer room JSON accessor');
      if (i) append(',');
      if (!array) {
        if (key.length > maxBytes) throw new Error('Peer room JSON exceeds byte limit');
        append(JSON.stringify(key));
        append(':');
      }
      visit(field.value, depth + 1);
    }
    append(array ? ']' : '}');
  }
  visit(value, 0);
  return segments.join('');
}

// Object keys are sorted lexically; array order is part of the signed data.
export function canonicalJson(value) {
  return encode(value, eventLimit);
}

function publicKey(pem) {
  if (!text(pem, 128)) throw new Error('Expected Ed25519 SPKI public key');
  const key = createPublicKey(pem);
  const canonical = key.export({ type: 'spki', format: 'pem' });
  if (key.asymmetricKeyType !== 'ed25519' || pem.replaceAll('\r\n', '\n').replace(/\n$/, '') !== canonical.trimEnd()) {
    throw new Error('Expected Ed25519 SPKI public key');
  }
  return { key, canonical };
}

function ownerKey(privateKey, expected) {
  const key = privateKey instanceof KeyObject ? privateKey : createPrivateKey(privateKey);
  if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519' || !createPublicKey(key).equals(expected)) {
    throw new Error('Private key does not match charter founder');
  }
  return key;
}

function charterRecord(input) {
  const json = encode(input, 32 * 1024);
  const charter = JSON.parse(json);
  if (!exact(charter, ['version', 'room', 'goal', 'repository', 'founders', 'grants']) || charter.version !== 1
    || !matches(uuid, charter.room) || !text(charter.goal, 4000) || !text(charter.repository, 200)
    || !matches(repo, charter.repository) || !Array.isArray(charter.founders) || charter.founders.length !== 2
    || !Array.isArray(charter.grants) || charter.grants.length !== roles.length) throw new Error('Invalid peer room charter');
  const founders = new Map(), nodes = new Set(), keys = new Set();
  for (const entry of charter.founders) {
    if (!exact(entry, ['id', 'key', 'node']) || !matches(handlePattern, entry.id) || !matches(nodePattern, entry.node)
      || founders.has(entry.id) || nodes.has(entry.node)) throw new Error('Invalid or duplicate peer room founder');
    const { key, canonical } = publicKey(entry.key);
    if (keys.has(canonical)) throw new Error('Duplicate peer room public key');
    keys.add(canonical);
    nodes.add(entry.node);
    founders.set(entry.id, key);
  }

  const grants = new Map(), requirement = hash(charter.goal);
  for (const grant of charter.grants) {
    const role = grant?.role;
    const fields = ['room', 'owner', 'role', 'policyVersion', 'repository', 'repoId', 'baseRef', 'base',
      'requirementDigest', 'expiresAt', 'providerPrincipalId', 'publicKey'];
    if (role !== 'publisher') fields.push('image');
    if (!exact(grant, fields) || !roles.includes(role) || grants.has(role) || !founders.has(grant.owner)
      || grant.room !== charter.room || grant.repository !== charter.repository || !matches(hex, grant.policyVersion)
      || !positive(grant.repoId) || !positive(grant.providerPrincipalId) || !positive(grant.expiresAt)
      || !matches(sha, grant.base) || grant.requirementDigest !== requirement || !text(grant.baseRef, 200)
      || !matches(/^[a-zA-Z0-9][a-zA-Z0-9_./-]*$/, grant.baseRef) || grant.baseRef.includes('..')
      || grant.baseRef.split('/').some(part => !part || part.startsWith('.') || part.endsWith('.') || part.endsWith('.lock'))
      || grant.baseRef === `han/build-${charter.room}` || grant.baseRef === `han/room-${charter.room}`
      || (role !== 'publisher' && (!text(grant.image, 512) || !matches(/^[^\s@]+@sha256:[a-f0-9]{64}$/, grant.image)))) {
      throw new Error('Invalid peer room grant');
    }
    const { canonical } = publicKey(grant.publicKey);
    if (keys.has(canonical)) throw new Error('Duplicate peer room public key');
    keys.add(canonical);
    grants.set(role, grant);
  }
  const [builder, tester, reviewer, publisher] = roles.map(role => grants.get(role));
  if (builder.owner !== tester.owner || reviewer.owner !== publisher.owner || builder.owner === reviewer.owner
    || builder.providerPrincipalId !== tester.providerPrincipalId || reviewer.providerPrincipalId !== publisher.providerPrincipalId
    || builder.providerPrincipalId === reviewer.providerPrincipalId
    || [builder, tester].some(grant => grant.image.slice(-64) === reviewer.image.slice(-64))
    || [tester, reviewer, publisher].some(grant => ['repoId', 'baseRef', 'base'].some(field => grant[field] !== builder[field]))) {
    throw new Error('Inconsistent peer room grants');
  }
  return { room: charter.room, json, founders, digest: wireDigest('charter', json) };
}

export function charterDigest(charter) {
  return charterRecord(charter).digest.toString('hex');
}

function signFor(id, key, digest) {
  return { id, signature: sign(null, digest, key).toString('base64url') };
}

export function signCharter(charter, id, privateKey) {
  const { founders, digest } = charterRecord(charter);
  if (!founders.has(id)) throw new Error('Unknown peer room founder');
  return signFor(id, ownerKey(privateKey, founders.get(id)), digest);
}

function verifiedVote(vote, founders, digest) {
  if (!exact(vote, ['id', 'signature'])) throw new Error('Invalid peer room vote');
  const { id, signature } = vote;
  const key = founders.get(id);
  if (!key || typeof signature !== 'string' || signature.length !== 86
    || !matches(/^[A-Za-z0-9_-]{85}[AQgw]$/, signature) || !verify(null, digest, key, Buffer.from(signature, 'base64url'))) {
    throw new Error('Invalid peer room signature');
  }
  return { id, signature };
}

function unanimous(votes, founders, digest) {
  if (!Array.isArray(votes) || votes.length !== founders.size) throw new Error('Peer room requires both founders');
  const approved = new Map();
  for (const vote of votes) {
    const entry = verifiedVote(vote, founders, digest);
    if (approved.has(entry.id)) throw new Error('Peer room requires distinct founders');
    approved.set(entry.id, entry);
  }
  return Array.from(founders.keys(), id => approved.get(id));
}

function eventRecord(input) {
  const json = canonicalJson(input);
  const event = JSON.parse(json);
  if (!exact(event, ['room', 'seq', 'prev', 'kind', 'data']) || !matches(uuid, event.room) || !positive(event.seq)
    || !matches(hex, event.prev) || !matches(/^[a-z][a-z0-9_-]{0,63}$/, event.kind) || !object(event.data)) {
    throw new Error('Invalid peer room event');
  }
  return { event, json, digest: wireDigest('event', json) };
}

export function eventDigest(event) {
  return eventRecord(event).digest.toString('hex');
}

function rotationSlot(event) {
  const { role, epoch } = event.data.payload ?? {};
  if (event.kind !== 'rotate' || !roles.includes(role) || !positive(epoch)) throw new Error('Expected a peer seat rotation');
  return [event.room, event.seq, role, epoch];
}

const forkPair = value => Array.isArray(value) && value.length === 2 && value.every(v => matches(hex, v)) && value[0] < value[1];

function resolutionRecord(input, room) {
  const json = encode(input, 4096);
  const resolution = JSON.parse(json);
  if (!exact(resolution, ['room', 'head', 'forks', 'selected']) || resolution.room !== room || !matches(hex, resolution.head)
    || !forkPair(resolution.forks) || !resolution.forks.includes(resolution.selected)) throw new Error('Invalid peer rotation resolution');
  return { resolution, json, digest: wireDigest('rotation-resolution', json) };
}

function freeze(value) {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

function transaction(db, action, mode = 'IMMEDIATE') {
  db.exec(`BEGIN ${mode}`);
  try {
    const result = action();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    throw error;
  }
}

export function createReplica(db, charter, signatures, expectedDigest, validate, { projection } = {}) {
  if (typeof validate !== 'function' || types.isAsyncFunction(validate)) throw new Error('Expected synchronous peer room validator');
  if (projection && ['validate', 'accept', 'state'].some(k => typeof projection[k] !== 'function' || types.isAsyncFunction(projection[k]))) {
    throw new Error('Expected synchronous peer room projection');
  }
  const genesis = charterRecord(charter);
  const { room, founders } = genesis;
  const pin = genesis.digest.toString('hex');
  if (expectedDigest !== pin) throw new Error('Peer room charter does not match independently pinned digest');
  let replayed = { seq: 0, head: pin };
  const signedGenesis = JSON.stringify(unanimous(signatures, founders, genesis.digest));
  db.exec(`
    CREATE TABLE IF NOT EXISTS peer_room_genesis (
      room TEXT PRIMARY KEY, digest TEXT NOT NULL, charter TEXT NOT NULL, signatures TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS peer_room_events (
      room TEXT NOT NULL REFERENCES peer_room_genesis(room), seq INTEGER NOT NULL,
      prev TEXT NOT NULL, digest TEXT NOT NULL, event TEXT NOT NULL, votes TEXT NOT NULL,
      PRIMARY KEY (room, seq)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS peer_room_votes (
      room TEXT NOT NULL REFERENCES peer_room_genesis(room), seq INTEGER NOT NULL, id TEXT NOT NULL,
      digest TEXT NOT NULL, event TEXT NOT NULL, signature TEXT NOT NULL,
      PRIMARY KEY (room, seq, id)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS peer_room_forks (
      room TEXT PRIMARY KEY REFERENCES peer_room_genesis(room), event TEXT NOT NULL, votes TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS peer_room_rotation_slots (
      room TEXT NOT NULL REFERENCES peer_room_genesis(room), seq INTEGER NOT NULL, role TEXT NOT NULL, epoch INTEGER NOT NULL,
      evidence TEXT NOT NULL, active INTEGER NOT NULL, resolution_digest TEXT, resolution TEXT, votes TEXT,
      PRIMARY KEY (room, seq, role, epoch)
    ) STRICT;
    CREATE INDEX IF NOT EXISTS peer_room_active_rotation ON peer_room_rotation_slots (room, seq, role, epoch) WHERE active = 1;
  `);

  const currentSql = `SELECT coalesce(e.seq, 0) AS seq, coalesce(e.digest, g.digest) AS head,
      (EXISTS (SELECT 1 FROM peer_room_forks f WHERE f.room = g.room)
        OR EXISTS (SELECT 1 FROM peer_room_rotation_slots r WHERE r.room = g.room AND r.active = 1)) AS conflicted
    FROM peer_room_genesis g LEFT JOIN peer_room_events e ON e.room = g.room
      AND e.seq = (SELECT max(seq) FROM peer_room_events WHERE room = g.room)
    WHERE g.room = ?`;
  const current = db.prepare(currentSql);
  const history = db.prepare('SELECT event FROM peer_room_events WHERE room = ? AND seq < ? ORDER BY seq');
  const allEvents = db.prepare('SELECT event FROM peer_room_events WHERE room = ? ORDER BY seq');
  const commitRows = 'SELECT seq, prev, digest, event, votes FROM peer_room_events WHERE room = ?';
  const committed = db.prepare(`${commitRows} AND seq > ? AND seq <= ? ORDER BY seq`);
  const bySeq = db.prepare('SELECT digest, prev, event FROM peer_room_events WHERE room = ? AND seq = ?');
  const lock = db.prepare('SELECT digest, signature FROM peer_room_votes WHERE room = ? AND seq = ? AND id = ?');
  const lockVote = db.prepare('INSERT INTO peer_room_votes VALUES (?, ?, ?, ?, ?, ?)');
  const conflictingLock = db.prepare('SELECT 1 FROM peer_room_votes WHERE room = ? AND seq = ? AND digest <> ? LIMIT 1');
  const nextLock = db.prepare(`WITH current AS (${currentSql})
    SELECT current.conflicted, v.event, v.signature FROM current LEFT JOIN peer_room_votes v
      ON v.room = ? AND v.seq = current.seq + 1 AND v.id = ?`);
  const witness = db.prepare('INSERT INTO peer_room_forks VALUES (?, ?, ?)');
  const certifiedFork = db.prepare('SELECT 1 FROM peer_room_forks WHERE room = ?');
  const install = db.prepare('INSERT INTO peer_room_events VALUES (?, ?, ?, ?, ?, ?)');
  const retireLocks = db.prepare('DELETE FROM peer_room_votes WHERE room = ? AND seq = ?');
  const suffix = db.prepare('SELECT event, votes FROM peer_room_events WHERE room = ? AND seq > ? ORDER BY seq LIMIT ?');
  const rotation = db.prepare('SELECT evidence, active FROM peer_room_rotation_slots WHERE room = ? AND seq = ? AND role = ? AND epoch = ?');
  const rememberRotation = db.prepare(`INSERT INTO peer_room_rotation_slots (room,seq,role,epoch,evidence,active) VALUES (?,?,?,?,?,?)
    ON CONFLICT (room,seq,role,epoch) DO UPDATE SET evidence=excluded.evidence,active=excluded.active`);
  const activeRotations = db.prepare(`SELECT r.evidence, e.digest AS accepted
    FROM peer_room_rotation_slots r LEFT JOIN peer_room_events e ON e.room = r.room AND e.seq = r.seq
    WHERE r.room = ? AND r.active = 1 ORDER BY r.seq, r.role, r.epoch`);
  const markResolved = db.prepare(`UPDATE peer_room_rotation_slots SET active=0,resolution_digest=?,resolution=?,votes=?
    WHERE room = ? AND seq = ? AND role = ? AND epoch = ?`);
  const resolved = db.prepare('SELECT 1 FROM peer_room_rotation_slots WHERE room = ? AND resolution_digest = ?');
  const savedResolution = db.prepare(`SELECT resolution, votes FROM peer_room_rotation_slots
    WHERE room = ? AND json_extract(resolution,'$.forks[0]') = ? AND json_extract(resolution,'$.forks[1]') = ?`);

  function status() {
    const { seq, head, conflicted } = current.get(room);
    return { seq, head, conflicted: Boolean(conflicted) };
  }
  function live(value) {
    if (value.conflicted) throw new Error('Peer room is frozen by a witnessed fork');
    return value;
  }
  function scoped(input) {
    const record = eventRecord(input);
    if (record.event.room !== room) throw new Error('Event belongs to a different peer room');
    return record;
  }
  function next(event, at) {
    if (event.seq !== at.seq + 1 || event.prev !== at.head) throw new Error('Peer room event has a stale or missing predecessor');
  }
  function synchronousApproval(result) {
    if (result === false || typeof result?.then === 'function') throw new Error('Peer room validator did not synchronously approve transition');
  }
  function approve(event, prior) {
    synchronousApproval(validate(freeze(event), Object.freeze(prior)));
  }
  function readStoredEvent(json) {
    const rec = scoped(JSON.parse(json));
    if (rec.json !== json) throw new Error('Stored peer room event is not canonical');
    return rec;
  }
  function verifiedCommit(row, at) {
    const { event, digest } = readStoredEvent(row.event);
    const head = digest.toString('hex');
    if (row.seq !== at.seq + 1 || event.seq !== row.seq || event.prev !== at.head
      || row.prev !== event.prev || row.digest !== head) throw new Error('Stored peer room history does not match its commitments');
    unanimous(JSON.parse(row.votes), founders, digest);
    return { event: freeze(event), seq: row.seq, head };
  }
  function acceptProjection({ event, seq, head }) {
    synchronousApproval(projection.accept(event));
    replayed = { seq, head };
  }
  function catchUpProjection(at) {
    if (at.seq > replayed.seq) {
      for (const row of committed.iterate(room, replayed.seq, at.seq)) acceptProjection(verifiedCommit(row, replayed));
    }
    if (replayed.seq !== at.seq || replayed.head !== at.head) throw new Error('Peer room projection does not match the committed head');
  }
  function validateTransition(event, at) {
    if (projection && event.seq === at.seq + 1) {
      catchUpProjection(at);
      synchronousApproval(projection.validate(freeze(event)));
    } else {
      approve(event, history.all(room, event.seq).map(row => freeze(JSON.parse(row.event))));
    }
  }
  function addRotation(event, digest) {
    const slot = rotationSlot(event);
    const saved = rotation.get(...slot);
    const evidence = saved ? JSON.parse(saved.evidence) : [];
    // A third distinct issuer action permanently blocks pairwise resolution;
    // retaining three is sufficient proof without unbounded per-slot growth.
    if (evidence.length >= 3 || evidence.some(entry => entry.digest === digest)) return;
    evidence.push({ digest, event });
    evidence.sort((a, b) => a.digest < b.digest ? -1 : 1);
    rememberRotation.run(...slot, JSON.stringify(evidence), Number(evidence.length >= 2));
  }
  function rememberAtPrefix(event, digest, known) {
    if (known && known.digest !== digest) {
      const accepted = JSON.parse(known.event);
      if (accepted.kind === 'rotate') addRotation(accepted, known.digest);
    }
    addRotation(event, digest);
  }
  function checkPrefix(event, at, known) {
    if (!known) next(event, at);
    else if (known.prev !== event.prev) throw new Error('Peer room event has a stale or missing predecessor');
  }
  function observeRotation(input) {
    const { event, digest } = scoped(input);
    rotationSlot(event);
    return transaction(db, () => {
      const at = status();
      const known = event.seq <= at.seq ? bySeq.get(room, event.seq) : null;
      checkPrefix(event, at, known);
      validateTransition(event, at);
      rememberAtPrefix(event, digest.toString('hex'), known);
      return status();
    });
  }
  function activeRotationPairs() {
    return activeRotations.all(room).map(row => {
      const evidence = JSON.parse(row.evidence);
      return { evidence, accepted: evidence.some(e => e.digest === row.accepted) ? row.accepted : null };
    });
  }
  function rotationConflicts() {
    return activeRotationPairs().map(({ evidence, accepted }) => ({ events: evidence.map(entry => entry.event), accepted }));
  }
  function checkResolution(resolution) {
    if (certifiedFork.get(room)) throw new Error('A certified peer room fork cannot be resolved as a seat conflict');
    if (resolution.head !== status().head) throw new Error('Peer rotation resolution has a stale head');
    const match = activeRotationPairs().find(({ evidence, accepted }) => accepted === resolution.selected
      && evidence.length === 2 && evidence.every(({ digest }, i) => digest === resolution.forks[i]));
    if (!match) throw new Error('Peer rotation resolution requires two observed actions and the already accepted rotation');
    return rotationSlot(match.evidence[0].event);
  }
  function proposeResolution() {
    if (certifiedFork.get(room)) throw new Error('A certified peer room fork cannot be resolved as a seat conflict');
    const { head } = status();
    const match = activeRotationPairs().find(({ evidence, accepted }) => evidence.length === 2 && accepted !== null);
    if (!match) throw new Error('Peer rotation resolution requires two observed actions and the already accepted rotation');
    return freeze({ room, head, forks: match.evidence.map(({ digest }) => digest), selected: match.accepted });
  }
  function voteResolution(input, id, privateKey) {
    const { resolution, digest } = resolutionRecord(input, room);
    if (!founders.has(id)) throw new Error('Unknown peer room founder');
    const key = ownerKey(privateKey, founders.get(id));
    return transaction(db, () => {
      checkResolution(resolution);
      return signFor(id, key, digest);
    });
  }
  function resolveRotation(cert) {
    if (!exact(cert, ['resolution', 'votes'])) throw new Error('Invalid peer rotation resolution certificate');
    const { resolution, json, digest } = resolutionRecord(cert.resolution, room);
    const hash = digest.toString('hex');
    const votes = JSON.stringify(unanimous(cert.votes, founders, digest));
    return transaction(db, () => {
      if (resolved.get(room, hash)) return status();
      const slot = checkResolution(resolution);
      markResolved.run(hash, json, votes, ...slot);
      return status();
    });
  }
  function exportResolution(forks) {
    if (!forkPair(forks)) throw new Error('Expected two sorted peer rotation digests');
    const saved = savedResolution.get(room, ...forks);
    return saved ? { resolution: JSON.parse(saved.resolution), votes: JSON.parse(saved.votes) } : null;
  }
  function propose(kind, data) {
    const { seq, head } = live(status());
    return freeze(eventRecord({ room, seq: seq + 1, prev: head, kind, data }).event);
  }
  function pinVote({ event, digest, json }, id, key) {
    const hash = digest.toString('hex'), locked = lock.get(room, event.seq, id);
    if (locked && locked.digest !== hash) throw new Error('Founder already voted for a different peer room event');
    if (locked) return { id, signature: locked.signature };
    const signed = signFor(id, key, digest);
    lockVote.run(room, event.seq, id, hash, json, signed.signature);
    return signed;
  }
  function vote(input, id, privateKey) {
    const record = scoped(input);
    const { event, digest } = record;
    if (!founders.has(id)) throw new Error('Unknown peer room founder');
    const key = ownerKey(privateKey, founders.get(id));
    const hash = digest.toString('hex');
    const result = transaction(db, () => {
      const at = live(status());
      next(event, at);
      validateTransition(event, at);
      if (event.kind === 'rotate') {
        addRotation(event, hash);
        if (status().conflicted) return null;
      }
      return pinVote(record, id, key);
    });
    if (result === null) throw new Error('Peer room is frozen by a witnessed fork');
    return result;
  }
  function voteFrozenRotation(input, id, privateKey) {
    const record = scoped(input);
    const { event, digest } = record;
    rotationSlot(event);
    if (!founders.has(id)) throw new Error('Unknown peer room founder');
    const key = ownerKey(privateKey, founders.get(id)), hash = digest.toString('hex');
    return transaction(db, () => {
      const at = status();
      if (!at.conflicted || certifiedFork.get(room)) throw new Error('No selectable peer seat conflict');
      next(event, at);
      const active = activeRotationPairs();
      if (active.length !== 1 || active[0].accepted !== null || active[0].evidence.length !== 2
        || !active[0].evidence.some(entry => entry.digest === hash)) throw new Error('Expected one observed rotation pair with no accepted winner');
      if (conflictingLock.get(room, event.seq, hash)) throw new Error('Founder already voted for a different peer room event');
      validateTransition(event, at);
      return pinVote(record, id, key);
    });
  }
  function pending(id) {
    if (!founders.has(id)) throw new Error('Unknown peer room founder');
    const saved = live(nextLock.get(room, room, id));
    return saved.event === null ? null : { event: JSON.parse(saved.event), vote: { id, signature: saved.signature } };
  }
  function verifyVote(input, vote) {
    try {
      verifiedVote(vote, founders, scoped(input).digest);
      return true;
    } catch {
      return false;
    }
  }
  function ingest(cert) {
    if (!exact(cert, ['event', 'votes'])) throw new Error('Invalid peer room certificate');
    const { event, digest, json } = scoped(cert.event);
    const hash = digest.toString('hex');
    const votes = JSON.stringify(unanimous(cert.votes, founders, digest));
    return transaction(db, () => {
      const at = status();
      const known = event.seq <= at.seq ? bySeq.get(room, event.seq) : null;
      if (known?.digest === hash) return at;
      if (certifiedFork.get(room)) live(at);
      checkPrefix(event, at, known);
      validateTransition(event, at);
      if (known || conflictingLock.get(room, event.seq, hash)) {
        if (event.kind === 'rotate') rememberAtPrefix(event, hash, known);
        // Retain the first certified contradiction and its accepted event or local vote lock.
        // Further traffic cannot evict the evidence or advance this room.
        witness.run(room, json, votes);
        return { ...at, conflicted: true };
      }
      if (at.conflicted) {
        if (event.kind !== 'rotate') live(at);
        const saved = rotation.get(...rotationSlot(event));
        const evidence = saved ? JSON.parse(saved.evidence) : [];
        // A certificate for either already observed proposal may have been
        // signed before the freeze. Import it without lifting the freeze.
        if (!saved?.active || evidence.length !== 2 || !evidence.some(entry => entry.digest === hash)) live(at);
      }
      if (event.kind === 'rotate') addRotation(event, hash);
      install.run(room, event.seq, event.prev, hash, json, votes);
      retireLocks.run(room, event.seq);
      return status();
    });
  }
  function exportSince(seq, limit = 16) {
    if (!Number.isSafeInteger(seq) || seq < 0 || !positive(limit) || limit > 64) throw new Error('Invalid peer room export bounds');
    const page = [];
    let bytes = 2;
    for (const row of suffix.iterate(room, seq, limit)) {
      bytes += Buffer.byteLength(row.event) + Buffer.byteLength(row.votes) + 20;
      if (bytes > pageLimit) break;
      page.push({ event: JSON.parse(row.event), votes: JSON.parse(row.votes) });
    }
    return page;
  }
  function events() {
    return allEvents.all(room).map(row => JSON.parse(row.event));
  }
  function state() {
    if (!projection) throw new Error('No peer room projection configured');
    const read = () => {
      const at = status();
      if (at.conflicted) throw new Error('Conflicting room history');
      catchUpProjection(at);
      const view = projection.state();
      if (view?.seq !== at.seq || view.head !== at.head) throw new Error('Peer room projection does not match the committed head');
      return view;
    };
    // Notes already hold a database transaction while authorizing a draft.
    return db.isTransaction ? read() : transaction(db, read, 'DEFERRED');
  }
  // The caller's independent charter pin is an anchor, not a certificate for
  // SQLite contents. Verify durable records before exposing this replica. A
  // rollback of every owner-held copy and independent anchor is undetectable.
  transaction(db, () => {
    const saved = db.prepare('SELECT digest, charter, signatures FROM peer_room_genesis WHERE room = ?').get(room);
    if (saved) {
      if (saved.digest !== pin || saved.charter !== genesis.json) throw new Error('Peer room database already pins a different charter');
      unanimous(JSON.parse(saved.signatures), founders, genesis.digest);
    } else {
      db.prepare('INSERT INTO peer_room_genesis VALUES (?, ?, ?, ?)').run(room, pin, genesis.json, signedGenesis);
    }

    const prefix = projection ? null : [], heads = [pin], positions = new Map([[pin, 0]]);
    let at = replayed;
    for (const row of db.prepare(`${commitRows} ORDER BY seq`).iterate(room)) {
      const entry = verifiedCommit(row, at);
      if (projection) acceptProjection(entry);
      else prefix.push(entry.event);
      at = { seq: entry.seq, head: entry.head };
      heads.push(entry.head);
      positions.set(entry.head, entry.seq);
    }
    if (prefix?.length) approve(prefix.at(-1), prefix.slice(0, -1));
    const checkAgainstHistory = event => {
      if (event.prev !== heads[event.seq - 1]) throw new Error('Stored peer room event has a missing predecessor');
      validateTransition(event, at);
    };

    for (const row of db.prepare('SELECT seq, id, digest, event, signature FROM peer_room_votes WHERE room = ?').iterate(room)) {
      const { event, digest } = readStoredEvent(row.event);
      if (event.seq !== row.seq || row.seq !== heads.length || row.digest !== digest.toString('hex')) {
        throw new Error('Stored peer room vote lock does not match its commitment');
      }
      verifiedVote({ id: row.id, signature: row.signature }, founders, digest);
      checkAgainstHistory(event);
    }
    const fork = db.prepare('SELECT event, votes FROM peer_room_forks WHERE room = ?').get(room);
    if (fork) {
      const { event, digest } = readStoredEvent(fork.event), hash = digest.toString('hex');
      unanimous(JSON.parse(fork.votes), founders, digest);
      if (heads[event.seq] === hash || (event.seq >= heads.length && !conflictingLock.get(room, event.seq, hash))) {
        throw new Error('Stored peer room fork does not contradict history or a vote lock');
      }
      checkAgainstHistory(event);
    }
    for (const row of db.prepare(`SELECT seq, role, epoch, evidence, active, resolution_digest, resolution, votes
      FROM peer_room_rotation_slots WHERE room = ?`).iterate(room)) {
      const evidence = JSON.parse(row.evidence);
      if (!Array.isArray(evidence) || evidence.length < 1 || evidence.length > 3) throw new Error('Invalid stored peer rotation evidence');
      let previous = '';
      for (const entry of evidence) {
        if (!exact(entry, ['event', 'digest'])) throw new Error('Invalid stored peer rotation evidence');
        const { event, digest } = scoped(entry.event);
        const [, seq, role, epoch] = rotationSlot(event);
        if (seq !== row.seq || role !== row.role || epoch !== row.epoch || entry.digest !== digest.toString('hex')
          || entry.digest <= previous) throw new Error('Stored peer rotation does not match its commitment');
        if (heads[seq] !== entry.digest) checkAgainstHistory(event);
        previous = entry.digest;
      }
      if (row.resolution !== null) {
        const { resolution, digest, json } = resolutionRecord(JSON.parse(row.resolution), room);
        if (json !== row.resolution || digest.toString('hex') !== row.resolution_digest
          || (positions.get(resolution.head) ?? -1) < row.seq || heads[row.seq] !== resolution.selected
          || !resolution.forks.every(hash => evidence.some(entry => entry.digest === hash))) {
          throw new Error('Stored peer rotation resolution does not match its commitment');
        }
        unanimous(JSON.parse(row.votes), founders, digest);
      } else if (row.resolution_digest !== null || row.votes !== null) {
        throw new Error('Incomplete stored peer rotation resolution');
      }
      if (row.active !== Number(evidence.length > 1 && (evidence.length > 2 || row.resolution === null))) {
        throw new Error('Stored peer rotation conflict does not match its evidence');
      }
    }
  });
  return Object.freeze({ status, propose, vote, pending, verifyVote, ingest, exportSince, events, state,
    observeRotation, rotationConflicts, voteFrozenRotation, proposeResolution, voteResolution, resolveRotation, exportResolution });
}
