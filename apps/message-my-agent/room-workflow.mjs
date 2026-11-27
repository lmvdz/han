import { createHash, createPublicKey, randomUUID, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import express from 'express';
import { RoomError } from './rooms.mjs';
import { handlePattern } from './store.mjs';
import { workerMemory, worldBriefing } from './room-world.mjs';

const roles = ['builder', 'tester', 'reviewer', 'publisher'];
const skew = 60_000, maxAttempts = 3;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const sha = /^[0-9a-f]{40}$/, hex = /^[0-9a-f]{64}$/;
const digest = s => createHash('sha256').update(s).digest('hex');
const jsonDigest = v => digest(JSON.stringify(v));
const positive = n => Number.isSafeInteger(n) && n > 0;
const object = o => o !== null && typeof o === 'object' && !Array.isArray(o);
const text = (v, max) => typeof v === 'string' && v.trim().length > 0 && v.length <= max;
const matches = (re, value) => typeof value === 'string' && re.test(value);
const exact = (o, fields) => object(o) && Object.keys(o).length === fields.length && fields.every(k => Object.hasOwn(o, k));
const fail = (status, message) => { throw new RoomError(status, message); };
const denied = () => fail(403, 'Workflow authorization unavailable.');
const conflict = () => fail(409, 'Workflow predecessor or evidence does not match.');
const invalid = () => fail(400, 'Invalid workflow request.');
const registryError = () => fail(503, 'Workflow trust registry unavailable.');
const registries = new WeakMap();
const signedBytes = (op, e) => Buffer.from(JSON.stringify([op, e.room, e.role, e.owner, e.policyVersion, e.timestamp, e.nonce, e.data]));

function workerKey(pem) {
  try {
    if (typeof pem !== 'string' || !pem.startsWith('-----BEGIN PUBLIC KEY-----')) registryError();
    const key = createPublicKey(pem);
    if (key.asymmetricKeyType !== 'ed25519') registryError();
    return { key, publicKey: key.export({ type: 'spki', format: 'pem' }) };
  } catch { registryError(); }
}

// Registration, not a successful launch, closes the legacy publication path. A
// removed file/role never makes a previously managed room unmanaged again.
export function managedRoom(store, room) {
  const refresh = registries.get(store);
  if (refresh) {
    try { if (refresh().has(room)) return true; }
    catch (err) {
      // An unreadable trust file disables legacy publication, not access to
      // unrelated room history. Worker operations still return an error.
      if (err instanceof RoomError && err.status === 503) return true;
      throw err;
    }
  } else if (!store.get("SELECT 1 FROM sqlite_master WHERE type='table' AND name='workflow_grants'")) return false;
  return !!store.get('SELECT 1 FROM workflow_grants WHERE room=? LIMIT 1', room);
}

function readRegistry(file) {
  if (!file) {
    const empty = new Map();
    return () => empty;
  }
  let lastBytes, lastRegistry;
  return () => {
    let source, bytes;
    try {
      bytes = readFileSync(file);
      if (bytes.length > 4 * 1024 * 1024) registryError();
      if (lastBytes && bytes.equals(lastBytes)) return lastRegistry;
      source = JSON.parse(bytes);
    } catch { registryError(); }
    if (!Array.isArray(source) || source.length > 4096) registryError();
    const byRoom = new Map(), identities = new Map();
    for (const item of source) {
      if (!object(item)) registryError();
      const { room, owner, role, policyVersion, repository, repoId, baseRef, base, requirementDigest, expiresAt, providerPrincipalId } = item;
      if (!matches(uuid, room) || !matches(handlePattern, owner) || !roles.includes(role) || !text(policyVersion, 256)
        || !text(repository, 200) || !/^[a-z0-9][a-z0-9-]*\/[a-z0-9_.-]+$/.test(repository) || ['.', '..'].includes(repository.split('/')[1])
        || !positive(repoId) || !positive(providerPrincipalId) || !positive(expiresAt) || !matches(sha, base) || !matches(hex, requirementDigest)
        || !text(baseRef, 200) || !/^[a-zA-Z0-9][a-zA-Z0-9_./-]*$/.test(baseRef) || baseRef.includes('..') || baseRef.includes('//')
        || baseRef.split('/').some(p => !p || p.startsWith('.') || p.endsWith('.') || p.endsWith('.lock'))
        || baseRef === `han/build-${room}` || baseRef === `han/room-${room}`) registryError();
      const image = item.image ?? null;
      if (role === 'publisher' ? image !== null : !(text(image, 512) && /^[^\s@]+@sha256:[0-9a-f]{64}$/.test(image))) registryError();
      const { key, publicKey } = workerKey(item.publicKey);
      let rotation;
      if (Object.hasOwn(item, 'rotation')) {
        if (!exact(item.rotation, ['epoch', 'previousPublicKey']) || !positive(item.rotation.epoch) || item.rotation.epoch < 2) registryError();
        rotation = { epoch: item.rotation.epoch, previousPublicKey: workerKey(item.rotation.previousPublicKey).publicKey };
      }
      const identity = JSON.stringify([owner, role]);
      if (identities.has(publicKey) && identities.get(publicKey) !== identity) registryError();
      identities.set(publicKey, identity);
      const grant = { room, owner, role, policyVersion, repository, repoId, baseRef, base, requirementDigest, expiresAt, image, providerPrincipalId, publicKey };
      if (rotation) grant.rotation = rotation;
      let grants = byRoom.get(room);
      if (!grants) byRoom.set(room, grants = new Map());
      if (grants.has(role)) registryError();
      const registration = JSON.stringify(grant);
      grants.set(role, { ...grant, key, pin: digest(registration), registration });
    }
    lastBytes = bytes;
    lastRegistry = byRoom;
    return byRoom;
  };
}

function registerSeats(store, rooms, byRoom) {
  const changed = new Set();
  for (const grants of byRoom.values()) for (const grant of grants.values()) {
    const { room, role, owner, publicKey, rotation, pin, registration } = grant;
    if (store.get(`SELECT 1 FROM workflow_grants
      WHERE json_extract(registration,'$.publicKey')=? AND (role<>? OR json_extract(registration,'$.owner')<>?)
      UNION ALL SELECT 1 FROM workflow_grant_history
      WHERE json_extract(registration,'$.publicKey')=? AND (role<>? OR json_extract(registration,'$.owner')<>?) LIMIT 1`,
      publicKey, role, owner, publicKey, role, owner)) registryError();
    const current = store.get('SELECT pin,registration FROM workflow_grants WHERE room=? AND role=?', room, role);
    if (!current) {
      // A replacement is not an enrollment: its predecessor must already be pinned.
      if (!rotation) store.run('INSERT INTO workflow_grants VALUES(?,?,?,?)', room, role, pin, registration);
      continue;
    }
    if (!rotation || current.pin === pin) continue;
    const old = JSON.parse(current.registration), epoch = old.rotation?.epoch ?? 1;
    // Rotation transfers only the key, never any of the registered grant terms.
    // Unauthorized changes leave the durable pin intact; the live grant check fails closed.
    if (rotation.epoch !== epoch + 1 || rotation.previousPublicKey !== old.publicKey || publicKey === old.publicKey
      || Object.keys(old).some(k => k !== 'publicKey' && k !== 'rotation' && old[k] !== grant[k])
      || store.get("SELECT 1 FROM workflow_grant_history WHERE room=? AND role=? AND json_extract(registration,'$.publicKey')=?", room, role, publicKey)) continue;
    const task = store.get('SELECT revision FROM workflow_tasks WHERE room=?', room);
    // Any finish under the superseded registration predates this task revision.
    store.run('INSERT INTO workflow_grant_history VALUES(?,?,?,?,?,?)', room, role, epoch, current.pin, current.registration, task?.revision ?? 0);
    store.run('UPDATE workflow_grants SET pin=?,registration=? WHERE room=? AND role=?', pin, registration, room, role);
    const recovered = store.get(`UPDATE workflow_tasks SET revision=revision+1,claimed=0
      WHERE room=? AND role=? AND state='ready' RETURNING task,attempt,revision`, room, role);
    const r = store.get('SELECT owner FROM rooms WHERE id=?', room);
    if (r) {
      rooms.record(r.owner, room, 'workflow_seat_rotated', JSON.stringify({ role, epoch: rotation.epoch, ...recovered }));
      changed.add(room);
    }
  }
  return changed;
}

function registryFor(store, rooms, file) {
  const read = readRegistry(file);
  let applied;
  return () => {
    const byRoom = read();
    // Commit operator changes independently of worker/room requests, even if
    // the request was signed with a revoked key. Inside a transaction, only
    // observe the file; a changed pin fails closed until the next refresh.
    if (byRoom !== applied && !store.db.isTransaction) {
      const changed = store.transaction(() => registerSeats(store, rooms, byRoom));
      applied = byRoom;
      for (const room of changed) rooms.notify(room);
    }
    return byRoom;
  };
}

// All four grants and both current membership epochs must agree, including on
// reads, reconnect, recovery, and duplicate completion. Never trust the worker
// for a role, a predecessor, or a projection of the room's current head.
function authority(store, room, byRoom) {
  const grants = byRoom.get(room);
  if (!grants || grants.size !== roles.length) denied();
  const [builder, tester, reviewer, publisher] = roles.map(role => grants.get(role));
  if (builder.owner !== tester.owner || reviewer.owner !== publisher.owner || builder.owner === publisher.owner
      || builder.providerPrincipalId !== tester.providerPrincipalId || reviewer.providerPrincipalId !== publisher.providerPrincipalId
      || builder.providerPrincipalId === publisher.providerPrincipalId || [builder, tester].some(g => g.image.slice(-64) === reviewer.image.slice(-64))) denied();
  const now = Date.now();
  for (const g of grants.values()) {
    if (g.expiresAt <= now || g.repository !== builder.repository || g.repoId !== builder.repoId || g.baseRef !== builder.baseRef
        || g.base !== builder.base || g.requirementDigest !== builder.requirementDigest
        || store.get('SELECT pin FROM workflow_grants WHERE room=? AND role=?', room, g.role)?.pin !== g.pin) denied();
  }
  const r = store.get('SELECT * FROM rooms WHERE id=?', room);
  if (!r || r.repository !== builder.repository || digest(r.goal) !== builder.requirementDigest) denied();
  const member = handle => store.get(`SELECT a.id,m.version FROM room_members m JOIN accounts a ON a.id=m.account
    WHERE m.room=? AND a.handle=? AND m.state='joined' AND a.entitled=1 AND a.box_state='running'`, room, handle);
  const a = member(builder.owner), b = member(publisher.owner);
  if (!a || !b || b.id !== r.owner || a.id === b.id) denied();
  const epochs = JSON.stringify([a.id, a.version, b.id, b.version]);
  const existing = store.get('SELECT epochs,requirement FROM workflow_tasks WHERE room=?', room);
  if (existing && (existing.epochs !== epochs || existing.requirement !== r.goal)) denied();
  return { grants, r, epochs, account: role => ['builder', 'tester'].includes(role) ? a.id : b.id };
}

const binding = ['room', 'task', 'attempt', 'role', 'owner', 'policyVersion', 'revision', 'repository', 'repoId', 'providerPrincipalId', 'baseRef', 'base', 'branch', 'requirementDigest'];
function checkReceipt(receipt, job, head) {
  if (!object(receipt) || binding.some(key => receipt[key] !== job[key]) || receipt.head !== head) conflict();
}
function checkSandbox(s, job, result) {
  checkReceipt(s, job, job.head);
  if (!exact(s, [...binding,'head','sandboxId','image','imageId','runtime','user','workspace','network','memoryMiB','cpus','pidsLimit',
    'startedAt','finishedAt','maxSeconds','reservedSeconds','chargedSeconds','exitCode','inputDigest','resultDigest'])
    || !matches(/^sha256:[0-9a-f]{64}$/, s.imageId) || s.network !== 'none' || s.workspace !== '/work' || !positive(s.memoryMiB)
    || !Number.isFinite(s.cpus) || s.cpus <= 0 || !positive(s.pidsLimit)
    || !matches(hex, s.sandboxId) || s.image !== job.image || s.exitCode !== 0 || !matches(hex, s.inputDigest) || !matches(hex, s.resultDigest)
    || (result && s.resultDigest !== jsonDigest(result)) || s.runtime !== 'runsc' || s.user !== '65532:65532'
    || !positive(s.startedAt) || !positive(s.finishedAt) || s.finishedAt < s.startedAt
    || !positive(s.maxSeconds) || !positive(s.reservedSeconds) || !Number.isSafeInteger(s.chargedSeconds) || s.chargedSeconds < 0
    || s.chargedSeconds > s.reservedSeconds || s.reservedSeconds > s.maxSeconds) conflict();
}
function checkProvider(p, job, head, url) {
  checkReceipt(p, job, head);
  const publishing = job.role === 'publisher';
  if (!exact(p, [...binding,'head','operation','targetRef','at',...(publishing ? ['url','prNumber'] : ['parent','tree'])])
      || p.operation !== (publishing ? 'publish' : 'push') || !positive(p.at)
      || p.targetRef !== (publishing ? job.branch : `han/build-${job.room}`)) conflict();
  if (publishing && (!positive(p.prNumber) || p.url !== url || url !== `https://github.com/${job.repository}/pull/${p.prNumber}`)) conflict();
  if (!publishing && (p.parent !== (job.head ?? job.base) || !matches(sha, p.tree))) conflict();
}
export function outcome(job, o) {
  if (o?.blocked === true) {
    if (!exact(o, ['blocked', 'reason']) || typeof o.reason !== 'string' || !/^[a-z][a-z0-9_-]{0,79}$/.test(o.reason)) invalid();
    return 'blocked';
  }
  if (job.role === 'builder') {
    if (!exact(o, ['head', 'receipt', 'result']) || !exact(o.result, ['summary']) || !text(o.result.summary, 16_384)
        || !exact(o.receipt, ['sandbox', 'provider']) || !matches(sha, o.head) || o.head === job.base || o.head === job.head) conflict();
    checkSandbox(o.receipt.sandbox, job, null); // Changes stay local; the receipt hashes the unabridged result.
    checkProvider(o.receipt.provider, job, o.head);
    return 'tester';
  }
  if (job.role === 'publisher') {
    if (!exact(o, ['head', 'url', 'receipt']) || o.head !== job.head) conflict();
    checkProvider(o.receipt, job, o.head, o.url);
    return 'complete';
  }
  if (!exact(o, ['result', 'receipt'])) conflict();
  const r = o.result, testing = job.role === 'tester';
  const decision = testing ? 'passed' : 'approved';
  if (!exact(r, testing ? [decision, 'command', 'evidence'] : [decision, 'findings', 'evidence']) || typeof r[decision] !== 'boolean'
      || !text(r.evidence, 65_536) || (testing ? !text(r.command, 4096) : !Array.isArray(r.findings) || r.findings.length > 128
        || r.findings.some(f => !text(f, 4096)) || (!r.approved && !r.findings.length))) conflict();
  checkSandbox(o.receipt, job, r);
  return r[decision] ? (testing ? 'reviewer' : 'publisher') : job.attempt < maxAttempts ? 'builder' : 'blocked';
}

export function installWorkflow(app, { store, rooms, keysFile }) {
  const { db, get, run, transaction } = store;
  db.exec(`CREATE TABLE IF NOT EXISTS workflow_grants (room TEXT NOT NULL,role TEXT NOT NULL,pin TEXT NOT NULL,registration TEXT NOT NULL,PRIMARY KEY(room,role)) STRICT;
    CREATE INDEX IF NOT EXISTS workflow_grant_keys ON workflow_grants(json_extract(registration,'$.publicKey'));
    CREATE TABLE IF NOT EXISTS workflow_grant_history (room TEXT NOT NULL,role TEXT NOT NULL,epoch INTEGER NOT NULL,pin TEXT NOT NULL,
      registration TEXT NOT NULL,untilRevision INTEGER NOT NULL,PRIMARY KEY(room,role,epoch)) STRICT;
    CREATE INDEX IF NOT EXISTS workflow_grant_history_keys ON workflow_grant_history(json_extract(registration,'$.publicKey'));
    CREATE TABLE IF NOT EXISTS workflow_nonces (room TEXT NOT NULL,role TEXT NOT NULL,nonce TEXT NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(room,role,nonce)) STRICT;
    CREATE INDEX IF NOT EXISTS workflow_nonce_expiry ON workflow_nonces(expires);
    CREATE TABLE IF NOT EXISTS workflow_tasks (room TEXT PRIMARY KEY REFERENCES rooms, task TEXT NOT NULL UNIQUE, epochs TEXT NOT NULL,
      requirement TEXT NOT NULL, requirementDigest TEXT NOT NULL, head TEXT, attempt INTEGER NOT NULL, role TEXT NOT NULL,
      revision INTEGER NOT NULL, state TEXT NOT NULL, claimed INTEGER NOT NULL) STRICT;
    CREATE TABLE IF NOT EXISTS workflow_finishes (task TEXT NOT NULL REFERENCES workflow_tasks(task),attempt INTEGER NOT NULL,role TEXT NOT NULL,
      revision INTEGER NOT NULL,output TEXT NOT NULL,digest TEXT NOT NULL,response TEXT NOT NULL,proof TEXT NOT NULL,sandboxId TEXT UNIQUE,
      PRIMARY KEY(task,attempt,role),UNIQUE(task,revision)) STRICT;`);
  const registry = registryFor(store, rooms, keysFile);
  registries.set(store, registry);
  try { registry(); } catch (err) {
    if (!(err instanceof RoomError && err.status === 503)) throw err;
  }
  const live = room => authority(store, room, registry());
  const load = room => get('SELECT * FROM workflow_tasks WHERE room=?', room);
  function authenticate(op, e) {
    if (!exact(e, ['room','role','owner','policyVersion','timestamp','nonce','data','signature']) || !matches(uuid, e.room) || !roles.includes(e.role)
        || !Number.isSafeInteger(e.timestamp) || Math.abs(Date.now() - e.timestamp) > skew || typeof e.nonce !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(e.nonce)
        || !object(e.data) || typeof e.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(e.signature)) denied();
    const byRoom = registry(), g = byRoom.get(e.room)?.get(e.role);
    if (!g || e.owner !== g.owner || e.policyVersion !== g.policyVersion) denied();
    const sig = Buffer.from(e.signature, 'base64url');
    if (sig.toString('base64url') !== e.signature || !verify(null, signedBytes(op, e), g.key, sig)) denied();
    transaction(() => {
      const now = Date.now();
      if (Math.abs(now - e.timestamp) > skew) denied();
      run('DELETE FROM workflow_nonces WHERE expires<?', now);
      if (get('SELECT count(*) n FROM workflow_nonces WHERE room=? AND role=?', e.room, e.role).n >= 4096) fail(429, 'Workflow request limit reached.');
      if (!run('INSERT INTO workflow_nonces VALUES (?,?,?,?) ON CONFLICT DO NOTHING', e.room, e.role, e.nonce, e.timestamp + skew).changes) denied();
    });
    return g.pin;
  }
  function attest(t, role, ctx) {
    const f = get('SELECT output,digest FROM workflow_finishes WHERE task=? AND attempt=? AND role=?', t.task, t.attempt, role);
    if (!f || digest(f.output) !== f.digest) conflict();
    const output = JSON.parse(f.output), { receipt, result } = output;
    const g = ctx.grants.get(role);
    const ref = { owner: g.owner, task: t.task, attempt: t.attempt, room: t.room, base: g.base, head: t.head,
      requirementDigest: t.requirementDigest, repository: g.repository, repoId: g.repoId, role };
    const decision = role === 'tester' ? 'passed' : 'approved';
    if (!result || !receipt || !result[decision] || receipt.resultDigest !== jsonDigest(result) || Object.keys(ref).some(k => ref[k] !== receipt[k])) conflict();
    return { ...ref, [decision]: true, evidenceDigest: f.digest };
  }
  function jobFor(t, ctx, includeMemory = true) {
    const { room, task, attempt, role, revision, requirement, requirementDigest, head } = t;
    const { owner, repository, repoId, baseRef, base, policyVersion, providerPrincipalId, image, rotation } = ctx.grants.get(role);
    const job = { room, task, attempt, role, revision, requirement, requirementDigest, head, owner, repository, repoId, baseRef, base,
      policyVersion, providerPrincipalId, branch: `han/room-${room}`, ...(image ? { image } : {}),
      ...(rotation ? { seatEpoch: rotation.epoch } : {}) };
    if (role !== 'builder') {
      const handoff = get("SELECT output,digest FROM workflow_finishes WHERE task=? AND attempt=? AND role='builder'", task, attempt);
      if (!handoff || digest(handoff.output) !== handoff.digest || JSON.parse(handoff.output).head !== head) conflict();
    } else if (attempt > 1) {
      const previous = get('SELECT role,output,digest FROM workflow_finishes WHERE task=? AND attempt=? ORDER BY revision DESC LIMIT 1', task, attempt - 1);
      if (!previous || digest(previous.output) !== previous.digest) conflict();
      job.feedback = { role: previous.role, result: JSON.parse(previous.output).result, evidenceDigest: previous.digest };
    }
    if (['reviewer', 'publisher'].includes(role)) job.test = attest(t, 'tester', ctx);
    if (role === 'publisher') job.review = attest(t, 'reviewer', ctx);
    if (includeMemory && role !== 'publisher') job.memory = workerMemory(worldBriefing(store, room, role));
    return job;
  }
  function record(ctx, role, kind, data) { rooms.record(ctx.account(role), ctx.r.id, kind, JSON.stringify(data)); }
  function assign(ctx, t) { record(ctx, t.role, 'workflow_assigned', jobFor(t, ctx, false)); }
  function start(account, room) {
    if (!matches(uuid, room)) invalid();
    registry(); // Persist new pins even when the requested start is denied.
    let created = false;
    const result = transaction(() => {
      const ctx = live(room);
      if (ctx.r.owner !== account || ctx.account('publisher') !== account) denied();
      let t = load(room);
      if (!t) {
        if (ctx.r.pr) conflict();
        run("INSERT INTO workflow_tasks VALUES(?,?,?,?,?,NULL,1,'builder',1,'ready',0)", room, randomUUID(), ctx.epochs, ctx.r.goal, digest(ctx.r.goal));
        t = load(room);
        record(ctx, 'publisher', 'workflow_started', { task:t.task, revision:t.revision, requirementDigest:t.requirementDigest });
        assign(ctx, t);
        created = true;
      }
      return { room, task:t.task, state:t.state, revision:t.revision };
    });
    if (created) rooms.notify(room);
    return result;
  }
  function currentTask(e, ctx, t, op) {
    const d = e.data;
    if (op === 'next') {
      if (!exact(d, [])) invalid();
      return { job: t?.state === 'ready' && t.role === e.role ? jobFor(t, ctx) : null };
    }
    if (!exact(d, op === 'finish' ? ['task','attempt','revision','output'] : ['task','attempt','revision']) || !matches(uuid, d.task) || !positive(d.attempt) || !positive(d.revision)) invalid();
    if (!t || d.task !== t.task) conflict();
    if (op === 'finish') {
      const prior = get('SELECT revision,digest,response,proof FROM workflow_finishes WHERE task=? AND attempt=? AND role=?', d.task, d.attempt, e.role);
      if (prior) {
        if (prior.revision !== d.revision || prior.digest !== jsonDigest(d.output)) conflict();
        const proof = JSON.parse(prior.proof);
        if (!verify(null, signedBytes('finish', proof), ctx.grants.get(e.role).key, Buffer.from(proof.signature, 'base64url'))) conflict();
        return JSON.parse(prior.response);
      }
    }
    if (t.state !== 'ready' || t.role !== e.role || t.revision !== d.revision || t.attempt !== d.attempt || ctx.r.pr) conflict();
    const job = jobFor(t, ctx);
    if (op === 'claim') {
      if (!t.claimed) {
        run('UPDATE workflow_tasks SET claimed=1 WHERE room=?', t.room);
        record(ctx, t.role, 'workflow_claimed', { task:t.task, attempt:t.attempt, revision:t.revision, role:t.role, policyVersion:job.policyVersion, proof:e });
      }
      return { job };
    }
    if (!t.claimed) conflict();
    if (op === 'guard') return { job };
    const o = d.output, stage = outcome(job, o);
    const state = ['complete','blocked'].includes(stage) ? stage : 'ready';
    const response = { ok: true, revision: t.revision + 1, state };
    const encoded = JSON.stringify(o), evidenceDigest = digest(encoded);
    const sandboxId = o.blocked || t.role === 'publisher' ? null : (t.role === 'builder' ? o.receipt.sandbox : o.receipt).sandboxId;
    if (sandboxId && get('SELECT 1 FROM workflow_finishes WHERE sandboxId=?', sandboxId)) conflict();
    run('INSERT INTO workflow_finishes VALUES(?,?,?,?,?,?,?,?,?)', t.task, t.attempt, t.role, t.revision, encoded, evidenceDigest, JSON.stringify(response), JSON.stringify(e), sandboxId);
    record(ctx, t.role, 'workflow_finished', { task:t.task, attempt:t.attempt, revision:t.revision, role:t.role, head:job.head,
      base:job.base, requirementDigest:job.requirementDigest, policyVersion:job.policyVersion, output:o, evidenceDigest, state });
    run('UPDATE workflow_tasks SET state=?,revision=?,attempt=?,role=?,head=?,claimed=0 WHERE room=?', state, response.revision,
      stage === 'builder' ? t.attempt + 1 : t.attempt, state === 'ready' ? stage : t.role, t.role === 'builder' && !o.blocked ? o.head : t.head, t.room);
    if (state === 'ready') assign(ctx, load(t.room));
    if (state === 'complete') {
      if (!run('UPDATE rooms SET pr=? WHERE id=? AND pr IS NULL', o.url, t.room).changes) conflict();
      rooms.record(ctx.account(t.role), t.room, 'pull_request', o.url);
    }
    return response;
  }
  // No await between the live authorization check and the state transition.
  // BEGIN IMMEDIATE serializes all room, claim and finish writers across processes.
  function perform(e, op) {
    const pin = authenticate(op, e);
    let changed = false;
    const result = transaction(() => {
      const ctx = live(e.room), before = ctx.r.revision;
      if (ctx.grants.get(e.role).pin !== pin) denied();
      if (op === 'briefing') {
        if (!exact(e.data, [])) invalid();
        return worldBriefing(store, e.room, e.role);
      }
      const watch = op === 'events' || op === 'watch';
      const result = watch ? { account: ctx.account(e.role), seatPin: pin, guard: () => {
        const current = live(e.room);
        if (current.epochs !== ctx.epochs || current.grants.get(e.role).pin !== pin) denied();
      } } : currentTask(e, ctx, load(e.room), op);
      changed = get('SELECT revision FROM rooms WHERE id=?', e.room).revision !== before;
      return result;
    });
    if (changed) rooms.notify(e.room);
    return result;
  }
  app.use('/worker', express.json({ limit: 2 * 1024 * 1024 + 65_536, inflate: false }));
  for (const op of ['next','briefing','claim','guard','finish']) app.post(`/worker/${op}`, (req, res) => res.json(perform(req.body, op)));
  const streams = new Map();
  let streamCount = 0;
  app.post('/worker/events', (req, res) => {
    const e = req.body;
    if (!exact(e?.data, [])) invalid();
    const { account, guard } = perform(e, 'events');
    const identity = `${e.room}:${e.role}`;
    if ((streams.get(identity) ?? 0) >= 4 || streamCount >= 256) fail(429, 'Workflow stream limit reached.');
    streams.set(identity, (streams.get(identity) ?? 0) + 1);
    streamCount++;
    res.writeHead(200, { 'Content-Type':'text/event-stream', 'Cache-Control':'no-store', 'X-Accel-Buffering':'no' });
    let cursor;
    function wake() {
      try {
        guard();
        if (res.writableLength > 32_768) return res.end();
        const revision = get('SELECT revision FROM rooms WHERE id=?', e.room).revision;
        if (revision === cursor) return res.write(': heartbeat\n\n');
        cursor = revision;
        res.write(`id: ${revision}\nevent: wake\ndata: {}\n\n`);
      } catch { res.end(); }
    }
    const stop = rooms.subscribe(account, room => { if (room === e.room) wake(); });
    const timer = setInterval(wake, 10_000); timer.unref();
    res.once('close', () => {
      clearInterval(timer); stop(); streamCount--;
      const remaining = streams.get(identity) - 1;
      if (remaining) streams.set(identity, remaining); else streams.delete(identity);
    });
    wake();
  });
  return { start, authenticateWatch: envelope => perform(envelope, 'watch') };
}
