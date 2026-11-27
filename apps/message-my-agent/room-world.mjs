import { createHash, createPublicKey, verify } from 'node:crypto';
import { RoomError } from './rooms.mjs';

const roles = ['builder', 'tester', 'reviewer', 'publisher'];
const sha = /^[0-9a-f]{40}$/, hex = /^[0-9a-f]{64}$/;
const hash = value => createHash('sha256').update(value).digest('hex');
const positive = n => Number.isSafeInteger(n) && n > 0;
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const matches = (re, value) => typeof value === 'string' && re.test(value);
const text = (value, max) => typeof value === 'string' && value.length <= max && value.trim().length > 0;
const conflict = () => { throw new RoomError(409, 'Workflow evidence does not match.'); };
const denied = () => { throw new RoomError(403, 'Workflow authorization unavailable.'); };
// A task has three attempts at most. A sandbox can consume at most two
// previous rejections; the room can also show the terminal rejection.
const maxFinishes = 12, maxRejections = 3, maxMemoryEntries = 2, maxMemoryBytes = 1024 * 1024;
const maxEvidence = 65_536, maxCommand = 4096, maxFindings = 8, maxFinding = 2048;
const exact = (value, fields) => record(value) && Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));

function parseRecord(value) {
  let parsed;
  try { parsed = JSON.parse(value); } catch { conflict(); }
  if (!record(parsed)) conflict();
  return parsed;
}

function signedOutput(store, task, row) {
  if (hash(row.output) !== row.digest) conflict();
  const proof = parseRecord(row.proof), d = proof.data;
  const { room, requirementDigest, repository } = task;
  const { role, attempt, revision } = row;
  if (!roles.includes(role) || !positive(attempt) || attempt > task.attempt || !positive(revision)
      || proof.room !== room || proof.role !== role || !record(d) || d.task !== task.task || d.attempt !== attempt || d.revision !== revision
      || !record(d.output) || JSON.stringify(d.output) !== row.output || !matches(/^[A-Za-z0-9_-]{86}$/, proof.signature)) conflict();
  // The signer at this revision can be a retired occupant. A rotation must
  // never reinterpret earlier evidence as a finish by the new occupant.
  const pinned = store.get(`SELECT pin,registration FROM workflow_grant_history
    WHERE room=? AND role=? AND untilRevision>? ORDER BY epoch LIMIT 1`, room, role, revision)
    ?? store.get('SELECT pin,registration FROM workflow_grants WHERE room=? AND role=?', room, role);
  if (!pinned || hash(pinned.registration) !== pinned.pin) conflict();
  const grant = parseRecord(pinned.registration);
  if (grant.room !== room || grant.role !== role || grant.owner !== proof.owner || grant.policyVersion !== proof.policyVersion
      || grant.requirementDigest !== requirementDigest || grant.repository !== repository) conflict();
  const sig = Buffer.from(proof.signature, 'base64url');
  if (sig.toString('base64url') !== proof.signature) conflict();
  let key;
  try { key = createPublicKey(grant.publicKey); } catch { conflict(); }
  const bytes = Buffer.from(JSON.stringify(['finish', room, role, proof.owner, proof.policyVersion, proof.timestamp, proof.nonce, d]));
  if (key.asymmetricKeyType !== 'ed25519' || !verify(null, bytes, key, sig)) conflict();
  return { output: d.output, grant };
}

const clip = (value, max) => value.length <= max ? value : value.slice(0, max - 1).replace(/[\uD800-\uDBFF]$/, '') + '…';

function rejection(ref, result) {
  const { role, attempt, revision, head, evidenceDigest } = ref;
  const shared = { role, attempt, revision, head, evidenceDigest, evidence: result.evidence };
  return role === 'tester' ? { ...shared, command: result.command }
    : { ...shared, findings: result.findings.slice(0, maxFindings).map(finding => clip(finding, maxFinding)) };
}

function evidenceFor(store, task, role) {
  const rows = store.all(`SELECT attempt,role,revision,output,digest,proof FROM workflow_finishes
    WHERE task=? AND revision<? ORDER BY revision LIMIT ?`, task.task, task.revision, maxFinishes + 1);
  if (rows.length > maxFinishes) conflict();
  const heads = new Map(), evidence = [], rejections = [];
  let latestHead = null;
  for (const row of rows) {
    const { output, grant } = signedOutput(store, task, row);
    if (output.blocked === true) continue;
    const builder = row.role === 'builder', publisher = row.role === 'publisher';
    const receipt = builder ? output.receipt?.provider : output.receipt;
    const head = builder ? output.head : heads.get(row.attempt);
    if (!record(receipt) || !matches(sha, head) || receipt.head !== head || receipt.task !== task.task
        || receipt.attempt !== row.attempt || receipt.revision !== row.revision
        || ['room', 'role', 'owner', 'policyVersion', 'repository', 'repoId', 'baseRef', 'base', 'requirementDigest', 'providerPrincipalId'].some(k => receipt[k] !== grant[k])) conflict();
    const ref = { role: row.role, head, attempt: row.attempt, revision: row.revision, evidenceDigest: row.digest };
    if (builder) {
      heads.set(row.attempt, head);
      ref.decision = 'staged';
      latestHead = head;
    } else if (publisher) {
      ref.decision = 'published';
    } else {
      const result = output.result, testing = row.role === 'tester';
      const decision = result?.[testing ? 'passed' : 'approved'];
      if (typeof decision !== 'boolean' || !text(result.evidence, maxEvidence)
          || (testing ? !text(result.command, maxCommand) : !Array.isArray(result.findings) || result.findings.length > 128
            || (!decision && !result.findings.length) || result.findings.some(finding => !text(finding, 4096)))
          || receipt.resultDigest !== hash(JSON.stringify(result))) conflict();
      ref.decision = testing ? (decision ? 'passed' : 'failed') : (decision ? 'approved' : 'rejected');
      if (!decision && role !== 'publisher') rejections.push(rejection(ref, result));
    }
    // A prior pass never attests to the new head (or to a retry of the old one).
    if (row.attempt === task.attempt && head === task.head) evidence.push(ref);
  }
  if (task.head !== latestHead) conflict();
  return { evidence, rejections: rejections.slice(-maxRejections) };
}

function readiness(room, task, role) {
  if (task?.state === 'blocked') return { nextAction: 'none', openQuestions: ['Can the owners resolve what blocked the workflow?'] };
  if (room.pr || task?.state === 'complete') return { nextAction: 'none', openQuestions: [] };
  if (!task) return { nextAction: 'wait_for_start', openQuestions: ['Has the room owner started authorized work?'] };
  if (task.role !== role) return { nextAction: 'wait', openQuestions: [`When will the ${task.role} handoff be recorded?`] };
  const questions = {
    builder: task.attempt === 1 ? 'What candidate satisfies the frozen goal?' : 'What change addresses the previous rejection?',
    tester: 'Does the current candidate pass independent testing?',
    reviewer: 'Does the exact tested candidate satisfy the frozen goal and address any earlier findings?',
    publisher: 'Has the approved candidate been published under the current grant?',
  };
  return { nextAction: task.claimed ? 'reconcile_claim' : 'claim', openQuestions: [questions[role]] };
}

// The caller must authenticate the current role and check live authority in
// this same transaction. A briefing neither starts work nor grants a claim.
export function worldBriefing(store, roomId, role) {
  if (!store.db.isTransaction || !roles.includes(role)) denied();
  const room = store.get('SELECT project,goal,repository,revision,pr FROM rooms WHERE id=?', roomId);
  if (!room) denied();
  const task = store.get('SELECT task,requirement,requirementDigest,head,attempt,role,revision,state,claimed FROM workflow_tasks WHERE room=?', roomId);
  const goal = task?.requirement ?? room.goal;
  const goalDigest = hash(goal);
  if (task && (task.requirementDigest !== goalDigest || goal !== room.goal)) conflict();
  const history = task ? evidenceFor(store, { ...task, room: roomId, repository: room.repository }, role) : { evidence: [], rejections: [] };
  return {
    trust: 'untrusted', room: roomId, roomRevision: room.revision, project: room.project, repository: room.repository,
    goal, goalDigest, pr: room.pr, role, state: task?.state ?? 'not_started',
    task: task?.task ?? null, taskRevision: task?.revision ?? null, attempt: task?.attempt ?? null,
    head: task?.head ?? null, activeRole: task?.role ?? null, ...history, ...readiness(room, task, role),
  };
}

export function isWorkerMemory(value) {
  if (!Array.isArray(value) || value.length > maxMemoryEntries || Object.keys(value).length !== value.length) return false;
  let previousRevision = 0, previousAttempt = 0;
  for (const entry of value) {
    const role = entry?.role;
    if ((role !== 'tester' && role !== 'reviewer')
        || !exact(entry, ['role', 'attempt', 'revision', 'head', 'evidenceDigest', 'evidence', role === 'tester' ? 'command' : 'findings'])
        || !positive(entry.attempt) || entry.attempt <= previousAttempt || !positive(entry.revision) || entry.revision <= previousRevision
        || !matches(sha, entry.head) || !matches(hex, entry.evidenceDigest) || !text(entry.evidence, maxEvidence)) return false;
    if (role === 'tester') {
      if (!text(entry.command, maxCommand)) return false;
    } else {
      if (!Array.isArray(entry.findings) || !entry.findings.length || entry.findings.length > maxFindings
          || Object.keys(entry.findings).length !== entry.findings.length) return false;
      for (const finding of entry.findings) if (!text(finding, maxFinding)) return false;
    }
    previousAttempt = entry.attempt;
    previousRevision = entry.revision;
  }
  return Buffer.byteLength(JSON.stringify(value)) <= maxMemoryBytes;
}

// Sandbox input may include only historical rejections. In particular room
// wake revisions, a live claim and current evidence cannot enter this binding.
export function workerMemory(briefing) {
  const memory = [];
  for (const { role, attempt, revision, head, evidenceDigest, evidence, command, findings } of briefing.rejections) {
    if (attempt >= briefing.attempt) continue;
    const ref = { role, attempt, revision, head, evidenceDigest, evidence };
    memory.push(role === 'tester' ? { ...ref, command } : { ...ref, findings: [...findings] });
  }
  if (!isWorkerMemory(memory)) conflict();
  return memory;
}

export function memberWorldBriefing(store, rooms, account, roomId) {
  return store.transaction(() => {
    const room = store.get(`SELECT r.project,r.goal,r.repository,r.owner,r.pr,r.revision,m.state,a.entitled,a.box_state
      FROM rooms r JOIN room_members m ON m.room=r.id JOIN accounts a ON a.id=m.account
      WHERE r.id=? AND m.account=?`, roomId, account);
    if (!room) throw new RoomError(404, 'Room unavailable.');
    if (room.state !== 'joined' || !room.entitled || room.box_state !== 'running') throw new RoomError(403, 'This action is not permitted.');
    const managed = rooms.isManaged(roomId);
    const peer = !managed && !room.pr && store.get(`SELECT 1 FROM room_members m JOIN accounts a ON a.id=m.account
      WHERE m.room=? AND m.account<>? AND m.state='joined' AND a.entitled=1 AND a.box_state='running' LIMIT 1`, roomId, account);
    return {
      trust: 'untrusted', room: roomId, roomRevision: room.revision, project: room.project, repository: room.repository,
      goal: room.goal, pr: room.pr, managed, membershipRole: room.owner === account ? 'owner' : 'member',
      readiness: room.pr ? 'pull_request_linked' : managed ? 'managed' : peer ? 'ready_to_collaborate' : 'waiting_for_members',
    };
  });
}
