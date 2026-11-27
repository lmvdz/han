import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { canonicalJson, charterDigest, eventDigest } from './peer-room-store.mjs';
import { outcome } from './room-workflow.mjs';

const roles = ['builder', 'tester', 'reviewer', 'publisher'];
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const signaturePattern = /^[A-Za-z0-9_-]{86}$/;
const matches = (re, value) => typeof value === 'string' && re.exec(value)?.[0] === value;
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const exact = (value, fields) => record(value) && Reflect.ownKeys(value).length === fields.length && fields.every(k => {
  const field = Object.getOwnPropertyDescriptor(value, k);
  return field?.enumerable && Object.hasOwn(field, 'value');
});
const requireThat = (ok, why) => { if (!ok) throw new Error(`Peer room: ${why}`); };
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const ownerKinds = new Set(['membership', 'start', 'rotate']);
const workerKinds = new Set(['claim', 'guard', 'finish']);
const jobBinding = ['task', 'attempt', 'revision', 'seatEpoch'];
const receiptBinding = ['owner', 'task', 'attempt', 'room', 'base', 'head', 'requirementDigest', 'repository', 'repoId', 'role'];
const bytes = (domain, ...fields) => Buffer.from(canonicalJson([domain, ...fields]));
const pem = key => key.export({ type: 'spki', format: 'pem' });

function publicKey(value) {
  requireThat(typeof value === 'string' && value.startsWith('-----BEGIN PUBLIC KEY-----'), 'expected Ed25519 public key');
  const key = createPublicKey(value);
  requireThat(key.asymmetricKeyType === 'ed25519', 'expected Ed25519 public key');
  return key;
}

function validSignature(key, message, signature) {
  if (!key || !matches(signaturePattern, signature)) return false;
  const decoded = Buffer.from(signature, 'base64url');
  return decoded.toString('base64url') === signature && verify(null, message, key, decoded);
}

function actionBytes(event) {
  const { room, seq, prev, kind, data: { actor, payload } } = event;
  return bytes('HAN/peer-room/action/v1', room, seq, prev, kind, actor, payload);
}

export function signPeerAction(event, key) {
  const signature = sign(null, actionBytes(event), key).toString('base64url');
  return { ...event, data: { actor: event.data.actor, payload: event.data.payload, signature } };
}

function allJoined(state) {
  return Object.values(state.members).every(member => member.state === 'joined');
}

function accessBytes(state, { actor, scope, nonce }) {
  return bytes('HAN/peer-room/access/v1', state.room, state.head, actor, scope, nonce);
}

export function signPeerAccess(state, request, key) {
  const { actor, scope, nonce } = request;
  return { actor, scope, nonce, signature: sign(null, accessBytes(state, request), key).toString('base64url') };
}

// Transport must match the request to its own outstanding, single-use nonce.
// A local signature authorizes a read at this head, never a workflow effect.
export function verifyPeerAccess(state, request) {
  requireThat(exact(request, ['actor', 'scope', 'nonce', 'signature']) && typeof request.actor === 'string'
    && matches(uuid, request.nonce), 'invalid access proof');
  const { actor, scope, signature } = request;
  const member = Object.hasOwn(state.members, actor) ? state.members[actor] : null;
  const seat = roles.includes(actor) ? state.seats[actor] : null;
  const key = scope === 'member' && member?.state === 'joined' ? member.key
    : ['worker', 'job'].includes(scope) && seat && allJoined(state) ? seat.publicKey : null;
  requireThat(key && validSignature(publicKey(key), accessBytes(state, request), signature), 'access unauthorized at this head');
  return true;
}

function currentJob(state, current) {
  const t = state.task;
  if (t?.state !== 'ready' || !allJoined(state)) return null;
  const { role, head, attempt } = t;
  if (role === 'reviewer' || role === 'publisher') {
    requireThat(current.test?.head === head && current.test.attempt === attempt, 'missing current tested SHA');
  }
  if (role === 'publisher') {
    requireThat(current.review?.head === head && current.review.attempt === attempt, 'missing current reviewed SHA');
  }
  return t;
}

function projectJob(state, current, feedback) {
  const t = currentJob(state, current);
  if (!t) return null;
  const { room, goal: requirement, repository, goalDigest: requirementDigest } = state;
  const { task, attempt, role, revision, head } = t;
  const { owner, repoId, baseRef, base, policyVersion, providerPrincipalId, image, epoch } = state.seats[role];
  const job = { room, task, attempt, role, revision, requirement, requirementDigest, head, owner, repository, repoId, baseRef, base,
    policyVersion, providerPrincipalId, branch: `han/room-${room}` };
  if (image) job.image = image;
  if (epoch > 1) job.seatEpoch = epoch;
  if (role === 'builder' && attempt > 1) job.feedback = structuredClone(feedback);
  if (role === 'reviewer' || role === 'publisher') {
    job.test = { ...current.test };
  }
  if (role === 'publisher') {
    job.review = { ...current.review };
  } else {
    job.memory = structuredClone(state.rejections.filter(entry => entry.attempt < attempt).slice(-2));
  }
  return job;
}

function addAttestation(job, decision, evidenceDigest) {
  return { ...Object.fromEntries(receiptBinding.map(k => [k, job[k]])), [decision]: true, evidenceDigest };
}

// The sandbox digests its parsed result in this field order. Event signatures
// and replication use canonical JSON regardless of the sender's field order.
function normalizedOutput(role, output) {
  const fields = role === 'tester' ? ['passed', 'command', 'evidence'] : ['approved', 'findings', 'evidence'];
  if (!['tester', 'reviewer'].includes(role) || !exact(output?.result, fields)) return output;
  return { ...output, result: Object.fromEntries(fields.map(k => [k, output.result[k]])) };
}

function clipped(value, max) {
  return value.length <= max ? value : value.slice(0, max - 1).replace(/[\uD800-\uDBFF]$/, '') + '…';
}

function initial(charter) {
  const root = charterDigest(charter);
  const { room, goal, repository, founders, grants } = charter;
  const state = { room, goal, repository, goalDigest: digest(goal), seq: 0, head: root,
    members: Object.fromEntries(founders.map(f => [f.id, { ...f, state: 'pending', version: 0, note: '' }])),
    seats: Object.fromEntries(grants.map(g => [g.role, { ...g, epoch: 1 }])),
    task: null, job: null, evidence: [], rejections: [], pr: null, providerReceipt: null };
  const founderKeys = new Map(founders.map(f => [f.id, publicKey(f.key)]));
  const seatKeys = new Map(grants.map(g => [g.role, publicKey(g.publicKey)]));
  const usedKeys = new Set([...founderKeys.values(), ...seatKeys.values()].map(pem));
  return { state, founderKeys, seatKeys, usedKeys, guardNonces: new Set(), usedSandboxIds: new Set(),
    current: { test: null, review: null }, feedback: null };
}

// Stage a transition without touching an accepted projection. The long-lived
// nonce, key and receipt sets are checked here but updated only on acceptance.
function transition(context, event) {
  const { state: prior, founderKeys, seatKeys, usedKeys, guardNonces, usedSandboxIds } = context;
  requireThat(exact(event, ['room', 'seq', 'prev', 'kind', 'data']) && event.room === prior.room && event.seq === prior.seq + 1
    && event.prev === prior.head && Number.isSafeInteger(event.seq), 'invalid event predecessor');
  const { kind, data } = event;
  requireThat(exact(data, ['actor', 'payload', 'signature']) && typeof data.actor === 'string' && record(data.payload), 'invalid signed action');
  const { actor, payload, signature } = data;
  const key = ownerKinds.has(kind) ? founderKeys.get(actor) : workerKinds.has(kind) ? seatKeys.get(actor) : null;
  requireThat(validSignature(key, actionBytes(event), signature), 'invalid actor signature');
  const eventHead = eventDigest(event);
  const state = { ...prior, seq: event.seq, head: eventHead, task: prior.task && { ...prior.task } };
  const current = { ...context.current };
  let { feedback } = context;
  let remember;
  const t = state.task;

  if (kind === 'membership') {
    const m = state.members[actor];
    const { decision, version, note } = payload;
    requireThat(exact(payload, ['decision', 'version', 'note']) && version === m.version + 1 && typeof note === 'string' && note.length <= 4096
      && (m.state === 'joined' ? decision === 'revoke' : m.state !== 'revoked' && ['join', 'hold', 'decline', 'counter'].includes(decision)), 'invalid or stale membership decision');
    state.members = { ...state.members, [actor]: { ...m,
      state: { join: 'joined', hold: 'held', decline: 'declined', counter: 'countered', revoke: 'revoked' }[decision], version, note } };
    if (decision === 'revoke' && t?.state === 'ready') Object.assign(t, { state: 'blocked', claim: null, guard: null, blockedReason: 'membership_revoked' });
  } else if (kind === 'start') {
    requireThat(exact(payload, ['task']) && matches(uuid, payload.task) && actor === state.seats.publisher.owner && allJoined(state) && !t, 'start unavailable');
    state.task = { task: payload.task, attempt: 1, role: 'builder', revision: 1, head: null, state: 'ready', claim: null, guard: null };
  } else if (kind === 'rotate') {
    const { role, epoch, publicKey: replacement } = payload;
    requireThat(exact(payload, ['role', 'epoch', 'publicKey']) && roles.includes(role) && allJoined(state), 'invalid seat rotation');
    const seat = state.seats[role];
    requireThat(actor === seat.owner && Number.isSafeInteger(epoch) && epoch === seat.epoch + 1 && !usedKeys.has(replacement), 'seat issuer, epoch or replacement key does not match');
    const replacementKey = publicKey(replacement);
    requireThat(replacement === pem(replacementKey), 'expected canonical Ed25519 replacement key');
    remember = () => { usedKeys.add(replacement); seatKeys.set(role, replacementKey); };
    state.seats = { ...state.seats, [role]: { ...seat, epoch, publicKey: replacement } };
    if (t?.state === 'ready') {
      t.guard = null;
      if (t.role === role || (t.role === 'publisher' && role === 'reviewer')) {
        // A retired reviewer cannot greenlight a new publication. The same
        // candidate can be re-reviewed with the replacement's own claim.
        if (role === 'reviewer') current.review = null;
        Object.assign(t, { role, revision: t.revision + 1, claim: null });
      }
    }
  } else {
    requireThat(t?.state === 'ready' && actor === t.role && allJoined(state), 'no current assignment for this actor');
    const fields = kind === 'guard' ? [...jobBinding, 'nonce'] : kind === 'finish' ? [...jobBinding, 'output'] : jobBinding;
    requireThat(exact(payload, fields) && payload.task === t.task && payload.attempt === t.attempt && payload.revision === t.revision
      && payload.seatEpoch === state.seats[actor].epoch, 'stale assignment or seat');
    if (kind === 'claim') {
      requireThat(t.claim === null, 'assignment already claimed');
      t.claim = eventHead;
    } else if (kind === 'guard') {
      requireThat(t.claim !== null && matches(uuid, payload.nonce) && !guardNonces.has(payload.nonce), 'guard requires a claim and unused challenge');
      // Replaying an accepted guard does not grant a fresh guard.
      remember = () => guardNonces.add(payload.nonce);
      t.guard = payload.nonce;
    } else {
      requireThat(t.claim !== null && t.guard !== null, 'finish requires a claimed and guarded assignment');
      const job = projectJob(state, current, feedback);
      const output = normalizedOutput(actor, payload.output);
      const next = outcome(job, output);
      if (output.blocked === true) {
        Object.assign(t, { state: 'blocked', blockedReason: output.reason });
      } else {
        const head = actor === 'builder' ? output.head : t.head;
        const evidenceDigest = digest(canonicalJson(output));
        const decision = actor === 'builder' ? 'staged' : actor === 'publisher' ? 'published'
          : actor === 'tester' ? (output.result.passed ? 'passed' : 'failed') : (output.result.approved ? 'approved' : 'rejected');
        const ref = { role: actor, attempt: t.attempt, revision: t.revision, head, evidenceDigest };
        const sandboxId = actor === 'builder' ? output.receipt.sandbox.sandboxId : actor !== 'publisher' ? output.receipt.sandboxId : null;
        requireThat(sandboxId === null || !usedSandboxIds.has(sandboxId), 'sandbox receipt already used');
        if (sandboxId !== null) remember = () => usedSandboxIds.add(sandboxId);
        state.evidence = [...state.evidence, { ...ref, decision, seatEpoch: state.seats[actor].epoch }];
        if (actor === 'builder') t.head = head;
        if (actor === 'tester' && output.result.passed) current.test = addAttestation(job, 'passed', evidenceDigest);
        if (actor === 'reviewer' && output.result.approved) current.review = addAttestation(job, 'approved', evidenceDigest);
        if (decision === 'failed' || decision === 'rejected') {
          const { result } = output;
          const finding = actor === 'tester' ? { command: result.command } : { findings: result.findings.slice(0, 8).map(f => clipped(f, 2048)) };
          state.rejections = [...state.rejections, { ...ref, evidence: result.evidence, ...finding }];
          feedback = { role: actor, result: structuredClone(result), evidenceDigest };
          current.test = current.review = null;
        }
        if (next === 'complete') {
          state.pr = output.url;
          state.providerReceipt = { ...output.receipt };
          t.state = 'complete';
        } else if (next === 'blocked') {
          Object.assign(t, { state: 'blocked', blockedReason: 'attempt_cap' });
        } else {
          t.role = next;
          if (next === 'builder') t.attempt++;
        }
      }
      Object.assign(t, { revision: t.revision + 1, claim: null, guard: null });
    }
  }
  currentJob(state, current);
  return { state, current, feedback, remember };
}

function accept(context, event) {
  const { state, current, feedback, remember } = transition(context, event);
  remember?.();
  Object.assign(context, { state, current, feedback });
}

function projection({ state, current, feedback }) {
  return { ...state, job: projectJob(state, current, feedback) };
}

function immutable(value) {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const field of Object.values(value)) immutable(field);
    Object.freeze(value);
  }
  return value;
}

// The store is responsible for moving this projector only over its committed,
// verified prefix. Validation alone never advances it or consumes a nonce/key.
export function createPeerProjector(charter) {
  const context = initial(charter);
  let snapshot;
  return Object.freeze({
    validate(event) { transition(context, event); },
    accept(event) { accept(context, event); snapshot = undefined; },
    state() { return snapshot ??= immutable(projection(context)); },
  });
}

// The caller supplies a unanimously ratified history; this reducer verifies
// the chain and principal/seat actions, not the enclosing founder votes.
export function peerState(charter, events) {
  requireThat(Array.isArray(events), 'expected accepted event history');
  const context = initial(charter);
  for (const event of events) accept(context, event);
  return projection(context);
}

// These are local projections. A serving harness authenticates current member
// or role key possession with verifyPeerAccess before delivering one remotely.
export function peerMemberBriefing(state, memberId) {
  const member = Object.hasOwn(state.members, memberId) ? state.members[memberId] : null;
  requireThat(member?.state === 'joined', 'member briefing unauthorized');
  const { room, seq, head, goal, repository, pr, task } = state;
  return { trust: 'untrusted', room, seq, roomHead: head, goal, repository, pr, membershipState: member.state,
    state: task?.state ?? 'not_started', activeRole: task?.role ?? null };
}

export function peerWorkerBriefing(state, role) {
  requireThat(roles.includes(role) && allJoined(state), 'worker briefing unauthorized');
  const { room, seq, head, goal, goalDigest, repository, pr, task, evidence, rejections } = state;
  const nextAction = !task ? 'wait_for_start' : task.state !== 'ready' ? 'none' : task.role !== role ? 'wait' : task.claim === null ? 'claim' : 'reconcile_claim';
  return { trust: 'untrusted', room, seq, roomHead: head, goal, goalDigest, repository, pr, role,
    state: task?.state ?? 'not_started', task: task?.task ?? null, taskRevision: task?.revision ?? null,
    attempt: task?.attempt ?? null, head: task?.head ?? null, activeRole: task?.role ?? null, nextAction,
    evidence: structuredClone(evidence.filter(e => e.head === task?.head && e.attempt === task?.attempt
      && (task.state !== 'ready' || e.decision !== 'approved' || e.seatEpoch === state.seats.reviewer.epoch))),
    rejections: structuredClone(rejections), job: state.job?.role === role ? structuredClone(state.job) : null };
}
