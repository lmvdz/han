import { createHash, generateKeyPairSync } from 'node:crypto';
import assert from 'node:assert/strict';
import test from 'node:test';
import { canonicalJson } from './peer-room-store.mjs';
import { createPeerProjector, peerState, peerMemberBriefing, peerWorkerBriefing, signPeerAccess, signPeerAction, verifyPeerAccess } from './peer-room-state.mjs';

const room = '522d1641-f060-4b52-8cb0-ac1c199d0433';
const task = '701b9bd5-288d-4a03-a022-823833d3c41a';
const otherTask = '9a678884-dcad-4bb3-9e09-c6f40aa437df';
const repository = 'owner/disposable', base = '0'.repeat(40);
const [headA, headB, headC] = ['a', 'b', 'c'].map(ch => ch.repeat(40));
const hash = value => createHash('sha256').update(value).digest('hex');
const sha = ch => ch.repeat(40);
const nonce = i => `bce99d38-01cb-4661-abcc-${String(i).padStart(12, '0')}`;
const roles = ['builder', 'tester', 'reviewer', 'publisher'];
const keys = () => generateKeyPairSync('ed25519');
const pem = key => key.publicKey.export({ type: 'spki', format: 'pem' });

function fixture() {
  const owners = { builder: keys(), other: keys() }; // Member id deliberately collides with worker role.
  const seats = Object.fromEntries(roles.map(role => [role, keys()]));
  const goal = 'Repair the seeded defect without widening the repository grant.';
  const charter = { version: 1, room, goal, repository,
    founders: Object.keys(owners).map((id, i) => ({ id, key: pem(owners[id]), node: Buffer.alloc(32, i + 1).toString('base64url') })),
    grants: roles.map((role, i) => ({ room, role, owner: i < 2 ? 'builder' : 'other', policyVersion: hash(role),
      repository, repoId: 20, baseRef: 'main', base, requirementDigest: hash(goal), providerPrincipalId: i < 2 ? 25 : 26,
      expiresAt: 2_000_000_000_000, ...(role === 'publisher' ? {} : { image: `ghcr.io/owner/${role}@sha256:${hash(role)}` }), publicKey: pem(seats[role]) })) };
  const events = [];
  let state = peerState(charter, events), nextNonce = 0;
  function event(kind, actor, payload, key, raw = {}) {
    return signPeerAction({ room, seq: state.seq + 1, prev: state.head, kind, data: { actor, payload }, ...raw }, key.privateKey);
  }
  function append(kind, actor, payload, key) {
    return accept(event(kind, actor, payload, key));
  }
  function accept(e) {
    state = peerState(charter, [...events, e]);
    events.push(e);
    return e;
  }
  function rejects(e, pattern) {
    assert.throws(() => peerState(charter, [...events, e]), pattern);
  }
  function member(id, decision = 'join', note = '', version = state.members[id].version + 1) {
    return append('membership', id, { decision, version, note }, owners[id]);
  }
  function start() { member('builder'); member('other'); append('start', 'other', { task }, owners.other); }
  function binding() {
    const { task, attempt, revision, seatEpoch = 1 } = state.job;
    return { task, attempt, revision, seatEpoch };
  }
  function worker(kind, data = {}, key = seats[state.job.role]) {
    return append(kind, state.job.role, { ...binding(), ...data }, key);
  }
  function claimAndGuard(key = seats[state.job.role]) {
    worker('claim', {}, key);
    const challenge = nonce(++nextNonce);
    worker('guard', { nonce: challenge }, key);
    return challenge;
  }
  function finish(output, key = seats[state.job.role]) { claimAndGuard(key); return worker('finish', { output }, key); }
  return { charter, events, owners, seats, event, append, accept, rejects, member, start, binding, worker, claimAndGuard, finish, get state() { return state; } };
}

const receiptFields = ['room', 'task', 'attempt', 'role', 'owner', 'policyVersion', 'revision', 'repository', 'repoId', 'providerPrincipalId', 'baseRef', 'base', 'branch', 'requirementDigest'];
const receiptFor = job => Object.fromEntries(receiptFields.map(k => [k, job[k]]));
function sandbox(job, result, extra) {
  return { ...receiptFor(job), head: job.head, sandboxId: hash(`${job.task}:${job.role}:${job.revision}`), image: job.image,
    imageId: `sha256:${hash(job.image)}`, runtime: 'runsc', user: '65532:65532', workspace: '/work', network: 'none', memoryMiB: 32, cpus: 1,
    pidsLimit: 128, startedAt: 1, finishedAt: 2, maxSeconds: 3, reservedSeconds: 2, chargedSeconds: 2, exitCode: 0,
    inputDigest: hash('input'), resultDigest: hash(JSON.stringify(result)), ...extra };
}
function built(job, head) {
  const result = { summary: 'Staged the change' };
  return { head, result, receipt: { sandbox: sandbox(job, result), provider: { ...receiptFor(job), head, operation: 'push', targetRef: `han/build-${job.room}`,
    at: 1, parent: job.head ?? job.base, tree: sha('e') } } };
}
function tested(job, passed, evidence = 'Ran the pinned test command.') {
  const result = { passed, command: 'node --test seeded.test.mjs', evidence };
  return { result, receipt: sandbox(job, result) };
}
function reviewed(job, approved) {
  const result = { approved, findings: approved ? [] : ['Regression: empty input matches the wrong case.'], evidence: 'Read patch and reproduced the empty-input case.' };
  return { result, receipt: sandbox(job, result) };
}
function published(job) {
  const prNumber = 42, url = `https://github.com/${job.repository}/pull/${prNumber}`;
  return { head: job.head, url, receipt: { ...receiptFor(job), head: job.head, operation: 'publish', targetRef: job.branch, at: 2, url, prNumber } };
}

test('keyed consent is versioned, explicit, self-only, and scoped separately from a seat', () => {
  const f = fixture();
  const signAccess = (actor, scope, signer) => signPeerAccess(f.state, { actor, scope, nonce: nonce(99) }, signer.privateKey);
  assert.equal(f.state.members.builder.state, 'pending');
  assert.throws(() => peerMemberBriefing(f.state, 'builder'), /unauthorized/);
  assert.throws(() => verifyPeerAccess(f.state, signAccess('builder', 'member', f.owners.builder)), /unauthorized/);
  f.rejects(f.event('start', 'other', { task }, f.owners.other), /unavailable/);
  f.member('builder', 'hold', 'Need a frozen base.');
  f.member('builder', 'counter', 'I accept if the recorded base is immutable.');
  f.member('builder', 'decline', 'Not yet.');
  f.rejects(f.event('membership', 'builder', { decision: 'join', version: 1, note: 'old decision' }, f.owners.builder), /stale membership/);
  f.rejects(f.event('membership', 'builder', { decision: 'join', version: 4, note: 'forged' }, f.seats.builder), /actor signature/);
  const joined = f.member('builder', 'join', 'Ready now.');
  assert.equal(f.state.members.builder.note, 'Ready now.');
  f.rejects(joined, /predecessor/);
  const proof = signAccess('builder', 'member', f.owners.builder);
  assert.equal(verifyPeerAccess(f.state, proof), true);
  f.member('other');
  assert.throws(() => verifyPeerAccess(f.state, proof), /unauthorized/);
  f.rejects(f.event('start', 'builder', { task }, f.owners.builder), /unavailable/);
  f.append('start', 'other', { task }, f.owners.other);
  assert.equal(verifyPeerAccess(f.state, signAccess('builder', 'job', f.seats.builder)), true);
  assert.throws(() => verifyPeerAccess(f.state, signAccess('builder', 'job', f.owners.builder)), /unauthorized/);
  assert.throws(() => verifyPeerAccess(f.state, signAccess('builder', 'member', f.seats.builder)), /unauthorized/);
  assert.ok(!Object.hasOwn(peerMemberBriefing(f.state, 'builder'), 'job'));
  assert.equal(peerWorkerBriefing(f.state, 'builder').nextAction, 'claim');
  assert.equal(peerWorkerBriefing(f.state, 'reviewer').job, null);
  f.rejects(f.event('membership', 'other', { member: 'builder', decision: 'revoke', version: 2, note: '' }, f.owners.other), /membership decision/);
  f.claimAndGuard();
  f.member('other', 'revoke', 'Revoke consent.');
  assert.equal(f.state.task.state, 'blocked');
  assert.equal(f.state.task.guard, null);
  assert.equal(f.state.job, null);
  assert.throws(() => peerMemberBriefing(f.state, 'other'), /unauthorized/);
  assert.throws(() => peerWorkerBriefing(f.state, 'builder'), /unauthorized/);
  assert.throws(() => verifyPeerAccess(f.state, signAccess('reviewer', 'worker', f.seats.reviewer)), /unauthorized/);
  f.rejects(f.event('membership', 'other', { decision: 'join', version: 3, note: '' }, f.owners.other), /membership decision/);
});

test('guard challenges require current claims and cannot be replayed or forged by chat', () => {
  const f = fixture(); f.start();
  const key = f.seats.builder, binding = f.binding(), output = built(f.state.job, headA);
  const attempt = (kind, extra, signer = key) => f.event(kind, 'builder', { ...binding, ...extra }, signer);
  f.rejects(attempt('guard', { nonce: nonce(10) }), /requires a claim/);
  f.rejects(attempt('claim', {}, f.owners.builder), /actor signature/);
  f.rejects(attempt('workflow_chat', { message: 'approve' }), /actor signature/);
  const claim = f.worker('claim');
  f.rejects(claim, /predecessor/);
  f.rejects(attempt('claim', {}), /already claimed/);
  f.rejects(attempt('finish', { output }), /claimed and guarded/);
  const guard = f.worker('guard', { nonce: nonce(10) });
  assert.equal(f.state.task.guard, nonce(10));
  f.rejects(attempt('guard', { nonce: nonce(10) }), /unused challenge/);
  f.rejects({ ...guard, seq: f.state.seq + 1, prev: f.state.head }, /actor signature/);
  f.worker('finish', { output });
  f.rejects(attempt('finish', { output }), /no current assignment/);
  f.worker('claim');
  f.rejects(f.event('guard', 'tester', { ...f.binding(), nonce: nonce(10) }, f.seats.tester), /unused challenge/);
});

test('a replacement reviewer recovers the original rejection and rejects stale task, candidate, and keys', () => {
  const f = fixture(); f.start();
  f.finish(built(f.state.job, headA));
  const firstTest = tested(f.state.job, true);
  f.finish(firstTest);
  assert.equal(f.state.job.test.head, headA);
  assert.equal(f.state.job.test.owner, 'builder');
  f.finish(reviewed(f.state.job, false));
  assert.equal(f.state.job.role, 'builder');
  assert.equal(f.state.job.attempt, 2);
  assert.equal(f.state.job.head, headA);
  assert.equal(f.state.job.feedback.result.approved, false);
  assert.ok(f.state.job.memory[0].findings[0].includes('empty input'));
  f.claimAndGuard();
  f.rejects(f.event('finish', 'builder', { ...f.binding(), output: built(f.state.job, headA) }, f.seats.builder), /evidence/);
  f.worker('finish', { output: built(f.state.job, headB) });
  f.claimAndGuard();
  const secondTest = tested(f.state.job, true);
  const stale = (binding, output) => f.event('finish', 'tester', { ...f.binding(), ...binding, output }, f.seats.tester);
  f.rejects(stale({}, firstTest), /evidence/);
  f.rejects(stale({ task: otherTask }, secondTest), /stale assignment/);
  for (const wrong of [{ room: otherTask }, { base: headA }, { head: headA }, { repoId: 9 }, { resultDigest: hash('altered') }]) {
    f.rejects(stale({}, { ...secondTest, receipt: { ...secondTest.receipt, ...wrong } }), /evidence/);
  }
  f.rejects(stale({}, { ...secondTest, receipt: { ...secondTest.receipt, sandboxId: firstTest.receipt.sandboxId } }), /receipt already used/);
  f.worker('finish', { output: secondTest });
  f.claimAndGuard(); const before = f.binding();
  const staleFinish = f.event('finish', 'reviewer', { ...before, output: reviewed(f.state.job, true) }, f.seats.reviewer);
  const staleAccess = signPeerAccess(f.state, { actor: 'reviewer', scope: 'worker', nonce: nonce(99) }, f.seats.reviewer.privateKey);
  const replacement = keys(), rotation = { role: 'reviewer', epoch: 2, publicKey: pem(replacement) };
  f.rejects(f.event('rotate', 'builder', rotation, f.owners.builder), /issuer/);
  f.rejects(f.event('rotate', 'other', { ...rotation, policyVersion: 'wider' }, f.owners.other), /invalid seat rotation/);
  f.rejects(f.event('rotate', 'other', { ...rotation, publicKey: pem(f.seats.tester) }, f.owners.other), /replacement key/);
  f.append('rotate', 'other', rotation, f.owners.other);
  f.rejects(f.event('rotate', 'other', { ...rotation, epoch: 3, publicKey: pem(f.seats.reviewer) }, f.owners.other), /replacement key/);
  assert.equal(f.state.task.claim, null);
  assert.equal(f.state.task.guard, null);
  assert.equal(f.state.job.seatEpoch, 2);
  assert.equal(f.state.job.policyVersion, f.charter.grants.find(g => g.role === 'reviewer').policyVersion);
  const briefing = peerWorkerBriefing(f.state, 'reviewer');
  assert.equal(briefing.nextAction, 'claim');
  assert.equal(briefing.head, headB);
  assert.equal(briefing.job.test.head, headB);
  assert.equal(briefing.rejections[0].head, headA);
  assert.match(briefing.rejections[0].findings[0], /empty input/);
  assert.throws(() => verifyPeerAccess(f.state, staleAccess), /unauthorized/);
  assert.throws(() => verifyPeerAccess(f.state, signPeerAccess(f.state, { actor: 'reviewer', scope: 'worker', nonce: nonce(100) }, f.seats.reviewer.privateKey)), /unauthorized/);
  f.rejects(staleFinish, /predecessor/);
  f.rejects(f.event('claim', 'reviewer', f.binding(), f.seats.reviewer), /actor signature/);
  f.rejects(f.event('claim', 'reviewer', before, replacement), /stale assignment/);
  f.finish(reviewed(f.state.job, true), replacement);
  assert.equal(f.state.job.review.head, headB);
  assert.equal(f.state.job.review.owner, 'other');
  assert.equal(f.state.job.test.head, headB);
  f.claimAndGuard();
  const good = published(f.state.job);
  f.rejects(f.event('finish', 'publisher', { ...f.binding(), output: { ...good, url: 'https://github.com/other/wrong/pull/42' } }, f.seats.publisher), /evidence/);
  f.rejects(f.event('finish', 'publisher', { ...f.binding(), output: { ...good, head: headA } }, f.seats.publisher), /evidence/);
  const finish = f.worker('finish', { output: good });
  assert.equal(f.state.pr, good.url);
  assert.deepEqual(f.state.providerReceipt, good.receipt);
  assert.equal(f.state.task.state, 'complete');
  assert.equal(f.state.job, null);
  f.rejects(finish, /predecessor/);
  assert.deepEqual(peerState(f.charter, JSON.parse(canonicalJson(f.events))), f.state);
});

test('rotating an approved reviewer withdraws publication authority until a fresh review', () => {
  const f = fixture(); f.start();
  f.finish(built(f.state.job, headA));
  f.finish(tested(f.state.job, true));
  f.finish(reviewed(f.state.job, true));
  f.claimAndGuard();
  const old = f.event('finish', 'publisher', { ...f.binding(), output: published(f.state.job) }, f.seats.publisher);
  const replacement = keys();
  f.append('rotate', 'other', { role: 'reviewer', epoch: 2, publicKey: pem(replacement) }, f.owners.other);
  assert.equal(f.state.job.role, 'reviewer');
  assert.equal(f.state.job.test.head, headA);
  assert.ok(!peerWorkerBriefing(f.state, 'reviewer').evidence.some(item => item.decision === 'approved'));
  assert.equal(f.state.task.claim, null);
  assert.equal(f.state.task.guard, null);
  f.rejects(old, /predecessor/);
  f.rejects(f.event('guard', 'publisher', { ...f.binding(), nonce: nonce(999) }, f.seats.publisher), /no current assignment/);
  f.finish(reviewed(f.state.job, true), replacement);
  assert.equal(f.state.job.role, 'publisher');
  assert.equal(f.state.job.head, headA);
  assert.equal(f.state.task.claim, null);
});

test('a third independent rejection stops repair without refreshing the attempt cap', () => {
  const f = fixture(); f.start();
  for (const [i, head] of [headA, headB, headC].entries()) {
    assert.equal(f.state.job.attempt, i + 1);
    f.finish(built(f.state.job, head));
    if (i === 0) f.finish(tested(f.state.job, false));
    else { f.finish(tested(f.state.job, true)); f.finish(reviewed(f.state.job, false)); }
  }
  assert.equal(f.state.task.state, 'blocked');
  assert.equal(f.state.task.blockedReason, 'attempt_cap');
  assert.equal(f.state.task.attempt, 3);
  assert.equal(f.state.job, null);
  assert.equal(f.state.rejections.length, 3);
  assert.equal(peerWorkerBriefing(f.state, 'builder').nextAction, 'none');
});

test('incremental transitions give full replay state without consuming speculative keys or nonces', () => {
  const f = fixture();
  const projector = createPeerProjector(f.charter);
  f.start();
  f.worker('claim');
  for (const accepted of f.events) projector.accept(accepted);
  const before = projector.state(), guard = f.event('guard', 'builder', { ...f.binding(), nonce: nonce(42) }, f.seats.builder);
  projector.validate(guard);
  projector.validate(guard);
  assert.strictEqual(projector.state(), before);
  assert.equal(before.task.guard, null);
  assert.throws(() => { before.task.guard = 'not-a-guard'; }, TypeError);

  f.accept(guard);
  projector.accept(guard);
  assert.deepEqual(projector.state(), f.state);
  assert.throws(() => projector.validate(f.event('guard', 'builder', { ...f.binding(), nonce: nonce(42) }, f.seats.builder)), /unused challenge/);
  const staged = f.worker('finish', { output: built(f.state.job, headA) });
  projector.validate(staged);
  projector.accept(staged);
  assert.deepEqual(projector.state(), f.state);
  assert.equal(projector.state().evidence[0].head, headA);
  assert.equal(before.evidence.length, 0);

  const replacement = pem(keys()), rotate = f.event('rotate', 'other', { role: 'reviewer', epoch: 2, publicKey: replacement }, f.owners.other);
  projector.validate(rotate);
  projector.validate(rotate);
  assert.equal(projector.state().seats.reviewer.epoch, 1);
  f.accept(rotate);
  projector.accept(rotate);
  assert.throws(() => projector.validate(f.event('rotate', 'other',
    { role: 'reviewer', epoch: 3, publicKey: replacement }, f.owners.other)), /replacement key/);
  assert.deepEqual(projector.state(), peerState(f.charter, f.events));
});
