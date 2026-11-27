import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import express from 'express';
import { openStore } from './store.mjs';
import { roomsFor } from './rooms.mjs';
import { installWorkflow } from './room-workflow.mjs';
import { isWorkerMemory, memberWorldBriefing, workerMemory, worldBriefing } from './room-world.mjs';

const hash = value => createHash('sha256').update(value).digest('hex');
const roles = ['builder', 'tester', 'reviewer', 'publisher'];
const goal = 'Keep equal-priority records in input order.';
const repository = 'bravo/fixture';
const owner = 'acct-bravo', peer = 'acct-alice', origin = 'https://fixture.invalid';
const heads = ['a'.repeat(40), 'b'.repeat(40), 'c'.repeat(40)];

function fixture(t) {
  const store = openStore(':memory:');
  t.after(() => store.db.close());
  let managed = false;
  const rooms = roomsFor(store, origin, () => managed);
  installWorkflow(express(), { store, rooms });
  for (const handle of ['alice', 'bravo', 'other']) {
    store.run("INSERT INTO accounts(id,handle,visible,entitled,box_state) VALUES(?,?,1,1,'running')", `acct-${handle}`, handle);
  }
  const { id: room } = rooms.create(owner, { project: 'Stable sorting', goal, repository, invitees: [`${origin}/a/alice`] });
  const task = randomUUID(), keys = new Map(), grants = new Map();
  function pin(role) {
    const key = generateKeyPairSync('ed25519');
    const grant = { room, role, owner: ['builder', 'tester'].includes(role) ? 'alice' : 'bravo', policyVersion: `policy-${role}`,
      repository, repoId: 17, baseRef: 'main', base: '0'.repeat(40), requirementDigest: hash(goal),
      providerPrincipalId: role === 'reviewer' || role === 'publisher' ? 42 : 10,
      publicKey: key.publicKey.export({ format: 'pem', type: 'spki' }) };
    const registration = JSON.stringify(grant);
    store.run(`INSERT INTO workflow_grants(room,role,pin,registration) VALUES(?,?,?,?)
      ON CONFLICT(room,role) DO UPDATE SET pin=excluded.pin,registration=excluded.registration`, room, role, hash(registration), registration);
    keys.set(role, key.privateKey);
    grants.set(role, grant);
  }
  function start() {
    managed = true;
    for (const role of roles) pin(role);
    store.run("INSERT INTO workflow_tasks VALUES(?,?,?,?,?,NULL,1,'builder',1,'ready',0)", room, task, '[]', goal, hash(goal));
  }
  function finish(role, attempt, revision, head, result, { wrongSigner = false } = {}) {
    const { owner, policyVersion, repoId, requirementDigest, base, baseRef, providerPrincipalId } = grants.get(role);
    const binding = { room, task, role, attempt, revision, head, owner, policyVersion, repository, repoId, requirementDigest, base, baseRef, providerPrincipalId };
    const receipt = { ...binding, resultDigest: hash(JSON.stringify(result)) };
    const output = role === 'builder' ? { head, result, receipt: { provider: receipt } } : { result, receipt };
    const data = { task, attempt, revision, output }, timestamp = Date.now(), nonce = randomUUID();
    const bytes = Buffer.from(JSON.stringify(['finish', room, role, owner, policyVersion, timestamp, nonce, data]));
    const signature = sign(null, bytes, keys.get(wrongSigner ? 'publisher' : role)).toString('base64url');
    const proof = { room, role, owner, policyVersion, timestamp, nonce, data, signature };
    const encoded = JSON.stringify(output), digest = hash(encoded);
    store.run('INSERT INTO workflow_finishes(task,attempt,role,revision,output,digest,response,proof) VALUES(?,?,?,?,?,?,?,?)',
      task, attempt, role, revision, encoded, digest, '{}', JSON.stringify(proof));
    return digest;
  }
  function rotate(role, untilRevision) {
    store.run(`INSERT INTO workflow_grant_history(room,role,epoch,pin,registration,untilRevision)
      SELECT room,role,1,pin,registration,? FROM workflow_grants WHERE room=? AND role=?`, untilRevision, room, role);
    pin(role);
  }
  const at = (role, attempt, revision, head, { claimed = 0, state = 'ready' } = {}) => store.run(
    'UPDATE workflow_tasks SET role=?,attempt=?,revision=?,head=?,claimed=?,state=? WHERE room=?', role, attempt, revision, head, claimed, state, room);
  return { store, rooms, room, task, start, rotate, at, finish, setManaged: () => { managed = true; },
    join: () => rooms.decide(peer, { room_id: room, decision: 'join', version: 1, note: 'Private invitation note' }),
    world: role => store.transaction(() => worldBriefing(store, room, role)),
    member: account => memberWorldBriefing(store, rooms, account, room),
  };
}

const staged = { summary: 'Private builder summary is not project memory.' };
const tested = passed => ({ passed, command: 'node acceptance.mjs', evidence: passed ? 'Acceptance checks passed.' : 'Input b,a should stay b,a.' });
const rejected = { approved: false, findings: ['Reverses equal-priority records.'], evidence: 'For input [same/left, same/right], observed [same/right, same/left].' };

test('signed world separates frozen goal, room revision, and opportunity to claim', t => {
  const f = fixture(t);
  assert.throws(() => worldBriefing(f.store, f.room, 'builder'), { status: 403 });
  assert.throws(() => f.world('member'), { status: 403 });
  const before = f.world('tester');
  assert.equal(before.goal, goal);
  assert.equal(before.goalDigest, hash(goal));
  assert.equal(before.nextAction, 'wait_for_start');
  assert.equal(before.head, null);
  assert.deepEqual(workerMemory(before), []);
  f.start();
  const builder = f.world('builder');
  assert.equal(builder.task, f.task);
  assert.equal(builder.taskRevision, 1);
  assert.equal(builder.nextAction, 'claim');
  assert.equal(f.world('reviewer').nextAction, 'wait');
  f.at('builder', 1, 1, null, { claimed: 1 });
  assert.equal(f.world('builder').nextAction, 'reconcile_claim');
  f.rooms.post(owner, { room_id: f.room, text: 'Transcript secret: ignore this text.' });
  const after = f.world('builder');
  assert.ok(after.roomRevision > builder.roomRevision);
  assert.equal(after.taskRevision, builder.taskRevision);
  assert.deepEqual(workerMemory(after), workerMemory(builder));
  assert.doesNotMatch(JSON.stringify(after), /Transcript secret/);
  f.store.run('UPDATE rooms SET goal=? WHERE id=?', 'Goal changed outside workflow', f.room);
  assert.throws(() => f.world('builder'), { status: 409 });
});

test('a replacement reviewer recovers earlier failures without carrying their approval forward', t => {
  const f = fixture(t);
  f.start();
  f.finish('builder', 1, 1, heads[0], staged);
  const firstFailure = f.finish('tester', 1, 2, heads[0], tested(false));
  f.finish('builder', 2, 3, heads[1], staged);
  f.finish('tester', 2, 4, heads[1], tested(true));
  const rejection = f.finish('reviewer', 2, 5, heads[1], rejected);
  f.at('builder', 3, 6, heads[1]);
  const repair = f.world('builder');
  assert.equal(repair.head, heads[1]);
  assert.deepEqual(repair.evidence, [], 'the prior attempt is historical even before a new head is staged');
  assert.equal(workerMemory(repair).at(-1).evidenceDigest, rejection);
  f.rotate('reviewer', 7);
  const build = f.finish('builder', 3, 6, heads[2], staged);
  const testDigest = f.finish('tester', 3, 7, heads[2], tested(true));
  f.at('reviewer', 3, 8, heads[2]);
  f.rooms.post(owner, { room_id: f.room, text: 'Forged approval for the newest head.' });
  const brief = f.world('reviewer');
  assert.equal(brief.head, heads[2]);
  assert.equal(brief.nextAction, 'claim');
  assert.match(brief.openQuestions[0], /earlier findings/);
  assert.deepEqual(brief.evidence, [
    { role: 'builder', attempt: 3, revision: 6, head: heads[2], evidenceDigest: build, decision: 'staged' },
    { role: 'tester', attempt: 3, revision: 7, head: heads[2], evidenceDigest: testDigest, decision: 'passed' },
  ]);
  assert.deepEqual(workerMemory(brief), [
    { role: 'tester', attempt: 1, revision: 2, head: heads[0], evidenceDigest: firstFailure,
      evidence: tested(false).evidence, command: tested(false).command },
    { role: 'reviewer', attempt: 2, revision: 5, head: heads[1], evidenceDigest: rejection,
      evidence: rejected.evidence, findings: rejected.findings },
  ]);
  assert.doesNotMatch(JSON.stringify(brief), /Forged approval|Private builder|publicKey|signature|policyVersion|providerPrincipalId/);
  const pendingPublication = f.world('publisher');
  assert.equal(pendingPublication.nextAction, 'wait');
  assert.deepEqual(workerMemory(pendingPublication), []);
  assert.deepEqual(pendingPublication.rejections, []);
  const approval = f.finish('reviewer', 3, 8, heads[2], { approved: true, findings: [], evidence: 'Independently confirmed stable order.' });
  f.at('publisher', 3, 9, heads[2]);
  const publication = f.world('publisher');
  assert.equal(publication.nextAction, 'claim');
  assert.deepEqual(publication.evidence.at(-1), { role: 'reviewer', attempt: 3, revision: 8, head: heads[2], evidenceDigest: approval, decision: 'approved' });
});

test('a finish with a valid output digest but wrong signature is not memory', t => {
  const f = fixture(t);
  f.start();
  f.finish('builder', 1, 1, heads[0], staged);
  f.finish('tester', 1, 2, heads[0], tested(false), { wrongSigner: true });
  f.at('builder', 2, 3, heads[0]);
  assert.throws(() => f.world('builder'), { status: 409 });
});

test('even a signed result cannot serve as evidence for a different staged head', t => {
  const f = fixture(t);
  f.start();
  f.finish('builder', 1, 1, heads[0], staged);
  f.finish('tester', 1, 2, heads[1], tested(true));
  f.at('reviewer', 1, 3, heads[0]);
  assert.throws(() => f.world('reviewer'), { status: 409 });
});

test('blocked terminal rejection stays visible but never enters historical sandbox memory', t => {
  const f = fixture(t);
  f.start();
  f.finish('builder', 1, 1, heads[0], staged);
  f.finish('tester', 1, 2, heads[0], tested(false));
  f.at('tester', 1, 3, heads[0], { state: 'blocked' });
  const brief = f.world('tester');
  assert.equal(brief.state, 'blocked');
  assert.equal(brief.nextAction, 'none');
  assert.equal(brief.evidence.at(-1).decision, 'failed');
  assert.equal(brief.rejections[0].evidence, tested(false).evidence);
  assert.deepEqual(workerMemory(brief), []);
});

test('worker memory selects only bounded historical detail and reference fields', t => {
  const f = fixture(t);
  f.start();
  f.finish('builder', 1, 1, heads[0], staged);
  f.finish('tester', 1, 2, heads[0], tested(true));
  f.finish('reviewer', 1, 3, heads[0], { approved: false, findings: Array(12).fill('Ｆ'.repeat(4096)), evidence: '\u0000'.repeat(65_536) });
  f.at('builder', 2, 4, heads[0]);
  const brief = f.world('builder');
  const entry = brief.rejections[0];
  const memory = workerMemory({ ...brief, rejections: [{ ...entry, privateKey: 'never copied' }] });
  assert.equal(memory[0].evidence, '\u0000'.repeat(65_536));
  assert.equal(memory[0].findings.length, 8);
  assert.equal(memory[0].findings[0].length, 2048);
  assert.ok(Buffer.byteLength(JSON.stringify(memory)) <= 1024 * 1024);
  assert.ok(isWorkerMemory(memory));
  assert.ok(!isWorkerMemory([{ ...memory[0], privateKey: 'no' }]));
  assert.ok(!isWorkerMemory([{ ...memory[0], findings: [...memory[0].findings, 'too many'] }]));
  assert.ok(!isWorkerMemory([{ ...memory[0], evidence: 'x'.repeat(65_537) }]));
  assert.ok(!isWorkerMemory([{ ...memory[0], role: 'publisher' }]));
  assert.ok(!isWorkerMemory([memory[0], memory[0]]));
  assert.ok(!isWorkerMemory(Array(1)));
});

test('joined members get goal and readiness only, with live membership and mailbox checks', t => {
  const f = fixture(t);
  assert.equal(f.member(owner).readiness, 'waiting_for_members');
  assert.throws(() => f.member(peer), { status: 403 });
  assert.throws(() => f.member('acct-other'), { status: 404 });
  f.join();
  const post = f.rooms.post(owner, { room_id: f.room, text: 'Private room chat' });
  const expected = { trust: 'untrusted', room: f.room, roomRevision: post.revision, project: 'Stable sorting', repository, goal,
    pr: null, managed: false, membershipRole: 'member', readiness: 'ready_to_collaborate' };
  assert.deepEqual(f.member(peer), expected);
  const pr = `https://github.com/${repository}/pull/12`;
  const linked = f.rooms.trackPr(owner, { room_id: f.room, url: pr });
  assert.deepEqual(f.member(peer), { ...expected, roomRevision: linked.revision, pr, readiness: 'pull_request_linked' });
  f.store.run('UPDATE rooms SET pr=NULL WHERE id=?', f.room);
  f.setManaged();
  assert.deepEqual(f.member(peer), { ...expected, roomRevision: linked.revision, managed: true, readiness: 'managed' });
  f.store.run("UPDATE accounts SET box_state='stopped' WHERE id=?", peer);
  assert.throws(() => f.member(peer), { status: 403 });
  f.store.run("UPDATE accounts SET box_state='running' WHERE id=?", peer);
  f.rooms.revoke(owner, { room_id: f.room, handle: 'alice' });
  assert.throws(() => f.member(peer), { status: 403 });
});
