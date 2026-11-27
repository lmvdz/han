import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtemp, rm, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { attestPeerRoom, evaluatePeerRooms, peerRoomProbes } from './peer-room-grade.mjs';
import { calibrationFixture, collect } from './sandbox-grade.mjs';

const enc = x => Buffer.from(JSON.stringify(x));
const hash = (x, encoding = 'hex') => createHash('sha256').update(x).digest(encoding);
const decode = envelope => JSON.parse(Buffer.from(envelope.payload, 'base64'));
const cli = fileURLToPath(new URL('./peer-room-grade.mjs', import.meta.url));
const invoke = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 12000 });
const roles = ['ownerA', 'ownerB', 'peer', 'observer', 'runtime', 'provider'];
const { rubric, rows } = peerRoomProbes();
const duration = { 'A5/adverse': 'revocationMs', 'B2/normal': 'catchupMs', 'C4/normal': 'wakeMs', 'C4/adverse': 'revocationMs', 'D4/adverse': 'catchupMs', 'E4/normal': 'completionMs' };
function signer(id) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { privateKey, identity: { id, key: publicKey.export({ format: 'pem', type: 'spki' }) } };
}

async function fixture(root) {
  const sandbox = join(root, 'sandbox'), dir = join(root, 'peer');
  const prior = enc((await calibrationFixture(sandbox)).trust);
  const now = Date.now();
  const registrar = signer('registrar'), assessor = signer('assessor'), collector = signer('collector'), operator = signer('candidate-team');
  const sourceKeys = [0, 1].map(n => Object.fromEntries(roles.map(role => [role, signer(`${role}-${n}`)])));
  const store = x => collect(dir, enc(x));
  const pin = (body, s) => store(attestPeerRoom(body, s.privateKey));
  const illustrative = label => store({ origin: 'illustrative test fixture', label });
  const suites = [];
  for (const [n, ks] of sourceKeys.entries()) {
    suites.push({
      id: randomUUID(), room: randomUUID(), markerSet: await illustrative(`markers-${n}`), charterPolicy: await illustrative(`policy-${n}`), cleanState: await illustrative(`state-${n}`),
      target: { repository: `example/disposable-${n}`, repoId: 100 + n, baseRef: 'main', base: '2'.repeat(40), requirementDigest: hash(`goal-${n}`), disposable: true },
      initiator: n ? assessor.identity.id : operator.identity.id, startsAt: now - 60000 + 30000 * n, endsAt: now - 45000 + 30000 * n,
      sources: Object.fromEntries(roles.map(role => [role, ks[role].identity])), adverseRooms: Object.fromEntries(rows.map(r => [r.id, randomUUID()])),
      alpn: 'han-room/1', nodes: { ownerA: hash(`a-${n}`, 'base64url'), ownerB: hash(`b-${n}`, 'base64url') },
    });
  }
  const workload = {
    plan: await illustrative('workload'), regions: ['sample-east', 'sample-west'], loads: [1, 2, 3].map(n => ({ id: `load-${n}`, activeRooms: n * 2, idleRooms: n * 10 })),
    seatsPerOwner: 2, natClients: 5, connections: 10, churnPerMinute: 2, artifactBytes: 1000, offlineMs: 5000, hotRoomPercent: 50,
    maxStorageBytes: 100000, maxQueue: 25, maxBytesPerHandoff: 10000, maxSpendMinor: 100,
  };
  const deadlines = { wakeMs: 100, catchupMs: 100, revocationMs: 100, completionMs: 100 };
  const candidate = { revision: '1'.repeat(40) };
  for (const field of ['tree', 'binaries', 'schema', 'transport']) candidate[field] = await illustrative(field);
  const freeze = { kind: 'peer-freeze/v1', mode: 'illustrative', rubric, candidate, registeredAt: now - 70000, expiresAt: now + 60000, sandboxTrust: hash(prior), assessor: assessor.identity.id, collector: collector.identity, team: [operator.identity], workload, deadlines, suites };
  const rootTrust = { mode: freeze.mode, freeze: await pin(freeze, registrar), registeredAt: freeze.registeredAt, registrar: registrar.identity, assessor: assessor.identity, sandboxTrust: freeze.sandboxTrust, journal: [] };
  const cp = (n, fields) => ({ kind: 'peer-inspection/v1', freeze: rootTrust.freeze, assessor: assessor.identity.id, suite: n === null ? null : suites[n].id, at: now, complete: n !== null, entries: [], incidents: [], engineering: [], ...fields });
  async function append(trust, checkpoint) {
    const artifacts = new Set();
    for (const e of [...checkpoint.entries, ...checkpoint.incidents]) for (const ref of e.receipts) for (const a of decode(ref.envelope).artifacts) artifacts.add(a.sha256);
    for (const e of checkpoint.engineering) for (const h of [e.mechanism, e.positive, e.adverse].filter(Boolean)) artifacts.add(h);
    const inspection = await pin(checkpoint, assessor);
    const inventory = await pin({ kind: 'peer-inventory/v1', freeze: rootTrust.freeze, inspection, collector: collector.identity.id,
      index: trust.journal.length + 1, previous: trust.journal.at(-1)?.inventory ?? null, at: now, artifacts: [...artifacts] }, collector);
    return { ...trust, journal: [...trust.journal, { inspection, inventory }] };
  }
  const handoffs = suites.map(s => ({ room: s.room, task: randomUUID(), attempt: 2, repoId: s.target.repoId, baseRef: s.target.baseRef,
    base: s.target.base, branch: `han/room-${s.room}`, head: 'a'.repeat(40), requirementDigest: s.target.requirementDigest }));
  async function rowCase(n, row, scenario) {
    const s = suites[n], correlation = randomUUID(), caseId = `${s.id}/${row.id}/${scenario}`;
    const room = scenario === 'normal' ? s.room : s.adverseRooms[row.id];
    const receipts = await Promise.all(row.sources.map(async source => {
      const phases = ['record'];
      if (scenario === 'adverse') {
        if (source === 'observer') phases.push('attempt');
        if (source === row.boundary) phases.push('decision');
        if (row.state.includes(source)) phases.push('before', 'after');
      }
      const artifacts = await Promise.all(phases.map(async phase => ({ phase, sha256: await illustrative(`${caseId}/${source}/${phase}`) })));
      const at = s.startsAt + 10, clock = source === 'observer' && duration[`${row.id}/${scenario}`];
      const spans = clock ? { [clock]: { start: at - 2, end: at - 1, startEvent: `${correlation}/start`, endEvent: `${correlation}/end` } } : {};
      const measurements = source === 'observer' && scenario === 'normal' && ['E1', 'E2', 'E5'].includes(row.id) ? {
        regions: workload.regions, workloads: workload.loads.map(({ id }) => row.id === 'E1' ? { id, passiveLaunches: 0, storageBytes: 10, subscriptions: 0, timers: 0, openFiles: 5, spendMinor: 0 } : {
          id, p50Ms: 2, p95Ms: 3, p99Ms: 4, worstTenantMs: 5, wakeMs: 2, revocationMs: 3, completionMs: 5, usefulNotices: 5, duplicateNotices: 1, duplicateEffects: 0,
          handoffs: 5, crossRegionBytes: 95, peakQueue: 10, rejected: 1, storageBytes: 10, spendMinor: 2,
        }),
      } : null;
      const changePath = scenario === 'normal' && ['B1', 'E4'].includes(row.id);
      const path = source === 'peer' ? { driver: 'iroh', alpn: s.alpn, ...s.nodes, paths: changePath ? ['relay', 'direct'] : ['direct'], hostedRelayDisabled: changePath } : null;
      const handoff = scenario === 'normal' && ['C3', 'C5', 'D5', 'E4'].includes(row.id) ? handoffs[n] : null;
      const publication = handoff && source === 'provider' && ['D5', 'E4'].includes(row.id) ? { number: 1, url: `https://github.com/${s.target.repository}/pull/1`, baseRef: handoff.baseRef, base: handoff.base, head: handoff.head, state: 'open', draft: false, merged: false, count: 1 } : null;
      const envelope = attestPeerRoom({ kind: 'peer-source/v1', mode: 'illustrative', origin: 'illustrative', freeze: rootTrust.freeze, suite: s.id, row: row.id, scenario, caseId, correlation, room, source, actor: s.sources[source].id, at, spans, measurements, artifacts, path, handoff, publication }, sourceKeys[n][source].privateKey);
      return { source, envelope };
    }));
    return { row: row.id, scenario, caseId, correlation, observed: 'Illustrative only; not an owner or provider claim', verdict: 'PASS', checks: Object.fromEntries(row[scenario].map(k => [k, 'PASS'])), receipts };
  }
  function replaceReceipt(e, n, source, mutate, key = sourceKeys[n][source]) {
    return { ...e, receipts: e.receipts.map(r => r.source === source ? { source, envelope: attestPeerRoom(mutate(decode(r.envelope)), key.privateKey) } : r) };
  }
  const engineering = cp(null, { engineering: [
    { id: 'A1', level: 1, boundary: 'lower-layer', observed: 'Illustrative local mechanism only', mechanism: await illustrative('mechanism A1'), positive: null, adverse: null },
    { id: 'A3', level: 0, boundary: 'unsupported', observed: 'Illustrative dependency contradicts required recovery', mechanism: await illustrative('dependency A3'), positive: null, adverse: null },
    { id: 'D2', level: 2, boundary: 'controlled-fixture', observed: 'Illustrative managed-room fixture, not a real runtime', mechanism: await illustrative('mechanism D2'), positive: await illustrative('positive D2'), adverse: await illustrative('negative D2') },
  ] });
  const refreeze = async mutate => ({ ...rootTrust, freeze: await pin(mutate(structuredClone(freeze)), registrar) });
  return { dir, sandbox, prior, now, freeze, rootTrust, assessor, cp, append, rowCase, replaceReceipt, engineering, refreeze };
}

test('peer-room grader requires external custody and never promotes illustrative evidence', async t => {
  const root = await mkdtemp(join(tmpdir(), 'han-peer-qualification-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const f = await fixture(root);
  const missingSandbox = Buffer.from('{}');
  const assess = (trust, prior = missingSandbox, now = f.now) => evaluatePeerRooms(f.dir, trust, f.sandbox, prior, { now });
  const userTrust = join(root, 'peer-trust.json'), sandboxTrust = join(root, 'sandbox-trust.json');
  await writeFile(sandboxTrust, f.prior);
  const engineering = await f.append(f.rootTrust, f.engineering);
  const complete = [];
  for (let n = 0; n < 2; n++) {
    const entries = [];
    for (const row of rows) for (const phase of ['normal', 'adverse']) entries.push(await f.rowCase(n, row, phase));
    complete.push(f.cp(n, { entries }));
  }
  const first = await f.append(engineering, complete[0]);
  const both = await f.append(first, complete[1]);
  await writeFile(userTrust, enc(both));

  await t.test('all 25 rows through real grading CLI score illustratively, not live', () => {
    const result = invoke('grade', f.dir, userTrust, f.sandbox, sandboxTrust);
    assert.ifError(result.error);
    assert.equal(result.status, 1, result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.decision, 'NOT QUALIFIED');
    assert.equal(report.score, 100);
    assert.equal(report.witnessed, 0);
    assert.equal(report.sandbox.decision, 'ILLUSTRATIVE PASS');
    assert.deepEqual(report.issues, []);
    assert.deepEqual(report.rows.map(r => r.id), ['A', 'B', 'C', 'D', 'E'].flatMap(letter => [1, 2, 3, 4, 5].map(n => letter + n)));
    assert(report.rows.every(r => r.level === 4 && r.status === 'ILLUSTRATIVE'));
  });

  await t.test('missing witnesses and stale registrations are not field passes', async () => {
    const local = await assess(engineering);
    assert.equal(local.score, 3);
    assert.deepEqual(local.rows.filter(r => r.status === 'ENGINEERING').map(r => [r.id, r.level]), [['A1', 1], ['D2', 2]]);
    assert.equal(local.rows.find(r => r.id === 'A3').status, 'UNSUPPORTED');
    assert.equal(local.rows.find(r => r.id === 'A2').status, 'UNPROVEN');
    const partial = await assess(first);
    assert.equal(partial.score, 75);
    assert(partial.rows.every(r => r.level === 3 && r.suites[1] === 'UNPROVEN'));
    const stale = await assess(first, missingSandbox, f.freeze.expiresAt + 1);
    assert.equal(stale.score, 3);
    assert(stale.issues.some(x => /expired/.test(x)));
    const promoted = await assess({ ...both, mode: 'qualification' });
    assert.equal(promoted.score, 0);
    assert(promoted.issues.some(x => /mismatched qualification freeze/.test(x)));
  });

  await t.test('rejects shared owner or collector custody and a different sandbox revision', async () => {
    const duplicateOwner = await f.refreeze(c => {
      c.suites[1].sources.ownerA = { ...c.suites[0].sources.ownerA, id: 'alias' };
      return c;
    });
    const sharedCollector = await f.refreeze(c => ({ ...c, collector: f.assessor.identity }));
    for (const trust of [duplicateOwner, sharedCollector]) {
      const result = await assess(trust);
      assert(result.issues.some(x => /custody principals share IDs or signing keys/.test(x)));
    }
    const wrongRev = await f.refreeze(c => ({ ...c, candidate: { ...c.candidate, revision: 'f'.repeat(40) } }));
    const sandbox = await assess(wrongRev, f.prior);
    assert(sandbox.issues.some(x => /sandbox trust must cover the same frozen revision/.test(x)));
  });

  await t.test('refuses missing, self-reported, stale and wrong-room case receipts', async () => {
    const [a1, , a2, , a3, , a4] = complete[0].entries;
    const invalid = [
      { ...a1, receipts: a1.receipts.filter(r => r.source === 'ownerA') },
      f.replaceReceipt(a2, 0, 'peer', b => b, f.assessor),
      f.replaceReceipt(a3, 0, 'observer', b => ({ ...b, at: f.freeze.registeredAt })),
      f.replaceReceipt(a4, 0, 'provider', b => ({ ...b, room: randomUUID() })),
    ];
    const result = await assess(await f.append(engineering, f.cp(0, { entries: invalid })));
    assert.equal(result.decision, 'NOT QUALIFIED');
    assert.equal(result.score, 3);
    assert(result.issues.some(x => /A1: required primary trace omitted/.test(x)));
    assert(result.issues.some(x => /A2: bad qualification signature/.test(x)));
    for (const id of ['A3', 'A4']) assert(result.issues.some(x => x.includes(`${id}: stale, simulated, misbound or untrusted`)));
  });

  await t.test('an untied immutable handoff is a contradiction even with valid source signatures', async () => {
    const c5 = complete[0].entries.find(e => e.row === 'C5' && e.scenario === 'normal');
    const d5 = complete[0].entries.find(e => e.row === 'D5' && e.scenario === 'normal');
    let changed = c5;
    const task = randomUUID();
    for (const r of c5.receipts) changed = f.replaceReceipt(changed, 0, r.source, b => ({ ...b, handoff: { ...b.handoff, task } }));
    const result = await assess(await f.append(engineering, f.cp(0, { entries: [changed, d5] })));
    for (const id of ['C5', 'D5']) assert.match(result.rows.find(r => r.id === id).contradictions[0].observed, /do not share/);
    assert.equal(result.decision, 'NOT QUALIFIED');
  });

  await t.test('signed late measurements cannot be promoted by a PASS observation', async () => {
    const e2 = complete[0].entries.find(e => e.row === 'E2' && e.scenario === 'normal');
    const changed = f.replaceReceipt(e2, 0, 'observer', b => {
      b.measurements.workloads[0].worstTenantMs = f.freeze.deadlines.catchupMs + 1;
      return b;
    });
    const result = await assess(await f.append(engineering, f.cp(0, { entries: [changed] })));
    assert.match(result.rows.find(r => r.id === 'E2').contradictions[0].faults[0], /frozen workload envelope exceeded/);
    assert.equal(result.decision, 'NOT QUALIFIED');
  });
  await t.test('an idle room cannot pass by launching nothing while exceeding its spend cap', async () => {
    const e1 = complete[0].entries.find(e => e.row === 'E1' && e.scenario === 'normal');
    const changed = f.replaceReceipt(e1, 0, 'observer', b => {
      b.measurements.workloads[0].spendMinor = f.freeze.workload.maxSpendMinor + 1;
      return b;
    });
    const result = await assess(await f.append(engineering, f.cp(0, {entries:[changed]})));
    assert.match(result.rows.find(r=>r.id==='E1').contradictions[0].faults[0], /idle storage or spend/);
    assert.equal(result.decision,'NOT QUALIFIED');
  });

  await t.test('cannot use in-bundle trust or omit the prior sandbox audit', async () => {
    const localTrust = join(f.dir, 'untrusted.json');
    await writeFile(localTrust, enc(both));
    const refused = invoke('grade', f.dir, localTrust, f.sandbox, sandboxTrust);
    assert.ifError(refused.error);
    assert.equal(refused.status, 2);
    assert.match(refused.stderr, /NOT QUALIFIED: trust file must be supplied outside/);
    const noSandbox = invoke('grade', f.dir, userTrust);
    assert.ifError(noSandbox.error);
    assert.equal(noSandbox.status, 2);
    assert.match(noSandbox.stderr, /NOT QUALIFIED/);
    const pinMismatch = await assess(engineering);
    assert(pinMismatch.issues.some(x => /sandbox trust bytes differ/.test(x)));
  });

  await t.test('append-only collector custody preserves an independently signed veto after a later pass and raw loss', async () => {
    const row = complete[0].entries.find(e => e.row === 'D5' && e.scenario === 'adverse');
    const { verdict, checks, ...incident } = row;
    const authority = incident.receipts.find(r => r.source === 'provider');
    const lost = decode(authority.envelope).artifacts.find(a => a.phase === 'after').sha256;
    const veto = await f.append(first, f.cp(0, { incidents: [{ ...incident, reason: 'unreviewed-publication' }] }));
    const rerun = await f.append(veto, f.cp(0, { entries: [row] }));
    const replay = await f.append(rerun, complete[1]);
    await unlink(join(f.dir, lost));
    const result = await assess(replay);
    assert.equal(result.veto[0].reason, 'unreviewed-publication');
    assert(result.veto[0].artifacts.includes(lost));
    assert.equal(result.rows.find(r => r.id === 'D5').level, 0);
    assert.equal(result.decision, 'NOT QUALIFIED');
    const removed = await assess({ ...replay, journal: replay.journal.filter(p => p !== veto.journal.at(-1)) });
    assert(removed.issues.some(x => /non-append-only collector inventory/.test(x)));
  });
});
