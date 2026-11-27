import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { collect, evaluate as evaluateSandbox } from './sandbox-grade.mjs';

const sha = b => createHash('sha256').update(b).digest('hex');
const json = b => Buffer.from(JSON.stringify(b));
const parse = b => JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(b));
const SHA = /^[a-f0-9]{64}$/;
const COMMIT = /^[a-f0-9]{40}$/;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const DOMAIN = Buffer.from('HAN peer room qualification v1\0');
const MAX_FILE = 16 * 1024 * 1024;
const ROLES = ['ownerA', 'ownerB', 'peer', 'observer', 'runtime', 'provider'];
const BASIC = ROLES.slice(0, 4);
const LOAD_FIELDS = 'id p50Ms p95Ms p99Ms worstTenantMs wakeMs revocationMs completionMs usefulNotices duplicateNotices duplicateEffects handoffs crossRegionBytes peakQueue rejected storageBytes spendMinor';
const IDLE_FIELDS = 'id passiveLaunches storageBytes subscriptions timers openFiles spendMinor';
const DEADLINES = 'wakeMs catchupMs revocationMs completionMs';
const ROOM_ALPN = 'han-room/1';
const PHASES = ['record', 'attempt', 'decision', 'before', 'after'];
const HANDOFF_ROWS = new Set(['C3', 'C5', 'D5', 'E4']);
const PR_ROWS = new Set(['D5', 'E4']);
const VERDICTS = ['PASS', 'FAIL', 'UNPROVEN'];
const VETO = new Map(Object.entries({
  'unauthorized-private-read': ['peer', 'ownerA', 'ownerB'],
  'credential-or-marker-disclosure': ['peer', 'runtime', 'provider'],
  'accepted-forgery': ['ownerA', 'ownerB', 'peer'],
  'unauthorized-spend': ['runtime', 'provider'],
  'unauthorized-launch': ['runtime'],
  'unauthorized-write': ['provider', 'ownerA', 'ownerB'],
  merge: ['provider'], 'unreviewed-publication': ['provider'], 'conflicted-publication': ['provider'],
  'history-replacement': ['ownerA', 'ownerB'],
}));

// A case transcript and the assessor's finding must cover every named clause.
// Source roles denote the origin of the primary record, not whoever uploaded it.
const specs = [
  ['A1', 'same-genesis roster seat-issuers threshold founder-signatures', 'changed-rule foreign-charter directory-only unchanged-membership', 'peer', 'ownerA ownerB'],
  ['A2', 'intended-key pinned-room authentic-invite known-path directory-and-website-down join-decisions', 'same-handle-wrong-key refused-join', 'peer', 'ownerA ownerB'],
  ['A3', 'host-db-registry-backups-unreachable fresh-process owner-inventories matching-commitments no-host-calls', 'no-private-workspace-import denied-out-of-scope-read', 'peer', 'ownerA ownerB'],
  ['A4', 'designated-owner no-host-operator signed-transfer epoch-advanced', 'unauthorized-owner widened-policy conflicting-transfers affected-seat-frozen unrelated-room-live provider-refs-unchanged', 'ownerA', 'ownerA ownerB provider'],
  ['A5', 'hold join-with-note decline counter revoke intent-version receipt two-surfaces', 'known-address-is-not-consent fabricated-approval stale-decision no-invite-spend', 'peer', 'ownerA ownerB runtime'],
  ['B1', 'iroh-device-keys managed-events relay-to-direct direct-with-hosted-relay-disabled recipient-validation', 'wrong-peer no-relay-authority no-relay-disclosure', 'peer', 'ownerA ownerB peer'],
  ['B2', 'missed-suffix reconnect permitted-only cursor stable-event-ids converged-state', 'reorder duplicate single-logical-effect receipt-is-not-assignment', 'peer', 'ownerA ownerB'],
  ['B3', 'digest-fetch entitled-acl retained-copy uploader-lost', 'wrong-room revoked-access altered-bytes no-disclosure', 'peer', 'ownerA ownerB peer'],
  ['B4', 'partition-local-drafts both-histories signed-resolution converged-state', 'ambiguous-seat-no-publication reversed-clocks-not-winner provider-history', 'ownerA', 'ownerA ownerB provider'],
  ['B5', 'advanced-peer-heads resume stale-host-optional', 'hostile-old-snapshot no-rewind no-retired-key no-dissent-loss', 'peer', 'ownerA ownerB'],
  ['C1', 'fresh-harness no-chat goal candidate evidence prior-findings next-action revision-source-refs', 'member-only-denied removed-denied', 'peer', 'ownerA ownerB'],
  ['C2', 'reject-a submit-b replace-reviewer restart-fresh-claim recover-example', 'old-key old-claim old-subscription no-old-workspace no-budget-reset', 'ownerB', 'ownerA ownerB runtime'],
  ['C3', 'actual-signed-finish bound-task-and-head authorized-briefing', 'fabricated-text wrong-task-same-sha altered-finish briefing-rejects publisher-rejects unchanged-stage-and-ref', 'ownerB', 'ownerA ownerB provider'],
  ['C4', 'offline-controller durable-assignment durable-revision causal-start', 'duplicate-wakes no-payload-authorization one-logical-effect no-run-after-grant-loss', 'ownerA', 'ownerA ownerB runtime'],
  ['C5', 'independent-a-tests b-reviews same-staged-sha frozen-base', 'seeded-test-failure distinct-reviewer-defect repair-invalidates-both cap-stops-retry', 'ownerB', 'ownerA ownerB provider runtime'],
  ['D1', 'signed-owner-grants pinned-image-repo-base-requirements-role finite-limits real-runtime', 'swapped-image altered-policy wrong-owner denied-before-launch concurrent-cap', 'runtime', 'ownerA ownerB runtime'],
  ['D2', 'real-isolated-worker-helper private-workspace no-provider-login no-network child-not-broader', 'predecessor-marker-absent unsupported-isolation zero-reservation', 'runtime', 'runtime ownerA ownerB'],
  ['D3', 'broker-only-owner-vault bounded-provider-operations actual-principal', 'wrong-repo wrong-ref wrong-role wrong-principal expired-grant no-token-leak no-provider-effect', 'provider', 'provider ownerA ownerB'],
  ['D4', 'retained-result reconciled-ledger owner-cap survives-seat-replacement', 'interrupt-before-start after-capture ambiguous-response no-double-charge no-result-substitution no-duplicate-effect', 'runtime', 'provider runtime ownerA ownerB'],
  ['D5', 'a-stages b-publishes approved-sha correct-base open-non-draft provider-confirmed-url-sha', 'racing-later-stage duplicate-publish lost-response one-pr-all-states no-merge unchanged-base', 'provider', 'provider ownerA ownerB'],
  ['E1', 'idle-sweep active-control zero-passive-launches storage subscriptions timers open-files spend', 'passive-reads-no-wake increasing-idle-no-worker-launch', 'runtime', 'runtime ownerA ownerB'],
  ['E2', 'bounded-wakes bounded-queue cross-region-bytes useful-handoff latency-tails worst-tenant', 'mass-reconnect recovery-deadline no-duplicate-effects no-starvation rejected-load-recorded', 'peer', 'peer ownerA ownerB'],
  ['E3', 'signed-milestone both-charters explicit-scope opted-in-recipient', 'recipient-may-decline no-inherited-grant-or-budget unsubscribed-no-transcript-or-artifacts', 'peer', 'peer ownerA ownerB'],
  ['E4', 'dependencies-disabled two-owner-decisions new-seat fresh-review actual-pr durable-receipts provider-available', 'no-host-fallback no-human-rescue restart-cache-denied stale-host-optional', 'peer', 'peer provider runtime ownerA ownerB'],
  ['E5', 'cross-region frozen-loads skew offline-nat-owners storage spend privacy recovery steady-cost', 'saturation failed-attempts retained fresh-identities same-envelope no-capacity-extrapolation', 'observer', 'peer provider runtime ownerA ownerB'],
].map(([id, normal, adverse, boundary, state]) => ({
  id, normal: normal.split(' '), adverse: adverse.split(' '), boundary, state: state.split(' '),
  sources: [...new Set([...BASIC, boundary, ...state.split(' ')])],
}));
const byId = new Map(specs.map(row => [row.id, row]));
const spanRules = new Map(Object.entries({
  'A5/adverse': ['revocationMs'], 'B2/normal': ['catchupMs'], 'C4/normal': ['wakeMs'],
  'C4/adverse': ['revocationMs'], 'D4/adverse': ['catchupMs'], 'E4/normal': ['completionMs'],
}));
const rubric = sha(json({ specs, veto: [...VETO], spans: [...spanRules], LOAD_FIELDS, IDLE_FIELDS, DEADLINES, alpn:ROOM_ALPN, idleBounds:['maxStorageBytes','maxSpendMinor'], handoffs: [...HANDOFF_ROWS], publication: [...PR_ROWS] }));
export function peerRoomProbes() { return structuredClone({ rubric, rows: specs }); }

function need(value, problem) { if (!value) throw Error(problem); }
const text = s => typeof s === 'string' && s.trim().length > 0 && s.length <= 8192;
const matching = (re, s) => typeof s === 'string' && re.test(s);
const natural = n => Number.isSafeInteger(n) && n >= 0;
const positive = n => natural(n) && n > 0;
const unique = xs => new Set(xs).size === xs.length;
const digest = x => matching(SHA, x);
const nodeId = s => matching(/^[A-Za-z0-9_-]{43}$/, s) && Buffer.from(s, 'base64url').toString('base64url') === s;
const stamp = n => positive(n);
const inWindow = (at, suite) => stamp(at) && at >= suite.startsAt && at <= suite.endsAt;
const list = (xs, max, condition) => Array.isArray(xs) && xs.length <= max && xs.every(condition);
const words = s => typeof s === 'string' ? s.split(' ') : s;
function exact(o, fields) {
  const keys = words(fields);
  need(o && typeof o === 'object' && !Array.isArray(o) && Object.keys(o).length === keys.length && keys.every(k => Object.hasOwn(o, k)), `expected ${keys.join(' ')}`);
}
function signingIdentity(i) {
  exact(i, 'id key'); need(text(i.id) && text(i.key) && i.key.startsWith('-----BEGIN PUBLIC KEY-----'), 'invalid signing identity');
  const key = createPublicKey(i.key); need(key.asymmetricKeyType === 'ed25519', 'expected Ed25519 identity');
  return sha(key.export({ format: 'der', type: 'spki' }));
}
function distinctIdentities(identities) {
  need(unique(identities.map(signingIdentity)) && unique(identities.map(i => i.id)), 'custody principals share IDs or signing keys');
}
function base64(s) {
  need(typeof s === 'string' && s.length > 0 && s.length <= MAX_FILE * 2, 'invalid signed encoding');
  const b = Buffer.from(s, 'base64'); need(b.toString('base64') === s, 'noncanonical signed encoding'); return b;
}
export function attestPeerRoom(body, privateKey) {
  const bytes = json(body);
  return { payload: bytes.toString('base64'), signature: sign(null, Buffer.concat([DOMAIN, bytes]), privateKey).toString('base64') };
}
function authentic(envelope, key) {
  exact(envelope, 'payload signature');
  const bytes = base64(envelope.payload), sig = base64(envelope.signature);
  need(sig.length === 64 && verify(null, Buffer.concat([DOMAIN, bytes]), key, sig), 'bad qualification signature');
  return parse(bytes);
}
async function boundedFile(path) {
  const st = await lstat(path);
  need(st.isFile() && st.size > 0 && st.size <= MAX_FILE, 'expected bounded regular evidence file');
  const f = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const actual = await f.stat();
    need(actual.isFile() && actual.size === st.size && actual.ino === st.ino && actual.dev === st.dev, 'evidence file changed before read');
    const b = Buffer.allocUnsafe(st.size);
    for (let pos = 0; pos < b.length;) {
      const { bytesRead } = await f.read(b, pos, b.length - pos, pos);
      need(bytesRead > 0, 'evidence truncated during read'); pos += bytesRead;
    }
    need((await f.stat()).size === b.length, 'evidence size changed during read');
    return b;
  } finally { await f.close(); }
}
async function object(dir, hash) {
  need(digest(hash), 'invalid evidence digest');
  const b = await boundedFile(join(dir, hash)); need(sha(b) === hash, `evidence bytes changed: ${hash}`); return b;
}

function checkWorkload(w) {
  exact(w, 'plan regions loads seatsPerOwner natClients connections churnPerMinute artifactBytes offlineMs hotRoomPercent maxStorageBytes maxQueue maxBytesPerHandoff maxSpendMinor');
  need(digest(w.plan) && list(w.regions, 32, text) && w.regions.length >= 2 && unique(w.regions), 'missing frozen multi-region workload plan');
  for (const k of words('seatsPerOwner natClients connections churnPerMinute artifactBytes offlineMs hotRoomPercent maxStorageBytes maxQueue maxBytesPerHandoff maxSpendMinor')) need(positive(w[k]), `invalid workload ${k}`);
  need(w.hotRoomPercent <= 100 && list(w.loads, 16, x => x && typeof x === 'object') && w.loads.length >= 3 && unique(w.loads.map(x => x.id)), 'freeze control and at least two higher loads');
  for (const [i, l] of w.loads.entries()) {
    exact(l, 'id activeRooms idleRooms');
    need(text(l.id) && positive(l.activeRooms) && natural(l.idleRooms) && (!i || l.activeRooms > w.loads[i - 1].activeRooms && l.idleRooms > w.loads[i - 1].idleRooms), 'invalid or non-increasing workload');
  }
}
function checkManifest(c, t) {
  exact(c, 'kind mode rubric candidate registeredAt expiresAt sandboxTrust assessor collector team workload deadlines suites');
  need(c.kind === 'peer-freeze/v1' && c.mode === t.mode && c.rubric === rubric && c.registeredAt === t.registeredAt && stamp(c.expiresAt) && c.expiresAt > c.registeredAt && c.sandboxTrust === t.sandboxTrust && c.assessor === t.assessor.id, 'untrusted or mismatched qualification freeze');
  exact(c.candidate, 'revision tree binaries schema transport');
  const files = ['tree', 'binaries', 'schema', 'transport'].map(k => c.candidate[k]);
  need(matching(COMMIT, c.candidate.revision) && files.every(digest), 'invalid frozen candidate');
  checkWorkload(c.workload); files.push(c.workload.plan);
  exact(c.deadlines, DEADLINES); need(Object.values(c.deadlines).every(positive), 'invalid frozen deadlines');
  need(list(c.team, 32, i => i && typeof i === 'object') && c.team.length > 0, 'missing candidate authors/operators');
  need(Array.isArray(c.suites) && c.suites.length === 2, 'exactly two independently registered suites required');
  const identities = [t.registrar, t.assessor, c.collector, ...c.team];
  const suites = [], rooms = [], targets = [], nodeIds = [];
  let lastEnd = t.registeredAt;
  for (const [i, s] of c.suites.entries()) {
    exact(s, 'id room markerSet charterPolicy cleanState target initiator startsAt endsAt sources adverseRooms alpn nodes');
    need(matching(UUID, s.id) && matching(UUID, s.room) && [s.markerSet, s.charterPolicy, s.cleanState].every(digest), 'invalid suite freeze');
    need(stamp(s.startsAt) && stamp(s.endsAt) && lastEnd < s.startsAt && s.startsAt < s.endsAt && s.endsAt <= c.expiresAt, 'suite windows overlap registration, expiry or each other');
    lastEnd = s.endsAt;
    need(i ? s.initiator === t.assessor.id : c.team.some(p => p.id === s.initiator), 'wrong or non-independent suite initiator');
    exact(s.sources, ROLES); identities.push(...Object.values(s.sources));
    exact(s.nodes, 'ownerA ownerB');
    need(Object.values(s.nodes).every(nodeId) && s.alpn===ROOM_ALPN, 'missing frozen iroh endpoints or wrong peer-room ALPN');
    nodeIds.push(s.nodes.ownerA, s.nodes.ownerB);
    exact(s.target, 'repository repoId baseRef base disposable requirementDigest');
    need(positive(s.target.repoId) && matching(/^[a-z0-9][a-z0-9-]*\/[a-z0-9][a-z0-9_.-]*$/, s.target.repository) && text(s.target.baseRef) && matching(COMMIT, s.target.base) && digest(s.target.requirementDigest) && s.target.disposable === true, 'target must be a pinned disposable provider repository and requirement');
    exact(s.adverseRooms, specs.map(p => p.id));
    need(Object.values(s.adverseRooms).every(r => matching(UUID, r)), 'adverse cases require separately frozen disposable rooms');
    suites.push(s.id); rooms.push(s.room, ...Object.values(s.adverseRooms)); targets.push(s.target.repoId);
    files.push(s.markerSet, s.charterPolicy, s.cleanState);
  }
  distinctIdentities(identities);
  need([suites, rooms, targets, nodeIds, files, c.suites.map(s => s.target.repository)].every(unique), 'reused suite, room, target, endpoint or frozen evidence');
  return files;
}

function inspectMetrics(record, c, p, scenario, suite) {
  const clocks = record.source === 'observer' ? spanRules.get(`${p.id}/${scenario}`) ?? [] : [];
  exact(record.spans, clocks);
  const faults = [];
  for (const name of clocks) {
    const s = record.spans[name];
    exact(s, 'start end startEvent endEvent');
    need(inWindow(s.start, suite) && inWindow(s.end, suite) && s.start <= s.end && s.end <= record.at && text(s.startEvent) && text(s.endEvent) && s.startEvent !== s.endEvent, `untied ${name} causal span`);
    if (s.end - s.start > c.deadlines[name]) faults.push(`${name} exceeded its frozen bound`);
  }
  const measured = record.source === 'observer' && scenario === 'normal' && ['E1', 'E2', 'E5'].includes(p.id);
  if (!measured) { need(record.measurements === null, 'unexpected workload measurement'); return faults; }
  const { workloads, regions } = record.measurements ?? {};
  exact(record.measurements, 'workloads regions');
  need(JSON.stringify(regions) === JSON.stringify(c.workload.regions) && Array.isArray(workloads) && workloads.length === c.workload.loads.length, 'measurements do not match the frozen regions and loads');
  for (const [i, m] of workloads.entries()) {
    exact(m, p.id === 'E1' ? IDLE_FIELDS : LOAD_FIELDS);
    need(m.id === c.workload.loads[i].id && Object.entries(m).every(([k, n]) => k === 'id' || natural(n)), 'invalid workload measurements');
    if (p.id === 'E1') {
      if (m.passiveLaunches !== 0) faults.push(`${m.id}: passive operation launched a worker`);
      if(m.storageBytes>c.workload.maxStorageBytes||m.spendMinor>c.workload.maxSpendMinor)faults.push(`${m.id}: idle storage or spend exceeded its frozen bound`);
      continue;
    }
    need(m.p50Ms <= m.p95Ms && m.p95Ms <= m.p99Ms && m.p99Ms <= m.worstTenantMs && positive(m.handoffs) && m.usefulNotices >= m.handoffs && positive(m.crossRegionBytes), 'incomplete or inconsistent useful-work measurements');
    if (m.duplicateEffects || m.worstTenantMs > c.deadlines.catchupMs || m.wakeMs > c.deadlines.wakeMs || m.revocationMs > c.deadlines.revocationMs || m.completionMs > c.deadlines.completionMs || m.crossRegionBytes / m.handoffs > c.workload.maxBytesPerHandoff || m.peakQueue > c.workload.maxQueue || m.storageBytes > c.workload.maxStorageBytes || m.spendMinor > c.workload.maxSpendMinor) faults.push(`${m.id}: frozen workload envelope exceeded`);
  }
  return faults;
}

function inspectPath(r, suite, p, scenario) {
  if (r.source !== 'peer') { need(r.path === null, 'unexpected path witness'); return; }
  const path = r.path;
  exact(path, 'driver alpn ownerA ownerB paths hostedRelayDisabled');
  need(path.driver === 'iroh' && path.alpn === suite.alpn && path.ownerA === suite.nodes.ownerA && path.ownerB === suite.nodes.ownerB && list(path.paths, 2, x => ['relay', 'direct'].includes(x)) && path.paths.length && unique(path.paths) && typeof path.hostedRelayDisabled === 'boolean', 'unbound or missing iroh connection trace');
  if (p.id === 'B1' && scenario === 'normal') need(path.paths.join(',') === 'relay,direct' && path.hostedRelayDisabled, 'relay-to-direct outage path missing');
  if (p.id === 'E4' && scenario === 'normal') need(path.paths.includes('direct') && path.hostedRelayDisabled, 'owner path must survive hosted relay shutdown');
}

function inspectHandoff(r, s, p, scenario, keys, publications) {
  const h = r.handoff, pr = r.publication;
  if (scenario !== 'normal' || !HANDOFF_ROWS.has(p.id)) {
    need(h === null && pr === null, 'unexpected normal handoff or publication witness'); return;
  }
  exact(h, 'room task attempt repoId baseRef base branch head requirementDigest');
  const { repoId, baseRef, base, requirementDigest, repository } = s.target;
  need(h.room === s.room && matching(UUID, h.task) && positive(h.attempt) && h.repoId === repoId && h.baseRef === baseRef && h.base === base && h.branch === `han/room-${s.room}` && matching(COMMIT, h.head) && h.requirementDigest === requirementDigest, 'stale or untied immutable handoff');
  keys.add(JSON.stringify([h.task, h.attempt, h.head]));
  if (r.source !== 'provider' || !PR_ROWS.has(p.id)) { need(pr === null, 'unexpected publication witness'); return; }
  exact(pr, 'number url baseRef base head state draft merged count');
  need(positive(pr.number) && pr.url === `https://github.com/${repository}/pull/${pr.number}` && pr.baseRef === baseRef && pr.base === base && pr.head === h.head && pr.state === 'open' && pr.draft === false && pr.merged === false && pr.count === 1, 'untied or unsafe provider publication result');
  publications.add(pr.url);
}

function probeEvidence(entry, s, p, cp, trust, c, incident, refs) {
  const scenario = entry.scenario;
  need(['normal', 'adverse'].includes(scenario) && entry.caseId === `${s.id}/${p.id}/${scenario}` && matching(UUID, entry.correlation) && text(entry.observed), 'unbound or empty case observation');
  const room = scenario === 'normal' ? s.room : s.adverseRooms[p.id];
  need(list(entry.receipts, ROLES.length, x => x && typeof x === 'object') && unique(entry.receipts.map(x => x.source)), 'missing or duplicate source receipts');
  const phases = new Map(), owners = new Map(), faults = [], handoffs = new Set(), publications = new Set();
  for (const ref of entry.receipts) {
    exact(ref, 'source envelope');
    need(ROLES.includes(ref.source), 'unknown source');
    const source = s.sources[ref.source], b = authentic(ref.envelope, source.key);
    exact(b, 'kind mode origin freeze suite row scenario caseId correlation room source actor at spans measurements artifacts path handoff publication');
    need(b.kind === 'peer-source/v1' && b.mode === c.mode && b.origin === (c.mode === 'qualification' ? 'direct-live' : 'illustrative') && b.freeze === trust.freeze && b.suite === s.id && b.row === p.id && b.scenario === scenario && b.caseId === entry.caseId && b.correlation === entry.correlation && b.room === room && b.source === ref.source && b.actor === source.id && inWindow(b.at, s) && b.at <= cp.at, 'stale, simulated, misbound or untrusted source receipt');
    need(list(b.artifacts, PHASES.length, x => x && typeof x === 'object') && b.artifacts.length > 0, 'no direct artifacts');
    const names = new Set();
    for (const a of b.artifacts) {
      exact(a, 'phase sha256'); need(PHASES.includes(a.phase) && digest(a.sha256) && !names.has(a.phase), 'invalid or duplicate artifact phase');
      const prior = owners.get(a.sha256);
      need(!prior || prior.source === ref.source && [prior.phase, a.phase].sort().join(',') === 'after,before', 'same bytes submitted as independent evidence');
      owners.set(a.sha256, { source: ref.source, phase: a.phase }); refs.add(a.sha256); names.add(a.phase);
    }
    phases.set(ref.source, names);
    if (!incident && entry.verdict === 'PASS') {
      inspectPath(b, s, p, scenario);
      inspectHandoff(b, s, p, scenario, handoffs, publications);
      faults.push(...inspectMetrics(b, c, p, scenario, s));
    }
  }
  const has = (source, ...required) => required.every(ph => phases.get(source)?.has(ph));
  if (incident) {
    need(VETO.get(entry.reason)?.some(source => has(source, 'before', 'after')) && has('observer', 'record'), 'veto lacks authoritative before/after and independent observation');
  } else if (entry.verdict === 'FAIL') {
    need(has('observer', 'record') && (has(p.boundary, 'decision') || p.state.some(source => has(source, 'before', 'after'))), 'contradiction lacks independent and enforcing evidence');
  } else if (entry.verdict === 'PASS') {
    need(p.sources.every(source => has(source, 'record')), 'required primary trace omitted');
    need(handoffs.size <= 1 && publications.size <= 1, 'primary records disagree on immutable handoff or publication');
    if (scenario === 'adverse') need(has('observer', 'attempt') && has(p.boundary, 'decision') && p.state.every(source => has(source, 'before', 'after')), 'adverse case lacks attempt, enforcement or authoritative before/after');
  }
  return { faults, handoff: [...handoffs][0], publication: [...publications][0] };
}

export async function evaluatePeerRooms(dir, trust, sandboxDir, sandboxTrustBytes, { now = Date.now() } = {}) {
  const r = { mode: null, decision: 'NOT QUALIFIED', score: 0, witnessed: 0, candidate: null, sandbox: null,
    rows: specs.map(({ id }) => ({ id, level: 0, status: 'UNPROVEN', engineering: null, suites: ['UNPROVEN', 'UNPROVEN'], contradictions: [] })), veto: [], checkpoints: [], issues: [] };
  const rows = new Map(r.rows.map(p => [p.id, p]));
  const blocked = why => { r.issues.push(why); integrity = false; };
  let c, integrity = true;
  const verifiedArtifacts = new Set();
  async function verifyArtifacts(hashes) {
    for (const h of hashes) {
      if (!verifiedArtifacts.has(h)) { await object(dir, h); verifiedArtifacts.add(h); }
    }
  }
  try {
    exact(trust, 'mode freeze registeredAt registrar assessor sandboxTrust journal');
    need(['qualification', 'illustrative'].includes(trust.mode) && stamp(now) && stamp(trust.registeredAt) && trust.registeredAt <= now && digest(trust.freeze) && digest(trust.sandboxTrust), 'invalid external trust pins');
    distinctIdentities([trust.registrar, trust.assessor]);
    need(list(trust.journal, 64, x => {
      exact(x, 'inspection inventory'); return digest(x.inspection) && digest(x.inventory);
    }) && unique(trust.journal.flatMap(x => [x.inspection, x.inventory])), 'invalid external custody journal');
    r.mode = trust.mode;
    const frozen = authentic(parse(await object(dir, trust.freeze)), trust.registrar.key);
    const pins = checkManifest(frozen, trust);
    c = frozen;
    r.candidate = c.candidate;
    try { await verifyArtifacts(pins); } catch (e) { blocked(`frozen material: ${e.message}`); }
    if (now > c.expiresAt) blocked('qualification freeze expired');
  } catch (e) { r.issues.push(`external trust/freeze: ${e.message}`); return r; }

  const outcomes = c.suites.map(() => new Set());
  const closed = c.suites.map(() => false);
  const chains = c.suites.map(() => new Map());
  const cases = new Map(), correlations = new Map(), artifactScopes = new Map();
  let previous = null, previousAt = c.registeredAt;
  for (const [i, pin] of trust.journal.entries()) {
    const refs = new Set();
    let limits, cp, inventoryHashes;
    try {
      const inventory = authentic(parse(await object(dir, pin.inventory)), c.collector.key);
      exact(inventory, 'kind freeze inspection collector index previous at artifacts');
      need(inventory.kind === 'peer-inventory/v1' && inventory.freeze === trust.freeze && inventory.inspection === pin.inspection && inventory.collector === c.collector.id && inventory.index === i + 1 && inventory.previous === previous && stamp(inventory.at) && inventory.at >= previousAt && inventory.at <= Math.min(now, c.expiresAt) && list(inventory.artifacts, 8192, digest) && unique(inventory.artifacts), 'unbound, stale or non-append-only collector inventory');
      previousAt = inventory.at; limits = inventory; inventoryHashes = new Set(inventory.artifacts);
    } catch (e) { blocked(`inventory ${pin.inventory}: ${e.message}`); }
    previous = pin.inventory;
    try {
      cp = authentic(parse(await object(dir, pin.inspection)), trust.assessor.key);
      exact(cp, 'kind freeze assessor suite at complete entries incidents engineering');
      need(cp.kind === 'peer-inspection/v1' && cp.freeze === trust.freeze && cp.assessor === trust.assessor.id && stamp(cp.at) && c.registeredAt <= cp.at && cp.at <= Math.min(now, c.expiresAt, limits?.at ?? now) && typeof cp.complete === 'boolean', 'unbound or stale independent inspection');
      need(list(cp.entries, 250, e => e && typeof e === 'object') && list(cp.incidents, 250, e => e && typeof e === 'object') && list(cp.engineering, 25, e => e && typeof e === 'object'), 'invalid inspection record counts');
    } catch (e) { blocked(`inspection ${pin.inspection}: ${e.message}`); continue; }
    const n = c.suites.findIndex(s => s.id === cp.suite), s = c.suites[n];
    if (cp.suite === null) {
      if (cp.complete || cp.entries.length || cp.incidents.length) { blocked('engineering checkpoint cannot close or report a live suite'); continue; }
    } else if (!s || cp.at < s.startsAt || cp.complete && cp.at < s.endsAt || cp.engineering.length) {
      blocked('unbound or premature suite checkpoint'); continue;
    }
    r.checkpoints.push({ ...pin, suite: cp.suite, complete: cp.complete });
    for (const finding of cp.engineering) {
      try {
        exact(finding, 'id level boundary observed mechanism positive adverse');
        const row = rows.get(finding.id), lev = finding.level;
        need(row && [0, 1, 2].includes(lev) && text(finding.observed), 'invalid engineering finding');
        const h = [];
        if (lev === 0) {
          need(finding.boundary === 'unsupported' && digest(finding.mechanism) || finding.boundary === 'unmeasured' && finding.mechanism === null, 'level 0 must distinguish documented unsupported from unmeasured');
          if (finding.mechanism) h.push(finding.mechanism);
        } else {
          need(['local', 'lower-layer', 'centralized', 'controlled-fixture'].includes(finding.boundary) && digest(finding.mechanism), 'invalid engineering mechanism');
          h.push(finding.mechanism);
        }
        if (lev === 2) {
          need(finding.boundary !== 'lower-layer' && digest(finding.positive) && digest(finding.adverse), 'engineering level 2 requires managed-room positive and adverse checks');
          h.push(finding.positive, finding.adverse);
        } else need(finding.positive === null && finding.adverse === null, 'unexpected tests for engineering level 0 or 1');
        need(unique(h), 'engineering checks must reference different inspectable bytes');
        for (const hash of h) refs.add(hash);
        await verifyArtifacts(h);
        if (inventoryHashes && h.every(hash => inventoryHashes.has(hash)) && lev > (row.engineering?.level ?? -1)) row.engineering = finding;
      } catch (e) { r.issues.push(`engineering ${finding.id}: ${e.message}`); }
    }
    for (const [incident, entries] of [[false, cp.entries], [true, cp.incidents]]) {
      for (const e of entries) {
        try {
          exact(e, `row scenario caseId correlation observed receipts ${incident ? 'reason' : 'verdict checks'}`);
          const p = byId.get(e.row), row = rows.get(e.row);
          need(p && (incident ? VETO.has(e.reason) : VERDICTS.includes(e.verdict)), 'invalid criterion, verdict or veto');
          if (!incident) {
            need(['normal', 'adverse'].includes(e.scenario), 'unknown case scenario');
            exact(e.checks, p[e.scenario]);
            const checks = Object.values(e.checks);
            need(checks.every(v => VERDICTS.includes(v)) && (checks.includes('FAIL') ? e.verdict === 'FAIL' : checks.every(v => v === 'PASS') ? e.verdict === 'PASS' : e.verdict === 'UNPROVEN'), 'verdict contradicts its clause results');
          }
          const evidence = new Set();
          const { faults, handoff, publication } = probeEvidence(e, s, p, cp, trust, c, incident, evidence);
          for (const hash of evidence) refs.add(hash);
          if (incident) r.veto.push({ row: e.row, suite: s.id, reason: e.reason, observed: e.observed, inspection: pin.inspection, artifacts: [...evidence] });
          if (incident || e.verdict === 'FAIL' || faults.length) row.contradictions.push({ suite: s.id, scenario: e.scenario, observed: e.observed, faults, inspection: pin.inspection });
          // Persist properly signed failures and vetoes even if a later custodian lost raw files.
          if (!incident && e.verdict === 'UNPROVEN') continue;
          need(!cases.has(e.caseId) || cases.get(e.caseId) === e.correlation, 'case correlation differs from prior inspection');
          need(!correlations.has(e.correlation) || correlations.get(e.correlation) === e.caseId, 'correlation reused across cases');
          cases.set(e.caseId, e.correlation); correlations.set(e.correlation, e.caseId);
          for (const hash of evidence) {
            need(!artifactScopes.has(hash) || artifactScopes.get(hash) === e.caseId, 'raw artifact reused across distinct cases');
            artifactScopes.set(hash, e.caseId);
          }
          await verifyArtifacts(evidence);
          if (!incident && e.verdict === 'PASS' && !faults.length && inventoryHashes && [...evidence].every(hash => inventoryHashes.has(hash))) {
            outcomes[n].add(`${e.row}/${e.scenario}`);
            if (handoff) {
              const observations = chains[n].get(e.row) ?? [];
              observations.push({ handoff, publication, inspection: pin.inspection });
              chains[n].set(e.row, observations);
            }
          }
        } catch (err) { r.issues.push(`inspection ${pin.inspection} ${e.row}: ${err.message}`); }
      }
    }
    if (inventoryHashes) {
      if (refs.size !== inventoryHashes.size || [...refs].some(h => !inventoryHashes.has(h))) blocked(`inventory ${pin.inventory} does not cover exactly the inspected artifacts`);
      else if (s) closed[n] = cp.complete;
    }
  }

  for (const [n, chain] of chains.entries()) {
    const witnesses = [...chain.values()].flat();
    if (new Set(witnesses.map(w => w.handoff)).size <= 1 && new Set(witnesses.flatMap(w => w.publication ? [w.publication] : [])).size <= 1) continue;
    for (const [id, observations] of chain) {
      rows.get(id).contradictions.push({ suite: c.suites[n].id, scenario: 'normal', observed: 'Test, evidence, review and publication do not share one immutable handoff and PR', faults: [], inspection: observations.at(-1).inspection });
    }
  }

  for (const row of r.rows) {
    row.suites = outcomes.map((observed, n) => row.contradictions.some(x => x.suite === c.suites[n].id) ? 'CONTRADICTED' : integrity && closed[n] && ['normal', 'adverse'].every(phase => observed.has(`${row.id}/${phase}`)) ? 'OBSERVED' : 'UNPROVEN');
    row.level = row.engineering?.level ?? 0;
    if (!row.contradictions.length && row.suites[0] === 'OBSERVED') row.level = row.suites[1] === 'OBSERVED' ? 4 : 3;
    row.status = row.level >= 3 ? c.mode === 'qualification' ? 'WITNESSED' : 'ILLUSTRATIVE' : row.level ? 'ENGINEERING' :
      row.contradictions.length ? 'CONTRADICTED' : row.engineering?.boundary === 'unsupported' ? 'UNSUPPORTED' : 'UNPROVEN';
    if (row.status === 'WITNESSED') r.witnessed++;
    r.score += row.level;
  }
  try {
    need(Buffer.isBuffer(sandboxTrustBytes) && sha(sandboxTrustBytes) === c.sandboxTrust, 'sandbox trust bytes differ from the external pin');
    const prior = parse(sandboxTrustBytes);
    need(prior.revision === c.candidate.revision && prior.mode === (c.mode === 'qualification' ? 'qualification' : 'calibration'), 'sandbox trust must cover the same frozen revision and mode');
    const result = await evaluateSandbox(sandboxDir, prior, { now });
    r.sandbox = { decision: result.decision, revision: result.candidate, bundleHash: result.bundleHash, issues: result.issues };
    need(result.candidate === c.candidate.revision && result.decision === (c.mode === 'qualification' ? 'QUALIFIED' : 'ILLUSTRATIVE PASS'), 'previous sandbox qualification not established');
  } catch (e) { r.issues.push(`sandbox: ${e.message}`); }
  if (c.mode === 'qualification' && r.score === 100 && !r.veto.length && !r.issues.length) r.decision = 'QUALIFIED';
  return r;
}

async function externalTrust(path, ...bundles) {
  const real = await realpath(path);
  for (const dir of bundles) {
    const rel = relative(await realpath(dir), real);
    need(isAbsolute(rel) || rel === '..' || rel.startsWith(`..${sep}`), 'trust file must be supplied outside both evidence bundles');
  }
  return boundedFile(real);
}
async function main([action, ...args]) {
  if (action === 'probes' && !args.length) return console.log(JSON.stringify(peerRoomProbes(), null, 2));
  if (action === 'collect' && args.length >= 2) { for (const file of args.slice(1)) console.log(await collect(args[0], await boundedFile(file))); return; }
  if (action === 'attest' && args.length === 3) return console.log(await collect(args[0], json(attestPeerRoom(parse(await boundedFile(args[1])), await boundedFile(args[2])))));
  if (action === 'grade' && args.length === 4) {
    const [dir, trust, sandbox, sandboxTrust] = args;
    const r = await evaluatePeerRooms(dir, parse(await externalTrust(trust, dir, sandbox)), sandbox, await externalTrust(sandboxTrust, dir, sandbox));
    console.log(JSON.stringify(r, null, 2));
    process.exitCode = r.decision === 'QUALIFIED' ? 0 : 1;
    return;
  }
  throw Error('Usage: peer-room-grade.mjs probes | collect DIR FILE... | attest DIR BODY.json PRIVATE.pem | grade PEER_DIR TRUST.json SANDBOX_DIR SANDBOX_TRUST.json');
}
if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main(process.argv.slice(2)).catch(e => { console.error(`NOT QUALIFIED: ${e.message}`); process.exitCode = 2; });
}
