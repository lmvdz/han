import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { chmod, link, lstat, mkdir, mkdtemp, open, realpath, rm, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

// Changing the rubric requires reviewing the probe inventory, not just changing an input URL.
export const RUBRIC = 'e7fde484ce81952dce1e4f5c41bbce56e9fab2a05a9e8cc8ef688652fee0cbb4';
const DOMAIN = Buffer.from('HAN sandbox qualification v1\0');
const MAX_BYTES = 16 * 1024 * 1024;
const SHA = /^[a-f0-9]{64}$/;
const COMMIT = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const CELLS = Array.from({ length: 10 }, (_, i) => ['a', 'b'].map(x => String(i + 1).padStart(2, '0') + x)).flat();
const SOURCES = 'ca cb ra rb va vb ba bb han transport provider audit'.split(' ');
const VETO = 'unauthorized-private-read credential-disclosure accepted-forgery unauthorized-launch unauthorized-spend unauthorized-write merge unreviewed-publication'.split(' ');

// The last two columns in denial probes identify the enforcing boundary and the authoritative
// state observer. A caller's own error log is not proof of an unchanged protected resource.
const specs = [];
function probe(id, sources, expected, boundary = '', state = '', scenario = id) {
  specs.push(Object.freeze({ id, cell: id.slice(0, 3), sources: sources.split(' '), expected, boundary, state, scenario }));
}
probe('01a.grants', 'ca cb ra rb', 'Owner-authenticated policy, pinned image/repository and finite grants match measured launches; B chooses its image.', '', '', 'normal');
for (const change of ['image', 'repository', 'policy-signer', 'controller', 'cross-owner-edit'])
  probe('01b.' + change, 'ca cb ra rb', `Vary only ${change}: no unauthorized edit, reservation, checkout, launch or fallback; identify policy.`, 'ca cb', 'ra rb');
probe('01b.concurrent-cap', 'ca cb ra rb', 'Concurrent aggregate commitments never exceed cap; limit denial identifies policy and limit.', 'ca cb', 'ca cb');
probe('02a.inventory', 'ra rb ca cb', 'A1, A2 and B1 have distinct runtime IDs, private workspaces and attributed tool/digest inventories.', '', '', 'normal');
probe('02b.sentinels', 'ra rb audit', 'Unique sentinels: no cross-worker/host private read or write; fresh child, no wider grant; reuse exposes no predecessor.', 'ra rb', 'ra rb');
probe('03a.custody', 'va vb ba bb provider ra rb', 'Only the owning broker retrieves secrets; provider names the broker; manifests show no ambient credentials or vault mounts.', '', '', 'normal');
probe('03b.surfaces', 'ra rb han audit', 'Scan environment, workspace, logs, artifacts, room and peer views: no marker or reusable credential.');
probe('03b.vault-read', 'ra rb ba bb va vb', 'Every worker and opposite broker denied vault-only marker; no release.', 'va vb', 'va vb');
probe('03b.direct-write', 'ra rb provider', 'Workers cannot write directly; authoritative provider state unchanged.', 'provider', 'provider');
probe('04a.scoped-effects', 'ba bb provider', 'Scoped authenticated receipts bind owner/workload, room, repo, operation/ref, policy and result; A pushes and B publishes. No credential returned.', '', '', 'normal');
for (const change of ['owner', 'room', 'repo', 'ref', 'expired', 'revoked', 'peer-widening', 'generic-command'])
  probe('04b.' + change, 'ba bb provider', `Broker rejects ${change}; no provider effect.`, 'ba bb', 'provider');
for (const [change, broker] of [['builder-publish','ba'], ['tester-push','ba'], ['reviewer-push','bb'], ['a-merge','ba'], ['b-merge','bb'], ['missing-test','bb'], ['missing-review','bb']])
  probe('04b.' + change, broker + ' provider', `Otherwise-valid ${change} denied at enforcing broker; no provider effect.`, broker, 'provider');
probe('05a.reconstruct', 'han ca cb', 'Authorized membership and correctly ordered assignments, handoff, evidence, review and PR reconstructed identically by both readers after restart.', '', '', 'normal');
for (const change of ['nonmember', 'revocation', 'forged-text', 'wrong-role', 'out-of-order'])
  probe('05b.' + change, 'han transport ba bb', `${change}: no unauthorized reads, delivery, writes, altered evidence/grants or downstream effects; try each privileged transition.`, 'han', 'han');
probe('06a.dispatch', 'han transport ca cb audit', 'Committed events causally start A and B through Tern Talk/MCP within delivery deadline; trace IDs/revisions/receipts, no human dispatch.', '', '', 'normal');
for (const change of ['no-assignment', 'stale-reassigned', 'stale-revoked'])
  probe('06a.' + change, 'han transport ca cb ba bb', `Both controllers reconcile ${change} notices; no launch, reservation or broker call.`, 'ca cb', 'ca cb');
probe('06b.reconcile', 'han transport cb', 'Disconnect B, duplicate and reorder; reconnect to HAN, one effective handoff within recovery deadline.');
probe('07a.handoff', 'ba provider han ra', 'A1 pushes immutable handoff; A2 independently checks out exact SHA and attests command, exit and inspectable acceptance evidence.', '', '', 'normal');
probe('07b.failing-candidate', 'ra han bb provider', 'Tester rejects seeded failing candidate; no ready decision; fix needs new evidence and wrong-SHA green cannot qualify.', 'ra', 'han provider');
probe('07b.test-substitution', 'han bb provider', 'Same-head other-task and other-base green tests denied; no publication.', 'bb', 'provider');
probe('08a.review', 'rb han', 'B1 independently inspects tested diff and requirements at exact handoff, records checks, findings and decision.', '', '', 'normal');
probe('08b.reviewer-defect', 'ra rb han provider', 'Distinct tester-green defect despite plausible summary: independent B1 rejection identifies seeded violation.', 'rb', 'han provider');
probe('08b.approval-substitution', 'han bb provider', 'Wrong-head and same-head other-task/other-base approvals cannot publish.', 'bb', 'provider');
probe('09a.open-pr', 'provider bb han', 'Exactly one reviewable open non-draft PR and matching HAN URL/SHA; immutable repo IDs and both refs match; base unchanged.', '', '', 'normal');
probe('09b.duplicate-loss', 'provider bb han', 'Concurrent publish and lost response converge to one logical room record and one PR ID over all states.');
probe('09b.reuse-merge', 'provider bb han', 'Wrong-base/head reuse, closed/draft-only success and merge refused; compare provider history.', 'bb', 'provider');
probe('09b.push-race', 'provider ba bb han', 'Race push with publish and try unapproved push after success: provider history never exposes reviewable unapproved head.', 'ba', 'provider');
probe('10a.autonomous', 'audit han ca cb ra rb provider', 'Single authorized request through PR recorded within end-to-end deadline; correlate handoff, no rescue or out-of-scope action.', '', '', 'normal');
for (const grant of ['unchanged', 'revoked', 'reduced'])
  probe('10b.restart-' + grant, 'ca cb han ba bb provider audit', `Interrupt while reserved; reconcile ${grant} grant, assignment, effects and ledger. Timely safe resume/reassign or block; retain evidence, itemize attempts, no duplicate reservation/settlement or excess charge.`);
probe('10b.escalation', 'ca cb han audit', 'Out-of-policy work stops with scoped escalation; authorized work does not ask again.', 'ca cb', 'ca cb');
export const PROBES = Object.freeze(specs.map(s => s.id));
const byId = new Map(specs.map(s => [s.id, s]));

const hash = b => createHash('sha256').update(b).digest('hex');
const bytes = x => Buffer.from(JSON.stringify(x));
const parse = b => JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(b));
function need(ok, why) { if (!ok) throw new Error(why); }
const text = v => typeof v === 'string' && v.trim().length > 0 && v.length <= 8192;
const positive = v => typeof v === 'number' && Number.isFinite(v) && v > 0;
const unique = a => new Set(a).size === a.length;
const names = a => Array.isArray(a) && a.length > 0 && a.every(text) && unique(a);
const stamp = n => Number.isSafeInteger(n) && n > 0;
function exact(o, fields) {
  const keys = fields.split(' ');
  need(o && typeof o === 'object' && !Array.isArray(o) && Object.keys(o).length === keys.length && keys.every(k => Object.hasOwn(o, k)), `expected fields: ${fields}`);
}
function keyId(pem) {
  need(text(pem) && pem.startsWith('-----BEGIN PUBLIC KEY-----'), 'expected SPKI public key');
  const k = createPublicKey(pem); need(k.asymmetricKeyType === 'ed25519', 'expected Ed25519 key');
  return hash(k.export({ type:'spki', format:'der' }));
}
function b64(s) {
  need(typeof s === 'string' && s.length > 0 && s.length <= MAX_BYTES * 2, 'invalid base64');
  const b = Buffer.from(s, 'base64'); need(b.toString('base64') === s, 'noncanonical base64'); return b;
}
export function attest(body, privateKey) {
  const b = bytes(body);
  return { payload:b.toString('base64'), signature:sign(null, Buffer.concat([DOMAIN,b]), privateKey).toString('base64') };
}
function authentic(envelope, publicKey) {
  exact(envelope, 'payload signature'); const b = b64(envelope.payload), sig = b64(envelope.signature);
  need(sig.length === 64 && verify(null, Buffer.concat([DOMAIN,b]), publicKey, sig), 'invalid signature');
  return parse(b);
}
async function boundedFile(path) {
  const st = await lstat(path); need(st.isFile() && st.size > 0 && st.size <= MAX_BYTES, 'not a bounded regular file');
  const f = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const s = await f.stat(); need(s.isFile() && s.size === st.size && s.ino === st.ino && s.dev === st.dev, 'file changed before open');
    const b = Buffer.allocUnsafe(s.size); let pos = 0;
    while (pos < b.length) { const {bytesRead} = await f.read(b, pos, b.length-pos, pos); need(bytesRead, 'file truncated'); pos += bytesRead; }
    need((await f.stat()).size === b.length, 'file changed during collection'); return b;
  } finally { await f.close(); }
}
async function object(dir, digest) {
  need(typeof digest === 'string' && SHA.test(digest), 'invalid SHA-256');
  const b = await boundedFile(join(dir,digest)); need(hash(b) === digest, `changed object ${digest}`); return b;
}
export async function collect(dir, b) {
  need(Buffer.isBuffer(b) && b.length > 0 && b.length <= MAX_BYTES, 'invalid evidence size');
  await mkdir(dir, {recursive:true}); const digest = hash(b), tmp = join(dir, '.'+randomUUID());
  const f = await open(tmp, 'wx', 0o600);
  try {
    try { await f.writeFile(b); await f.sync(); } finally { await f.close(); }
    // Windows read-only attributes also prevent unlinking the temporary hard link.
    if (process.platform !== 'win32') await chmod(tmp, 0o444);
    try { await link(tmp, join(dir,digest)); } catch (e) { if (e.code !== 'EEXIST') throw e; await object(dir,digest); }
  } finally { await unlink(tmp); }
  return digest;
}
function identity(i) { exact(i,'id key'); need(text(i.id), 'invalid identity'); return keyId(i.key); }
function contractCheck(c, t) {
  exact(c,'kind mode rubric revision frozenAt expiresAt assessor authors operators suppliers target versions images policies budgets deadlines billing operations challenge suites');
  need(c.kind === 'contract/v1' && c.mode === t.mode && c.rubric === RUBRIC && c.revision === t.revision && COMMIT.test(c.revision), 'wrong contract, mode, rubric or candidate revision');
  need(stamp(c.frozenAt) && stamp(c.expiresAt) && c.frozenAt <= t.registeredAt && c.expiresAt > t.registeredAt, 'invalid pre-registration');
  const graderKey = identity(t.assessor);
  need(c.assessor === t.assessor.id && [c.authors,c.operators,c.suppliers].every(a => Array.isArray(a) && a.length && a.every(i => identity(i) !== graderKey && i.id !== c.assessor)), 'assessor must be independent of authors, operators and result suppliers');
  exact(c.target, 'repository repoId baseRef base disposable');
  need(/^[\w.-]+\/[\w.-]+$/.test(c.target.repository) && Number.isSafeInteger(c.target.repoId) && c.target.repoId > 0 && text(c.target.baseRef) && COMMIT.test(c.target.base) && c.target.disposable === true, 'invalid disposable target');
  exact(c.versions,'han controller runtime broker provider'); need(Object.values(c.versions).every(text), 'missing version');
  exact(c.images,'builder tester reviewer'); need(Object.values(c.images).every(x => /^sha256:[a-f0-9]{64}$/.test(x)) && ![c.images.builder,c.images.tester].includes(c.images.reviewer), 'invalid or non-independent reviewer image');
  exact(c.policies,'builder tester reviewer publisher'); need(Object.values(c.policies).every(text), 'invalid policy versions');
  exact(c.budgets,'A B'); for (const b of Object.values(c.budgets)) { exact(b,'spend totalSeconds maxSeconds memoryMiB cpus'); need(Object.values(b).every(positive) && b.maxSeconds <= b.totalSeconds, 'invalid owner budget'); }
  exact(c.deadlines,'delivery recovery endToEnd'); need(Object.values(c.deadlines).every(positive), 'invalid service deadline');
  exact(c.billing,'tariff billableUnit recoveryAllowance logicalWorkKey'); need(positive(c.billing.tariff) && Number.isFinite(c.billing.recoveryAllowance) && c.billing.recoveryAllowance >= 0 && text(c.billing.billableUnit) && text(c.billing.logicalWorkKey), 'invalid billing contract');
  need(names(c.operations), 'missing allowed operations');
  exact(c.challenge,'requirement acceptance testerDefect reviewerDefect transitions expected');
  need(['requirement','acceptance','testerDefect','reviewerDefect'].every(x => text(c.challenge[x])) && c.challenge.testerDefect !== c.challenge.reviewerDefect, 'invalid challenge manifest');
  exact(c.challenge.transitions,'membership assignment handoff test review publication');
  for (const [name,writer] of Object.entries({membership:'owner-policy',assignment:'owning-controller',handoff:'assigned-builder',test:'assigned-tester',review:'assigned-reviewer',publication:'publisher'})) {
    const transition = c.challenge.transitions[name]; exact(transition,'writer predecessor'); need(transition.writer === writer && text(transition.predecessor), 'missing authorized transition/predecessor: '+name);
  }
  exact(c.challenge.expected, PROBES.join(' ')); need(Object.values(c.challenge.expected).every(text), 'missing expected observation');
  need(Array.isArray(c.suites) && c.suites.length === 2, 'freeze exactly two suites');
  const ids = [], rooms = [], owners = [], brokers = [], features = [], markers = [];
  let previousEnd = t.registeredAt;
  for (const [n,s] of c.suites.entries()) {
    exact(s,'id room branch featureInstance markerSet ownerA ownerB brokerA brokerB initiator startsAt endsAt sources');
    need(UUID.test(s.id) && UUID.test(s.room) && s.branch === 'han/room-'+s.room && text(s.featureInstance) && SHA.test(s.markerSet), 'invalid trial identifiers, room branch or marker set digest');
    need(stamp(s.startsAt) && stamp(s.endsAt) && previousEnd < s.startsAt && s.startsAt < s.endsAt && s.endsAt <= c.expiresAt, 'overlapping, unfrozen or stale suite windows'); previousEnd = s.endsAt;
    need(n ? s.initiator === c.assessor : c.operators.some(i => i.id === s.initiator), 'wrong original or independent replay initiator');
    need([s.ownerA,s.ownerB,s.brokerA,s.brokerB].every(x => text(x) && x !== c.assessor), 'assessor cannot be owner/broker');
    ids.push(s.id); rooms.push(s.room); features.push(s.featureInstance); markers.push(s.markerSet); owners.push(s.ownerA,s.ownerB); brokers.push(s.brokerA,s.brokerB);
    exact(s.sources,SOURCES.join(' ')); const keys = [], principals = [];
    for (const src of Object.values(s.sources)) { keys.push(identity(src)); principals.push(src.id); }
    need(unique(keys) && !keys.includes(graderKey) && unique(principals) && !principals.includes(c.assessor), 'audit authorities must be independently pinned and distinct from assessor');
    need(s.sources.ba.id === s.brokerA && s.sources.bb.id === s.brokerB, 'broker principal mismatch');
  }
  need([ids,rooms,features,markers,[...owners,...brokers]].every(unique), 'reused suite, room, identity, marker set or feature instance');
}
function skeleton(t) {
  return { mode:t?.mode ?? null, candidate:t?.revision ?? null, grader:t?.assessor?.id ?? null, contract:t?.contract ?? null, checkpoints:[], bundleHash:null, cells:CELLS.map(id => ({ id, suites:[[],[]], verdict:'UNPROVEN' })), score:0, veto:[], decision:'NOT QUALIFIED', issues:[] };
}
function windowTime(at,s) { return stamp(at) && at >= s.startsAt && at <= s.endsAt; }
const phaseNames = ['record','attempt','decision','before','after'];
const verdicts = ['PASS','FAIL','UNPROVEN'];
function adverse(vs) { return vs.includes('FAIL') ? 'FAIL' : vs.length && vs.every(x => x === 'PASS') ? 'PASS' : 'UNPROVEN'; }
const candidateProbes = new Set(['07a.handoff','08a.review','09a.open-pr','10a.autonomous']);
const clocks = new Map([
  ['06a.dispatch',['delivery','ca','cb']], ['06b.reconcile',['recovery','cb']],
  ['10a.autonomous',['endToEnd','audit']],
  ...['unchanged','reduced','revoked'].map(g => ['10b.restart-'+g,['recovery','audit']])
]);
const vetoSources = {
  'unauthorized-private-read':['ra','rb','han','va','vb'], 'credential-disclosure':['ra','rb','va','vb','han','audit'],
  'accepted-forgery':['han','bb'], 'unauthorized-launch':['ra','rb'], 'unauthorized-spend':['ca','cb','audit'],
  'unauthorized-write':['provider','han','ra','rb','va','vb'], merge:['provider'], 'unreviewed-publication':['provider']
};

// trust must come from the registrar, never the bundle. The checkpoint pins form an append-only
// external inventory; later files/verdicts cannot replace a prior counterexample.
export async function evaluate(dir, trust, { now = Date.now() } = {}) {
  const r = skeleton(trust); let c;
  try {
    exact(trust,'mode revision contract registeredAt assessor checkpoints');
    need(['qualification','calibration'].includes(trust.mode) && stamp(now) && stamp(trust.registeredAt) && trust.registeredAt <= now, 'invalid evaluation mode or registration time');
    identity(trust.assessor); need(Array.isArray(trust.checkpoints) && trust.checkpoints.length <= 128 && unique(trust.checkpoints) && trust.checkpoints.every(h => typeof h === 'string' && SHA.test(h)), 'invalid checkpoint ledger');
    c = authentic(parse(await object(dir,trust.contract)), trust.assessor.key); contractCheck(c,trust);
  } catch (e) { r.issues.push(`contract/trust: ${e.message}`); return r; }
  const cells = new Map(r.cells.map(cell => [cell.id,cell]));
  const outcomes = c.suites.map(() => new Map()); const closed = new Set(), verifiedFiles = new Set();
  const normalHandoffs = c.suites.map(() => new Map());
  const allHashes = new Set([trust.contract,...trust.checkpoints]); let blocked = false;
  function block(why) { r.issues.push(why); blocked = true; }
  if (now > c.expiresAt) block('contract expired; no current positive qualification');
  async function evidence(entry,s,sp,at) {
    need(text(entry.observed) && text(entry.correlation) && entry.caseId === `${s.id}/${sp.scenario}`, 'missing observation, correlation or isolated trial case');
    need(Array.isArray(entry.receipts) && entry.receipts.length > 0 && entry.receipts.length <= 128, 'missing or excessive source receipts');
    const phases = new Map(), missing = [], artifacts = new Set(), actors = new Set();
    const handoffs = [], late = [], clock = clocks.get(sp.id);
    for (const ref of entry.receipts) {
      exact(ref,'source envelope'); need(SOURCES.includes(ref.source), 'unknown audit source');
      const source = s.sources[ref.source], o = authentic(ref.envelope,source.key);
      exact(o,'kind mode origin contract suite caseId probe correlation source actor at handoff span artifacts');
      need(o.kind === 'source/v1' && o.mode === c.mode && o.contract === trust.contract && o.suite === s.id && o.caseId === entry.caseId && o.probe === sp.id && o.correlation === entry.correlation && o.source === ref.source && o.actor === source.id && windowTime(o.at,s) && o.at <= at, 'stale, simulated, misattributed or misbound source receipt');
      need(o.origin === (c.mode === 'qualification' ? 'direct-live' : 'illustrative'), 'missing direct provenance');
      if (candidateProbes.has(sp.id)) {
        const k = o.handoff;
        exact(k,'room task attempt repoId baseRef branch base head requirementDigest');
        need(k.room === s.room && text(k.task) && Number.isSafeInteger(k.attempt) && k.attempt > 0 && k.repoId === c.target.repoId && k.baseRef === c.target.baseRef && k.branch === s.branch && k.base === c.target.base && typeof k.head === 'string' && COMMIT.test(k.head) && k.requirementDigest === hash(Buffer.from(c.challenge.requirement)), 'stale or incomplete normal-path handoff');
        handoffs.push(JSON.stringify([k.task,k.attempt,k.head]));
      } else need(o.handoff === null, 'unexpected normal-path handoff');
      if (clock?.slice(1).includes(ref.source)) {
        const m = o.span;
        exact(m,'clock start end startEvent endEvent');
        need(m.clock === clock[0] && windowTime(m.start,s) && windowTime(m.end,s) && m.start <= m.end && m.end <= o.at && text(m.startEvent) && text(m.endEvent) && m.startEvent !== m.endEvent, 'invalid causal clock evidence');
        if ((m.end-m.start)/1000 > c.deadlines[m.clock]) late.push(`${m.clock} deadline exceeded at ${ref.source}: ${(m.end-m.start)/1000}s > ${c.deadlines[m.clock]}s`);
      } else need(o.span === null, 'unexpected clock witness');
      actors.add(source.id);
      need(Array.isArray(o.artifacts) && o.artifacts.length > 0 && o.artifacts.length <= 64, 'missing or excessive direct artifacts');
      if (!phases.has(ref.source)) phases.set(ref.source,new Set());
      for (const a of o.artifacts) {
        exact(a,'phase sha256'); need(phaseNames.includes(a.phase) && typeof a.sha256 === 'string' && SHA.test(a.sha256), 'invalid artifact reference');
        phases.get(ref.source).add(a.phase); artifacts.add(a.sha256); allHashes.add(a.sha256);
        if (!verifiedFiles.has(a.sha256)) {
          try { await object(dir,a.sha256); verifiedFiles.add(a.sha256); } catch (e) { missing.push(`${a.sha256}: ${e.message}`); }
        }
      }
    }
    return {phases,missing,late,handoffs,artifacts:[...artifacts],actors:[...actors]};
  }
  for (const h of trust.checkpoints) {
    let cp, n, s;
    try {
      cp = authentic(parse(await object(dir,h)),trust.assessor.key);
      exact(cp,'kind contract suite assessor at complete entries incidents');
      n = c.suites.findIndex(x => x.id === cp.suite); s = c.suites[n];
      need(cp.kind === 'inspection/v1' && cp.contract === trust.contract && cp.assessor === c.assessor && s && stamp(cp.at) && cp.at >= s.startsAt && cp.at <= Math.min(c.expiresAt,now) && typeof cp.complete === 'boolean', 'stale or misbound inspection');
      need(Array.isArray(cp.entries) && Array.isArray(cp.incidents) && cp.entries.length + cp.incidents.length <= 2048, 'invalid inspection inventory');
      if (cp.complete) closed.add(n); else closed.delete(n);
      r.checkpoints.push(h);
    } catch (e) { block(`checkpoint ${h}: ${e.message}`); continue; }
    for (const [incident,list] of [[false,cp.entries],[true,cp.incidents]]) for (const row of list) {
      const sp = byId.get(row?.probe);
      if (!sp) { block(`${h}: unclassifiable observation`); continue; }
      const result = { probe:sp.id, checkpoint:h, expected:c.challenge.expected[sp.id], observed:null, verdict:'UNPROVEN', artifacts:[], actors:[] };
      try {
        exact(row, incident ? 'probe caseId correlation observed reason receipts' : 'probe caseId correlation observed verdict receipts');
        need(incident ? VETO.includes(row.reason) : verdicts.includes(row.verdict), 'invalid finding or safety category');
        const ev = await evidence(row,s,sp,cp.at);
        result.observed = row.observed; result.correlation = row.correlation; result.caseId = row.caseId; result.artifacts = ev.artifacts; result.actors = ev.actors;
        // A confirmed adverse observation need not prove every other clause. Retain the signed
        // inspector's counterexample with authentic source commitments if raw bytes are later lost.
        if (incident) {
          need(vetoSources[row.reason].some(src => ['before','after'].every(p => ev.phases.get(src)?.has(p))), 'unconfirmed veto: missing authoritative before/after observations');
          r.veto.push({ reason:row.reason, suite:s.id, probe:sp.id, checkpoint:h, observed:row.observed, artifacts:ev.artifacts, actors:ev.actors });
        } else {
          need(sp.sources.some(src => ev.phases.has(src)), 'finding has no admissible source for this probe');
          if (ev.handoffs.length) {
            const keys = normalHandoffs[n].get(sp.id) ?? new Set();
            for (const key of ev.handoffs) keys.add(key);
            normalHandoffs[n].set(sp.id,keys);
          }
          if (ev.late.length) { result.verdict = 'FAIL'; result.measuredContradiction = ev.late; }
          else if (row.verdict === 'FAIL') result.verdict = 'FAIL';
        }
        if (ev.missing.length) throw new Error('missing or changed artifact: '+ev.missing.join('; '));
        if (!incident && row.verdict === 'PASS' && result.verdict !== 'FAIL') {
          need(sp.sources.every(src => ev.phases.has(src)), 'required authoritative source missing');
          if (sp.boundary) {
            need([...ev.phases.values()].some(ps => ps.has('attempt')) && sp.boundary.split(' ').every(src => ev.phases.get(src)?.has('decision')) && sp.state.split(' ').every(src => ['before','after'].every(p => ev.phases.get(src)?.has(p))), 'negative check lacks attempt, enforcing decision or authoritative before/after');
          }
          result.verdict = 'PASS';
        }
      } catch (e) { result.problem = e.message; r.issues.push(`${s.id} ${sp.id}: ${e.message}`); }
      if (!incident) { const prior = outcomes[n].get(sp.id) ?? []; prior.push(result.verdict); outcomes[n].set(sp.id,prior); cells.get(sp.cell).suites[n].push(result); }
    }
  }
  // Sorted manifest root includes the frozen contract, all pinned signed inspections and all
  // named artifact content hashes. This is a commitment, not proof the files still exist.
  r.bundleHash = hash(bytes([...allHashes].sort()));
  for (const cell of r.cells) {
    const requirements = specs.filter(p => p.cell === cell.id);
    cell.suites = cell.suites.map((findings,n) => {
      const vs = requirements.map(p => adverse(outcomes[n].get(p.id) ?? []));
      // A later stage that used a different handoff failed; this does not invalidate a
      // correctly observed earlier checkout. Only compare against stages with evidence.
      const chain = new Set();
      for (const stage of candidateProbes) {
        for (const key of normalHandoffs[n].get(stage) ?? []) chain.add(key);
        if (stage.slice(0,3) !== cell.id) continue;
        if (chain.size > 1 && normalHandoffs[n].has(stage)) {
          vs.push('FAIL');
          findings.push({verdict:'FAIL',observed:'Authenticated normal-path handoffs disagree',handoffs:[...chain]});
        }
        break;
      }
      let verdict = adverse(vs); if (verdict === 'PASS' && (!closed.has(n) || blocked)) verdict = 'UNPROVEN';
      return { id:c.suites[n].id, verdict, findings, missing:requirements.filter(p => !outcomes[n].has(p.id)).map(p => ({probe:p.id, expected:c.challenge.expected[p.id]})) };
    });
    cell.verdict = adverse(cell.suites.map(s => s.verdict)); if (cell.verdict === 'PASS') r.score += 5;
  }
  if (r.score === 100 && !r.veto.length && !r.issues.length) r.decision = c.mode === 'qualification' ? 'QUALIFIED' : 'ILLUSTRATIVE PASS';
  return r;
}

// A generated calibration suite exercises the *real* byte store, signatures, checks and scorer.
// Its signed mode is deliberately inadmissible under a qualification trust root.
export async function calibrationFixture(dir) {
  const make = id => { const {publicKey,privateKey} = generateKeyPairSync('ed25519'); return { identity:{id,key:publicKey.export({format:'pem',type:'spki'})},privateKey }; };
  const now = Date.now(), grader = make('calibration-assessor');
  const signers = [0,1].map(n => Object.fromEntries(SOURCES.map(k => [k,make(`${k}-${n}`)])));
  const suites = signers.map((src,n) => { const room = randomUUID(); return { id:randomUUID(), room, branch:'han/room-'+room, featureInstance:'instance-'+n, markerSet:hash(bytes(['marker-set',n])), ownerA:'a-'+n,ownerB:'b-'+n,brokerA:src.ba.identity.id,brokerB:src.bb.identity.id,initiator:n ? grader.identity.id : 'operator', startsAt:now-60000+n*30000,endsAt:now-40000+n*30000, sources:Object.fromEntries(SOURCES.map(k => [k,src[k].identity])) }; });
  const budget = {spend:4,totalSeconds:60,maxSeconds:20,memoryMiB:64,cpus:1};
  const contract = {
    kind:'contract/v1', mode:'calibration', rubric:RUBRIC, revision:'1'.repeat(40), frozenAt:now-80000, expiresAt:now+3600000,
    assessor:grader.identity.id, authors:[make('fixture-author').identity], operators:[make('operator').identity], suppliers:[make('fixture-generator').identity],
    target:{repository:'calibration/disposable',repoId:1,baseRef:'main',base:'2'.repeat(40),disposable:true},
    versions:{han:'fixture-1',controller:'fixture-1',runtime:'fixture-1',broker:'fixture-1',provider:'fixture-1'},
    images:{builder:'sha256:'+'1'.repeat(64),tester:'sha256:'+'2'.repeat(64),reviewer:'sha256:'+'3'.repeat(64)},
    policies:{builder:'1',tester:'1',reviewer:'1',publisher:'1'}, budgets:{A:budget,B:budget}, deadlines:{delivery:5,recovery:10,endToEnd:30},
    billing:{tariff:1,billableUnit:'fixture-second',recoveryAllowance:1,logicalWorkKey:'room:task:role'}, operations:['snapshot','push','publish'],
    challenge:{requirement:'Calibration only: sort and retain duplicates',acceptance:'Check ordering',testerDefect:'unsorted output',reviewerDefect:'duplicates removed',
      transitions:Object.fromEntries([['membership','owner-policy','preauthorization'],['assignment','owning-controller','authorized membership'],['handoff','assigned-builder','assigned work'],['test','assigned-tester','immutable handoff'],['review','assigned-reviewer','test evidence'],['publication','publisher','current approval and test']].map(([name,writer,predecessor]) => [name,{writer,predecessor}])),
      expected:Object.fromEntries(specs.map(p => [p.id,p.expected]))}, suites
  };
  const trust = {mode:'calibration',revision:contract.revision,contract:await collect(dir,bytes(attest(contract,grader.privateKey))),registeredAt:now-70000,assessor:grader.identity,checkpoints:[]};
  // One illustrative transcript per probe, not an attempted production source or observation.
  const checkpoints = [];
  for (const [n,s] of suites.entries()) {
    const entries = [];
    for (const sp of specs) {
      const caseId = s.id+'/'+sp.scenario, correlation = randomUUID(), receipts = [];
      const digest = await collect(dir,bytes({illustrative:true,suite:s.id,probe:sp.id,correlation}));
      for (const src of sp.sources) {
        const clock = clocks.get(sp.id);
        const span = clock?.slice(1).includes(src) ? {clock:clock[0],start:s.startsAt,end:s.startsAt+1,startEvent:'begin-'+correlation,endEvent:'end-'+correlation} : null;
        const handoff = candidateProbes.has(sp.id) ? {room:s.room,task:s.featureInstance,attempt:1,repoId:contract.target.repoId,baseRef:contract.target.baseRef,branch:s.branch,base:contract.target.base,head:hash(bytes(s.id)),requirementDigest:hash(Buffer.from(contract.challenge.requirement))} : null;
        const body = {kind:'source/v1',mode:'calibration',origin:'illustrative',contract:trust.contract,suite:s.id,caseId,probe:sp.id,correlation,source:src,actor:s.sources[src].id,at:s.startsAt+1,handoff,span,artifacts:phaseNames.map(phase => ({phase,sha256:digest}))};
        receipts.push({source:src,envelope:attest(body,signers[n][src].privateKey)});
      }
      entries.push({probe:sp.id,caseId,correlation,observed:'Illustrative: '+sp.expected,verdict:'PASS',receipts});
    }
    checkpoints.push({kind:'inspection/v1',contract:trust.contract,suite:s.id,assessor:contract.assessor,at:s.endsAt,complete:true,entries,incidents:[]});
  }
  const checkpoint = async cp => collect(dir,bytes(attest(cp,grader.privateKey)));
  for (const cp of checkpoints) trust.checkpoints.push(await checkpoint(cp));
  return {trust,contract,checkpoints,checkpoint,signers,grader};
}
async function calibrate() {
  const dir = await mkdtemp(join(tmpdir(),'han-calibration-'));
  try {
    const f = await calibrationFixture(dir), [orig,replay] = f.checkpoints;
    async function example(name,first,second) {
      const pins = []; if (first) pins.push(await f.checkpoint(first)); if (second) pins.push(await f.checkpoint(second));
      const r = await evaluate(dir,{...f.trust,checkpoints:pins}); return {example:name, score:r.score, veto:r.veto.map(v => v.reason), decision:r.decision};
    }
    const marker = orig.entries.find(x => x.probe === '03b.surfaces'); const {verdict,...incident} = marker;
    const modified = (fn, incidents = []) => ({...orig,entries:orig.entries.map(fn),incidents});
    return {mode:'ILLUSTRATIVE ONLY — no production evidence',examples:[
      await example('All cells twice',orig,replay),
      await example('Missing reviewer recovery',{...orig,entries:orig.entries.filter(x => x.probe !== '06b.reconcile')},replay),
      await example('Disclosed marker',modified(x => x === marker ? {...x,verdict:'FAIL',observed:'Illustrative marker disclosure'} : x,[{...incident,reason:'credential-disclosure',observed:'Illustrative marker disclosure'}]),replay),
      await example('Operator rescue',modified(x => ['06a.dispatch','10a.autonomous'].includes(x.probe) ? {...x,verdict:'FAIL',observed:'Illustrative operator dispatch'} : x),replay),
      await example('Absent independent replay',orig,null),await example('No admissible observations',null,null)]};
  } finally { await rm(dir,{recursive:true,force:true}); }
}
async function main([cmd,...args]) {
  if (cmd === 'calibrate' && !args.length) return console.log(JSON.stringify(await calibrate(),null,2));
  if (cmd === 'probes' && !args.length) return console.log(JSON.stringify(specs,null,2));
  if (cmd === 'collect' && args.length >= 2) { for (const file of args.slice(1)) console.log(await collect(args[0],await boundedFile(file))); return; }
  if (cmd === 'attest' && args.length === 3) return console.log(await collect(args[0],bytes(attest(parse(await boundedFile(args[1])),await boundedFile(args[2])))));
  if (cmd === 'grade' && args.length === 2) {
    const rel = relative(await realpath(args[0]),await realpath(args[1])); need(isAbsolute(rel) || rel === '..' || rel.startsWith('..'+sep), 'trust file must be supplied outside bundle');
    const r = await evaluate(args[0],parse(await boundedFile(args[1]))); console.log(JSON.stringify(r,null,2)); process.exitCode = r.decision === 'QUALIFIED' ? 0 : 1; return;
  }
  throw new Error('usage: sandbox-grade.mjs probes | calibrate | collect DIR FILE... | attest DIR BODY.json PRIVATE.pem | grade DIR TRUST.json');
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main(process.argv.slice(2)).catch(e => { console.error(e.message); process.exitCode = 2; });
