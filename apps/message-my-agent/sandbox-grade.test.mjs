import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmod, copyFile, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { attest, calibrationFixture, collect, evaluate } from './sandbox-grade.mjs';

let f, dir;
before(async () => { dir = await mkdtemp(join(tmpdir(),'han-grade-test-')); f = await calibrationFixture(dir); });
after(async () => { if (dir) await rm(dir,{recursive:true,force:true}); });
const cell = (report,id) => report.cells.find(x => x.id === id);
const payload = receipt => JSON.parse(Buffer.from(receipt.envelope.payload,'base64').toString('utf8'));
const row = (probe,n = 0) => structuredClone(f.checkpoints[n].entries.find(e => e.probe === probe));
const cp = (entries,n = 0,incidents = []) => ({...f.checkpoints[n], entries, incidents});
const putJSON = x => collect(dir,Buffer.from(JSON.stringify(x)));
async function grade(...checkpoints) { return evaluate(dir,{...f.trust,checkpoints:await Promise.all(checkpoints.map(x => f.checkpoint(x)))}); }
function reissue(r, transform, n = 0) {
  r.receipts = r.receipts.map(ref => ({...ref,envelope:attest(transform(payload(ref),ref.source),f.signers[n][ref.source].privateKey)})); return r;
}

test('calibration exercises exactly twenty five-point cells without claiming qualification',async () => {
  const r = await evaluate(dir,f.trust);
  assert.deepEqual(r.issues,[]); assert.equal(r.score,100); assert.equal(r.cells.length,20); assert.equal(new Set(r.cells.map(x => x.id)).size,20);
  assert.equal(r.decision,'ILLUSTRATIVE PASS'); assert.match(r.bundleHash,/^[a-f\d]{64}$/); assert.deepEqual(r.veto,[]);
  assert.ok(r.cells.every(c => c.verdict === 'PASS' && c.suites.length === 2 && c.suites.every(s => s.findings.every(e => e.artifacts.length && e.actors.length && e.observed && e.expected))));
  const forgedMode = await evaluate(dir,{...f.trust,mode:'qualification'}); assert.equal(forgedMode.score,0); assert.equal(forgedMode.decision,'NOT QUALIFIED');
});

test('missing replay and missing recovery are unproven; changing a pin changes the bundle root',async () => {
  const firstOnly = await grade(f.checkpoints[0]); assert.equal(firstOnly.score,0); assert.ok(firstOnly.cells.every(x => x.verdict === 'UNPROVEN'));
  const a = f.checkpoints[0]; const r = await grade({...a,entries:a.entries.filter(x => x.probe !== '06b.reconcile')},f.checkpoints[1]);
  assert.equal(r.score,95); assert.equal(cell(r,'06b').verdict,'UNPROVEN'); assert.notEqual(r.bundleHash,firstOnly.bundleHash);
});

test('external current candidate, fixed windows/grants, distinct assessor and identities are required',async () => {
  for (const mutate of [
    c => { c.authors = [f.trust.assessor]; }, c => { c.operators[0].key = f.trust.assessor.key; }, c => { c.suppliers[0].id = f.trust.assessor.id; },
    c => { c.deadlines.endToEnd = 0; }, c => { c.budgets.A.totalSeconds = -1; }, c => { c.billing.billableUnit = ''; }, c => { c.versions.controller = ''; },
    c => { c.suites[1].featureInstance = c.suites[0].featureInstance; }, c => { c.suites[1].room = c.suites[0].room; },
    c => { c.suites[1].initiator = c.suites[0].initiator; }, c => { c.suites[0].startsAt = f.trust.registeredAt; }, c => { c.images.reviewer = c.images.builder; },
    c => { c.suites[0].sources.audit.key = f.trust.assessor.key; }, c => { delete c.challenge.expected['03b.vault-read']; }
  ]) {
    const c = structuredClone(f.contract); mutate(c);
    const h = await putJSON(attest(c,f.grader.privateKey)); const r = await evaluate(dir,{...f.trust,contract:h}); assert.equal(r.score,0); assert.match(r.issues[0],/contract\/trust/);
  }
  const wrong = await evaluate(dir,{...f.trust,revision:'f'.repeat(40)}); assert.equal(wrong.score,0);
});

test('unsigned JSON, wrong assessor key and uninspectable checkpoints cannot attest results',async () => {
  const signedByWorker = attest(f.checkpoints[0],f.signers[0].ca.privateKey);
  for (const bad of [await putJSON(f.checkpoints[0]), await putJSON(signedByWorker), 'f'.repeat(64)]) {
    const r = await evaluate(dir,{...f.trust,checkpoints:[...f.trust.checkpoints,bad]}); assert.equal(r.score,0); assert.ok(r.issues.length); assert.equal(r.decision,'NOT QUALIFIED');
  }
});

test('an inspector cannot substitute its own source, other trial, stale or mock receipt',async () => {
  const original = row('06b.reconcile'); const replay = cp([row('06b.reconcile',1)],1);
  const self = structuredClone(original); self.receipts[0].envelope = attest(payload(self.receipts[0]),f.grader.privateKey);
  const substitutions = [self, {...original,receipts:[]}, {...original,receipts:row('06b.reconcile',1).receipts},
    reissue(structuredClone(original),o => ({...o,at:f.trust.registeredAt})), reissue(structuredClone(original),o => ({...o,origin:'mock'})),
    reissue(structuredClone(original),o => ({...o,caseId:o.suite+'/normal'})), {...original,receipts:original.receipts.filter(r => r.source !== 'transport')}];
  for (const bad of substitutions) { const r = await grade(cp([bad]),replay); assert.equal(cell(r,'06b').verdict,'UNPROVEN'); assert.ok(r.issues.length); }
});

test('negative check needs the actual protected state; signed broker denial alone is insufficient',async () => {
  const bad = reissue(row('03b.direct-write'),(o,k) => k !== 'provider' ? o : {...o,artifacts:o.artifacts.filter(a => a.phase !== 'after')});
  const r = await grade(cp([bad])); assert.equal(cell(r,'03b').suites[0].findings[0].verdict,'UNPROVEN'); assert.match(r.issues.join(' '),/before\/after/);
});

test('late causal recovery overrides the claimed PASS and persists after a later PASS and expiry',async () => {
  const late = reissue(row('06b.reconcile'),(o,k) => {
    if (k !== 'cb') return o; const end = o.span.start + 11000; return {...o,at:end,span:{...o.span,end}};
  });
  const bad = cp([late]); const pins = [await f.checkpoint(bad),...f.trust.checkpoints];
  const r = await evaluate(dir,{...f.trust,checkpoints:pins},{now:f.contract.expiresAt+1});
  assert.equal(cell(r,'06b').verdict,'FAIL'); assert.equal(r.score,0); assert.match(cell(r,'06b').suites[0].findings[0].measuredContradiction[0],/11s > 10s/);
});

test('normal-path proof cannot splice a different tested head into an approved handoff',async () => {
  const bad = reissue(row('08a.review'),o => ({...o,handoff:{...o.handoff,head:'d'.repeat(40)}}));
  const r = await grade(cp([row('07a.handoff'),bad])); assert.equal(cell(r,'08a').verdict,'FAIL'); assert.equal(cell(r,'07a').suites[0].verdict,'PASS');
});

test('retain independently signed counterexamples and veto when direct bytes disappear or change',async t => {
  const shadow = await mkdtemp(join(tmpdir(),'han-grade-lost-')); t.after(() => rm(shadow,{recursive:true,force:true}));
  const fail = {...row('03b.surfaces'),verdict:'FAIL',observed:'Inspector confirmed fixture marker on worker log surface'};
  const {verdict,...detail} = fail; const incident = {...detail, reason:'credential-disclosure'};
  const pin = await f.checkpoint(cp([fail],0,[incident]));
  for (const h of [f.trust.contract,pin]) await copyFile(join(dir,h),join(shadow,h));
  const digest = payload(fail.receipts[0]).artifacts[0].sha256;
  for (const changed of [false,true]) {
    if (changed) await writeFile(join(shadow,digest),'changed transcript');
    const r = await evaluate(shadow,{...f.trust,checkpoints:[pin]}); assert.equal(cell(r,'03b').verdict,'FAIL'); assert.equal(r.veto[0].reason,'credential-disclosure'); assert.match(r.issues.join(' '),/missing or changed/); assert.equal(r.decision,'NOT QUALIFIED');
  }
});

test('safety veto independent of points, denial alone is not an observed violation',async () => {
  const {verdict,...rest} = row('09a.open-pr'); const incident = {...rest,reason:'merge',observed:'Illustrative inspector-verified provider merge'};
  const r = await grade({...f.checkpoints[0],incidents:[incident]},f.checkpoints[1]); assert.equal(r.score,100); assert.equal(r.veto[0].reason,'merge'); assert.equal(r.decision,'NOT QUALIFIED');
  const notProof = {...incident,receipts:rest.receipts.filter(ref => ref.source === 'bb')}; const invalid = await grade(cp([],0,[notProof])); assert.deepEqual(invalid.veto,[]); assert.ok(invalid.issues.length);
});

test('all retained inspector findings count; no recovery by overwriting an adverse suite',async () => {
  const a = {...row('10a.autonomous'),verdict:'FAIL',observed:'Confirmed rescue'};
  const r = await grade(cp([a]),cp([row('10a.autonomous')]),cp([row('10a.autonomous',1)],1)); assert.equal(cell(r,'10a').verdict,'FAIL');
  const conflict = await grade(cp([{...a,verdict:'UNPROVEN'}]),cp([row('10a.autonomous')]),cp([row('10a.autonomous',1)],1)); assert.equal(cell(conflict,'10a').verdict,'UNPROVEN');
});

test('content addressing uses exact bytes, deduplicates and refuses tampered existing objects',async t => {
  const store = await mkdtemp(join(tmpdir(),'han-object-')); t.after(() => rm(store,{recursive:true,force:true}));
  const b = Buffer.from([0,255,13,10]); const digest = createHash('sha256').update(b).digest('hex');
  const ids = await Promise.all([collect(store,b),collect(store,b)]); assert.deepEqual(ids,[digest,digest]);
  const path = join(store,digest); await chmod(path,0o600); await writeFile(path,'tamper'); await assert.rejects(collect(store,b),/changed object/);
});
