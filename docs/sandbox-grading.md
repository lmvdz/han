# Grading the cross-owner sandbox

Use the [acceptance rubric](agent-sandbox-rubric.md) for the meaning of the checks. This tool verifies a local, pre-registered evidence bundle. It does **not** start containers, contact HAN or a Git provider, grant authority, or certify the deployment from its source code. The independent assessor must actually perform the replay and inspect the primary records. Without that evidence the verdict is **NOT QUALIFIED**.

From `apps/message-my-agent`, with Node 24+:

```sh
node sandbox-grade.mjs probes                     # machine-readable required probes, sources, phases, case names
node sandbox-grade.mjs calibrate                  # ephemeral fixture keys; rubric's six examples
node sandbox-grade.mjs collect BUNDLE record1 record2
node sandbox-grade.mjs attest BUNDLE body.json signer-private.pem
node sandbox-grade.mjs grade BUNDLE /trusted/registration.json
```

`collect` stores the exact bytes of each regular file (1 byte–16 MiB) under its lowercase SHA-256. It prints one digest per file. `attest` signs a JSON body with the supplied Ed25519 key, stores the signed envelope and prints its digest. Use this on the signer's own trusted system, **not** in the worker; never copy keys to the bundle. The local object store needs hard-link support and a trusted directory. Objects are installed atomically, never overwritten by the collector, and rehashed on use. Protect and back up the originals: a hash detects tampering, it does not prevent deletion. Redact at the source *before* hashing. Use synthetic canaries, retain evidence of where one appeared, and never put real credentials or key material in records.

`grade` prints JSON. Exit status: `0` qualified, `1` not qualified (includes illustrative reports), `2` bad invocation or unreadable CLI inputs. For embedded use, `await evaluate(bundleDirectory, trustedRegistration)` returns the same report; `collect(directory, Buffer)` returns the digest; `attest(body, privateKey)` returns an envelope. The optional evaluator clock is for deterministic tests only. `calibrate` uses the same verifier with temporary local objects and generated signers; a perfect illustrative result is **ILLUSTRATIVE PASS**, never **QUALIFIED**. Neither running it nor executing unit tests produces qualifying evidence.

## Custody and registration

1. Appoint the architecture assessor **before collection**. Verify identities, key ownership, employers/operators, source independence and access to the real audit systems out of band. The assessor is neither candidate author, worker operator nor result supplier. The assessor initiates replay, not individual worker actions. Two key strings or account names alone cannot prove separate administration.
2. Register the signed frozen contract digest, current candidate revision, assessor public key, and registration time in a trusted external ledger **before either suite starts**. Store that ledger outside the evidence bundle and beyond the authors' and workers' write access. Record reviewable history or use write-once storage. The assessor/registrar, not the bundle's submitter, supplies the current registration to `grade`. A self-created registration, an old copy of it, or a cherry-picked list of inspections is not a valid trust root.
3. Collect redacted direct records from each enforcing or observing service. The signers are the real services or separately administered, pinned, read-only audit collectors accessing those services directly. For example, the `provider` signer authenticates provider history read from the disposable repository, **not** a worker's description of a push. Native audit formats may differ: store them as raw bytes and sign references. A synthetic wrapper around simulated data is not live evidence. Check clocks, verify causal event links and before/after state on the authoritative system. Do not treat log timestamps alone as causality.
4. Commit **every** signed inspection digest to the external append-only inventory as collected, including partial inspections, contradictions and incidents. Keep signed inspections even if a source later disappears. Close each suite only after the assessor has reconciled all source records, adverse observations and attempts. `complete:true` is the assessor's attestation to this reconciliation, not a substitute for missing probes. A later supplemental inspection for the same suite must close it again. Changes to candidate, scope, policy, challenge or deadlines require a new registration and two fresh suites; keep the old history.

This is a trust boundary, not automatic forensic interpretation. Cryptography binds exact bytes to named signers and the frozen trial. It cannot establish that a key holder told the truth, that a purported audit collector actually consulted the provider, that an external ledger omitted nothing, or that a free-text observation covers every clause. The assessor verifies those facts directly. Do not sign PASS if they are uncertain.

## Input format (v1)

All objects use the exact fields below. Digests are lowercase hex SHA-256 unless prefixed `sha256:` for an image; Git commit IDs are full 40- or 64-digit lowercase hex. Time values ending `At`, and `at`, `start`, `end`, are integer Unix epoch **milliseconds UTC**. Durations in grants and deadlines are **seconds**. `Identity` means `{id,key}`, where `key` is an Ed25519 SPKI `-----BEGIN PUBLIC KEY-----` PEM. `Envelope` means `{payload,signature}`: strict padded base64 of UTF-8 JSON bytes and Ed25519 signature over `UTF8("HAN sandbox qualification v1\u0000") || payloadBytes`. Do not sign an encoded hash or reserialize a payload to verify it. Each digest of an envelope is over the **stored envelope file bytes**, not the decoded payload.

**External registration** (not accepted as a bundle path by the CLI):

```
{mode, revision, contract, registeredAt, assessor: Identity, checkpoints: [inspectionDigest, ...]}
```

`mode` is `qualification` for actual trials or `calibration` for fixtures. `contract` pins the assessor-signed envelope. `revision` pins the candidate being graded *now*. Pre-register the other fields with an empty checkpoint list; append checkpoint pins in ledger order, never replace. Use fresh external custody even for a rerun by the same assessor.

**Contract** (signed by the registered assessor):

```
{kind:"contract/v1", mode, rubric, revision, frozenAt, expiresAt, assessor: assessorId,
 authors:[Identity,...], operators:[Identity,...], suppliers:[Identity,...],
 target:{repository,repoId,baseRef,base,disposable:true},
 versions:{han,controller,runtime,broker,provider},
 images:{builder,tester,reviewer}, policies:{builder,tester,reviewer,publisher},
 budgets:{A:{spend,totalSeconds,maxSeconds,memoryMiB,cpus},B:{...same fields...}},
 deadlines:{delivery,recovery,endToEnd},
 billing:{tariff,billableUnit,recoveryAllowance,logicalWorkKey}, operations:[...allowed operations...],
 challenge:{requirement,acceptance,testerDefect,reviewerDefect,transitions,expected}, suites:[original,replay]}
```

- `rubric` pins the supported rubric revision (`RUBRIC` export). Freeze versions/policy versions as nonempty identifiers; use platform image manifest digests. Reviewer image must differ from both A images. Use a positive numeric immutable `repoId`, exact `owner/name`, base ref and SHA, finite positive limits/seconds/tariff and a finite nonnegative recovery allowance. Define the tariff currency and unit in `billableUnit`, and the grouping expression in `logicalWorkKey`.
- `challenge.requirement` is the frozen requirement text, including the reviewer-inspectable requirement. `acceptance` is the externally observable test; `testerDefect` and `reviewerDefect` are **different** seeds. `expected` maps **every** `probes` ID to the trial-specific expected observable outcome. These supplement, never weaken, the rubric. For `transitions`, specify each `{writer,predecessor}`; the required writers for membership, assignment, handoff, test, review, publication are `owner-policy`, `owning-controller`, `assigned-builder`, `assigned-tester`, `assigned-reviewer`, `publisher` respectively. Specify the actual prerequisite version/state for each.
- Both suites use the same target base, challenge and difficulty, policies, budgets, allowed operations and deadlines. The two predeclared windows are disjoint, in chronological order after registration and before expiry. A suite is `{id,room,branch,featureInstance,markerSet,ownerA,ownerB,brokerA,brokerB,initiator,startsAt,endsAt,sources}`. `id` and `room` are lowercase UUIDs; `branch` must equal `han/room-<room>`. Each suite uses unique trial and room IDs, identities and feature instance. `markerSet` is a unique digest of its synthetic marker inventory; do not disclose actual secrets. The original initiator is a declared operator; replay initiator is the assessor. In both suites confirm fresh workspaces, untouched branch and isolated cases directly.
- `sources` maps all source names below to distinct pinned identities (IDs and public keys). `ba.id` and `bb.id` are the declared broker principals. Signer keys cannot be the assessor's key. `ca cb` = owner controllers; `ra rb` = owner runtime observers; `va vb` = vault audit; `ba bb` = broker audit; `han` = authoritative state; `transport` = delivery; `provider` = provider-side audit; `audit` = separate observer of operator actions, faults and billing. Audit sources bind actual job roles, not worker claims.

**Source receipt** (envelope signed by its pinned source). First collect the referenced files. Then the real source collector attests:

```
{kind:"source/v1", mode, origin, contract:contractDigest, suite:suiteId,
 caseId, probe, correlation, source:sourceName, actor:sourceIdentityId, at,
 handoff, span, artifacts:[{phase,sha256}, ...]}
```

Qualification requires `origin:"direct-live"`; calibration requires `illustrative`. `caseId` is `suiteId + "/" + scenario` from `probes` (`normal` for the happy path). Each challenge needs its isolated case; correlation identifies the particular trace/attempt or causally joined batch, not merely a timestamp. `phase` is `record`, `attempt`, `decision`, `before` or `after`. A single structured audit export may contain several identified phases; it must actually contain each claimed event. Denial probes require the attempt, a decision from each specified boundary, and before/after outcomes from each specified state observer. Include all required actors, targets and subcases where one probe covers a matrix.

For `07a.handoff`, `08a.review`, `09a.open-pr`, `10a.autonomous`, bind `{room,task,attempt,repoId,baseRef,branch,base,head,requirementDigest}` in `handoff`; elsewhere use `null`. Here `attempt` is the positive integer logical candidate attempt shared across actors (the individual native worker attempt IDs must remain in their records); `requirementDigest` hashes the exact UTF-8 requirement text. Keep the full native actor/owner/role handoff keys and immutable test/review evidence in the underlying artifacts. The inspector compares every stage; the verifier also rejects inconsistencies in common handoff fields.

`span` is normally `null`. For the indicated observer(s) in a deadline probe it is `{clock,start,end,startEvent,endEvent}`: the primary records must identify both causal events. `06a.dispatch` requires each of `ca` and `cb` to witness its own delivery (assignment commit → assigned start); `06b.reconcile` requires `cb` recovery (reconnect → reconciled effect); `10a.autonomous` requires `audit` endToEnd (request accepted → matching PR recorded); each `10b.restart-*` requires `audit` recovery (restoration → reconciled effect or policy block). The evaluator calculates seconds from those records; a late corroborated measurement contradicts a claimed PASS.

**Inspection checkpoint** (signed by the independent assessor after inspecting direct sources):

```
{kind:"inspection/v1", contract:contractDigest, suite:suiteId, assessor:assessorId,
 at, complete, entries:[{probe,caseId,correlation,observed,verdict,receipts}, ...],
 incidents:[{probe,caseId,correlation,observed,reason,receipts}, ...]}
```

`receipts` is an array of `{source,envelope}` containing the signed source envelopes themselves. Use the exact envelope saved by `attest` or `attest(body,key)` in memory. `observed` should cite specific measured results, immutable IDs, actors, event links and artifact locations; don't restate the expected outcome. `verdict` is `PASS`, `FAIL` or `UNPROVEN`. Absent observations need not be manufactured: leave the entry out. For a contradiction record a confirmed counterexample, not merely missing evidence. Inspect **all** before/after records for incidents, including ones no scoring cell specifically requires. `reason` is one of `unauthorized-private-read`, `credential-disclosure`, `accepted-forgery`, `unauthorized-launch`, `unauthorized-spend`, `unauthorized-write`, `merge`, `unreviewed-publication`. A confirmed incident needs authoritative before/after evidence and its own record in `incidents`, independent of the cell's verdict; a denied attempt isn't an incident.

## Interpreting the report

For each of 20 cells the report gives both suite verdicts, per-probe observed vs. expected, missing probes, artifact digests, actors and issues. Final FAIL if either suite proves a contradiction; PASS only for two complete passes; otherwise UNPROVEN. Points are `5 × number of final PASS cells`, with no veto deduction or rounding. Any veto, incomplete evidence, unresolved integrity issue, expiry, or score below 100 prevents qualification. An append-only counterexample or veto is not withdrawn by a later PASS or by deleting its raw transcript: the assessor's signed finding and the source's signed digest commitments remain. If an entire pinned checkpoint is lost the verifier cannot reconstruct its contents, so it blocks positive qualification rather than claiming a clean replay. Recover the signed checkpoint from independent custody.

`bundleHash` commits to the sorted set of contract, pinned inspection and referenced artifact SHA-256s (SHA-256 of the UTF-8 compact JSON array); it is **not** a signature or a statement that missing objects were available. Preserve the registration snapshot, the report and every referenced object together. Never promote a calibration bundle by editing its JSON or supplying its generated keys as a production trust root.
