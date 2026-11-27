# Goal rounds: HAN end state, graded by an independent reviewer

Each round: build, measure (raw results under `round-N/`), a fresh read-only reviewer grades against the fixed rubric
(goal §3) and the journey (goal §4). Stop condition: total > 90, every section ≥ 85, gate and safety floor passed, no open
critical or major defects, confirmed by a second reviewer.

| Round | Total | Perf | Ext | Scal | Mod | Gate | Floor | Critical/major | Commits |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 47.58 | 50.6 | 51.2 | 38.3 | 50.2 | pass | pass | 0 / 14 | 23931f8 … c0eb54e |
| 2 | 0 (62.17 ungated) | 57.3 | 69.5 | 59.6 | 62.2 | not run | pass | 3 / 14 | 751452c … c336ef1 |

## Round 1 notes

- Built: invite by link (G1), node hang fix (B4), passkey approvals (P-18), trust levels, han-talk, credits ledger,
  agent cards, Agent37 provider, team relay, web face, gatekeeper, han cloud, HAN merge queue, replay verifier; the
  journey ran green live (evidence `round-1/journey-20261124T204533Z.json`), and the reviewer ran it green again (PR #3).
- Review: `round-1/review.json`. Largest gaps: snapshots/replay at scale (S3), webhook relay (S5), approval load (S6),
  view-engine coupling (M6, P3), talk queue eviction (S2), second real compute provider (E3), cards not wired (E1),
  protocol negotiation (E5), gatekeeper confinement (D4), journey script robustness (D1, D2), a failing han-node test (D3).

## Round 2 notes

- Built: snapshots and resume, cards and groups wired, talk queues with per-level quotas, protocol versions, SSH compute
  provider, view-stall and approval-load fixes, the hosted product's full wiring (per-account brokers with a monthly
  allowance, GitHub App executor tokens signed by the executor's node key, executor provisioning).
- Review: `round-2/review.json`. 11 of 18 round-1 defects fixed. Gate not run: the live journey waited on a GitHub
  App install. Two critical defects in the new GitHub code (an undefined timeout that broke every GitHub call; an
  installation claimable by a read-only collaborator) and a one-account-blocks-all executor loop were fixed and
  deployed right after the review (round-2 follow-up commit). Open majors: broker trusts the instance id from the
  customer's box (D4) and starts queued sessions without a concurrency cap (D5); P3 call p99 258 ms (D7); append and
  reopen cost at 1M records (D8); snapshot trust (D9); webhook relay numbers (D10); untimed engine lock on passkey and
  approval paths (D11); gatekeeper confinement on the shipped image (D12); real-network direct dial (D13); talk items
  not persisted (D14).
