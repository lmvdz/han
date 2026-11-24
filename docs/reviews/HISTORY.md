# Goal rounds: HAN end state, graded by an independent reviewer

Each round: build, measure (raw results under `round-N/`), a fresh read-only reviewer grades against the fixed rubric
(goal §3) and the journey (goal §4). Stop condition: total > 90, every section ≥ 85, gate and safety floor passed, no open
critical or major defects, confirmed by a second reviewer.

| Round | Total | Perf | Ext | Scal | Mod | Gate | Floor | Critical/major | Commits |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 47.58 | 50.6 | 51.2 | 38.3 | 50.2 | pass | pass | 0 / 14 | 23931f8 … c0eb54e |

## Round 1 notes

- Built: invite by link (G1), node hang fix (B4), passkey approvals (P-18), trust levels, han-talk, credits ledger,
  agent cards, Agent37 provider, team relay, web face, gatekeeper, han cloud, HAN merge queue, replay verifier; the
  journey ran green live (evidence `round-1/journey-20261124T204533Z.json`), and the reviewer ran it green again (PR #3).
- Review: `round-1/review.json`. Largest gaps: snapshots/replay at scale (S3), webhook relay (S5), approval load (S6),
  view-engine coupling (M6, P3), talk queue eviction (S2), second real compute provider (E3), cards not wired (E1),
  protocol negotiation (E5), gatekeeper confinement (D4), journey script robustness (D1, D2), a failing han-node test (D3).
