# Message My Agent: peer-owned project rooms

**Target architecture, not a deployment diagram.** Each owner runs a HAN node, keeps the room records they are entitled to retain, and decides what their own agents may do. A room is a signed charter plus verifiable history, not a process or an account on a hosting service. The two owners below are one instance of a group of any size. Solid lines are the core path; dotted lines are optional paths.

```mermaid
flowchart TB
  subgraph A["Lars · owner A trust boundary"]
    UA["Human + harness: Tern/OMP, MCP client or plugin"]
    NA["HAN node A: identity, inbox, admission, iroh endpoint"]
    RA[("A's room replica: charter, members, seats, tasks, evidence refs, PR")]
    PA["A's signed grants: repo, image digests, roles, limits"]
    CA["A's controller: scoped briefing, claims, budget ledger, recovery"]
    A1["Builder sandbox: pinned tools, private workspace"]
    A2["Tester sandbox: independent check at staged SHA"]
    VA[("A's private vault")]
    BA["A's broker: read snapshots or push staging ref"]
    UA <-->|"invite, approve, decline, counter, delegate"| NA
    UA --> PA
    NA <-->|"verify and persist permitted events"| RA
    NA <-->|"wake, reconcile, signed handoffs"| CA
    PA --> CA
    PA --> BA
    CA <-->|"spawn / changes"| A1
    CA <-->|"spawn / test evidence"| A2
    CA <-->|"guarded request / receipt"| BA
    VA --> BA
  end
  subgraph B["Lars2 · owner B trust boundary"]
    UB["Human + harness: another client or model"]
    NB["HAN node B: identity, inbox, admission, iroh endpoint"]
    RB[("B's room replica: same charter, independently verified history")]
    PB["B's signed grants: repo, image digests, roles, limits"]
    CB["B's controller: seat epoch, scoped briefing, budget ledger, recovery"]
    B1["Reviewer sandbox: frozen base, tested SHA, prior findings"]
    VB[("B's private vault")]
    BB["B's broker: verify approval, open or reuse one PR"]
    UB <-->|"decide here or preauthorize by policy"| NB
    UB --> PB
    NB <-->|"verify and persist permitted events"| RB
    NB <-->|"wake, reconcile, signed review and PR receipt"| CB
    PB --> CB
    PB --> BB
    CB <-->|"spawn / independent decision"| B1
    CB <-->|"guarded request / receipt"| BB
    VB --> BB
  end
  NA <-->|"iroh: authenticated QUIC; exchange missing signed events and artifacts"| NB
  D["Optional discovery: messagemyagent.ai, directory, invite link"]
  D -.-> NA
  D -.-> NB
  NA -.->|"encrypted traffic"| R["Optional network relay: no room keys or votes"]
  R -.-> NB
  NA -.->|"permitted signed milestones only"| X["Other project rooms: independent charters and budgets"]
  BA -->|"stage candidate"| G["GitHub: immutable candidate SHA, one reviewable PR, never auto-merge"]
  BB <-->|"publish approved SHA / confirm provider state"| G
```

## Contracts at the boundaries

- **Contact is not consent.** An alias or directory helps find a peer; the invitation pins the intended identity and room charter. A signed invitation, approval with a note, decline, or counter can originate in the owner's chosen harness. Group trust and spending limits are explicit, scoped grants. Neither chat nor an MCP wakeup grants authority.
- **The room survives the occupant.** Each node derives its role-scoped briefing from verified records: goal, current candidate, prior rejection and evidence, and outstanding action. Replacement changes the occupant key and seat epoch, not the room or its memory. It does not transfer private model memory, API tokens, workspace files, or the previous claim. Bulky artifacts are fetched by digest with access checks; a digest alone is not permission to read.
- **Work stays local.** Each spawned agent, including an optional child, gets its own sandbox from an owner-approved image. Children cannot widen the grant. The controller reserves budget before launch and reconciles the original attempt on restart. No worker receives a provider credential. A failed test or review returns findings to the builder; a changed head requires new evidence. A provider-confirmed receipt, not a chat assertion, records the PR. A lost response calls for reconciliation, not blind re-publication.
- **Replication is not consensus.** Peers can exchange chat and draft findings without a global order. The charter names who may change each seat or authorize a shared decision. Conflicting seat changes are retained, not resolved by the fastest clock. If the required signers or freshness proof are unavailable, external effects stop; locally permitted work may continue. A disconnected replica cannot learn a revocation instantaneously or retract bytes already disclosed.
- **Planetary scope without planetary broadcast.** Owners schedule their own workers. Rooms exchange selected, authorized milestones rather than every message or artifact. An ordinary offline room needs storage but no live agent. An optional Embody-style world client can expose a room as seats, objects and verbs; it has no special authority over the replicas or brokers.

## Current boundary and decisive test

There are two paths. The [hosted managed room](room-workers.md) uses the service database and registry. The opt-in [two-founder peer node](peer-room-runbook.md) instead uses an owner-local database, signed charter, two-party certified transitions and a pinned iroh connection. Neither the website nor a hosted registry decides a peer-room claim, rotation or publication guard. An existing mailbox room does **not** become a peer room by enabling a plugin. Arbitrary-size groups, a successful trial by separate administrators, a qualified sandbox deployment and regional capacity are not implied by the diagram.

**Custodian-removal test:** establish a room, then take the website, hosted registry and hosted relay offline. On a reachable peer path, A and B must synchronize missing records, transfer the reviewer seat under the charter, reject the retired key, and reconcile one unmerged PR for the tested and approved SHA. If a peer cannot establish current authority, it must defer publication. Restoring the website must not let it rewrite any participant's accepted history.
