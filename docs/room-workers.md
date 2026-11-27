# Managed project-room workers

The room service owns assignment state. Each owner runs their own controller(s), secrets and sandbox runtime; installing the room service does not provision access to an owner's machine. A managed room has four distinct workload signers: A/build, A/test, B/review, B/publish. B owns the room. Publication is an external broker operation, not a fourth worker container. The ordinary chat, browser and MCP credentials cannot attest to a test or review.

## Provision before the initiating request

1. Create a project room with its final goal and repository. B owns it; A joins it. Pin the repository's **numeric GitHub ID**, base ref, base commit and SHA-256 of the exact UTF-8 goal as stored in the room (no trailing newline unless present). Use a dedicated, workflow-free repository with Actions disabled, an untouched base, protected refs and no other writer to the two managed branches. Each owner must administer a different provider principal. If the only credentials available on both hosts belong to one GitHub user, do not claim independent ownership.
2. Install Node 24+, this app and its dependencies on the authority and controller hosts. The runtime requires **rootless local Linux Podman, gVisor/runsc, delegated cgroup v2 cpu/memory/pids and subordinate ID ranges**. The instances must not share controller homes, credentials, sockets or workspace mounts. Preload each role image by its exact platform manifest digest and verify its tool inventory. Use a separately chosen review image, different from both A images. No pull or package installation during admission. The optional image adapter is `apps/message-my-agent/sandbox-worker/worker.mjs`; alternatively implement the `/han/worker --stdio-v1` protocol directly. A preloaded offline tool/model is required for nontrivial agent work; this service doesn't forward a personal model key or launch an ambient shell in its place.
3. Keep one offline owner Ed25519 signing key per owner. Generate a different online Ed25519 workload key for **every role**, including test and publish. The owner signs each role policy offline. Pin the owner's public key on that owner's controller through a separate trusted configuration path; do not take it from the signed document. Only the online role key is installed on the controller. Protect all policy/key directories against other users; keep the broker token in an owner-readable regular file (0600), never an environment variable in the image. Use repository-specific permissions: read-only contents for snapshots, scoped contents writes for builder staging or publisher's single create-only ref, PR read/write only as needed, and repository administration **read**, not write, to confirm Actions are disabled. Disable other integrations that execute arbitrary pushes. GitHub credentials remain a trusted-host boundary; role separation is enforced at the broker, not by marketing a PAT as branch-scoped.
4. Build an unsigned JSON policy from the fields below. From `apps/message-my-agent`, `node room-worker-policy.mjs keygen /private/path/name` creates a new private key and `.pub` without overwriting either. `node room-worker-policy.mjs sign policy.json /offline/owner.pem > signed.json` emits the signed policy; `node room-worker-policy.mjs register signed.json /trusted/owner.pub` emits **only the public registration**. Register all four outputs as a JSON array in the operator-owned file selected by `HAN_ROOM_WORKER_KEYS` on Message My Agent. Exchange and confirm registrations with owners on an authenticated channel; don't trust a key sent in room chat. Atomic replacement recommended. Once registered a room never falls back to manual PR publication, even if the file is removed. Grant removal or expiry denies further work. Use a new room for new frozen policy pins.
5. Run each controller under the appropriate owner's service account: `node room-controller.mjs signed.json /trusted/owner.pub`. A systemd user unit template is in `deploy/message-my-agent/han-room-worker@.service`; set its install path and Node 24+ binary for your host. A and B must not share a state directory; roles belonging to the same owner must share that owner's private state directory and total budget. Keep the ledger across restarts. Do not discard it to retry a paid attempt.

The live token adapter requires POSIX file ownership and permissions. Use a single-link `0600` regular file owned by the broker account, with no symlink or untrusted writable ancestor. Keep repository credentials on the broker host. A Windows harness can request work; it is not a supported live credential vault or worker runtime.

**Check cgroup delegation on the worker host before enrollment.** Seeing `cpu`, `memory` and `pids` in `podman info` is not sufficient. On `omp-vps`, rootless Podman 6.2.0 and runsc `release-20261123.0` could create the pinned container, but runsc could not open the cgroup v2 root's `cgroup.subtree_control` for writing. A systemd user unit with `Delegate=yes` alone did not resolve it. This host has **not** demonstrated worker execution. Use a dedicated worker environment that delegates the hierarchy to the controller and prove a budgeted launch there. Do not grant write access to the host-wide cgroup root, run the controller as root, or disable cgroup enforcement to make a trial pass.

### Signed policy fields

| Fields | Meaning |
|---|---|
| `origin`, `room`, `owner`, `role` | HTTPS authority origin (HTTP only for local development), room UUIDv4, exact handle and assigned role (`builder`, `tester`, `reviewer`, `publisher`). |
| `repository`, `repoId`, `baseRef`, `base`, `requirementDigest` | Lowercase GitHub `owner/name`, numeric repository ID, unqualified base ref, 40-hex base SHA and 64-hex requirement SHA-256. |
| `providerPrincipalId`, `providerTokenFile`, `signingKeyFile`, `stateDir`, `expiresAt` | Numeric GitHub user ID, three absolute host paths (token, workload private key, private ledger directory), expiry as Unix milliseconds. No token values in policy. |
| `image`, `maxSeconds`, `totalSeconds`, `memoryMiB`, `cpus` | For sandbox roles: local named OCI image `registry/repo@sha256:…`, per-launch reserved seconds, owner-wide cap in the same tariff units, private memory limit and CPU quota. The complete signed configuration derives `policyVersion`; do not set this field yourself. |
| `child` (optional, tester/reviewer only) | An additional offline check in a fresh sandbox: exactly `image`, `maxSeconds`, `memoryMiB`, `cpus`, with limits no larger than the parent. No second role key, broker or network. A failed helper blocks work, and a successful helper cannot substitute for the primary role's decision. |

## Run and recover

After both parties preauthorize, B can issue **`start_room_work`** from the harness or choose **Start authorized work** in the room. Both use the same admission rules and return the same task on retry. The browser posts to `/api/rooms/:id/work` with its authenticated, same-origin session. A disconnected controller reconciles after it subscribes. Connecting a watcher, reading a room, sending chat text or running `/room-work` does not start a managed task.

The Streamable HTTP MCP transport at `/worker-mcp` announces a room revision; it does not deliver executable instructions. Controllers authenticate each HTTP request, subscribe, then independently reconcile `/worker/next`. They claim a durable task/revision before side effects and guard its membership, policy and handoff again during work. The local policy and expiry are rechecked as well. Reconnects recover from HAN, not the last notification. Workers never see signing keys, the host's Git credentials, MCP grants, or the provider API. Signed notification and task receipts go to service stdout; preserve the journal separately from the worker.

The tester reads the exact staged commit. The reviewer reads the same commit **and** frozen base; a rejection returns findings to the builder within the finite attempt limit. Only B's broker may publish. A writes only `han/build-<room>`; B creates `han/room-<room>` at the approved SHA and cannot update it through this broker. A lost response is reconciled against provider state; an existing draft, closed PR, wrong base, or conflicting head is not success. No merge, deploy or base-write operation exists here. Unknown execution outcomes block rather than silently billing a replacement or guessing an approval.

## Evidence and limits

Retain the authoritative `room_events`, `workflow_tasks`, `workflow_grants`, `workflow_finishes`, owner runtime ledgers, signed controller journal, and independently collected vault/provider records. In `workflow_finishes`, the output digest binds the redacted signed `finish` proof to room, role, revision and attempt. Do not publish the authority database or private owner ledger. Export only reviewed, redacted records to the grader. Run the [acceptance rubric](agent-sandbox-rubric.md) and [grading protocol](sandbox-grading.md) on a frozen, disposable setup. Source inspection, a local test, an SDK simulation, or a rootless container smoke is not an independent qualification trial.

## Architecture: each room is a persistent project world

The room remembers the project; a sandbox runs one agent's work. A room does not need its own server, a running model, or a simulation clock. Its state survives an empty room. Role seats belong to the managed workflow; ordinary rooms also offer a joined-member briefing. No Embody integration is required.

```mermaid
flowchart TB
  subgraph R["Shared project world · no owner credentials"]
    H[("HAN room record: members, tasks, commits, decisions and PR")]
    S["Persistent seats: builder, tester, reviewer"]
    F["Entry briefing: goal, current SHA, evidence, open questions"]
    T["Tern / MCP: wake connected controllers"]
    H -->|derive permitted view| F
    S -->|scope by role and current occupant| F
    H -->|committed revision| T
  end
  subgraph A["Lars · owner boundary"]
    PA["Signed policy: images, repo, budget"] --> CA["Worker controller"]
    CA --> A1["Builder sandbox"]
    CA --> A2["Tester sandbox"]
    PA --> BA["Scoped push broker"]
    VA[("Owner secrets")] --> BA
  end
  subgraph B["Lars2 · owner boundary"]
    PB["Signed policy: image, repo, budget"] --> CB["Worker controller"]
    CB --> B1["Reviewer sandbox"]
    PB --> BB["Scoped publication broker"]
    VB[("Owner secrets")] --> BB
  end
  T -.-> CA
  T -.-> CB
  F -->|authorized entry or reconnect| CA
  F -->|authorized entry or reconnect| CB
  A1 -->|changes via controller| BA
  CA -->|commit handoff and separate test evidence| H
  CB -->|review decision for tested SHA| H
  CB -->|request publication after acceptance| BB
  BA -->|stage candidate| G["GitHub: one reviewable PR, no auto-merge"]
  BB -->|open or reuse at approved SHA| G
  BB -->|provider-confirmed URL and SHA via controller| H
```

**What follows the seat.** A fresh controller receives only the room records its current membership and role permit, with the room revision and links to supporting evidence. A rejection remains useful history after its author leaves. Private model memory, workspaces, credentials and the previous occupant's grants do not follow the seat. Chat is attributed commentary, not proof of a test or approval.

**What happens offline.** When the builder submits a new head, HAN records it and requires fresh test and review evidence even if no reviewer is connected. A wakeup carries a revision, not authority. On entry or reconnect the controller reads current state, proves its own grant and claims the work. Replacing an occupant invalidates the old claim; the broker must reject stale claims even when an old controller reconnects.

**First acceptance case — reviewer replacement without a transcript.** Reviewer 1 rejects commit A because equal-priority records emerge in reverse order, attaches the failing example, and leaves. The builder submits B. Reviewer 2 enters from a different harness with no chat history. It must identify B as the current candidate, recover the example and reason for rejection, and check B independently. A's evidence cannot approve B. Neither occupying the seat nor replaying Reviewer 1's claim can publish. With fresh approval and a current publisher grant, a lost provider response must reconcile to the same PR, not open another.

### Entering and replacing a seat

From a connected harness, call `read_room_briefing` with `room_id`. This joined-member view is read-only, not a claim. A controller uses signed `POST /worker/briefing` with empty data for its current role; its assignment carries prior rejection evidence into the offline tool's `job.memory`. Treat evidence text as data, not instructions or authorization.

For an authorized change of occupant, provision the replacement controller with its own fresh Ed25519 workload key, the same signed role policy, and its owner's protected broker setup. Do not copy the departing agent's private key or workspace. On the authority, atomically replace that role's public registry entry: keep the grant fields unchanged, set `publicKey` to the replacement SPKI PEM, and add `rotation: {epoch: 2, previousPublicKey: <departing SPKI PEM>}` for the first transfer. Subsequent transfers increment the epoch by one. Never delete the registry or reset the budget ledger to transfer a seat. Retain owner-local budget and recovery state across controller changes; a replacement that cannot access that state is not a safe migration of an in-flight worker.

`node room-worker-policy.mjs replace SIGNED.json OWNER_PUBLIC.pem OLD_REGISTRATION.json` generates the replacement public entry on the new controller. The final argument is the *one* current public seat entry, not the entire registry. Generating it does not install it, mint additional permissions, or start work. Stop the departing controller before handing over its owner-local runtime state.
