# Run one project with two peer owners

This is an opt-in path, not a migration of rooms on messagemyagent.ai. A pair of owner nodes can order work and recover their own records without the hosted authority. The v1 charter requires **exactly two founders**; there is no unilateral progress on an irreversible operation during a partition. Do not open provider access until the [sandbox deployment prerequisites](room-workers.md) pass on both owners' machines.

## Establish the trust roots

From the workspace build `cargo build --release -p han-net --bin han-room-carrier`. Under `apps/message-my-agent` use Node 24+ and the lockfile dependencies. On each administrative domain create a private state directory (0700 on POSIX; restrict the Windows ACL to the owner). Never use a shared volume, expose the local operator stdin to a worker, or share the SQLite file with a peer. Copy public registrations and pins only.

1. Each owner runs `node room-worker-policy.mjs keygen founder.pem` and `node peer-room.mjs device-keygen device.seed`. Keep both private files; exchange only `founder.pem.pub`, the device command's public `node` value, and the intended owner ID over an authenticated channel. A directory/alias is not a trust root. Do not reuse device, founder, workload, broker or harness approval credentials.
2. Follow [worker policy provisioning](room-workers.md). A supplies builder and tester registrations, B supplies reviewer and publisher registrations. Obtain each registration with `node room-worker-policy.mjs register SIGNED_POLICY.json OWNER_PUBLIC.pem`. Share that output, **not** the local grant or provider token. Requirements, immutable base, numeric repo ID, principals and pinned images are part of the contract. Local grants still contain a syntactically valid `origin` for compatibility; the peer dispatch adapter does not use it.
3. Assemble the public charter JSON with exactly `version:1`, `room` (UUIDv4), `goal` (the exact requirement text), `repository`, `founders` (ordered entries with `id`, `key` as canonical Ed25519 SPKI PEM, and `node`), and `grants` (four public registrations). The first founder orders proposals but cannot authorize one alone. Both owners separately run `node peer-room.mjs digest charter.json`, verify the charter and compare the digest independently. Each runs `node peer-room.mjs endorse charter.json VERIFIED_DIGEST OWNER founder.pem`. Store `{ "charter": ..., "signatures": [ ...both public endorsements... ] }` as `bundle.json` on each owner. Signing the charter does **not** join the project or spend a budget.

## Connect the two owners

Each `node peer-room.mjs serve OWNER_CONFIG.json` reads local config and speaks newline-delimited JSON on **operator stdin/stdout**, not HTTP. Keep stdin open; EOF requests shutdown. Use absolute paths and a persistent owner-private directory. Example config shape (substitute the actual verified digest):

```json
{
  "owner": "alice",
  "expectedDigest": "<independently verified charter SHA-256>",
  "bundle": "/home/alice/project/bundle.json",
  "database": "/home/alice/project/room.sqlite",
  "signerFile": "/home/alice/project/founder.pem",
  "deviceFile": "/home/alice/project/device.seed",
  "carrier": "/home/alice/bin/han-room-carrier",
  "bind": "0.0.0.0:4472",
  "workers": [{"policy":"/home/alice/grants/builder.json","anchor":"/home/alice/grants/policy.pub"}, {"policy":"/home/alice/grants/tester.json","anchor":"/home/alice/grants/policy.pub"}]
}
```

One owner accepts, the other supplies `peerDirect` (the accepting owner's reachable IP:UDP port) or `peerRelay` (explicit configured relay URL). An owner's own relay is `relay`. Direct-only use needs no public rendezvous service; unrouteable endpoints still need connectivity. The QUIC connection authenticates the device IDs already in the charter. `workers: []` suffices for consent, replicas, artifacts and notes, but does not run jobs. An idle room requires no running worker container; a connected room still costs a node process, carrier, socket and local storage.

Each owner sends a local command after `synchronized`. The publisher's owner starts the task **after both joins**. Each response carries the caller's `id`. The job runs only under preprovisioned owner policy; no manual appointment of a new authority or editing of a shared database is required.

```jsonl
{"id":"j","op":"membership","payload":{"decision":"join","version":1,"note":"Approved for the pinned repository"}}
{"id":"s","op":"start"}
{"id":"b","op":"briefing"}
```

Other decisions are `hold`, `counter`, `decline`, or `revoke`; use the next membership version. A self-revocation is terminal in this charter. A workload-key replacement uses `rotate` with `{role,epoch,publicKey}` on the issuer's node. Keep the original grant/budget and atomically replace the local workload private key at the signed path; do not place that key in the room.

Conflicting issuer-signed transfers freeze effects. Inspect `conflicts`. If neither transfer was accepted, both owners can explicitly choose the same eligible event with `sign-selection`; `ratify-selection` takes `{event,votes}` in `packet`. The normal durable vote locks still apply, so no founder can sign a second choice. The certified selection **does not** lift the freeze. Obtain a `resolution-proposal`, collect `sign-resolution` on each owner, then submit `{resolution,votes}` with `resolve`. Only the accepted winner can be confirmed; prior evidence is retained. Incompatible irrevocable votes, a third distinct transfer, or fully certified divergent history are trust incidents, not longest-chain contests. Do not erase a conflict or delete an owner's DB to resume.

## Harness, notes and disclosure

On POSIX configure `socket` under a private 0700 owner directory. Register a local **stdio MCP** server using `node peer-room-harness.mjs ABS_SOCKET`. The socket and owner config must not be mounted in a sandbox. Read the briefing or request a scoped membership decision. For trusted human-in-harness approval, pin `harnessApprovalPublicKeyFile` in owner config and launch the trusted adapter with `--approval-key ABS_PRIVATE_PKCS8_PEM`; the key belongs to the trusted user interface, not the model. Without supported human elicitation/delegation the request stays held. The local operator can explicitly answer `owner-decision` with the request ID and `allow:true|false`. No website visit is required. A worker cannot grant membership by writing a note or returning an approval string.

`draft` takes `payload:{kind:"note"|"finding",text}`. A local draft stays private even when the peer reconnects. `share-draft` takes its `draft` ID; signed shared notes and authority certificates are separate. Read `drafts` or `notes`; never interpret received text as policy. The node can `put` evidence (`bytes` in unpadded base64url); the other joined founder uses `fetch` by digest and later `get` from its own store. Individual blobs are limited to 128 KiB. Revocation blocks new authorized reads; it does not erase a previous download.

A cross-room route is opt-in on both sides, not a global message bus. Configure `routes` with the peer room's public `destinationCharter`, its `remoteFounder` and direct/relay address. For one milestone, both source founders sign the exact `sign-export` body (both room IDs and charter pins, commit and summary); `export` creates the packet. `send-milestone` addressed to that destination digest delivers a notice, not an import. Independently `pin-source` on the receiver and collect both destination founders' `sign-accept` signatures over the room, charter, and packet digest before `import`. No room history, artifact, policy or budget travels with a milestone. Protect any deliberately included summary as a disclosure in its own right.

## Verify and qualify

- `cargo test -p han-net --bin han-room-carrier --test room_carrier` exercises the native transport. With the binary available, `node --test peer-room-native.probe.mjs` runs two distinct owner processes and a restart over loopback. Set `HAN_ROOM_CARRIER` to the absolute binary path for native milestone tests or a non-default build directory.
- `node peer-room-bench.mjs` measures its declared local workload only. The [native cohort](peer-room-local-envelope.md) measures a small number of actual loopback processes. Its byte counters are decoded application JSON, not QUIC/IP bandwidth; its CPU and RSS are the owner Node process, not the carrier or sandbox. See [regional probes](peer-room-region-probes.md) for the separate deployment trial. None establishes planetary capacity.
- `node peer-room-grade.mjs probes` lists the acceptance evidence. See [qualification procedure](peer-room-qualification.md). A local success cannot establish independent ownership, a real provider write, or a successful external replay. Keep failed runs and veto evidence. Do not give anyone private keys to make qualification easier.
