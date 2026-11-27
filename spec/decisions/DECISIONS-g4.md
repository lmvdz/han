# Decisions G4: snapshots, replay from a checkpoint, a lock per space (S3)

Input: defect D6 of review round 1. A home folded every log from seq 1 when it opened, `replay_space` refused records
that did not start at seq 1, every space of a home sat behind one `Mutex<Inner>`, and `fold` copied the whole state for
every record, so folding a log of `n` records cost `O(n²)` (the state keeps an entry reference per record).

Goal: a home reopens and a member replays from a state it can trust instead of from seq 1, without weakening R-04 (no
compaction: the log stays the authority and a replay from seq 1 stays possible) or R-14 (a verifier checks everything it
replays); and appends to different spaces do not wait for each other.

## Checkpoints and snapshots

| # | Topic | Decision |
|---|---|---|
| G4.1 | **Checkpoint** | A *checkpoint* of a space is `{head, time, state}`: `state` is the fold of the space's chain through record `state.head`, `head` is the hash of that record's receipt (what the next record carries as `prev`) and `time` its receipt time (R-03a: the next receipt time is not earlier). A checkpoint is something its holder trusts: its own earlier replay, or a snapshot it verified (G4.3). `han_seq::snapshot::Checkpoint`. |
| G4.2 | **Snapshot** | A *snapshot* is a home's signed statement of a checkpoint. Header: `{space, seq, head, time, stateHash, home, homeKey, sig}`; `seq = state.head`; `stateHash` = lowercase hex SHA-256 of the JCS of the state (`SpaceState`, the shape `state` reads before paging, with `entries`); `home` is the signing server and `homeKey` the id of one of its receipt keys. `sig` = Ed25519 (base64url) over `"han-snapshot-v1\n" ‖ space ‖ "\n" ‖ seq ‖ "\n" ‖ head ‖ "\n" ‖ time ‖ "\n" ‖ stateHash ‖ "\n" ‖ home ‖ "\n" ‖ homeKey` (seq in decimal). Encoded: the header as JSON, a newline, then the state's JCS bytes, so a reader hashes the bytes as received. `han_seq::snapshot::Snapshot`. |
| G4.3 | **Verifying a snapshot** | A verifier takes a snapshot as a checkpoint only if (1) `homeKey` names a key in the home's published key set (the same set that verifies its receipts) whose window covers `time` and that is not marked compromised; (2) `sig` verifies under it; (3) the state hashes to `stateHash`; (4) `state.space = space`, `state.head = seq ≥ 1`. Then, to use it (G4.6), the records after it must link to it. Nothing else in a snapshot is trusted: the paging order a home keeps beside it (G4.4) is not part of it. |
| G4.4 | **A home writes snapshots** | After the record at `head`, a home writes a snapshot when `head − last ≥ clamp(head / 16, 256, 65 536)` (`last`: the seq of the latest snapshot written or tried): about sixteen per doubling of the log, never more than 65 536 records to fold on reopen. It also writes one right after opening a space when one is due by the same rule. It keeps only the latest, in the space's own file (table `snapshots`, store format 2; a format 1 file is migrated on open), beside the state's paging order (section 3's insertion order of the paged maps, which is not a function of the state). A snapshot that fails to write is logged and tried again an interval later: it is a cache of the log, and an append never fails for it. |
| G4.5 | **A home reopens from its snapshot** | On open, for every stored record a home checks its seq, that its receipt is for its entry (the entry id), and the hash chain (`prev` = hash of the previous receipt); these checks run on every core for a long log. The latest snapshot is used only if it verifies under the home's own keys (G4.3), its seq is within the stored records, the stored record at its seq has receipt hash `head` and receipt time `time`, and the paging order holds exactly the keys of the state's paged maps. Then the receipt signatures and the fold are done only for the records after it (the home signed the snapshot over a chain whose receipts it had verified; the chain check above binds every earlier record to that head). Otherwise the snapshot is ignored (logged), and every receipt is verified and the log folded from seq 1. A log that fails any check is refused (`Corrupt`), snapshot or not. |
| G4.6 | **Replay from a checkpoint** | `han_net::replay_space_from(checkpoint, records, keys, profiles)` replays the records after a checkpoint exactly as `replay_space` does from seq 1 (R-14: chain, pinned profiles, entry signatures, Policy's verdict, fold), and in addition requires the first record's seq to be `checkpoint.seq + 1`, its `prev` to be `checkpoint.head`, its receipt time not before `checkpoint.time`, and its space to be the checkpoint's. A replay yields its own checkpoint (`Replay::into_checkpoint`) for the next one. `replay_space` (from seq 1) stays and is the audit: a snapshot whose state is not the fold of its chain is, with the chain, the home's signed proof of a lie, which a full replay shows. |
| G4.7 | **Fold in place** | `han_core::policy::fold_into(&mut state, record, ctx)` is `fold` without the copy; `fold` is a copy then `fold_into`. A home's open, a replay and `state` with `at` fold in place, so a fold of `n` records is `O(n log n)`. After an error the state is discarded. |

## A lock per space

| # | Topic | Decision |
|---|---|---|
| G4.8 | **One writer per space** | Each space has its own lock over its log (records, pins, paging order, ids), held by its one writer for steps 2–10 of section 4.1: that is the "one serial transaction per space", so seqs, `prev` links and receipt times of one space are assigned and made durable strictly in order (R-03, R-03a), exactly as before. Appends to different spaces run side by side. The home-wide state (subscriptions, blobs, streams, keys, configuration) has its own lock, which an append holds for its checks and its installation but **not across the durable write**; a SQLite store keeps one connection and lock per space file, so durable writes to different spaces do not wait for each other either. |
| G4.9 | **Lock order** | A space's log (one at a time) → the home-wide lock → leaves (the map of spaces; a space's head, an `Arc` swapped whole by its writer). A space reads another's state (a pinned profile, a role in the hosting rule, `knownHeads`) through that other space's head only, never its log lock, so no two log locks are ever held together. A call that reads records or registers a live call (`read`, `subscribe`, `state`, `blobGet`) holds the space's log lock, so it cannot miss a record ordered in between. |
| G4.10 | **A create that fails leaves nothing** | An append to a space the home does not hold makes an empty slot for it; if the append is refused, the slot is removed (under its own lock, and only if it is still the one in the map); a call that waited on a removed slot starts over. An empty slot counts as no space everywhere. |

## Not decided here

Snapshots are not served on the wire yet: a `snapshot` call would have to apply read rights to the state (it carries
every entry's author and kind), and needs its own vectors. A member gets checkpoints from its own replays, and can verify
a home's snapshot handed to it (G4.3) by any means. The wire vectors are unchanged: nothing a client sees changes.

## Status

Implemented: `crates/han-seq/src/snapshot.rs` (G4.1–G4.3), `crates/han-seq/src/home.rs` (G4.4, G4.5, G4.8–G4.10),
`crates/han-seq/src/store.rs` (format 2, per-space connections, `SqliteStore::import`), `crates/han-net/src/replay.rs`
(G4.6), `crates/han-core/src/policy/fold.rs` (G4.7). Tests: `crates/han-seq/src/snapshot_tests.rs` (a reopened home equals
the fold from seq 1, record for record and in paging order; bad snapshots ignored; corrupt records under a snapshot
refused; a slow durable write to one space does not hold up another while one space stays in order; a failed create
leaves nothing), `crates/han-net/tests/replay_snapshot.rs` (resume = full replay at several seqs; snapshot verification;
records that do not continue the checkpoint refused; a dishonest snapshot told apart by a full replay). Measured on a
1 000 000-record space: `docs/reviews/round-2/s3-replay.txt` (`crates/han-net/examples/s3_replay.rs`).
