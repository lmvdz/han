//! S3 measurement (decision G4): a space of `--records` records (default 1 000 000) in a SQLite store, then
//!
//! 1. a home opened over the first `records − gap` (no snapshot yet: it verifies and folds them all, then writes
//!    a snapshot at that head);
//! 2. the remaining `gap` records added, and the home reopened: it resumes from that snapshot;
//! 3. the home reopened with its snapshots hidden: it verifies and folds the whole log from seq 1;
//! 4. a member's replay (`replay_space`) of the whole log, and one resumed from the home's snapshot after
//!    verifying it (`replay_space_from`), with both states compared to the home's.
//!
//! Run: `cargo run --release -p han-net --example s3_replay -- [--records N] [--gap G] [--dir PATH]`.
//! The records are messages of one author, signed and receipted exactly as a home does (`han_seq::build`), and
//! written in bulk with `SqliteStore::import`: ordering a million entries one fsync at a time is not what is
//! measured here.

use std::sync::Arc;
use std::time::{Duration, Instant};

use han_core::json::{self, Value};
use han_core::types::Durability;
use han_core::{Entry, LogRecord, Receipt, SigningKey};
use han_net::{replay_space, replay_space_from};
use han_seq::build::{EntrySpec, sign_entry, space_policy};
use han_seq::snapshot::Snapshot;
use han_seq::store::Stored;
use han_seq::{Home, HomeConfig, HostingPolicy, SqliteStore, Store, StoreError, TestClock};

const SERVER: &str = "bench.localhost";
const SPACE: &str = "big:bench.localhost";
const ALICE: &str = "@alice:bench.localhost";
const BATCH: u64 = 50_000;
const NOW: u64 = 1_767_225_600;

type StoreResult<T> = Result<T, StoreError>;

fn obj<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn open(store: Arc<dyn Store>) -> Home {
    Home::open(
        HomeConfig {
            server: SERVER.into(),
            key: SigningKey::from_seed([9; 32]),
            key_id: "h1".into(),
            durability: Durability::Local,
            hosting: HostingPolicy::Open,
        },
        Arc::new(TestClock::new(NOW)),
        store,
    )
    .expect("open")
}

/// The store with its snapshots hidden, for the fold from seq 1.
struct NoSnapshots(Arc<SqliteStore>);

impl Store for NoSnapshots {
    fn spaces(&self) -> StoreResult<Vec<String>> {
        self.0.spaces()
    }
    fn load(&self, space: &str) -> StoreResult<Vec<Stored>> {
        self.0.load(space)
    }
    fn append(&self, space: &str, rec: &Stored) -> StoreResult<()> {
        self.0.append(space, rec)
    }
    fn replace(&self, space: &str, rec: &Stored) -> StoreResult<()> {
        self.0.replace(space, rec)
    }
    fn get(&self, ns: &str, key: &str) -> StoreResult<Option<Vec<u8>>> {
        self.0.get(ns, key)
    }
    fn put(&self, ns: &str, key: &str, value: &[u8]) -> StoreResult<()> {
        self.0.put(ns, key, value)
    }
    fn delete(&self, ns: &str, key: &str) -> StoreResult<bool> {
        self.0.delete(ns, key)
    }
    fn list(&self, ns: &str) -> StoreResult<Vec<(String, Vec<u8>)>> {
        self.0.list(ns)
    }
    fn put_snapshot(&self, _: &str, _: u64, _: &[u8]) -> StoreResult<()> {
        Ok(())
    }
    fn snapshot(&self, _: &str) -> StoreResult<Option<(u64, Vec<u8>)>> {
        Ok(None)
    }
}

/// Appends messages `from..=to` after `prev` (the last stored record), as the home would have ordered them.
fn generate(store: &SqliteStore, template: &Stored, from: u64, to: u64) {
    let alice = SigningKey::from_seed([1; 32]);
    let server = SigningKey::from_seed([9; 32]);
    let mut prev = store
        .load(SPACE)
        .unwrap()
        .last()
        .unwrap()
        .record
        .receipt
        .hash()
        .unwrap();
    let mut seq = from;
    while seq <= to {
        let end = (seq + BATCH - 1).min(to);
        let mut batch = Vec::with_capacity(usize::try_from(end - seq + 1).unwrap());
        for n in seq..=end {
            let (entry, content) = sign_entry(
                EntrySpec {
                    space: SPACE.into(),
                    kind: "message".into(),
                    author: ALICE.into(),
                    key_id: "k1".into(),
                    body: obj([]),
                    content: Some(obj([("text", Value::Str(format!("message {n}")))])),
                    refs: vec![],
                    seen: n - 1,
                    time_secs: i64::try_from(NOW).unwrap(),
                },
                &alice,
            )
            .unwrap();
            let entry: Entry = json::from_value(&entry).unwrap();
            let mut receipt = Receipt {
                seq: n,
                id: entry.id().unwrap(),
                prev: prev.clone(),
                ..template.record.receipt.clone()
            };
            receipt.sign(&server).unwrap();
            prev = receipt.hash().unwrap();
            batch.push(Stored {
                record: LogRecord {
                    redacted: false,
                    redacted_by: None,
                    entry,
                    content,
                    receipt,
                },
                pins: template.pins.clone(),
            });
        }
        store.import(SPACE, &batch).unwrap();
        eprintln!("  stored through seq {end}");
        seq = end + 1;
    }
}

fn secs(d: Duration) -> String {
    format!("{:.3} s", d.as_secs_f64())
}

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let total: u64 = arg("--records").map_or(1_000_000, |v| v.parse().unwrap());
    let gap: u64 = arg("--gap").map_or(10_000, |v| v.parse().unwrap());
    let dir = arg("--dir").map_or_else(
        || std::env::temp_dir().join("han-s3-replay"),
        std::path::PathBuf::from,
    );
    let _ = std::fs::remove_dir_all(&dir);
    let store = Arc::new(SqliteStore::open(&dir).unwrap());

    // the space, its owner, and one message ordered by a real home: the template of the rest
    let template = {
        let home = open(store.clone());
        home.register(
            ALICE,
            "human",
            "k1",
            &SigningKey::from_seed([1; 32]).public_key().to_base64url(),
            None,
        )
        .unwrap();
        for (kind, body, content) in [
            (
                "space.create",
                obj([("policy", space_policy("members", "invite"))]),
                obj([("name", Value::Str("big".into()))]),
            ),
            (
                "message",
                obj([]),
                obj([("text", Value::Str("message 2".into()))]),
            ),
        ] {
            let (e, c) = sign_entry(
                EntrySpec {
                    space: SPACE.into(),
                    kind: kind.into(),
                    author: ALICE.into(),
                    key_id: "k1".into(),
                    body,
                    content: Some(content),
                    refs: vec![],
                    seen: 0,
                    time_secs: home.now_secs(),
                },
                &SigningKey::from_seed([1; 32]),
            )
            .unwrap();
            home.append(&e, c.as_ref()).unwrap();
        }
        store.load(SPACE).unwrap().pop().unwrap()
    };

    let first = total - gap;
    println!("records: {total}; snapshot after record {first}; {gap} records after it");
    let t = Instant::now();
    generate(&store, &template, 3, first);
    println!(
        "generate and store records 3..={first}: {}",
        secs(t.elapsed())
    );

    let t = Instant::now();
    let home = open(store.clone());
    let opened_full_first = t.elapsed();
    drop(home);
    let (snap_seq, _) = store.snapshot(SPACE).unwrap().expect("a snapshot at open");
    println!(
        "home open, {first} records, no snapshot (verify + fold from seq 1, then snapshot at {snap_seq}): {}",
        secs(opened_full_first)
    );

    let t = Instant::now();
    generate(&store, &template, first + 1, total);
    println!(
        "generate and store records {}..={total}: {}",
        first + 1,
        secs(t.elapsed())
    );

    let t = Instant::now();
    let home = open(store.clone());
    let opened_resumed = t.elapsed();
    let state = home.state_of(SPACE).unwrap();
    assert_eq!(state.head, total);
    let mut append_ms = Vec::new();
    for i in 0..20 {
        let (e, c) = sign_entry(
            EntrySpec {
                space: SPACE.into(),
                kind: "message".into(),
                author: ALICE.into(),
                key_id: "k1".into(),
                body: obj([]),
                content: Some(obj([("text", Value::Str(format!("after {i}")))])),
                refs: vec![],
                seen: 0,
                time_secs: home.now_secs(),
            },
            &SigningKey::from_seed([1; 32]),
        )
        .unwrap();
        let t = Instant::now();
        home.append(&e, c.as_ref()).unwrap();
        append_ms.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    append_ms.sort_by(f64::total_cmp);
    drop(home);
    println!(
        "home reopen, {total} records, snapshot at {snap_seq} ({} records folded): {}",
        total - snap_seq,
        secs(opened_resumed)
    );
    println!(
        "append at seq {}..{} on the reopened home (fsync each): median {:.2} ms, max {:.2} ms",
        total + 1,
        total + 20,
        append_ms[10],
        append_ms[19]
    );

    let t = Instant::now();
    let home = open(Arc::new(NoSnapshots(store.clone())));
    let opened_full = t.elapsed();
    let full_state = home.state_of(SPACE).unwrap();
    drop(home);
    println!(
        "home reopen, {} records, snapshots hidden (verify + fold from seq 1): {}",
        total + 20,
        secs(opened_full)
    );

    // a member's copy: the records as the home stored them, and the home's keys
    let t = Instant::now();
    let log: Vec<LogRecord> = store
        .load(SPACE)
        .unwrap()
        .into_iter()
        .map(|s| s.record)
        .collect();
    let profile: Vec<LogRecord> = store
        .load(&format!("profile:{ALICE}"))
        .unwrap()
        .into_iter()
        .map(|s| s.record)
        .collect();
    println!(
        "load {} records from SQLite: {}",
        log.len(),
        secs(t.elapsed())
    );
    let keys = open(Arc::new(NoSnapshots(store.clone()))).server_keys();

    let t = Instant::now();
    let full = replay_space(&log, &keys, |_| profile.clone()).unwrap();
    let replay_full = t.elapsed();
    println!(
        "replay_space, {} records from seq 1 (chain, signatures, Policy, fold): {}",
        log.len(),
        secs(replay_full)
    );
    assert_eq!(&full.state, &*full_state);

    // the home's stored snapshot: its paging order line, then the signed snapshot (G4.2, G4.4)
    let (seq, bytes) = store.snapshot(SPACE).unwrap().unwrap();
    let cut = bytes.iter().position(|b| *b == b'\n').unwrap();
    let t = Instant::now();
    let cp = Snapshot::decode_verified(&bytes[cut + 1..], &keys).unwrap();
    let verify = t.elapsed();
    let after = usize::try_from(seq).unwrap();
    let t = Instant::now();
    let resumed = replay_space_from(cp, &log[after..], &keys, |_| profile.clone()).unwrap();
    let replay_resumed = t.elapsed();
    assert_eq!(resumed.state, full.state, "resumed = full");
    println!(
        "snapshot at {seq} ({} bytes): verify {}; replay_space_from it, {} records: {}; total {}",
        bytes.len(),
        secs(verify),
        log.len() - after,
        secs(replay_resumed),
        secs(verify + replay_resumed)
    );
    println!(
        "states equal: home reopened from seq 1 = replay from seq 1 = replay from the snapshot"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
