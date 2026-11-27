//! Snapshots and per-space locks on a real home (decision G4): a reopened home resumes from its latest
//! snapshot and is exactly where a fold from seq 1 gets; a snapshot that does not hold is ignored; a corrupt
//! log is still refused under a snapshot; and a slow durable write to one space does not hold up another.

use std::collections::BTreeMap;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use han_core::SigningKey;
use han_core::json::Value;
use han_core::policy::SpaceState;
use han_core::types::Durability;

use crate::build::{EntrySpec, sign_entry, space_policy};
use crate::clock::TestClock;
use crate::home::{Home, HomeConfig, HostingPolicy, OpenError};
use crate::paging::MapOrder;
use crate::snapshot::Snapshot;
use crate::store::{MemStore, SqliteStore, Store, StoreResult, Stored};

const SERVER: &str = "a.localhost";
const SPACE: &str = "s1:a.localhost";
const ALICE: &str = "@alice:a.localhost";
const BOB: &str = "@bob:a.localhost";
const CAROL: &str = "@carol:a.localhost";

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed([n; 32])
}

fn key_of(actor: &str) -> SigningKey {
    match actor {
        ALICE => key(1),
        BOB => key(2),
        CAROL => key(3),
        _ => unreachable!("{actor}"),
    }
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn obj<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn open(store: Arc<dyn Store>) -> Result<Home, OpenError> {
    Home::open(
        HomeConfig {
            server: SERVER.into(),
            key: key(9),
            key_id: "h1".into(),
            durability: Durability::Local,
            hosting: HostingPolicy::Open,
        },
        Arc::new(TestClock::new(1_767_225_600)),
        store,
    )
}

fn append(home: &Home, space: &str, kind: &str, author: &str, body: Value, content: Option<Value>) {
    let (e, c) = sign_entry(
        EntrySpec {
            space: space.into(),
            kind: kind.into(),
            author: author.into(),
            key_id: "k1".into(),
            body,
            content: content.or_else(|| (kind == "space.create").then(|| obj([("name", s("x"))]))),
            refs: vec![],
            seen: 0,
            time_secs: home.now_secs(),
        },
        &key_of(author),
    )
    .unwrap();
    home.append(&e, c.as_ref()).unwrap();
}

/// A space of `n` records past its creation: members come and go (roles, role history and their paging
/// order change), and the rest are messages.
fn build(home: &Home, space: &str, n: usize) {
    for a in [ALICE, BOB, CAROL] {
        let pk = key_of(a).public_key().to_base64url();
        home.register(a, "human", "k1", &pk, None).unwrap();
    }
    append(
        home,
        space,
        "space.create",
        ALICE,
        obj([("policy", space_policy("members", "invite"))]),
        None,
    );
    for i in 0..n {
        match i % 97 {
            0 => append(
                home,
                space,
                "member.set",
                ALICE,
                obj([("actor", s(BOB)), ("role", s("member"))]),
                None,
            ),
            40 => append(
                home,
                space,
                "member.set",
                ALICE,
                obj([("actor", s(CAROL)), ("role", s("member"))]),
                None,
            ),
            60 => append(
                home,
                space,
                "member.set",
                ALICE,
                obj([("actor", s(BOB)), ("role", s("none"))]),
                None,
            ),
            _ => append(
                home,
                space,
                "message",
                ALICE,
                obj([]),
                Some(obj([("text", s(&format!("m{i}")))])),
            ),
        }
    }
}

/// The store with its snapshots hidden: a home over it folds every log from seq 1.
struct NoSnapshots(Arc<dyn Store>);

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
    fn put_snapshot(&self, _space: &str, _seq: u64, _snapshot: &[u8]) -> StoreResult<()> {
        Ok(())
    }
    fn snapshot(&self, _space: &str) -> StoreResult<Option<(u64, Vec<u8>)>> {
        Ok(None)
    }
}

/// What a reopened home holds of a space: its state, its paging order, its head receipt and its record ids.
fn held(home: &Home, space: &str) -> (SpaceState, MapOrder, String, Vec<String>) {
    let slot = home.slot(space).unwrap();
    let log = slot.log();
    let head = slot.head().unwrap();
    (
        SpaceState::clone(&head.state),
        log.order.clone(),
        head.receipt.hash().unwrap(),
        log.records.iter().map(|r| r.receipt.id.clone()).collect(),
    )
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("han-snap-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn a_reopened_home_resumes_from_its_snapshot_and_equals_the_full_fold() {
    let dir = temp_dir("resume");
    let store: Arc<dyn Store> = Arc::new(SqliteStore::open(&dir).unwrap());
    let live = {
        let home = open(Arc::clone(&store)).unwrap();
        build(&home, SPACE, 599); // seq 600: snapshots fell due at 256 and 512
        held(&home, SPACE)
    };
    let (seq, _) = store
        .snapshot(SPACE)
        .unwrap()
        .expect("a snapshot was stored");
    assert_eq!(seq, 512);

    let resumed = open(Arc::clone(&store)).unwrap();
    // resumed from 512: 88 records later no snapshot is due yet
    assert_eq!(
        resumed.slot(SPACE).unwrap().log().snapshot_at,
        512,
        "resumed from 512"
    );
    let full = open(Arc::new(NoSnapshots(Arc::clone(&store)))).unwrap();
    // folded from seq 1, after which a snapshot at the head was due (and written)
    assert_eq!(
        full.slot(SPACE).unwrap().log().snapshot_at,
        600,
        "folded from seq 1"
    );
    assert_eq!(held(&resumed, SPACE), live, "resumed = as it was ordered");
    assert_eq!(held(&full, SPACE), live, "full fold = as it was ordered");
    drop(full);

    // and the resumed home carries on where it left off
    append(
        &resumed,
        SPACE,
        "message",
        BOB,
        obj([]),
        Some(obj([("text", s("after"))])),
    );
    assert_eq!(resumed.state_of(SPACE).unwrap().head, 601);
    drop(resumed);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The stored snapshot bytes of `space`: the paging order line, then the signed snapshot.
fn stored_parts(store: &dyn Store, space: &str) -> (u64, Vec<u8>, Vec<u8>) {
    let (seq, bytes) = store.snapshot(space).unwrap().unwrap();
    let cut = bytes.iter().position(|b| *b == b'\n').unwrap();
    (seq, bytes[..cut].to_vec(), bytes[cut + 1..].to_vec())
}

fn reframe(order: &[u8], snapshot: &[u8]) -> Vec<u8> {
    let mut out = order.to_vec();
    out.push(b'\n');
    out.extend_from_slice(snapshot);
    out
}

#[test]
fn a_snapshot_that_does_not_hold_is_ignored_and_the_log_is_folded() {
    let store = Arc::new(MemStore::new());
    let live = {
        let home = open(store.clone()).unwrap();
        build(&home, SPACE, 299); // a snapshot at 256
        held(&home, SPACE)
    };
    let (seq, order, snap) = stored_parts(&*store, SPACE);
    assert_eq!(seq, 256);
    let keys = open(Arc::new(NoSnapshots(store.clone())))
        .unwrap()
        .server_keys();
    let good = Snapshot::decode_verified(&snap, &keys).unwrap();
    let sign = |head: &str, k: u8| {
        Snapshot::sign_encoded(&good.state, head, &good.time, SERVER, "h1", &key(k)).unwrap()
    };
    let mut flipped = snap.clone();
    let last = flipped.len() - 2;
    flipped[last] ^= 1; // a byte of the state
    let bad: [(&str, Vec<u8>); 4] = [
        ("state bytes changed", reframe(&order, &flipped)),
        (
            "signed by another key",
            reframe(&order, &sign(&good.head, 8)),
        ),
        (
            "not on the stored chain",
            reframe(&order, &sign(&"0".repeat(64), 9)),
        ),
        (
            "paging order of another state",
            reframe(br#"{"lists":[[],[],[],[],[],[],[]]}"#, &snap),
        ),
    ];
    for (why, bytes) in bad {
        store.put_snapshot(SPACE, seq, &bytes).unwrap();
        let home = open(store.clone()).unwrap();
        assert_eq!(held(&home, SPACE), live, "{why}: the log is folded instead");
        // had it resumed from 256, no snapshot would be due 44 records later; folded from seq 1, one is
        assert_eq!(
            home.slot(SPACE).unwrap().log().snapshot_at,
            300,
            "{why}: not resumed"
        );
    }
}

#[test]
fn a_snapshot_the_home_signed_covers_its_prefix_which_is_not_refolded() {
    // the home trusts its own signature on a snapshot as it trusts its own receipts: a state it signed is
    // where it resumes, so the records up to it are checked for the chain, not folded again
    let store = Arc::new(MemStore::new());
    {
        let home = open(store.clone()).unwrap();
        build(&home, SPACE, 299);
    }
    let (seq, order, snap) = stored_parts(&*store, SPACE);
    let keys = open(Arc::new(NoSnapshots(store.clone())))
        .unwrap()
        .server_keys();
    let mut cp = Snapshot::decode_verified(&snap, &keys).unwrap();
    cp.state.policy.members_may_invite = !cp.state.policy.members_may_invite;
    let marked = cp.state.policy.members_may_invite;
    let signed =
        Snapshot::sign_encoded(&cp.state, &cp.head, &cp.time, SERVER, "h1", &key(9)).unwrap();
    store
        .put_snapshot(SPACE, seq, &reframe(&order, &signed))
        .unwrap();
    let home = open(store.clone()).unwrap();
    let state = home.state_of(SPACE).unwrap();
    assert_eq!(
        state.policy.members_may_invite, marked,
        "resumed from the signed state"
    );
    assert_eq!(state.head, 300, "and folded the records after it");
}

#[test]
fn a_corrupt_record_under_a_snapshot_is_still_refused() {
    let dir = temp_dir("corrupt");
    {
        let home = open(Arc::new(SqliteStore::open(&dir).unwrap())).unwrap();
        build(&home, SPACE, 299);
    }
    // a record below the snapshot's seq is changed on disk: its receipt no longer is for its entry
    let path = std::fs::read_dir(dir.join("spaces"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            let c = rusqlite::Connection::open(p).unwrap();
            c.query_row("SELECT value FROM meta WHERE key = 'space'", [], |r| {
                r.get::<_, String>(0)
            })
            .is_ok_and(|v| v == SPACE)
        })
        .unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let record: String = conn
        .query_row("SELECT record FROM records WHERE seq = 100", [], |r| {
            r.get(0)
        })
        .unwrap();
    let changed = record.replacen("\"nonce\":\"", "\"nonce\":\"x", 1);
    assert_ne!(changed, record);
    conn.execute("UPDATE records SET record = ?1 WHERE seq = 100", [&changed])
        .unwrap();
    drop(conn);
    let store: Arc<dyn Store> = Arc::new(SqliteStore::open(&dir).unwrap());
    assert!(
        store
            .snapshot(SPACE)
            .unwrap()
            .is_some_and(|(seq, _)| seq == 256)
    );
    match open(store) {
        Err(OpenError::Corrupt { space, seq }) => assert_eq!((space.as_str(), seq), (SPACE, 100)),
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("a corrupt log was opened"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A store whose durable writes to one space wait until the test lets them go.
struct Gate {
    inner: MemStore,
    slow: String,
    entered: Mutex<mpsc::Sender<u64>>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl Store for Gate {
    fn spaces(&self) -> StoreResult<Vec<String>> {
        self.inner.spaces()
    }
    fn load(&self, space: &str) -> StoreResult<Vec<Stored>> {
        self.inner.load(space)
    }
    fn append(&self, space: &str, rec: &Stored) -> StoreResult<()> {
        if space == self.slow && rec.record.receipt.seq > 1 {
            let _ = self.entered.lock().unwrap().send(rec.record.receipt.seq);
            let _ = self.release.lock().unwrap().recv();
        }
        self.inner.append(space, rec)
    }
    fn replace(&self, space: &str, rec: &Stored) -> StoreResult<()> {
        self.inner.replace(space, rec)
    }
    fn get(&self, ns: &str, key: &str) -> StoreResult<Option<Vec<u8>>> {
        self.inner.get(ns, key)
    }
    fn put(&self, ns: &str, key: &str, value: &[u8]) -> StoreResult<()> {
        self.inner.put(ns, key, value)
    }
    fn delete(&self, ns: &str, key: &str) -> StoreResult<bool> {
        self.inner.delete(ns, key)
    }
    fn list(&self, ns: &str) -> StoreResult<Vec<(String, Vec<u8>)>> {
        self.inner.list(ns)
    }
    fn put_snapshot(&self, space: &str, seq: u64, snapshot: &[u8]) -> StoreResult<()> {
        self.inner.put_snapshot(space, seq, snapshot)
    }
    fn snapshot(&self, space: &str) -> StoreResult<Option<(u64, Vec<u8>)>> {
        self.inner.snapshot(space)
    }
}

#[test]
fn a_slow_write_to_one_space_does_not_hold_up_another_and_one_space_stays_in_order() {
    const SLOW: &str = "slow:a.localhost";
    let (entered_tx, entered) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let home = Arc::new(
        open(Arc::new(Gate {
            inner: MemStore::new(),
            slow: SLOW.into(),
            entered: Mutex::new(entered_tx),
            release: Mutex::new(release_rx),
        }))
        .unwrap(),
    );
    build(&home, SPACE, 0);
    append(
        &home,
        SLOW,
        "space.create",
        ALICE,
        obj([("policy", space_policy("members", "invite"))]),
        None,
    );

    // two appends to the slow space: the first waits in its durable write, holding that space
    let writers: Vec<_> = (0..2)
        .map(|i| {
            let home = Arc::clone(&home);
            std::thread::spawn(move || {
                append(
                    &home,
                    SLOW,
                    "message",
                    ALICE,
                    obj([]),
                    Some(obj([("text", s(&format!("w{i}")))])),
                );
            })
        })
        .collect();
    assert_eq!(entered.recv_timeout(Duration::from_secs(10)).unwrap(), 2);

    // meanwhile another space orders records: the home's lock is not held across the slow write
    for i in 0..5 {
        append(
            &home,
            SPACE,
            "message",
            ALICE,
            obj([]),
            Some(obj([("text", s(&format!("b{i}")))])),
        );
    }
    assert_eq!(home.state_of(SPACE).unwrap().head, 6);
    assert_eq!(
        home.state_of(SLOW).unwrap().head,
        1,
        "nothing installed before it is durable"
    );
    assert!(
        entered.recv_timeout(Duration::from_millis(200)).is_err(),
        "the second append to the slow space waits for the first (one writer per space)"
    );

    release.send(()).unwrap();
    assert_eq!(entered.recv_timeout(Duration::from_secs(10)).unwrap(), 3);
    release.send(()).unwrap();
    for w in writers {
        w.join().unwrap();
    }
    let slot = home.slot(SLOW).unwrap();
    let seqs: BTreeMap<u64, String> = slot
        .log()
        .records
        .iter()
        .map(|r| (r.receipt.seq, r.receipt.prev.clone()))
        .collect();
    assert_eq!(seqs.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
}

#[test]
fn a_failed_create_leaves_no_space_behind() {
    let home = open(Arc::new(MemStore::new())).unwrap();
    build(&home, SPACE, 0);
    // a message to a space that does not exist is refused, and the space does not appear
    let (e, c) = sign_entry(
        EntrySpec {
            space: "ghost:a.localhost".into(),
            kind: "message".into(),
            author: ALICE.into(),
            key_id: "k1".into(),
            body: obj([]),
            content: Some(obj([("text", s("boo"))])),
            refs: vec![],
            seen: 0,
            time_secs: home.now_secs(),
        },
        &key(1),
    )
    .unwrap();
    assert!(home.append(&e, c.as_ref()).is_err());
    assert!(home.slot("ghost:a.localhost").is_none());
    assert!(!home.spaces().contains(&"ghost:a.localhost".to_owned()));
}
