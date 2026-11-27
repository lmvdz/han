//! Replaying from a checkpoint (`han_net::replay_space_from`, decision G4.6): a member resumes from its own
//! earlier replay or from a home snapshot it verified, and lands exactly where a replay from seq 1 does; a
//! snapshot that does not verify, or records that do not link to the checkpoint, are refused.

use std::sync::Arc;

use han_core::json::Value;
use han_core::types::Durability;
use han_core::{LogRecord, SigningKey};
use han_net::{ReplayError, replay_space, replay_space_from};
use han_seq::build::{EntrySpec, sign_entry, space_policy};
use han_seq::snapshot::{Checkpoint, Snapshot};
use han_seq::{Home, HomeConfig, MemStore, ServerKey, Store, TestClock};

const SERVER: &str = "a.localhost";
const SPACE: &str = "s1:a.localhost";
const ALICE: &str = "@alice:a.localhost";
const BOB: &str = "@bob:a.localhost";

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed([n; 32])
}

fn key_of(actor: &str) -> SigningKey {
    match actor {
        ALICE => key(1),
        BOB => key(2),
        _ => unreachable!("{actor}"),
    }
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn obj<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn append(home: &Home, kind: &str, author: &str, body: Value, content: Option<Value>) {
    let (e, c) = sign_entry(
        EntrySpec {
            space: SPACE.into(),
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

/// A space of 120 records on a real home: members join and leave, tasks open, and the rest are messages.
fn space() -> (Home, Arc<MemStore>) {
    let store = Arc::new(MemStore::new());
    let home = Home::open_test(
        HomeConfig {
            server: SERVER.into(),
            key: key(9),
            key_id: "h1".into(),
            durability: Durability::Local,
            hosting: han_seq::HostingPolicy::Open,
        },
        Arc::new(TestClock::new(1_767_225_600)),
        store.clone(),
    )
    .unwrap();
    for a in [ALICE, BOB] {
        home.register(
            a,
            "human",
            "k1",
            &key_of(a).public_key().to_base64url(),
            None,
        )
        .unwrap();
    }
    append(
        &home,
        "space.create",
        ALICE,
        obj([("policy", space_policy("members", "invite"))]),
        None,
    );
    for i in 1..120 {
        match i % 30 {
            1 => append(
                &home,
                "member.set",
                ALICE,
                obj([("actor", s(BOB)), ("role", s("member"))]),
                None,
            ),
            2 => append(
                &home,
                "task",
                ALICE,
                obj([("to", Value::Array(vec![s(BOB)]))]),
                Some(obj([("ask", s("Check the replay"))])),
            ),
            20 => append(
                &home,
                "member.set",
                ALICE,
                obj([("actor", s(BOB)), ("role", s("none"))]),
                None,
            ),
            _ => append(
                &home,
                "message",
                ALICE,
                obj([]),
                Some(obj([("text", s(&format!("m{i}")))])),
            ),
        }
    }
    (home, store)
}

fn records(store: &MemStore, space: &str) -> Vec<LogRecord> {
    store
        .load(space)
        .unwrap()
        .into_iter()
        .map(|r| r.record)
        .collect()
}

fn profiles(store: &MemStore) -> impl FnMut(&str) -> Vec<LogRecord> + '_ {
    move |a| records(store, &format!("profile:{a}"))
}

#[test]
fn a_replay_resumed_from_its_own_checkpoint_equals_the_full_replay() {
    let (home, store) = space();
    let log = records(&store, SPACE);
    assert_eq!(log.len(), 120);
    let keys = home.server_keys();
    let full = replay_space(&log, &keys, profiles(&store)).unwrap();
    assert_eq!(&full.state, &*home.state_of(SPACE).unwrap());
    for k in [1, 2, 31, 50, 119, 120] {
        let first = replay_space(&log[..k], &keys, profiles(&store)).unwrap();
        let cp = first.into_checkpoint();
        assert_eq!(cp.seq(), k as u64);
        let rest = replay_space_from(cp, &log[k..], &keys, profiles(&store)).unwrap();
        assert_eq!(rest.from, k as u64);
        assert_eq!(rest.records, (log.len() - k) as u64);
        assert_eq!(rest.state, full.state, "resumed after seq {k}");
        assert_eq!((&rest.head, &rest.time), (&full.head, &full.time));
    }
}

/// The home's signed snapshot of the state after seq `k`.
fn snapshot_at(store: &MemStore, keys: &[ServerKey], k: usize) -> Snapshot {
    let log = records(store, SPACE);
    let cp = replay_space(&log[..k], keys, profiles(store))
        .unwrap()
        .into_checkpoint();
    Snapshot::sign(&cp, SERVER, "h1", &key(9)).unwrap()
}

#[test]
fn a_member_resumes_from_a_home_snapshot_it_verified() {
    let (home, store) = space();
    let log = records(&store, SPACE);
    let keys = home.server_keys();
    let full = replay_space(&log, &keys, profiles(&store)).unwrap();
    let cp = snapshot_at(&store, &keys, 64).verify(&keys).unwrap();
    let rest = replay_space_from(cp, &log[64..], &keys, profiles(&store)).unwrap();
    assert_eq!(rest.state, full.state);
}

#[test]
fn a_snapshot_that_does_not_verify_is_refused() {
    let (home, store) = space();
    let keys = home.server_keys();
    let good = snapshot_at(&store, &keys, 64);

    let mut state_changed = good.clone();
    state_changed.state.roles.remove(BOB);
    assert!(
        state_changed
            .verify(&keys)
            .unwrap_err()
            .contains("stateHash")
    );

    let mut head_changed = good.clone();
    head_changed.header.head = "0".repeat(64);
    assert!(
        head_changed
            .verify(&keys)
            .unwrap_err()
            .contains("signature")
    );

    let mut seq_changed = good.clone();
    seq_changed.header.seq = 63;
    assert!(seq_changed.verify(&keys).is_err());

    let cp = Checkpoint {
        head: good.header.head.clone(),
        time: good.header.time.clone(),
        state: good.state.clone(),
    };
    let foreign = Snapshot::sign(&cp, SERVER, "h1", &key(8)).unwrap();
    assert!(foreign.verify(&keys).unwrap_err().contains("signature"));

    // a key the home published, but compromised, signs nothing a verifier takes
    let mut compromised = keys.clone();
    compromised[0].compromised = Some(true);
    assert!(good.clone().verify(&compromised).is_err());
    assert!(good.verify(&keys).is_ok());
}

#[test]
fn records_that_do_not_continue_the_checkpoint_are_refused() {
    let (home, store) = space();
    let log = records(&store, SPACE);
    let keys = home.server_keys();
    let cp = || snapshot_at(&store, &keys, 64).verify(&keys).unwrap();
    // a gap
    assert!(matches!(
        replay_space_from(cp(), &log[65..], &keys, profiles(&store)),
        Err(ReplayError::Chain(_))
    ));
    // an overlap
    assert!(matches!(
        replay_space_from(cp(), &log[63..], &keys, profiles(&store)),
        Err(ReplayError::Chain(_))
    ));
    // the right seq on another chain: the checkpoint's head is not its prev
    let mut other = cp();
    other.head = "0".repeat(64);
    assert!(matches!(
        replay_space_from(other, &log[64..], &keys, profiles(&store)),
        Err(ReplayError::Chain(why)) if why.contains("prev")
    ));
    // a receipt time before the checkpoint's
    let mut later = cp();
    later.time = "2999-01-01T00:00:00Z".into();
    assert!(matches!(
        replay_space_from(later, &log[64..], &keys, profiles(&store)),
        Err(ReplayError::Chain(why)) if why.contains("time")
    ));
}

#[test]
fn a_dishonest_snapshot_verifies_but_a_full_replay_tells_it_apart() {
    // a snapshot is the home's statement: one whose state is not the fold of its chain is signed proof that
    // the home lied, which a replay from seq 1 exposes
    let (home, store) = space();
    let log = records(&store, SPACE);
    let keys = home.server_keys();
    let mut cp = replay_space(&log[..64], &keys, profiles(&store))
        .unwrap()
        .into_checkpoint();
    cp.state.policy.members_may_invite = !cp.state.policy.members_may_invite;
    let lie = Snapshot::sign(&cp, SERVER, "h1", &key(9)).unwrap();
    let resumed = replay_space_from(
        lie.verify(&keys).unwrap(),
        &log[64..],
        &keys,
        profiles(&store),
    )
    .unwrap();
    let full = replay_space(&log, &keys, profiles(&store)).unwrap();
    assert_ne!(resumed.state, full.state);
}
