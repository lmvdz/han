//! Replaying a space's log (`han_net::replay_space`) against what a real home ordered: a member's copy holds,
//! and a copy that is cut, short of a pinned profile, or carries a record Policy would not allow (signed by the
//! home's own key, as only a dishonest home could) is refused at that record.

use std::sync::Arc;

use han_core::json::Value;
use han_core::types::Durability;
use han_core::{LogRecord, SigningKey};
use han_net::{ReplayError, replay_space};
use han_seq::build::{EntrySpec, sign_entry, space_policy};
use han_seq::{Home, HomeConfig, MemStore, Store, TestClock};

const SERVER: &str = "a.localhost";
const SPACE: &str = "s1:a.localhost";
const ALICE: &str = "@alice:a.localhost";
const BOT: &str = "@bot:a.localhost";
const EXEC: &str = "@exec:a.localhost";

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed([n; 32])
}

fn key_of(actor: &str) -> SigningKey {
    match actor {
        ALICE => key(1),
        BOT => key(2),
        EXEC => key(3),
        _ => unreachable!("{actor}"),
    }
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn obj<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn signed(
    home: &Home,
    space: &str,
    kind: &str,
    author: &str,
    body: Value,
    content: Option<Value>,
) -> (Value, Option<Value>) {
    sign_entry(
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
    .unwrap()
}

fn append(
    home: &Home,
    space: &str,
    kind: &str,
    author: &str,
    body: Value,
    content: Option<Value>,
) -> String {
    let (e, c) = signed(home, space, kind, author, body, content);
    home.append(&e, c.as_ref()).unwrap().id
}

/// A space where the agent proposes, the owner approves and the executor claims, on a real home.
fn story() -> (Home, Arc<MemStore>) {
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
    let pk = |a: &str| key_of(a).public_key().to_base64url();
    home.register(ALICE, "human", "k1", &pk(ALICE), None)
        .unwrap();
    home.register(BOT, "agent", "k1", &pk(BOT), Some(ALICE))
        .unwrap();
    home.register(EXEC, "service", "k1", &pk(EXEC), Some(ALICE))
        .unwrap();
    let mut policy = space_policy("members", "invite");
    if let Value::Object(m) = &mut policy {
        m.insert(
            "approvals".into(),
            Value::Array(vec![obj([
                ("action", s("*")),
                ("approvers", Value::Array(vec![s("owner")])),
                ("humans", Value::Bool(true)),
            ])]),
        );
    }
    append(
        &home,
        SPACE,
        "space.create",
        ALICE,
        obj([("policy", policy)]),
        None,
    );
    for agent in [BOT, EXEC] {
        let profile = format!("profile:{agent}");
        append(
            &home,
            &profile,
            "member.set",
            ALICE,
            obj([("actor", s(ALICE)), ("role", s("owner"))]),
            None,
        );
        append(
            &home,
            SPACE,
            "member.set",
            ALICE,
            obj([("actor", s(agent)), ("role", s("member"))]),
            None,
        );
    }
    let plan = obj([("action", s("queue.land")), ("target", s("github:o/r"))]);
    let digest = han_core::ids::json_digest(&plan).unwrap();
    let proposal = append(
        &home,
        SPACE,
        "effect.propose",
        BOT,
        obj([
            ("executor", s(EXEC)),
            ("action", s("queue.land")),
            ("planDigest", s(&digest)),
            ("repeatable", Value::Bool(false)),
        ]),
        Some(obj([("plan", plan)])),
    );
    append(
        &home,
        SPACE,
        "effect.approve",
        ALICE,
        obj([("proposal", s(&proposal)), ("planDigest", s(&digest))]),
        None,
    );
    append(
        &home,
        SPACE,
        "effect.claim",
        EXEC,
        obj([
            ("proposal", s(&proposal)),
            ("attempt", Value::Int(1)),
            ("instance", s("k1")),
            ("window", Value::Int(30)),
        ]),
        None,
    );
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

#[test]
fn a_members_copy_replays_to_the_homes_state() {
    let (home, store) = story();
    let log = records(&store, SPACE);
    let r = replay_space(&log, &home.server_keys(), |a| {
        records(&store, &format!("profile:{a}"))
    })
    .unwrap();
    assert_eq!(r.records, log.len() as u64);
    assert_eq!(r.kinds["effect.claim"], 1);
    assert_eq!(&r.state, &*home.state_of(SPACE).unwrap());
    assert!(r.profiles.contains_key(BOT) && r.profiles.contains_key(EXEC));
}

#[test]
fn a_cut_copy_or_a_missing_profile_is_refused() {
    let (home, store) = story();
    let keys = home.server_keys();
    let mut log = records(&store, SPACE);
    let profiles = |a: &str| records(&store, &format!("profile:{a}"));
    let mut cut = log.clone();
    cut.remove(2);
    assert!(matches!(
        replay_space(&cut, &keys, profiles),
        Err(ReplayError::Chain(_))
    ));
    let short = replay_space(
        &log,
        &keys,
        |a| if a == BOT { Vec::new() } else { profiles(a) },
    );
    assert!(
        matches!(short, Err(ReplayError::Profile { ref actor, .. }) if actor == BOT),
        "{short:?}"
    );
    // a claim by the agent, which is not the executor: only a dishonest home orders it, signing the receipt
    let proposal = log
        .iter()
        .find(|r| r.entry.kind == "effect.propose")
        .unwrap()
        .receipt
        .id
        .clone();
    let (e, _) = signed(
        &home,
        SPACE,
        "effect.claim",
        BOT,
        obj([
            ("proposal", s(&proposal)),
            ("attempt", Value::Int(2)),
            ("instance", s("k1")),
            ("window", Value::Int(30)),
        ]),
        None,
    );
    let last = log.last().unwrap().clone();
    let entry: han_core::Entry = han_core::json::from_value(&e).unwrap();
    let mut receipt = last.receipt.clone();
    receipt.seq += 1;
    receipt.id = entry.id().unwrap();
    receipt.prev = last.receipt.hash().unwrap();
    receipt.sign(&key(9)).unwrap();
    log.push(LogRecord {
        redacted: false,
        redacted_by: None,
        entry,
        content: None,
        receipt,
    });
    let forged = replay_space(&log, &keys, profiles);
    assert!(
        matches!(forged, Err(ReplayError::Decision { ref kind, ref author, .. }) if kind == "effect.claim" && author == BOT),
        "{forged:?}"
    );
}
