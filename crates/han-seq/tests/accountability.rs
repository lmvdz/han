//! Accountability (P-03, P-07 E1/E2) on a real home with real profile spaces: an agent whose operator never
//! confirmed it, in a space whose policy says `allowAgents: "with-operator"`. The home pins the profile views
//! it reads from its own profile spaces, so a confirmation or a withdrawal there changes what Policy sees at
//! the next entry (vector `never-confirmed-agent-is-unaccountable` is the same story for Policy alone).

use std::sync::Arc;

use han_core::SigningKey;
use han_core::json::Value;
use han_core::types::Durability;
use han_seq::build::{EntrySpec, sign_entry, space_policy};
use han_seq::{Code, Home, HomeConfig, MemStore, TestClock, WireError};

const SERVER: &str = "a.localhost";
const SPACE: &str = "s1:a.localhost";
const ALICE: &str = "@alice:a.localhost";
const BOT: &str = "@bot:a.localhost";
const BOT2: &str = "@bot2:a.localhost";
const EXEC: &str = "@exec:a.localhost";
const BOB: &str = "@bob:a.localhost";

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed([n; 32])
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn obj<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

/// The actor's signing key and its key id (every actor here has one key, `k1`).
fn key_of(actor: &str) -> SigningKey {
    match actor {
        ALICE => key(1),
        BOT => key(2),
        BOT2 => key(3),
        EXEC => key(4),
        BOB => key(5),
        _ => unreachable!("{actor}"),
    }
}

fn home() -> Home {
    let home = Home::open_test(
        HomeConfig {
            server: SERVER.into(),
            key: key(6),
            key_id: "h1".into(),
            durability: Durability::Local,
            hosting: han_seq::HostingPolicy::Open,
        },
        Arc::new(TestClock::new(1_767_225_600)),
        Arc::new(MemStore::new()),
    )
    .unwrap();
    let pk = |a: &str| key_of(a).public_key().to_base64url();
    home.register(ALICE, "human", "k1", &pk(ALICE), None)
        .unwrap();
    for (actor, kind) in [(BOT, "agent"), (BOT2, "agent"), (EXEC, "service")] {
        home.register(actor, kind, "k1", &pk(actor), Some(ALICE))
            .unwrap();
    }
    home
}

/// Signs `body` as `author` and appends it; the entry's id on success.
fn append(
    home: &Home,
    space: &str,
    kind: &str,
    author: &str,
    body: Value,
) -> Result<String, WireError> {
    append_with(home, space, kind, author, body, None)
}

fn append_with(
    home: &Home,
    space: &str,
    kind: &str,
    author: &str,
    body: Value,
    content: Option<Value>,
) -> Result<String, WireError> {
    let (e, content) = sign_entry(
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
    home.append(&e, content.as_ref()).map(|r| r.id)
}

fn denied(r: Result<String, WireError>, why: &str) {
    let err = r.expect_err(why);
    assert_eq!(err.code, Code::Denied, "{why}: {err:?}");
    // denied for accountability, not for something else
    assert!(err.message.contains("operator"), "{why}: {}", err.message);
}

fn member(home: &Home, actor: &str, role: &str) -> Result<String, WireError> {
    append(
        home,
        SPACE,
        "member.set",
        ALICE,
        obj([("actor", s(actor)), ("role", s(role))]),
    )
}

/// The operator confirms (`owner`) or withdraws (`none`) in the agent's profile space (section 4.3).
fn operator(home: &Home, agent: &str, role: &str) {
    append(
        home,
        &format!("profile:{agent}"),
        "member.set",
        ALICE,
        obj([("actor", s(ALICE)), ("role", s(role))]),
    )
    .unwrap();
    let confirmed = home
        .state_of(&format!("profile:{agent}"))
        .and_then(|st| st.profile.as_ref().map(|p| p.operator_confirmed));
    assert_eq!(confirmed, Some(role == "owner"));
}

fn propose(home: &Home, author: &str, executor: &str, label: &str) -> Result<String, WireError> {
    let plan = obj([("action", s("git.push")), ("target", s(label))]);
    let digest = han_core::ids::json_digest(&plan).unwrap();
    append_with(
        home,
        SPACE,
        "effect.propose",
        author,
        obj([
            ("executor", s(executor)),
            ("action", s("git.push")),
            ("planDigest", s(&digest)),
            ("repeatable", Value::Bool(false)),
        ]),
        Some(obj([("plan", plan)])),
    )
}

fn claim(home: &Home, author: &str, proposal: &str) -> Result<String, WireError> {
    append(
        home,
        SPACE,
        "effect.claim",
        author,
        obj([
            ("proposal", s(proposal)),
            ("attempt", Value::Int(1)),
            ("instance", s("k1")),
            ("window", Value::Int(30)),
        ]),
    )
}

fn set_policy(home: &Home, allow_agents: &str) {
    let mut p = space_policy("members", "invite");
    if let Value::Object(m) = &mut p {
        m.insert("allowAgents".into(), s(allow_agents));
    }
    append(home, SPACE, "policy.set", ALICE, obj([("policy", p)])).unwrap();
}

fn create(home: &Home, allow_agents: &str) {
    let mut p = space_policy("members", "invite");
    if let Value::Object(m) = &mut p {
        m.insert("allowAgents".into(), s(allow_agents));
    }
    append(home, SPACE, "space.create", ALICE, obj([("policy", p)])).unwrap();
    // the executor is a service whose operator confirmed it
    operator(home, EXEC, "owner");
    member(home, EXEC, "member").unwrap();
}

#[test]
fn registering_a_taken_actor_with_another_operator_or_key_is_refused() {
    let home = home();
    let pk = |a: &str| key_of(a).public_key().to_base64url();
    // the same registration again changes nothing
    let first = home
        .register(BOT, "agent", "k1", &pk(BOT), Some(ALICE))
        .unwrap();
    assert_eq!(
        home.register(BOT, "agent", "k1", &pk(BOT), Some(ALICE))
            .unwrap(),
        first
    );
    // another person's agent of the same name is not quietly the first one's
    let other = home
        .register(BOT, "agent", "k1", &pk(BOB), Some(BOB))
        .unwrap_err();
    assert_eq!(other.code, Code::Denied, "{other:?}");
    let key = home
        .register(BOT, "agent", "k1", &pk(BOB), Some(ALICE))
        .unwrap_err();
    assert_eq!(key.code, Code::Denied, "{key:?}");
    let profile = home.state_of(&format!("profile:{BOT}")).unwrap();
    assert_eq!(
        profile.profile.as_ref().unwrap().operator.as_deref(),
        Some(ALICE)
    );
}

#[test]
fn with_operator_denies_an_unconfirmed_agent_a_role() {
    let home = home();
    create(&home, "with-operator");
    let profile = home.state_of(&format!("profile:{BOT}")).unwrap();
    assert!(!profile.profile.as_ref().unwrap().operator_confirmed);
    denied(
        member(&home, BOT, "member"),
        "member.set of an unconfirmed agent",
    );
    denied(member(&home, BOT, "guest"), "a guest role is readable too");
    assert!(!home.state_of(SPACE).unwrap().roles.contains_key(BOT));
    // the confirmation is read from the profile space at the next entry: no restart, no stale view
    operator(&home, BOT, "owner");
    member(&home, BOT, "member").unwrap();
}

#[test]
fn an_unconfirmed_agent_already_in_the_space_cannot_propose_or_claim() {
    let home = home();
    // under "any" an unconfirmed agent joins and proposes
    create(&home, "any");
    member(&home, BOT, "member").unwrap();
    let p0 = propose(&home, BOT, EXEC, "p0").unwrap();
    // the space switches to with-operator: the agents already in it stop
    set_policy(&home, "with-operator");
    denied(
        member(&home, BOT2, "member"),
        "granting a role to another unconfirmed agent",
    );
    denied(
        propose(&home, BOT, EXEC, "p1"),
        "effect.propose by the agent",
    );
    denied(claim(&home, EXEC, &p0), "E2: its proposal can't be claimed");
    let p2 = propose(&home, ALICE, BOT, "p2").unwrap();
    denied(claim(&home, BOT, &p2), "E1: effect.claim by the agent");
    // a move between readable roles is never re-checked
    member(&home, BOT, "guest").unwrap();
    member(&home, BOT, "member").unwrap();
    // the operator confirms: all of it goes through
    operator(&home, BOT, "owner");
    claim(&home, EXEC, &p0).unwrap();
    claim(&home, BOT, &p2).unwrap();
    propose(&home, BOT, EXEC, "p3").unwrap();
    // and a withdrawal stops it again
    operator(&home, BOT, "none");
    denied(propose(&home, BOT, EXEC, "p4"), "after the withdrawal");
}

#[test]
fn preparation_readiness_uses_current_guards_and_never_consumes_authority() {
    for (action, automatic) in [
        ("vcs.try", true),
        ("vcs.land", true),
        ("vcs.try", false),
        ("vcs.land", false),
    ] {
        let home = home();
        create(&home, "with-operator");
        home.register(
            BOB,
            "human",
            "k1",
            &key_of(BOB).public_key().to_base64url(),
            None,
        )
        .unwrap();
        member(&home, BOB, "owner").unwrap();
        operator(&home, BOT, "owner");
        member(&home, BOT, "member").unwrap();
        let mut policy = space_policy("members", "invite");
        let Value::Object(ref mut fields) = policy else {
            unreachable!()
        };
        let rule = if action == "vcs.try" {
            r#"{"action":"vcs.try","approvers":["owner"],"proposer":true}"#
        } else {
            r#"{"action":"vcs.land","repo":"github:o/r","maxTier":1,"approvers":["owner"],"proposer":true}"#
        };
        let mut rule = han_core::json::parse(rule.as_bytes()).unwrap();
        if !automatic && let Value::Object(m) = &mut rule {
            m.remove("proposer");
        }
        fields.insert("approvals".into(), Value::Array(vec![rule]));
        fields.insert(
            "gates".into(),
            han_core::json::parse(br#"{"small":20,"large":500,"paths":[],"owners":[]}"#).unwrap(),
        );
        let Value::Object(sessions) = fields.get_mut("sessions").unwrap() else {
            unreachable!()
        };
        sessions.insert("forceGuarded".into(), Value::Bool(true));
        append(&home, SPACE, "policy.set", ALICE, obj([("policy", policy)])).unwrap();
        let change = han_core::json::parse(format!(r#"{{"repo":"github:o/r","deltaDigest":"{}","total":1,"files":[{{"path":"src/lib.rs","kind":"modify","lines":1}}]}}"#, "a".repeat(64)).as_bytes()).unwrap();
        let plan = obj([
            ("action", s(action)),
            ("target", s("github:o/r")),
            ("args", obj([("change", change.clone())])),
        ]);
        let digest = han_core::ids::json_digest(&plan).unwrap();
        let mut body = obj([
            ("executor", s(EXEC)),
            ("action", s(action)),
            ("planDigest", s(&digest)),
            ("repeatable", Value::Bool(false)),
        ]);
        if action == "vcs.land"
            && let Value::Object(m) = &mut body
        {
            m.insert("change".into(), change);
        }
        let proposal = append_with(
            &home,
            SPACE,
            "effect.propose",
            BOT,
            body,
            Some(obj([("plan", plan)])),
        )
        .unwrap();
        let ready = || home.effect_ready(EXEC, SPACE, &proposal, "k1");
        let err = ready().unwrap_err();
        assert_eq!(err.code, Code::Denied);
        let ordinary_approval = append(
            &home,
            SPACE,
            "effect.approve",
            BOB,
            obj([("proposal", s(&proposal)), ("planDigest", s(&digest))]),
        );
        assert_eq!(ordinary_approval.is_ok(), !automatic);
        assert!(ready().unwrap_err().message.contains("guard"));
        append(
            &home,
            SPACE,
            "effect.approve",
            ALICE,
            obj([("proposal", s(&proposal)), ("planDigest", s(&digest))]),
        )
        .unwrap();
        let before = home.state_of(SPACE).unwrap();
        ready().unwrap();
        ready().unwrap();
        assert_eq!(home.state_of(SPACE).unwrap().head, before.head);
        assert_eq!(
            home.state_of(SPACE).unwrap().effects[&proposal],
            before.effects[&proposal]
        );
        assert!(home.effect_ready(BOT, SPACE, &proposal, "k1").is_err());
        assert!(
            home.effect_ready(EXEC, SPACE, &proposal, "revoked")
                .is_err()
        );
        operator(&home, BOT, "none");
        assert!(ready().is_err());
        operator(&home, BOT, "owner");
        ready().unwrap();
        claim(&home, EXEC, &proposal).unwrap();
        assert!(ready().is_err());
    }
}
