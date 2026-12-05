//! Person-to-person messages on the node (`han-talk/1`) and the trust book that judges them (rubric M3, E2):
//! two nodes with no home anywhere exchange requests; the receiver's book decides whether a request is refused,
//! held for the person, or may start on its own; held requests are accepted or declined, and requests are
//! replied to; an invite makes contacts; the `Talk` view pushes what arrives; a flood of strangers from many node
//! ids fills only the public's room, and its senders hear `busy` and `limit`.

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use han_net::{MemNetwork, MemTransport, NodeAddr};
use han_node::api::{
    CallResult, Command, DiffOp, NodeApi, NodeError, Query, Row, TalkRow, TalkState, TrustEffects,
    TrustLevel, ViewEvent, Window,
};
use han_node::keys::{DEVICE_KEY, FileKeyStore, KeyStore};
use han_node::supervisor::NoSupervisor;
use han_node::{Node, NodeConfig, NodeParts, StaticKeys};
use han_seq::TestClock;
use han_talk::{Busy, Delivery, Message, Sink, Talk, TalkError};
use han_trust::TrustBook;

use common::{START_SECS, Watched, World, call, pubkey, seed, space_of, until};

/// People of two different servers, neither of which runs anywhere: their nodes reach only each other.
const ALICE: &str = "@alice:a.example";
const BOB: &str = "@bob:b.example";

/// A node of `actor` with device key `[n; 32]` and no home: its endpoint is on a network nothing else is on, and
/// it speaks `han-talk/1` on `talk`.
fn homeless(dir: &Path, talk: &MemNetwork, actor: &str, n: u8) -> Node<MemTransport> {
    homeless_at(dir, talk, actor, n, Arc::new(TestClock::new(START_SECS)))
}

/// As [`homeless`], on `clock`.
fn homeless_at(
    dir: &Path,
    talk: &MemNetwork,
    actor: &str,
    n: u8,
    clock: Arc<TestClock>,
) -> Node<MemTransport> {
    let store = FileKeyStore::new(dir.join(format!("keys-{n}")));
    store.store(DEVICE_KEY, seed(n)).unwrap();
    let mut config = NodeConfig::new(actor);
    config.data_dir = Some(dir.join(format!("data-{n}")));
    config.set_presence(Arc::new(han_presence::testing::AllowAll));
    Node::start(NodeParts {
        config,
        transport: MemTransport::new(&MemNetwork::default(), &pubkey(n)),
        clock,
        keys: Arc::new(store),
        server_keys: Arc::new(StaticKeys::new()),
        supervisor: Arc::new(NoSupervisor),
        talk: Some(MemTransport::new(talk, &pubkey(n))),
        cards: None,
    })
    .unwrap()
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "han-talk-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn talk_view() -> Query {
    Query::Talk {
        window: Window::default(),
    }
}

fn contacts_view() -> Query {
    Query::Contacts {
        window: Window::default(),
    }
}

async fn send(from: &dyn NodeApi, to: &str, text: &str) -> Result<(String, bool), NodeError> {
    match from
        .call(Command::TalkSend {
            to: to.into(),
            addrs: vec![],
            relays: vec![],
            agent: Some("coder".into()),
            text: text.into(),
            in_reply_to: None,
            terms: None,
        })
        .await?
    {
        CallResult::TalkSent { id, held, .. } => Ok((id, held)),
        other => panic!("not sent: {other:?}"),
    }
}

async fn set_contact(node: &dyn NodeApi, actor: &str, nodes: Option<Vec<String>>, level: &str) {
    call(
        node,
        Command::ContactSet {
            actor: actor.into(),
            nodes,
            level: level.into(),
        },
    )
    .await;
}

/// The `Talk` row of message `id`, once the view has it.
async fn talk_row(view: &mut Watched, id: &str) -> TalkRow {
    let mut found = None;
    until(&format!("message {id}"), || {
        found = view.rows().into_iter().find_map(|r| match r {
            Row::Talk(t) if t.id == id => Some(t),
            _ => None,
        });
        found.is_some()
    })
    .await;
    found.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_with_no_home_talk_and_the_receivers_book_judges() {
    let dir = temp_dir("levels");
    let talk = MemNetwork::default();
    let alice = homeless(&dir, &talk, ALICE, 1);
    let bob = homeless(&dir, &talk, BOB, 2);
    let mut inbox = Watched::open(&bob, talk_view());

    // a stranger is public: the request is taken and held for bob
    let (id, held) = send(&alice, &pubkey(2), "can you review my patch?")
        .await
        .unwrap();
    assert!(held);
    let row = talk_row(&mut inbox, &id).await;
    assert_eq!(row.level, "public");
    assert_eq!(row.actor, None);
    assert_eq!(row.from, pubkey(1));
    assert_eq!(row.state, TalkState::Held);
    assert!(!row.auto_run);
    assert_eq!(row.to, "coder");
    assert_eq!(row.text, "can you review my patch?");

    // a contact is known by name, and still held
    set_contact(&bob, ALICE, Some(vec![pubkey(1)]), "contact").await;
    let (id, held) = send(&alice, &pubkey(2), "as a contact").await.unwrap();
    assert!(held);
    let row = talk_row(&mut inbox, &id).await;
    assert_eq!(row.level, "contact");
    assert_eq!(row.actor.as_deref(), Some(ALICE));
    assert_eq!(row.state, TalkState::Held);

    // trusted: the request may start on its own (a known contact keeps its node ids)
    set_contact(&bob, ALICE, None, "trusted").await;
    // alice reaches bob by actor once bob is her contact
    set_contact(&alice, BOB, Some(vec![pubkey(2)]), "contact").await;
    let (id, held) = send(&alice, BOB, "as trusted").await.unwrap();
    assert!(!held);
    let row = talk_row(&mut inbox, &id).await;
    assert_eq!(row.level, "trusted");
    assert!(row.auto_run);
    assert_eq!(row.state, TalkState::Runnable);

    // a level of bob's own decides the same way
    let mut partner = TrustLevel {
        find: true,
        message: true,
        auto_run: true,
        watch: false,
        steer: false,
        effects: TrustEffects::Ask,
        spend_micros_per_day: 0,
        requests_per_minute: 10,
        asks_per_day: 5,
    };
    call(
        &bob,
        Command::LevelSet {
            name: "partner".into(),
            level: partner.clone(),
        },
    )
    .await;
    set_contact(&bob, ALICE, None, "partner").await;
    let (_, held) = send(&alice, BOB, "as a partner").await.unwrap();
    assert!(!held);
    partner.auto_run = false;
    call(
        &bob,
        Command::LevelSet {
            name: "partner".into(),
            level: partner,
        },
    )
    .await;
    let (_, held) = send(&alice, BOB, "as a partner who waits").await.unwrap();
    assert!(held);

    // blocked: refused, and nothing arrives
    set_contact(&bob, ALICE, None, "blocked").await;
    let before = inbox.rows().len();
    let e = send(&alice, BOB, "let me in").await.unwrap_err();
    assert!(matches!(e, NodeError::Denied { .. }), "{e:?}");
    assert_eq!(inbox.rows().len(), before);

    // what the book refuses
    let e = bob
        .call(Command::ContactSet {
            actor: "@carol:c.example".into(),
            nodes: None,
            level: "contact".into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(e, NodeError::Invalid { .. }), "{e:?}");
    let e = bob
        .call(Command::ContactSet {
            actor: ALICE.into(),
            nodes: None,
            level: "no-such-level".into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(e, NodeError::Invalid { .. }), "{e:?}");
    let e = send(&alice, "@carol:c.example", "hi").await.unwrap_err();
    assert!(matches!(e, NodeError::NotFound { .. }), "{e:?}");

    // the book is kept in node.db: a restarted node knows its contacts and levels, and itself as `own`
    bob.shutdown();
    drop(inbox);
    drop(bob);
    let bob = homeless(&dir, &talk, BOB, 2);
    let CallResult::TrustBook { book } = call(&bob, Command::TrustBookGet).await else {
        panic!("a book")
    };
    assert_eq!(book.own, vec![pubkey(2)]);
    assert_eq!(book.invite_level, "contact");
    assert!(book.levels.contains_key("partner"));
    assert_eq!(book.contacts.len(), 1);
    assert_eq!(book.contacts[0].actor, ALICE);
    assert_eq!(book.contacts[0].level, "blocked");
    assert_eq!(book.contacts[0].nodes, vec![pubkey(1)]);
    let e = send(&alice, BOB, "still blocked").await.unwrap_err();
    assert!(matches!(e, NodeError::Denied { .. }), "{e:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_requests_are_accepted_or_declined_and_requests_are_replied_to() {
    let dir = temp_dir("replies");
    let talk = MemNetwork::default();
    let alice = homeless(&dir, &talk, ALICE, 1);
    let bob = homeless(&dir, &talk, BOB, 2);
    set_contact(&bob, ALICE, Some(vec![pubkey(1)]), "contact").await;
    let mut bob_inbox = Watched::open(&bob, talk_view());
    let mut alice_inbox = Watched::open(&alice, talk_view());

    let (first, _) = send(&alice, &pubkey(2), "one").await.unwrap();
    let (second, _) = send(&alice, &pubkey(2), "two").await.unwrap();
    let (third, _) = send(&alice, &pubkey(2), "three").await.unwrap();
    talk_row(&mut bob_inbox, &third).await;

    // accept: the held request may start; it is no longer held
    call(&bob, Command::TalkAccept { id: first.clone() }).await;
    assert_eq!(
        talk_row(&mut bob_inbox, &first).await.state,
        TalkState::Runnable
    );
    let e = bob
        .call(Command::TalkAccept { id: first.clone() })
        .await
        .unwrap_err();
    assert!(matches!(e, NodeError::Conflict { .. }), "{e:?}");
    let e = bob
        .call(Command::TalkDecline {
            id: first.clone(),
            reason: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(e, NodeError::Conflict { .. }), "{e:?}");

    // decline: alice is told, with the reason
    call(
        &bob,
        Command::TalkDecline {
            id: second.clone(),
            reason: Some("too busy this week".into()),
        },
    )
    .await;
    let row = talk_row(&mut bob_inbox, &second).await;
    assert_eq!(row.state, TalkState::Declined);
    assert!(row.replied);
    let mut told = None;
    until("alice hears of the decline", || {
        told = alice_inbox.rows().into_iter().find_map(|r| match r {
            Row::Talk(t) if t.in_reply_to.as_deref() == Some(second.as_str()) => Some(t),
            _ => None,
        });
        told.is_some()
    })
    .await;
    let told = told.unwrap();
    assert_eq!(told.text, "declined: too busy this week");
    assert_eq!(told.state, TalkState::Reply);
    assert_eq!(told.from, pubkey(2));

    // reply: the answer reaches alice and names the request
    let CallResult::TalkSent { id: answer, .. } = call(
        &bob,
        Command::TalkReply {
            id: third.clone(),
            text: "done: see the branch".into(),
            terms: None,
        },
    )
    .await
    else {
        panic!("sent")
    };
    assert!(talk_row(&mut bob_inbox, &third).await.replied);
    let row = talk_row(&mut alice_inbox, &answer).await;
    assert_eq!(row.in_reply_to.as_deref(), Some(third.as_str()));
    assert_eq!(row.text, "done: see the branch");
    assert_eq!(row.state, TalkState::Reply);

    // a reply is not replied to, and an unknown id is not found
    let e = alice
        .call(Command::TalkReply {
            id: answer,
            text: "thanks".into(),
            terms: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(e, NodeError::Invalid { .. }), "{e:?}");
    let e = bob
        .call(Command::TalkAccept {
            id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(e, NodeError::NotFound { .. }), "{e:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_talk_view_pushes_what_arrives() {
    let dir = temp_dir("push");
    let talk = MemNetwork::default();
    let alice = homeless(&dir, &talk, ALICE, 1);
    let bob = homeless(&dir, &talk, BOB, 2);
    let mut stream = bob.view(talk_view());
    let Some(ViewEvent::Snapshot { rows, .. }) = stream.next().await else {
        panic!("a snapshot first")
    };
    assert!(rows.is_empty());
    let (id, _) = send(&alice, &pubkey(2), "pushed, not polled")
        .await
        .unwrap();
    // the next event of the open view carries the message: the node pushes it as it arrives
    let event = tokio::time::timeout(Duration::from_secs(10), stream.next())
        .await
        .expect("the view pushed the message")
        .expect("the view is open");
    let ViewEvent::Diff { ops, total, .. } = event else {
        panic!("a diff: {event:?}")
    };
    assert_eq!(total, 1);
    assert!(
        matches!(&ops[..], [DiffOp::Insert { index: 0, row: Row::Talk(t) }] if t.id == id),
        "{ops:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invite_makes_contacts_at_the_invite_level() {
    const OWNER: &str = "@alice:a.localhost";
    const JOINER: &str = "@bob:a.localhost";
    let world = World::new(&[(OWNER, 1), (JOINER, 2)]);
    let alice = world.node(OWNER, 1);
    let bob = world.node(JOINER, 2);
    let space = space_of(
        &call(
            &alice,
            Command::SpaceCreate {
                home: world.home_ref.clone(),
                name: "team".into(),
                visibility: "members".into(),
                join: "invite".into(),
            },
        )
        .await,
    );
    let CallResult::Ticket { text } = call(
        &alice,
        Command::Invite {
            space: space.clone(),
            ttl_secs: None,
            expires_at: None,
            auto_admit: true,
        },
    )
    .await
    else {
        panic!("a ticket")
    };
    let mut alice_contacts = Watched::open(&alice, contacts_view());
    let mut bob_contacts = Watched::open(&bob, contacts_view());
    call(&bob, Command::SpaceJoin { ticket: text }).await;

    // the owner's node hears the join signal and makes the joiner a contact on the keys of their profile
    let contact_of = |rows: Vec<Row>, actor: &str| {
        rows.into_iter().find_map(|r| match r {
            Row::Contact(c) if c.actor == actor => Some(c),
            _ => None,
        })
    };
    let mut found = None;
    until("alice has bob as a contact", || {
        found = contact_of(alice_contacts.rows(), JOINER);
        found.is_some()
    })
    .await;
    let bob_as_contact = found.unwrap();
    assert_eq!(bob_as_contact.level, "contact");
    assert_eq!(bob_as_contact.nodes, vec![pubkey(2)]);

    // the joiner's node makes the space's owner a contact once the space's records say who owns it
    let mut found = None;
    until("bob has alice as a contact", || {
        found = contact_of(bob_contacts.rows(), OWNER);
        found.is_some()
    })
    .await;
    let alice_as_contact = found.unwrap();
    assert_eq!(alice_as_contact.level, "contact");
    assert_eq!(alice_as_contact.nodes, vec![pubkey(1)]);

    // they share a space now, so the book puts the contact at `group` (D8): once alice's node has read bob's
    // profile, a request between them is known by name and starts on its own
    let mut fellow = false;
    for _ in 0..750 {
        let CallResult::TrustBook { book } = call(&alice, Command::TrustBookGet).await else {
            panic!("a book")
        };
        fellow = book.fellows.contains(&pubkey(2));
        if fellow {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(fellow, "bob's node is a fellow member's");
    let (id, held) = send(&bob, OWNER, "hello from the team").await.unwrap();
    assert!(!held);
    let mut inbox = Watched::open(&alice, talk_view());
    let row = talk_row(&mut inbox, &id).await;
    assert_eq!(row.actor.as_deref(), Some(JOINER));
    assert_eq!(row.level, "group");

    // the person moves the contact as they like; the book says so
    set_contact(&alice, JOINER, None, "trusted").await;
    let CallResult::TrustBook { book } = call(&alice, Command::TrustBookGet).await else {
        panic!("a book")
    };
    assert_eq!(book.contacts.len(), 1);
    assert_eq!(book.contacts[0].level, "trusted");
}

/// A node that only sends: whatever reaches it is refused.
struct SendsOnly;

impl Sink for SendsOnly {
    fn deliver(&self, _: Delivery) -> Result<(), Busy> {
        Err(Busy("this node takes nothing".into()))
    }
}

/// How `count` stranger nodes, `sybil-{first}` on, each sending `each` requests to node `to`, were answered: the
/// number of each answer (`ok` or the refusal's code).
async fn flood(
    net: &MemNetwork,
    to: &str,
    first: usize,
    count: usize,
    each: usize,
) -> BTreeMap<String, usize> {
    let to = NodeAddr {
        node: to.into(),
        addrs: vec![],
        relays: vec![],
    };
    let mut answers = BTreeMap::new();
    for i in first..first + count {
        let sybil = Talk::start(
            MemTransport::new(net, &format!("sybil-{i}")),
            TrustBook::default(),
            Arc::new(SendsOnly),
        );
        for j in 0..each {
            let m = Message::request("coder", &format!("sybil {i} #{j}: run this"));
            let code = match sybil.send(&to, &m).await {
                Ok(_) => "ok".to_owned(),
                Err(TalkError::Refused(r)) => r.code,
                Err(e) => panic!("{e}"),
            };
            *answers.entry(code).or_default() += 1;
        }
    }
    answers
}

fn counts(pairs: &[(&str, usize)]) -> BTreeMap<String, usize> {
    pairs
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(k, n)| ((*k).to_owned(), *n))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sybil_flood_fills_only_the_publics_room_and_contacts_are_kept() {
    let room = han_node::MAX_PUBLIC_TALK_ITEMS;
    let cap = han_talk::PUBLIC_PER_MINUTE as usize;
    let dir = temp_dir("flood");
    let talk = MemNetwork::default();
    let clock = Arc::new(TestClock::new(START_SECS));
    let alice = homeless(&dir, &talk, ALICE, 1);
    let bob = homeless_at(&dir, &talk, BOB, 2, Arc::clone(&clock));
    let carol = homeless(&dir, &talk, "@carol:c.example", 3);
    set_contact(&bob, ALICE, Some(vec![pubkey(1)]), "contact").await;
    let (before, held) = send(&alice, &pubkey(2), "please review the relay fix")
        .await
        .unwrap();
    assert!(held);

    // 50 stranger node ids, 6 requests each (the most one public node may send a minute): the public's room
    // takes `room` of them, the rest are answered `busy`
    let first = flood(&talk, &pubkey(2), 0, 50, 6).await;
    assert_eq!(first, counts(&[("ok", room), ("busy", 300 - room)]));
    // a stranger's node sending through its own node hears the same, as `unavailable`
    let e = send(&carol, &pubkey(2), "me too").await.unwrap_err();
    match &e {
        NodeError::Unavailable {
            message,
            retry_after_ms: None,
            ..
        } if message.contains("busy") => {}
        other => panic!("{other:?}"),
    }
    // more node ids: busy until the public's share of the minute is spent, then `limit`
    let second = flood(&talk, &pubkey(2), 50, 60, 6).await;
    let busy = cap - 301;
    assert_eq!(second, counts(&[("busy", busy), ("limit", 360 - busy)]));
    let e = send(&carol, &pubkey(2), "and now?").await.unwrap_err();
    match &e {
        NodeError::Unavailable {
            message,
            retry_after_ms: Some(60_000),
            ..
        } if message.contains("limit") => {}
        other => panic!("{other:?}"),
    }

    // the contact is not starved: its requests are taken and held for Bob
    let mut alices = vec![before];
    for i in 0..3 {
        let (id, held) = send(&alice, &pubkey(2), &format!("follow-up {i}"))
            .await
            .unwrap();
        assert!(held);
        alices.push(id);
    }
    let mut view = Watched::open(
        &bob,
        Query::Talk {
            window: Window {
                limit: 5_000,
                ..Window::default()
            },
        },
    );
    until("the flood and Alice's requests in Bob's view", || {
        shows(&view.rows(), &alices) == (room, true, false)
    })
    .await;

    // minutes later the flood goes on from fresh node ids: still nothing of Alice's is let go to make room
    clock.set_wall(START_SECS + 180);
    let third = flood(&talk, &pubkey(2), 110, cap / 6, 6).await;
    assert_eq!(third, counts(&[("busy", cap)]));
    assert_eq!(
        flood(&talk, &pubkey(2), 110 + cap / 6, 1, 1).await,
        counts(&[("limit", 1)])
    );
    let (late, held) = send(&alice, &pubkey(2), "still there?").await.unwrap();
    assert!(held);
    alices.push(late);
    until("Alice's requests kept through the flood", || {
        shows(&view.rows(), &alices) == (room, true, false)
    })
    .await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a `Talk` view shows of a flood: its public messages, whether each of `kept` is there and held, and whether
/// anything was let go.
fn shows(rows: &[Row], kept: &[String]) -> (usize, bool, bool) {
    let public = rows
        .iter()
        .filter(|r| matches!(r, Row::Talk(t) if t.level == "public"))
        .count();
    let all_kept = kept.iter().all(|id| {
        rows.iter()
            .any(|r| matches!(r, Row::Talk(t) if &t.id == id && t.state == TalkState::Held))
    });
    let dropped = rows.iter().any(|r| matches!(r, Row::TalkDropped(_)));
    (public, all_kept, dropped)
}

/// A contact invite makes two people with no home anywhere contacts of each other, each at their own invite
/// level: the inviter's view shows who joined, requests run both ways without anyone accepting them, and a used-up
/// invite admits nobody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contact_invite_makes_two_people_contacts_of_each_other() {
    let dir = temp_dir("invite");
    let talk = MemNetwork::default();
    let alice = homeless(&dir, &talk, ALICE, 1);
    let bob = homeless(&dir, &talk, BOB, 2);
    let carol = homeless(&dir, &talk, "@carol:c.example", 3);
    for node in [&alice, &bob, &carol] {
        call(
            node,
            Command::InviteLevelSet {
                level: "trusted".into(),
            },
        )
        .await;
    }
    let mut alice_inbox = Watched::open(&alice, talk_view());
    let CallResult::Ticket { text: ticket } = call(
        &alice,
        Command::ContactInvite {
            ttl_secs: None,
            uses: None,
        },
    )
    .await
    else {
        panic!("no ticket")
    };
    assert!(ticket.starts_with("han1contact."), "{ticket}");

    let joined = call(
        &bob,
        Command::ContactJoin {
            ticket: ticket.clone(),
        },
    )
    .await;
    assert_eq!(
        joined,
        CallResult::Contact {
            actor: ALICE.into(),
            node: pubkey(1),
        }
    );
    until("bob joined at alice's", || {
        alice_inbox.rows().iter().any(|r| {
            matches!(r, Row::Talk(t) if t.state == TalkState::Joined && t.actor.as_deref() == Some(BOB))
        })
    })
    .await;
    for (node, other, their_node) in [(&alice, BOB, pubkey(2)), (&bob, ALICE, pubkey(1))] {
        let CallResult::TrustBook { book } = call(node, Command::TrustBookGet).await else {
            panic!("no book")
        };
        let c = book.contacts.iter().find(|c| c.actor == other).unwrap();
        assert_eq!((c.level.as_str(), c.nodes.clone()), ("trusted", vec![their_node]));
    }
    let (_, held) = send(&bob, ALICE, "can you review PR 12?").await.unwrap();
    assert!(!held, "a trusted contact's request runs on its own");
    let (_, held) = send(&alice, BOB, "on it").await.unwrap();
    assert!(!held);

    let used_up = carol
        .call(Command::ContactJoin { ticket })
        .await
        .unwrap_err();
    assert_eq!(used_up.code(), "denied", "{used_up}");
    let CallResult::TrustBook { book } = call(&carol, Command::TrustBookGet).await else {
        panic!("no book")
    };
    assert!(book.contacts.is_empty(), "a refused join leaves the book as it was");
}
