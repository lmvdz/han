//! Person-to-person messages on the node (`han-talk/1`) and the trust book that judges them (rubric M3, E2):
//! two nodes with no home anywhere exchange requests; the receiver's book decides whether a request is refused,
//! held for the person, or may start on its own; held requests are accepted or declined, and requests are
//! replied to; an invite makes contacts; the `Talk` view pushes what arrives.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use han_net::{MemNetwork, MemTransport};
use han_node::api::{
    CallResult, Command, DiffOp, NodeApi, NodeError, Query, Row, TalkRow, TalkState, TrustEffects,
    TrustLevel, ViewEvent, Window,
};
use han_node::keys::{DEVICE_KEY, FileKeyStore, KeyStore};
use han_node::supervisor::NoSupervisor;
use han_node::{Node, NodeConfig, NodeParts, StaticKeys};
use han_seq::TestClock;

use common::{START_SECS, Watched, World, call, pubkey, seed, space_of, until};

/// People of two different servers, neither of which runs anywhere: their nodes reach only each other.
const ALICE: &str = "@alice:a.example";
const BOB: &str = "@bob:b.example";

/// A node of `actor` with device key `[n; 32]` and no home: its endpoint is on a network nothing else is on, and
/// it speaks `han-talk/1` on `talk`.
fn homeless(dir: &Path, talk: &MemNetwork, actor: &str, n: u8) -> Node<MemTransport> {
    let store = FileKeyStore::new(dir.join(format!("keys-{n}")));
    store.store(DEVICE_KEY, seed(n)).unwrap();
    let mut config = NodeConfig::new(actor);
    config.data_dir = Some(dir.join(format!("data-{n}")));
    config.set_presence(Arc::new(han_presence::testing::AllowAll));
    Node::start(NodeParts {
        config,
        transport: MemTransport::new(&MemNetwork::default(), &pubkey(n)),
        clock: Arc::new(TestClock::new(START_SECS)),
        keys: Arc::new(store),
        server_keys: Arc::new(StaticKeys::new()),
        supervisor: Arc::new(NoSupervisor),
        talk: Some(MemTransport::new(talk, &pubkey(n))),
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

    // and the contact is what judges: a request between them is known by name, and held
    let (id, held) = send(&bob, OWNER, "hello from the team").await.unwrap();
    assert!(held);
    let mut inbox = Watched::open(&alice, talk_view());
    let row = talk_row(&mut inbox, &id).await;
    assert_eq!(row.actor.as_deref(), Some(JOINER));
    assert_eq!(row.level, "contact");

    // the person moves the contact as they like; the book says so
    set_contact(&alice, JOINER, None, "trusted").await;
    let CallResult::TrustBook { book } = call(&alice, Command::TrustBookGet).await else {
        panic!("a book")
    };
    assert_eq!(book.contacts.len(), 1);
    assert_eq!(book.contacts[0].level, "trusted");
}
