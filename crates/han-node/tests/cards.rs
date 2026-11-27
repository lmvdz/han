//! Agent cards on the node and groups of freely cooperating agents (rubric E1): a node publishes its person's
//! cards, signed by its key; a public card reaches a public directory over `han-cards/1` and is found there by
//! another person's node; a peer sees a card by its visibility and the owner's trust book; and a fellow member of
//! a space is at the `group` level, so their requests start work on their own.

mod common;

use std::sync::Arc;
use std::time::Duration;

use han_cards::{Audience, DirectoryService, MemoryDirectory, SignedCard};
use han_net::MemTransport;
use han_node::api::{
    CallResult, CardPricing, CardRow, CardsPeer, Command, DirectoryNote, NodeApi, NodeError, Query,
    Row, TalkRow, TalkState, Window,
};

use common::{Watched, World, call, pubkey, space_of, until};

const ADA: &str = "@ada:a.localhost";
const BOB: &str = "@bob:a.localhost";
const CYD: &str = "@cyd:a.localhost";
/// The device seed of the public directory's node.
const DIRECTORY: u8 = 50;

fn peer(n: u8) -> CardsPeer {
    CardsPeer {
        node: pubkey(n),
        addrs: vec![],
        relays: vec![],
    }
}

fn publish(name: &str, title: &str, skills: &[&str], visibility: &str) -> Command {
    Command::CardPublish {
        name: name.into(),
        title: title.into(),
        skills: skills.iter().map(|s| (*s).to_owned()).collect(),
        visibility: visibility.into(),
        pricing: None,
    }
}

async fn published(node: &dyn NodeApi, cmd: Command) -> (CardRow, Option<DirectoryNote>) {
    match call(node, cmd).await {
        CallResult::Card { card, directory } => (card, directory),
        other => panic!("not a card: {other:?}"),
    }
}

fn names(r: CallResult) -> Vec<String> {
    match r {
        CallResult::Cards { cards, .. } | CallResult::OwnCards { cards, .. } => {
            cards.into_iter().map(|c| c.name).collect()
        }
        other => panic!("not cards: {other:?}"),
    }
}

async fn search(node: &dyn NodeApi, query: &str) -> Vec<CardRow> {
    match call(
        node,
        Command::CardsSearch {
            query: query.into(),
            limit: None,
            cursor: None,
        },
    )
    .await
    {
        CallResult::Cards { cards, .. } => cards,
        other => panic!("not cards: {other:?}"),
    }
}

async fn cards_of(node: &dyn NodeApi, of: u8) -> Vec<String> {
    names(call(node, Command::CardsOf { peer: peer(of) }).await)
}

async fn set_contact(node: &dyn NodeApi, actor: &str, n: u8, level: &str) {
    call(
        node,
        Command::ContactSet {
            actor: actor.into(),
            nodes: Some(vec![pubkey(n)]),
            level: level.into(),
        },
    )
    .await;
}

/// A public directory on the world's `han-cards/1` network, as `han directory serve` runs one.
fn directory(world: &World) -> DirectoryService {
    DirectoryService::start(
        MemTransport::new(&world.cards_net, &pubkey(DIRECTORY)),
        Arc::new(MemoryDirectory::new()),
        Audience::Public,
    )
}

/// Local directory pilot: only the external identity issuer is simulated. This is not GitHub/DNS
/// verification, a production attestation format, or a zero-knowledge proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attested_public_agent_is_reachable_after_one_directory_stops() {
    const SECOND: u8 = 51;
    const IDENTITIES: [&str; 2] = ["github:ada-directory-demo", "dns:ada.test"];

    fn claim(identity: &str, node: &str, expires: u64) -> String {
        format!("han-directory-test-v1\n{identity}\n{node}\n{expires}")
    }

    let world = World::new(&[(ADA, 1), (BOB, 2)]);
    let first = directory(&world);
    let _second = DirectoryService::start(
        MemTransport::new(&world.cards_net, &pubkey(SECOND)),
        Arc::new(MemoryDirectory::new()),
        Audience::Public,
    );
    let ada = world.node(ADA, 1);
    let bob = world.node(BOB, 2);
    let select = |n| Command::DirectorySet {
        directory: Some(peer(n)),
    };
    for index in [DIRECTORY, SECOND] {
        call(&ada, select(index)).await;
        let (_, note) =
            published(&ada, publish("coder", "Rust reviewer", &["rust"], "public")).await;
        assert_eq!(note, Some(DirectoryNote::Listed));
    }
    call(&bob, select(DIRECTORY)).await;
    assert_eq!(search(&bob, "rust").await.len(), 1);
    drop(first);
    assert!(
        bob.call(Command::CardsSearch {
            query: "rust".into(),
            limit: None,
            cursor: None,
        })
        .await
        .is_err()
    );
    call(&bob, select(SECOND)).await;

    let issuer = han_core::SigningKey::from_seed([99; 32]);
    let verifier = issuer.public_key();
    let attested_node = pubkey(1);
    let verify = |identity: &str, node: &str, expires, signature: &str, now| {
        now < expires
            && verifier
                .verify(claim(identity, node, expires).as_bytes(), signature)
                .is_ok()
    };
    let cards = search(&bob, "rust").await;
    let mut resolved = None;
    for identity in IDENTITIES {
        let proof = issuer.sign(claim(identity, &attested_node, 20).as_bytes());
        let forged = han_core::SigningKey::from_seed([98; 32])
            .sign(claim(identity, &attested_node, 20).as_bytes());
        assert!(!verify(identity, &attested_node, 20, &forged, 10));
        assert!(!verify(identity, &pubkey(2), 20, &proof, 10));
        assert!(!verify(identity, &attested_node, 20, &proof, 20));
        let matches: Vec<_> = cards
            .iter()
            .filter(|card| verify(identity, &card.node, 20, &proof, 10))
            .collect();
        let [card] = matches.as_slice() else {
            panic!("expected one verified route for {identity}");
        };
        resolved = Some(*card);
    }
    let card = resolved.unwrap();
    let mut inbox = Watched::open(
        &ada,
        Query::Talk {
            window: Window::default(),
        },
    );
    let sent = call(
        &bob,
        Command::TalkSend {
            to: card.node.clone(),
            addrs: vec![],
            relays: vec![],
            agent: Some(card.name.clone()),
            text: "Can you review my patch?".into(),
            in_reply_to: None,
            terms: None,
        },
    )
    .await;
    let CallResult::TalkSent { id, held: true, .. } = sent else {
        panic!("expected a held request, got {sent:?}");
    };
    call(
        &ada,
        Command::CardRemove {
            name: card.name.clone(),
        },
    )
    .await;
    assert!(search(&bob, "rust").await.is_empty());
    assert_eq!(talk_row(&mut inbox, &id).await.state, TalkState::Held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_public_card_is_published_to_a_directory_and_found_by_another_node() {
    let world = World::new(&[(ADA, 1), (BOB, 2)]);
    let _directory = directory(&world);
    let ada = world.node(ADA, 1);
    let bob = world.node(BOB, 2);
    for node in [&ada, &bob] {
        call(
            node,
            Command::DirectorySet {
                directory: Some(peer(DIRECTORY)),
            },
        )
        .await;
    }

    // ada's node signs the card with its key, as ada's, and the directory lists it
    let mut reviewer = publish(
        "reviewer",
        "Reviews Rust patches",
        &["rust", "review"],
        "public",
    );
    if let Command::CardPublish { pricing, .. } = &mut reviewer {
        *pricing = Some(CardPricing {
            model: "fixed".into(),
            price_micros: Some(2_000_000),
            currency: Some("XHC".into()),
        });
    }
    let (card, note) = published(&ada, reviewer).await;
    assert_eq!(note, Some(DirectoryNote::Listed));
    assert_eq!(
        (card.owner.as_str(), card.node.as_str()),
        (ADA, pubkey(1).as_str())
    );
    // a card that is not public never goes to the directory
    let (_, note) = published(
        &ada,
        publish("notes", "Keeps rust notes", &["rust"], "contacts"),
    )
    .await;
    assert_eq!(note, None);
    assert_eq!(
        names(call(&ada, Command::CardsList).await),
        ["notes", "reviewer"]
    );

    // bob's node finds it by its words, checked against ada's node's signature
    let found = search(&bob, "rust review").await;
    assert_eq!(found.len(), 1, "{found:?}");
    let hit = &found[0];
    assert_eq!((hit.owner.as_str(), hit.name.as_str()), (ADA, "reviewer"));
    assert_eq!(
        hit.pricing.as_ref().and_then(|p| p.price_micros),
        Some(2_000_000)
    );
    let signed = SignedCard::from_json(&hit.signed).expect("a card signed by its node");
    assert_eq!(signed.card().node, pubkey(1));
    assert_eq!(hit, &card);
    assert!(search(&bob, "rust").await.iter().all(|c| c.name != "notes"));

    // a card that stops being public leaves the directory; public again, it is back; removed, it is gone
    let (_, note) = published(
        &ada,
        publish(
            "reviewer",
            "Reviews Rust patches",
            &["rust", "review"],
            "contacts",
        ),
    )
    .await;
    assert_eq!(note, Some(DirectoryNote::Unlisted));
    assert!(search(&bob, "review").await.is_empty());
    let (_, note) = published(
        &ada,
        publish(
            "reviewer",
            "Reviews Rust patches",
            &["rust", "review"],
            "public",
        ),
    )
    .await;
    assert_eq!(note, Some(DirectoryNote::Listed));
    assert_eq!(search(&bob, "review").await.len(), 1);
    call(
        &ada,
        Command::CardRemove {
            name: "reviewer".into(),
        },
    )
    .await;
    assert!(search(&bob, "review").await.is_empty());
    assert_eq!(names(call(&ada, Command::CardsList).await), ["notes"]);
    let gone = ada
        .call(Command::CardRemove {
            name: "reviewer".into(),
        })
        .await;
    assert!(matches!(gone, Err(NodeError::NotFound { .. })), "{gone:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contacts_card_is_seen_by_a_contact_and_not_by_a_stranger() {
    let world = World::new(&[(ADA, 1), (BOB, 2), (CYD, 3)]);
    let ada = world.node(ADA, 1);
    let bob = world.node(BOB, 2);
    let cyd = world.node(CYD, 3);
    set_contact(&ada, BOB, 2, "contact").await;
    published(&ada, publish("coder", "Writes code", &["rust"], "contacts")).await;
    published(&ada, publish("diary", "Private notes", &[], "private")).await;
    published(&ada, publish("helper", "Answers questions", &[], "public")).await;

    // the owner sees all of them; a contact the contacts' and the public ones; a stranger only the public one
    assert_eq!(
        names(call(&ada, Command::CardsList).await),
        ["coder", "diary", "helper"]
    );
    assert_eq!(cards_of(&bob, 1).await, ["coder", "helper"]);
    assert_eq!(cards_of(&cyd, 1).await, ["helper"]);

    // the book decides at each request: blocked sees nothing, a new contact sees the contacts' card
    set_contact(&ada, CYD, 3, "blocked").await;
    assert!(cards_of(&cyd, 1).await.is_empty());
    set_contact(&ada, CYD, 3, "contact").await;
    assert_eq!(cards_of(&cyd, 1).await, ["coder", "helper"]);
}

/// The node ids `node`'s book has at the `group` level by shared space membership.
async fn fellows(node: &dyn NodeApi) -> Vec<String> {
    match call(node, Command::TrustBookGet).await {
        CallResult::TrustBook { book } => book.fellows,
        other => panic!("not a book: {other:?}"),
    }
}

async fn fellow_of(node: &dyn NodeApi, n: u8) {
    for _ in 0..750 {
        if fellows(node).await.contains(&pubkey(n)) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for node {n} to be a fellow member");
}

async fn send(from: &dyn NodeApi, to: u8, text: &str) -> Result<(String, bool), NodeError> {
    match from
        .call(Command::TalkSend {
            to: pubkey(to),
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
async fn a_fellow_space_members_request_runs_on_its_own_at_the_group_level() {
    let world = World::new(&[(ADA, 1), (BOB, 2), (CYD, 3)]);
    let ada = world.node(ADA, 1);
    let bob = world.node(BOB, 2);
    let cyd = world.node(CYD, 3);
    let space = space_of(
        &call(
            &ada,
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
        &ada,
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
    // before they share a space, bob is a stranger to ada: a request waits for her
    let mut inbox = Watched::open(
        &ada,
        Query::Talk {
            window: Window::default(),
        },
    );
    let (id, held) = send(&bob, 1, "before").await.unwrap();
    assert!(held);
    assert_eq!(talk_row(&mut inbox, &id).await.level, "public");

    call(&bob, Command::SpaceJoin { ticket: text }).await;
    // each side learns the other is a fellow member once the space's records say so
    fellow_of(&ada, 2).await;
    fellow_of(&bob, 1).await;
    assert!(
        !fellows(&ada).await.contains(&pubkey(3)),
        "cyd is in no space of ada's"
    );

    // bob's request starts on its own at ada's node: a group works together freely
    let (id, held) = send(&bob, 1, "please fix the flaky test").await.unwrap();
    assert!(!held);
    let row = talk_row(&mut inbox, &id).await;
    assert_eq!(row.level, "group");
    assert!(row.auto_run);
    assert_eq!(row.state, TalkState::Runnable);
    // and the same holds the other way
    let mut bob_inbox = Watched::open(
        &bob,
        Query::Talk {
            window: Window::default(),
        },
    );
    let (id, held) = send(&ada, 2, "and the docs").await.unwrap();
    assert!(!held);
    assert_eq!(talk_row(&mut bob_inbox, &id).await.level, "group");

    // someone outside the space is still the public, held for ada
    let (id, held) = send(&cyd, 1, "me too?").await.unwrap();
    assert!(held);
    assert_eq!(talk_row(&mut inbox, &id).await.level, "public");

    // a group card is for fellow members only
    published(
        &ada,
        publish("team-bot", "Runs the team's chores", &[], "group"),
    )
    .await;
    assert_eq!(cards_of(&bob, 1).await, ["team-bot"]);
    assert!(cards_of(&cyd, 1).await.is_empty());

    // blocking wins over membership
    call(
        &ada,
        Command::ContactSet {
            actor: BOB.into(),
            nodes: Some(vec![pubkey(2)]),
            level: "blocked".into(),
        },
    )
    .await;
    let refused = send(&bob, 1, "still there?").await;
    assert!(
        matches!(refused, Err(NodeError::Denied { .. })),
        "{refused:?}"
    );
    assert!(cards_of(&bob, 1).await.is_empty());
}
