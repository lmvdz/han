use std::sync::Arc;
use std::time::Duration;

use han_net::{MemNetwork, MemTransport, NodeAddr};
use han_trust::{BLOCKED, CONTACT, TrustBook};

use super::*;
use crate::conformance::{node_id, node_key, signed, test_card};

#[tokio::test]
async fn memory_directory_keeps_the_contract() {
    conformance::run(MemoryDirectory::with_capacity)
        .await
        .unwrap();
}

#[tokio::test]
async fn sqlite_directory_keeps_the_contract() {
    conformance::run(|cap| {
        SqliteDirectory::open_in_memory()
            .unwrap()
            .with_capacity(cap)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sqlite_directory_keeps_the_contract_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let n = std::sync::atomic::AtomicUsize::new(0);
    conformance::run(|cap| {
        let i = n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        SqliteDirectory::open(dir.path().join(format!("d{i}.db")))
            .unwrap()
            .with_capacity(cap)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sqlite_directory_survives_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cards.db");
    let card = signed(1, "a", "Persistent agent", &["disk"], 1);
    {
        let d = SqliteDirectory::open(&path).unwrap();
        d.publish(&card).await.unwrap();
        d.publish(&signed(1, "b", "Gone", &[], 1)).await.unwrap();
        d.remove(&Removal::sign(&node_key(1), "b", &conformance::minute(2)).unwrap())
            .await
            .unwrap();
    }
    let d = SqliteDirectory::open(&path).unwrap();
    assert_eq!(d.len(), 2, "the card and the tombstone");
    assert_eq!(
        d.lookup(&Lookup::Node(node_id(1))).await.unwrap(),
        vec![card]
    );
    assert_eq!(
        d.search(&Query::new("disk", 5)).await.unwrap().cards.len(),
        1
    );
    assert_eq!(
        d.publish(&signed(1, "b", "Gone", &[], 1)).await,
        Err(DirError::Stale),
        "the tombstone persists"
    );
}

/// The owner's book: device 1 is theirs, node 2 a contact, node 3 a blocked contact; nodes 3 and 4 share a group.
fn owner_book() -> TrustBook {
    let mut book = TrustBook::default();
    book.own.extend([node_id(1), node_id(6)]);
    book.set_contact("@lars:l.example", vec![node_id(2)], CONTACT)
        .unwrap();
    book.set_contact("@mallory:m.example", vec![node_id(3)], BLOCKED)
        .unwrap();
    book
}

fn in_group(peer: &str) -> bool {
    peer == node_id(4) || peer == node_id(3)
}

fn owner_cards() -> Vec<SignedCard> {
    [
        Visibility::Private,
        Visibility::Contacts,
        Visibility::Group,
        Visibility::Public,
    ]
    .into_iter()
    .map(|v| {
        let mut c = test_card(1, &format!("{v:?}").to_lowercase(), "Agent", &[], 1);
        c.visibility = v;
        c.sign(&node_key(1)).unwrap()
    })
    .collect()
}

#[test]
fn visibility_follows_the_book() {
    let book = owner_book();
    let cards = owner_cards();
    let sees = |peer: u8| -> Vec<String> {
        visible_cards(&book, &node_id(peer), &cards, &in_group)
            .into_iter()
            .map(|c| c.card().name.clone())
            .collect()
    };
    assert_eq!(
        sees(1),
        ["private", "contacts", "group", "public"],
        "own devices see all"
    );
    assert_eq!(sees(2), ["contacts", "public"], "a contact");
    assert_eq!(
        sees(3),
        Vec::<String>::new(),
        "blocked sees nothing, even in a shared group"
    );
    assert_eq!(sees(4), ["group", "public"], "a group member");
    assert_eq!(sees(5), ["public"], "a stranger");
    let mut no_find = owner_book();
    no_find.levels.get_mut(han_trust::PUBLIC).unwrap().find = false;
    assert!(
        visible_cards(&no_find, &node_id(5), &cards, &no_groups).is_empty(),
        "an owner can hide even public cards from strangers"
    );
}

fn addr(i: u8) -> NodeAddr {
    NodeAddr {
        node: node_id(i),
        addrs: vec![],
        relays: vec![],
    }
}

async fn client(net: &MemNetwork, me: u8, dir: u8) -> DirectoryClient<han_net::mem::MemConn> {
    let t = MemTransport::new(net, &node_id(me));
    tokio::time::timeout(
        Duration::from_secs(5),
        DirectoryClient::connect(&t, &addr(dir)),
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn a_public_directory_takes_a_nodes_own_public_cards() {
    let net = MemNetwork::default();
    let dir = Arc::new(SqliteDirectory::open_in_memory().unwrap());
    let _svc = DirectoryService::start(
        MemTransport::new(&net, &node_id(9)),
        Arc::clone(&dir),
        Audience::Public,
    );
    let alice = client(&net, 1, 9).await;
    let card = signed(1, "reviewer", "Rust reviewer", &["rust"], 1);
    assert_eq!(alice.publish(&card).await, Ok(true));
    assert_eq!(alice.publish(&card).await, Ok(false));
    let theirs = signed(2, "x", "Not mine", &[], 1);
    assert!(
        matches!(alice.publish(&theirs).await, Err(DirError::Denied(_))),
        "a node publishes only its own cards"
    );
    let mut private = test_card(1, "secret", "Private", &[], 1);
    private.visibility = Visibility::Contacts;
    let private = private.sign(&node_key(1)).unwrap();
    assert!(
        matches!(alice.publish(&private).await, Err(DirError::Denied(_))),
        "a public directory takes public cards only"
    );

    let bob = client(&net, 2, 9).await;
    assert_eq!(
        bob.lookup(&Lookup::Node(node_id(1))).await.unwrap(),
        vec![card.clone()]
    );
    let page = bob.search(&Query::new("rust", 10)).await.unwrap();
    assert_eq!((page.cards, page.next), (vec![card.clone()], None));
    let removal = Removal::sign(&node_key(1), "reviewer", &conformance::minute(2)).unwrap();
    assert!(
        matches!(bob.remove(&removal).await, Err(DirError::Denied(_))),
        "only the card's node removes it"
    );
    assert_eq!(alice.remove(&removal).await, Ok(true));
    assert!(
        bob.lookup(&Lookup::Node(node_id(1)))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        alice.search(&Query::new("a", 0)).await,
        Err(DirError::Invalid("limit: 1 or more".into()))
    );
}

#[tokio::test]
async fn malformed_and_oversized_requests_are_refused() {
    use han_net::Connection as _;
    use han_net::Transport as _;
    use han_net::frame::{read_frame, write_frame};
    use han_net::transport::SendStream as _;

    let net = MemNetwork::default();
    let _svc = DirectoryService::start(
        MemTransport::new(&net, &node_id(9)),
        Arc::new(MemoryDirectory::new()),
        Audience::Public,
    );
    let conn = MemTransport::new(&net, &node_id(1))
        .dial(&addr(9))
        .await
        .unwrap();
    let ask = |text: String| {
        let conn = conn.clone();
        async move {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            write_frame(&mut send, &text).await.unwrap();
            send.finish().await.unwrap();
            read_frame(&mut recv).await.unwrap().unwrap()
        }
    };
    let big = format!(
        "{{\"v\":1,\"op\":\"search\",\"query\":\"{}\",\"limit\":1}}",
        "x ".repeat(5000)
    );
    assert!(ask(big).await.contains("\"code\":\"invalid\""));
    assert!(
        ask("{\"v\":1,\"op\":\"gossip\"}".into())
            .await
            .contains("\"code\":\"invalid\"")
    );
    assert!(
        ask("not json".into())
            .await
            .contains("\"code\":\"invalid\"")
    );
    let ok = ask(format!(
        "{{\"v\":1,\"op\":\"lookup\",\"node\":\"{}\"}}",
        node_id(2)
    ))
    .await;
    assert_eq!(
        ok, "{\"ok\":{\"cards\":[]},\"v\":1}",
        "the connection still serves"
    );
}

#[tokio::test]
async fn an_owners_node_serves_each_peer_what_its_book_allows() {
    let net = MemNetwork::default();
    let gate = Arc::new(OwnerGate::new(owner_book(), Arc::new(in_group)));
    // The owner's node is device 1: it serves its own cards, putting them straight into its directory.
    let dir = Arc::new(MemoryDirectory::new());
    for c in owner_cards() {
        assert_eq!(dir.publish(&c).await, Ok(true));
    }
    let _svc = DirectoryService::start(
        MemTransport::new(&net, &node_id(1)),
        Arc::clone(&dir),
        Audience::Owner(Arc::clone(&gate)),
    );
    // The owner's laptop, device 6, publishes the card of an agent it serves, and sees the private ones.
    let laptop = client(&net, 6, 1).await;
    let mut on_laptop = test_card(6, "notes", "Agent", &[], 1);
    on_laptop.visibility = Visibility::Private;
    let on_laptop = on_laptop.sign(&node_key(6)).unwrap();
    assert_eq!(laptop.publish(&on_laptop).await, Ok(true));
    assert_eq!(
        laptop.lookup(&Lookup::Node(node_id(6))).await.unwrap(),
        vec![on_laptop]
    );
    assert_eq!(
        laptop
            .lookup(&Lookup::Node(node_id(1)))
            .await
            .unwrap()
            .len(),
        4
    );
    let names = |cards: Vec<SignedCard>| -> Vec<String> {
        cards.into_iter().map(|c| c.card().name.clone()).collect()
    };
    let key = Lookup::Node(node_id(1));
    let lars = client(&net, 2, 1).await;
    assert_eq!(
        names(lars.lookup(&key).await.unwrap()),
        ["contacts", "public"]
    );
    let member = client(&net, 4, 1).await;
    assert_eq!(
        names(member.search(&Query::new("agent", 10)).await.unwrap().cards),
        ["group", "public"]
    );
    let stranger = client(&net, 5, 1).await;
    assert_eq!(names(stranger.lookup(&key).await.unwrap()), ["public"]);
    let mallory = client(&net, 3, 1).await;
    assert!(mallory.lookup(&key).await.unwrap().is_empty());
    assert!(
        matches!(
            lars.publish(&signed(2, "x", "Mine", &[], 1)).await,
            Err(DirError::Denied(_))
        ),
        "only the owner's devices publish on the owner's node"
    );
    // The owner blocks the stranger: the next request is judged by the new book.
    let mut book = owner_book();
    book.set_contact("@eve:e.example", vec![node_id(5)], BLOCKED)
        .unwrap();
    gate.set_book(book);
    assert!(stranger.lookup(&key).await.unwrap().is_empty());
}
