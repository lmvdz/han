//! The front door's ask budget (D13, rubric S6): the person's gatekeeper puts questions to the person
//! (`TalkAsk`) at most as often per day as the trust level of the peer it asks about allows. Every unknown peer
//! and every question about no peer share the `public` budget, so neither new node ids nor naming nobody buy
//! more of the person's attention; a contact has a budget of its own; a new day starts a new budget.

mod common;

use std::path::Path;
use std::sync::Arc;

use han_net::{MemNetwork, MemTransport};
use han_node::api::{CallResult, Command, NodeApi, NodeError, Query, Row, Window};
use han_node::keys::{DEVICE_KEY, FileKeyStore, KeyStore};
use han_node::supervisor::NoSupervisor;
use han_node::{Node, NodeConfig, NodeParts, StaticKeys};
use han_seq::TestClock;

use common::{START_SECS, Watched, call, pubkey, seed, until};

const ALICE: &str = "@alice:a.example";
const BOB: &str = "@bob:b.example";
const CAROL: &str = "@carol:c.example";

/// A node of `actor` with no home that speaks `han-talk/1` on `talk`, on `clock`.
fn homeless(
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
        "han-ask-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn request(from: &dyn NodeApi, to: &str, text: &str) -> String {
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
        .await
        .unwrap()
    {
        CallResult::TalkSent { id, .. } => id,
        other => panic!("not sent: {other:?}"),
    }
}

async fn ask(node: &dyn NodeApi, about: Option<&str>) -> Result<CallResult, NodeError> {
    node.call(Command::TalkAsk {
        about: about.map(str::to_owned),
        text: "Accept this request?".into(),
    })
    .await
}

/// Waits until `node`'s `Talk` view holds message `id` (an ask about it needs it there).
async fn arrived(node: &dyn NodeApi, id: &str) {
    let mut view = Watched::open(
        node,
        Query::Talk {
            window: Window::default(),
        },
    );
    until(&format!("message {id} arrives"), || {
        view.rows()
            .iter()
            .any(|r| matches!(r, Row::Talk(t) if t.id == id))
    })
    .await;
}

fn spent(r: Result<CallResult, NodeError>) -> bool {
    matches!(&r, Err(NodeError::Denied { message }) if message.contains("ask budget is spent"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_front_door_asks_the_person_only_as_often_as_the_peers_level_allows() {
    let dir = temp_dir("budget");
    let talk = MemNetwork::default();
    let clock = Arc::new(TestClock::new(START_SECS));
    let alice = homeless(&dir, &talk, ALICE, 1, clock.clone());
    let bob = homeless(&dir, &talk, BOB, 2, clock.clone());
    let carol = homeless(&dir, &talk, CAROL, 3, clock.clone());
    call(
        &bob,
        Command::ContactSet {
            actor: ALICE.into(),
            nodes: Some(vec![pubkey(1)]),
            level: "contact".into(),
        },
    )
    .await;

    // alice is a contact: 5 questions a day about her requests
    let mut alice_requests = Vec::new();
    for i in 0..7 {
        let id = request(&alice, &pubkey(2), &format!("request {i}")).await;
        alice_requests.push(id);
    }
    arrived(&bob, alice_requests.last().unwrap()).await;
    for id in &alice_requests[..5] {
        assert!(ask(&bob, Some(id)).await.is_ok(), "within alice's budget");
    }
    assert!(
        spent(ask(&bob, Some(&alice_requests[5])).await),
        "the sixth question about a contact's requests today is refused"
    );

    // carol is unknown (public): she shares one budget with every stranger and with questions about nobody
    let carol_request = request(&carol, &pubkey(2), "hello").await;
    arrived(&bob, &carol_request).await;
    for _ in 0..4 {
        assert!(
            ask(&bob, None).await.is_ok(),
            "a question about nobody draws on the public budget"
        );
    }
    assert!(
        ask(&bob, Some(&carol_request)).await.is_ok(),
        "the fifth public question"
    );
    assert!(
        spent(ask(&bob, Some(&carol_request)).await),
        "a stranger's sixth"
    );
    assert!(
        spent(ask(&bob, None).await),
        "and no more about nobody either"
    );
    // alice's budget is hers: strangers spending theirs did not touch it, and it stays spent
    assert!(spent(ask(&bob, Some(&alice_requests[6])).await));

    // a new day, a new budget
    clock.set_wall(START_SECS + 86_400);
    assert!(ask(&bob, Some(&alice_requests[6])).await.is_ok());
    assert!(ask(&bob, None).await.is_ok());
}
