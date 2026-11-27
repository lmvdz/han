//! How long a person-to-person request takes to reach its recipient (rubric P2): from the sender's `TalkSend`
//! to the row in the recipient's `Talk` view, the push a front door's turn starts from. Two nodes with no home,
//! once over the in-memory transport and once over real iroh QUIC on localhost; each sends [`SAMPLES`]
//! requests one after another and the 95th percentile must stay under [`P95_BOUND`].
//!
//! The arrival is taken where a consumer sees it: a task that holds the recipient's `Talk` view stamps each row
//! the moment its event comes out of the stream. Every sample is printed (`--nocapture`), so a run's numbers are
//! its record.

mod common;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use han_net::{IrohOptions, IrohTransport, MemNetwork, MemTransport, RelayChoice, Transport};
use han_node::api::{CallResult, Command, NodeApi, Query, Row, ViewMirror, Window};
use han_node::keys::{DEVICE_KEY, FileKeyStore, KeyStore};
use han_node::supervisor::NoSupervisor;
use han_node::{Node, NodeConfig, NodeParts, StaticKeys};
use han_seq::TestClock;

use common::{START_SECS, pubkey, seed};

const ALICE: &str = "@alice:a.example";
const BOB: &str = "@bob:b.example";

/// Requests per transport.
const SAMPLES: usize = 40;
/// The bound on the 95th percentile of request to recipient.
const P95_BOUND: Duration = Duration::from_millis(500);

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "han-talk-latency-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A node of `actor` with device key `[n; 32]` and no home, on `transport`, speaking `han-talk/1` on `talk`.
fn node<T: Transport>(dir: &Path, actor: &str, n: u8, transport: T, talk: T) -> Node<T> {
    let store = FileKeyStore::new(dir.join(format!("keys-{n}")));
    store.store(DEVICE_KEY, seed(n)).unwrap();
    let mut config = NodeConfig::new(actor);
    config.data_dir = Some(dir.join(format!("data-{n}")));
    config.set_presence(Arc::new(han_presence::testing::AllowAll));
    Node::start(NodeParts {
        config,
        transport,
        clock: Arc::new(TestClock::new(START_SECS)),
        keys: Arc::new(store),
        server_keys: Arc::new(StaticKeys::new()),
        supervisor: Arc::new(NoSupervisor),
        talk: Some(talk),
        cards: None,
    })
    .unwrap()
}

/// Stamps each `Talk` row of `node` with the instant its event came out of the view.
fn arrivals(node: &dyn NodeApi) -> Arc<Mutex<HashMap<String, Instant>>> {
    let seen = Arc::new(Mutex::new(HashMap::new()));
    let mut view = node.view(Query::Talk {
        window: Window {
            limit: 1_000,
            ..Window::default()
        },
    });
    let out = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut mirror = ViewMirror::new();
        while let Some(ev) = view.next().await {
            let at = Instant::now();
            mirror.apply(ev);
            let mut seen = out.lock().unwrap();
            for r in mirror.rows() {
                if let Row::Talk(t) = r {
                    seen.entry(t.id).or_insert(at);
                }
            }
        }
    });
    seen
}

/// `p` (0 to 100) of sorted `v`, nearest rank.
fn pct(v: &[Duration], p: usize) -> Duration {
    v[(p * v.len()).div_ceil(100).clamp(1, v.len()) - 1]
}

/// Bob sends [`SAMPLES`] requests to Alice's node at `addrs`; the request-to-recipient times, sorted.
async fn measure(label: &str, alice: &dyn NodeApi, bob: &dyn NodeApi, addrs: Vec<String>) {
    // Bob is a contact Alice trusts, so the samples meet the level's rate (120 a minute), not the public's.
    alice
        .call(Command::ContactSet {
            actor: BOB.into(),
            nodes: Some(vec![pubkey(2)]),
            level: "trusted".into(),
        })
        .await
        .unwrap();
    let seen = arrivals(alice);
    let mut took = Vec::with_capacity(SAMPLES);
    for i in 0..SAMPLES {
        let sent = Instant::now();
        let r = bob
            .call(Command::TalkSend {
                to: pubkey(1),
                addrs: addrs.clone(),
                relays: vec![],
                agent: Some("coder".into()),
                text: format!("request {i}"),
                in_reply_to: None,
                terms: None,
            })
            .await
            .unwrap();
        let CallResult::TalkSent { id, .. } = r else {
            panic!("not sent: {r:?}")
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        let arrived = loop {
            if let Some(at) = seen.lock().unwrap().get(&id).copied() {
                break at;
            }
            assert!(
                Instant::now() < deadline,
                "{label}: request {i} never reached Alice's Talk view"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        let d = arrived.saturating_duration_since(sent);
        println!("{label} sample {i}: {:.2} ms", d.as_secs_f64() * 1e3);
        took.push(d);
    }
    took.sort();
    let (p50, p95, max) = (pct(&took, 50), pct(&took, 95), took[took.len() - 1]);
    println!(
        "{label}: {SAMPLES} samples, p50 {:.2} ms, p95 {:.2} ms, max {:.2} ms",
        p50.as_secs_f64() * 1e3,
        p95.as_secs_f64() * 1e3,
        max.as_secs_f64() * 1e3
    );
    assert!(
        p95 < P95_BOUND,
        "{label}: p95 request to recipient {p95:?} is not under {P95_BOUND:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_reaches_its_recipient_in_memory_with_p95_under_500_ms() {
    let dir = temp_dir("mem");
    let talk = MemNetwork::default();
    let at = |n: u8| {
        (
            MemTransport::new(&MemNetwork::default(), &pubkey(n)),
            MemTransport::new(&talk, &pubkey(n)),
        )
    };
    let (a, a_talk) = at(1);
    let (b, b_talk) = at(2);
    let alice = node(&dir, ALICE, 1, a, a_talk);
    let bob = node(&dir, BOB, 2, b, b_talk);
    measure("mem", &alice, &bob, vec![]).await;
    alice.shutdown();
    bob.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_reaches_its_recipient_over_iroh_on_localhost_with_p95_under_500_ms() {
    let dir = temp_dir("iroh");
    let endpoint = |n: u8| async move {
        let mut opts = IrohOptions::new(seed(n));
        opts.relay = RelayChoice::Disabled;
        opts.talk = true;
        let t = IrohTransport::bind(opts).await.unwrap();
        let talk = t.talk().expect("bound with talk");
        (t, talk)
    };
    let (a, a_talk) = endpoint(1).await;
    let (b, b_talk) = endpoint(2).await;
    let addrs = a.loopback_addr().addrs;
    let alice = node(&dir, ALICE, 1, a.clone(), a_talk);
    let bob = node(&dir, BOB, 2, b.clone(), b_talk);
    measure("iroh", &alice, &bob, addrs).await;
    alice.shutdown();
    bob.shutdown();
    a.shutdown().await;
    b.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
