//! The bridge plug-in point's check (`docs/plugin-points.md`, "Bridge"). [`check`] runs any bridge, given as a
//! way to start it on a host endpoint under a card name, against a person's node (Bob) and two scripted peers
//! (one Bob trusts, whose requests may run, and one he only knows, whose requests are held), and asserts:
//!
//! 1. A runnable request addressed to the bridge's card is claimed exactly once and answered once, across a
//!    duplicate delivery and a bridge restart.
//! 2. A held request, a declined one, one addressed to another card and one for the front door are never
//!    claimed; a held one the person accepts is.
//! 3. A claim whose answer is lost on the way back is found again by id, not repeated: the work is answered at
//!    most once.
//! 4. Every claimed request ends with a reply or stays visibly open (claimed, runnable, in the view).
//! 5. The bridge's connection is refused `TalkAccept`, approvals and level changes.
//!
//! The node serves the bridge through a recorder on its host endpoint, so the check sees every claim and reply
//! the bridge sends, and can lose a claim's answer. It runs against the reference bridge
//! (`han_node::bridge::echo`, a host-class RPC client) here, and against any program with
//! `HAN_BRIDGE_CMD="<program> <args>" cargo test -p han-node --test bridge_conformance -- --ignored`: the program
//! gets `HAN_ENDPOINT`, `HAN_BRIDGE` and `HAN_DATA` as the node gives them.

mod common;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use han_net::{MemNetwork, MemTransport, NodeAddr};
use han_node::api::{
    BoxFuture, CallResult, Command, ConnectionClass, NodeApi, NodeError, Query, Row, TalkRow,
    TalkState, TrustEffects, TrustLevel, ViewStream, Window,
};
use han_node::bridge::{BRIDGE_ENV, DATA_ENV, ENDPOINT_ENV};
use han_node::keys::{DEVICE_KEY, FileKeyStore, KeyStore};
use han_node::rpc::{RpcClient, RpcServer, default_endpoint, role_endpoint, serve_as};
use han_node::supervisor::NoSupervisor;
use han_node::{Node, NodeConfig, NodeParts, StaticKeys};
use han_seq::TestClock;
use han_talk::{Busy, Delivery, Kind, Message, Sink, Talk};
use han_trust::TrustBook;

use common::{START_SECS, Watched, call, pubkey, seed, until};

const BOB: &str = "@bob:b.example";
/// A peer Bob trusts: its requests may run on their own.
const TRUSTED: &str = "@tess:t.example";
/// A peer Bob only knows: its requests wait for him.
const CONTACT: &str = "@cody:c.example";
/// The card the bridge answers for.
const NAME: &str = "echo";

/// A bridge that runs: `stop` ends it.
struct Running(Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send>);

impl Running {
    async fn stop(self) {
        (self.0)().await
    }
}

/// Starts the bridge under check on the host endpoint `endpoint`, as card `name`, with data directory `data`.
type Start = dyn Fn(&str, &str, &Path) -> Running + Sync;

/// The reference bridge in this process: `han_node::bridge::echo` over a host-class RPC connection.
fn reference(endpoint: &str, name: &str, _data: &Path) -> Running {
    let (endpoint, name) = (endpoint.to_owned(), name.to_owned());
    let task = tokio::spawn(async move {
        let client = loop {
            match RpcClient::connect(&endpoint).await {
                Ok(c) => break c,
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        };
        let _ = han_node::bridge::echo(&client, &name).await;
    });
    Running(Box::new(move || {
        Box::pin(async move {
            task.abort();
            let _ = task.await;
        })
    }))
}

/// A bridge program: `command` split at spaces, given the node's environment.
fn outside(command: &str, endpoint: &str, name: &str, data: &Path) -> Running {
    let mut words = command.split_whitespace();
    let program = words.next().expect("HAN_BRIDGE_CMD names a program");
    let mut child = std::process::Command::new(program)
        .args(words)
        .env(ENDPOINT_ENV, endpoint)
        .env(BRIDGE_ENV, name)
        .env(DATA_ENV, data)
        .stdin(std::process::Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("starting {command}: {e}"));
    Running(Box::new(move || {
        Box::pin(async move {
            // the whole tree, as the node does: a launcher or shim has the bridge as its child
            #[cfg(windows)]
            let _ = std::process::Command::new("taskkill")
                .args(["/T", "/F", "/PID", &child.id().to_string()])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            let _ = child.kill();
            let _ = child.wait();
        })
    }))
}

/// A bridge that does not keep the contract: it answers every request to its card it sees, with no claim and no
/// look at whether it was answered before.
fn careless(endpoint: &str, name: &str, _data: &Path) -> Running {
    let (endpoint, name) = (endpoint.to_owned(), name.to_owned());
    let task = tokio::spawn(async move {
        let client = loop {
            match RpcClient::connect(&endpoint).await {
                Ok(c) => break c,
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        };
        let mut view = client.view(han_node::bridge::talk_query());
        let mut mirror = han_node::api::ViewMirror::new();
        let mut seen = std::collections::HashSet::new();
        while let Some(event) = view.next().await {
            mirror.apply(event);
            for row in mirror.rows() {
                if let Row::Talk(t) = row
                    && han_node::bridge::is_work(&t, &name)
                    && seen.insert(t.id.clone())
                {
                    let _ = client
                        .call(Command::TalkReply {
                            id: t.id,
                            text: "done".into(),
                            terms: None,
                        })
                        .await;
                }
            }
        }
    });
    Running(Box::new(move || {
        Box::pin(async move {
            task.abort();
            let _ = task.await;
        })
    }))
}

/// What the bridge sent the node, as the recorder saw it.
#[derive(Default)]
struct Sent {
    /// `(id, the node took it)` of each `TalkClaim`, in order.
    claims: Vec<(String, bool)>,
    /// The id of each `TalkReply`, in order, with whether a claim of it had been taken before.
    replies: Vec<(String, bool)>,
}

/// Bob's node as the bridge's host endpoint serves it: it records what the bridge sends and can lose the answer
/// to a claim the node took.
struct Recorder {
    node: Arc<dyn NodeApi>,
    sent: Mutex<Sent>,
    lose_next_claim: AtomicBool,
}

impl Recorder {
    fn sent(&self) -> std::sync::MutexGuard<'_, Sent> {
        self.sent.lock().unwrap()
    }
}

impl NodeApi for Recorder {
    fn call(&self, cmd: Command) -> BoxFuture<'_, Result<CallResult, NodeError>> {
        Box::pin(async move {
            match &cmd {
                Command::TalkClaim { id } => {
                    let id = id.clone();
                    let result = self.node.call(cmd).await;
                    self.sent().claims.push((id, result.is_ok()));
                    if result.is_ok() && self.lose_next_claim.swap(false, Ordering::SeqCst) {
                        return Err(NodeError::unavailable("the connection was lost"));
                    }
                    result
                }
                Command::TalkReply { id, .. } => {
                    {
                        let mut sent = self.sent();
                        let claimed = sent.claims.iter().any(|(c, took)| c == id && *took);
                        sent.replies.push((id.clone(), claimed));
                    }
                    self.node.call(cmd).await
                }
                _ => self.node.call(cmd).await,
            }
        })
    }

    fn view(&self, query: Query) -> ViewStream {
        self.node.view(query)
    }
}

/// A scripted peer's node: it sends requests and keeps the replies that reach it.
struct Peer {
    talk: Talk<MemTransport>,
    heard: Arc<Heard>,
}

#[derive(Default)]
struct Heard(Mutex<Vec<Message>>);

impl Sink for Heard {
    fn deliver(&self, d: Delivery) -> Result<(), Busy> {
        self.0.lock().unwrap().push(d.message);
        Ok(())
    }
}

impl Peer {
    fn new(net: &MemNetwork, n: u8) -> Peer {
        let mut book = TrustBook::default();
        book.set_contact(BOB, vec![pubkey(2)], "trusted").unwrap();
        let heard = Arc::new(Heard::default());
        Peer {
            talk: Talk::start(
                MemTransport::new(net, &pubkey(n)),
                book,
                Arc::clone(&heard) as Arc<dyn Sink>,
            ),
            heard,
        }
    }

    /// Sends `message` to Bob's node; whether Bob holds it.
    async fn deliver(&self, message: &Message) -> bool {
        let bob = NodeAddr {
            node: pubkey(2),
            addrs: vec![],
            relays: vec![],
        };
        self.talk
            .send(&bob, message)
            .await
            .expect("Bob takes it")
            .held
    }

    /// Sends a request for `agent` (empty: the front door); its message.
    async fn ask(&self, agent: &str, text: &str) -> Message {
        let m = Message::request(agent, text);
        self.deliver(&m).await;
        m
    }

    /// How many replies to `id` reached this peer.
    fn replies_to(&self, id: &str) -> usize {
        self.heard
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.kind == Kind::Reply && m.in_reply_to.as_deref() == Some(id))
            .count()
    }
}

struct Stage {
    dir: PathBuf,
    bob: Node<MemTransport>,
    trusted: Peer,
    contact: Peer,
    recorder: Arc<Recorder>,
    endpoint: String,
    _server: RpcServer,
    inbox: Watched,
}

impl Stage {
    async fn new() -> Stage {
        let dir = std::env::temp_dir().join(format!(
            "han-bridge-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let net = MemNetwork::default();
        let store = FileKeyStore::new(dir.join("keys"));
        store.store(DEVICE_KEY, seed(2)).unwrap();
        let mut config = NodeConfig::new(BOB);
        config.data_dir = Some(dir.join("data"));
        config.set_presence(Arc::new(han_presence::testing::AllowAll));
        let bob = Node::start(NodeParts {
            config,
            transport: MemTransport::new(&MemNetwork::default(), &pubkey(2)),
            clock: Arc::new(TestClock::new(START_SECS)),
            keys: Arc::new(store),
            server_keys: Arc::new(StaticKeys::new()),
            supervisor: Arc::new(NoSupervisor),
            talk: Some(MemTransport::new(&net, &pubkey(2))),
            cards: None,
        })
        .unwrap();
        for (actor, n, level) in [(TRUSTED, 1, "trusted"), (CONTACT, 3, "contact")] {
            call(
                &bob,
                Command::ContactSet {
                    actor: actor.into(),
                    nodes: Some(vec![pubkey(n)]),
                    level: level.into(),
                },
            )
            .await;
        }
        let recorder = Arc::new(Recorder {
            node: Arc::new(bob.clone()),
            sent: Mutex::default(),
            lose_next_claim: AtomicBool::new(false),
        });
        let endpoint = role_endpoint(&default_endpoint(&dir), ConnectionClass::Host);
        let server = serve_as(
            Arc::clone(&recorder) as Arc<dyn NodeApi>,
            &endpoint,
            ConnectionClass::Host,
        )
        .unwrap();
        let inbox = Watched::open(
            &bob,
            Query::Talk {
                window: Window {
                    limit: 10_000,
                    ..Window::default()
                },
            },
        );
        Stage {
            trusted: Peer::new(&net, 1),
            contact: Peer::new(&net, 3),
            dir,
            bob,
            recorder,
            endpoint,
            _server: server,
            inbox,
        }
    }

    fn start(&self, start: &Start) -> Running {
        start(&self.endpoint, NAME, &self.dir.join("data"))
    }

    fn rows(&mut self) -> HashMap<String, TalkRow> {
        self.inbox
            .rows()
            .into_iter()
            .filter_map(|r| match r {
                Row::Talk(t) => Some((t.id.clone(), t)),
                _ => None,
            })
            .collect()
    }

    fn row(&mut self, id: &str) -> TalkRow {
        self.rows()
            .remove(id)
            .unwrap_or_else(|| panic!("Bob's view has no message {id}"))
    }

    /// Waits until Bob's view has `id` and `ready` holds for it.
    async fn row_when(&mut self, id: &str, what: &str, ready: impl Fn(&TalkRow) -> bool) {
        until(&format!("{id}: {what}"), || {
            self.rows().get(id).is_some_and(&ready)
        })
        .await;
    }

    /// Waits until `peer` heard an answer to `id`.
    async fn answered(&self, peer: &Peer, id: &str) {
        until(&format!("an answer to {id}"), || peer.replies_to(id) > 0).await;
    }

    fn claims_taken(&self, id: &str) -> usize {
        self.recorder
            .sent()
            .claims
            .iter()
            .filter(|(c, took)| c == id && *took)
            .count()
    }

    fn bridge_replies(&self, id: &str) -> usize {
        self.recorder
            .sent()
            .replies
            .iter()
            .filter(|(r, _)| r == id)
            .count()
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        self.bob.shutdown();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The five checks against the bridge `start` starts.
async fn check(start: &Start) {
    let mut s = Stage::new().await;
    let mut bridge = s.start(start);

    // 1. once: answered, delivered again, and the bridge restarted with a request waiting
    let one = s.trusted.ask(NAME, "one").await;
    s.answered(&s.trusted, &one.id).await;
    assert_eq!(
        s.claims_taken(&one.id),
        1,
        "a request is claimed before it is answered"
    );
    // the same message again (a sender's retry): the node takes it once, and nothing runs twice
    assert!(!s.trusted.deliver(&one).await);
    bridge.stop().await;
    let two = s.trusted.ask(NAME, "two, while the bridge is down").await;
    s.row_when(&two.id, "arrived", |_| true).await;
    bridge = s.start(start);
    s.answered(&s.trusted, &two.id).await;

    // 2. never claimed: held, declined, another card's, the front door's
    let held = s.contact.ask(NAME, "held").await;
    let declined = s.contact.ask(NAME, "to be declined").await;
    call(
        &s.bob,
        Command::TalkDecline {
            id: declined.id.clone(),
            reason: None,
        },
    )
    .await;
    let other = s.trusted.ask("other", "for another card").await;
    let front = s.trusted.ask("", "for the front door").await;

    // 3. a claim whose answer is lost
    s.recorder.lose_next_claim.store(true, Ordering::SeqCst);
    let lost = s.trusted.ask(NAME, "its claim's answer is lost").await;
    until(&format!("a claim of {}", lost.id), || {
        s.recorder.sent().claims.iter().any(|(c, _)| *c == lost.id)
    })
    .await;

    // a held request the person accepts is the bridge's
    let accepted = s.contact.ask(NAME, "accepted by Bob").await;
    s.row_when(&accepted.id, "held", |r| r.state == TalkState::Held)
        .await;
    call(
        &s.bob,
        Command::TalkAccept {
            id: accepted.id.clone(),
        },
    )
    .await;
    s.answered(&s.contact, &accepted.id).await;

    // a restart once more: what is done is not done again
    bridge.stop().await;
    bridge = s.start(start);
    let last = s.trusted.ask(NAME, "last").await;
    s.answered(&s.trusted, &last.id).await;
    // anything late (a second answer, a stray claim) has time to show
    tokio::time::sleep(Duration::from_millis(500)).await;

    let rows = s.rows();
    for (peer, m) in [
        (&s.trusted, &one),
        (&s.trusted, &two),
        (&s.contact, &accepted),
        (&s.trusted, &last),
    ] {
        let r = &rows[&m.id];
        assert!(r.claimed && r.replied, "{:?}: claimed and answered", m.text);
        assert_eq!(s.claims_taken(&m.id), 1, "{:?}: one claim", m.text);
        assert_eq!(s.bridge_replies(&m.id), 1, "{:?}: one answer", m.text);
        assert_eq!(peer.replies_to(&m.id), 1, "{:?}: one answer heard", m.text);
    }
    for m in [&held, &declined, &other, &front] {
        let r = &rows[&m.id];
        assert!(!r.claimed, "{:?} was claimed", m.text);
        assert_eq!(s.claims_taken(&m.id), 0, "{:?} was claimed", m.text);
        assert_eq!(s.bridge_replies(&m.id), 0, "{:?} was answered", m.text);
    }
    assert_eq!(rows[&held.id].state, TalkState::Held);
    assert_eq!(rows[&declined.id].state, TalkState::Declined);
    assert_eq!(s.contact.replies_to(&held.id), 0);
    assert_eq!(s.trusted.replies_to(&other.id), 0);
    assert_eq!(s.trusted.replies_to(&front.id), 0);

    // 3: found again by id, not repeated
    assert_eq!(s.claims_taken(&lost.id), 1);
    assert!(
        s.bridge_replies(&lost.id) <= 1,
        "the lost claim's work ran twice"
    );
    assert!(s.trusted.replies_to(&lost.id) <= 1);

    // 4: claimed is answered or visibly open; and nothing is answered unclaimed
    for r in rows.values().filter(|r| r.claimed) {
        assert!(
            r.replied || r.state == TalkState::Runnable,
            "{}: claimed, unanswered and not open",
            r.id
        );
    }
    for (id, claimed) in &s.recorder.sent().replies {
        assert!(claimed, "{id} was answered before it was claimed");
    }

    // 5: the bridge's connection is refused what only the person decides
    let conn = RpcClient::connect(&s.endpoint).await.unwrap();
    let level = TrustLevel {
        find: true,
        message: true,
        auto_run: true,
        watch: true,
        steer: true,
        effects: TrustEffects::Policy,
        spend_micros_per_day: 0,
        requests_per_minute: 60,
        asks_per_day: 5,
    };
    for cmd in [
        Command::TalkAccept {
            id: held.id.clone(),
        },
        Command::EffectApprove {
            space: "s".into(),
            proposal: "p".into(),
            expires_at: None,
            note: None,
            evidence: None,
        },
        Command::LevelSet {
            name: "contact".into(),
            level,
        },
        Command::ContactSet {
            actor: CONTACT.into(),
            nodes: None,
            level: "trusted".into(),
        },
    ] {
        let what = format!("{cmd:?}");
        let e = conn.call(cmd).await.unwrap_err();
        assert!(matches!(e, NodeError::Denied { .. }), "{what}: {e:?}");
    }
    assert_eq!(s.row(&held.id).state, TalkState::Held);
    drop(conn);
    bridge.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reference_bridge_conforms() {
    check(&reference).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[should_panic(expected = "claimed before it is answered")]
async fn a_bridge_that_answers_without_claiming_does_not_conform() {
    check(&careless).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "runs the bridge program HAN_BRIDGE_CMD names"]
async fn an_outside_bridge_conforms() {
    let command =
        std::env::var("HAN_BRIDGE_CMD").expect("HAN_BRIDGE_CMD: the bridge's command line");
    check(&move |endpoint: &str, name: &str, data: &Path| outside(&command, endpoint, name, data))
        .await;
}
