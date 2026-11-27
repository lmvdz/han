//! A busy views engine (a long publish, a view being computed) holds up views and nothing else (rubric M6):
//! with both people's engines held, a message goes from one node to the other and its reply comes back into
//! the sender's `Talk` view, and a signed entry is appended and its receipt returned, each within a bound far
//! below every wait the node has (so no timeout can stand in for an answer). The engines are held as
//! tests/rpc.rs holds one: a tick asks a supervisor that blocks, with the engine locked.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use common::{World, call, pubkey, space_of, window};
use han_node::NodeConfig;
use han_node::api::{CallResult, Command, NodeApi, Query, Row};
use han_node::supervisor::{RoleSpec, RoleStatus, Supervisor, SupervisorError};

const ALICE: &str = "@alice:a.localhost";
const BOB: &str = "@bob:a.localhost";

/// How long each step may take while the engines are held. Every wait of the nodes is set far above it.
const BOUND: Duration = Duration::from_secs(2);

/// A supervisor whose `problems` blocks while its gate is shut; `Node::tick` asks it with the engine locked.
#[derive(Default)]
struct Stall {
    shut: Mutex<bool>,
    gate: Condvar,
    inside: AtomicBool,
}

impl Stall {
    fn set(&self, shut: bool) {
        *self.shut.lock().unwrap() = shut;
        self.gate.notify_all();
    }
}

impl Supervisor for Stall {
    fn start(&self, _spec: RoleSpec) -> Result<(), SupervisorError> {
        Err(SupervisorError::Unavailable)
    }
    fn stop(&self, name: &str) -> Result<(), SupervisorError> {
        Err(SupervisorError::NotRunning(name.into()))
    }
    fn status(&self) -> Vec<(String, RoleStatus)> {
        Vec::new()
    }
    fn problems(&self) -> Vec<String> {
        let mut shut = self.shut.lock().unwrap();
        while *shut {
            self.inside.store(true, Ordering::SeqCst);
            shut = self.gate.wait(shut).unwrap();
        }
        Vec::new()
    }
}

/// Holds a views engine until `stall` opens: `tick` (a node's tick) on a thread of its own, stuck in
/// `problems`.
fn hold(tick: impl FnOnce() + Send + 'static, stall: &Arc<Stall>) -> std::thread::JoinHandle<()> {
    stall.set(true);
    let holder = std::thread::spawn(tick);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !stall.inside.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < deadline,
            "the tick never reached the supervisor"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    holder
}

/// Whether `read` (a read of a node's space views) answers within `wait`; on a thread, as a held engine
/// blocks it.
fn views_answer(read: impl FnOnce() + Send + 'static, wait: Duration) -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        read();
        let _ = tx.send(());
    });
    rx.recv_timeout(wait).is_ok()
}

/// A read of `node`'s `NodeStatus` view, for [`views_answer`].
macro_rules! status_read {
    ($node:expr) => {{
        let node = $node.clone();
        move || {
            let _ = node.read(&Query::NodeStatus { window: window() });
        }
    }};
}

/// A tick of `node`, for [`hold`].
macro_rules! tick {
    ($node:expr) => {{
        let node = $node.clone();
        move || node.tick()
    }};
}

async fn within<F: Future>(what: &str, f: F) -> F::Output {
    tokio::time::timeout(BOUND, f)
        .await
        .unwrap_or_else(|_| panic!("{what} took longer than {BOUND:?} while the engines were held"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_engine_stops_neither_messages_nor_signed_appends() {
    let world = World::new(&[(ALICE, 61), (BOB, 62)]);
    let tweak = |c: &mut NodeConfig| {
        // The test ticks the nodes; and every wait of theirs is far longer than the bound, so a step that
        // only ends when a wait runs out fails it.
        c.tick_every = Duration::from_secs(3600);
        c.connect_wait = Duration::from_secs(30);
    };
    let (stall_a, stall_b) = (Arc::new(Stall::default()), Arc::new(Stall::default()));
    let alice = world.node_supervised(ALICE, 61, stall_a.clone(), tweak);
    let bob = world.node_supervised(BOB, 62, stall_b.clone(), tweak);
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
    let mut inbox = common::Watched::open(&alice, Query::Talk { window: window() });

    let holders = [hold(tick!(alice), &stall_a), hold(tick!(bob), &stall_b)];
    // The hold is real: the space views answer nobody.
    assert!(!views_answer(
        status_read!(alice),
        Duration::from_millis(300)
    ));
    assert!(!views_answer(status_read!(bob), Duration::from_millis(300)));
    let started = Instant::now();

    // Alice asks Bob; Bob's node takes it while its engine is held, and Bob answers it.
    let sent = within(
        "a TalkSend",
        alice.call(Command::TalkSend {
            to: pubkey(62),
            addrs: vec![],
            relays: vec![],
            agent: Some("coder".into()),
            text: "can you look at the parser?".into(),
            in_reply_to: None,
            terms: None,
        }),
    )
    .await
    .expect("the message is taken");
    let CallResult::TalkSent { id, .. } = sent else {
        panic!("not sent: {sent:?}")
    };
    let replied = within(
        "a TalkReply",
        bob.call(Command::TalkReply {
            id: id.clone(),
            text: "on it".into(),
            terms: None,
        }),
    )
    .await
    .expect("Bob's node has the message and replies");
    let CallResult::TalkSent { id: reply, .. } = replied else {
        panic!("not sent: {replied:?}")
    };
    // The reply reaches Alice's Talk view, which does not wait for the space views either.
    within("the reply in Alice's Talk view", async {
        while !inbox
            .rows()
            .iter()
            .any(|r| matches!(r, Row::Talk(t) if t.id == reply))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    // A signed append goes to the home and comes back with its receipt.
    let task = within(
        "a signed append",
        alice.call(Command::TaskCreate {
            space: space.clone(),
            to: vec![ALICE.into()],
            ask: "fix the parser".into(),
            external: None,
        }),
    )
    .await
    .expect("the append is taken");
    let CallResult::Receipt { id: task, .. } = task else {
        panic!("the task was not appended: {task:?}")
    };
    let took = started.elapsed();
    // Still held: what went through did not wait for the engines to be free.
    assert!(!views_answer(
        status_read!(alice),
        Duration::from_millis(50)
    ));

    stall_a.set(false);
    stall_b.set(false);
    for h in holders {
        h.join().unwrap();
    }
    // Once the engine is free, the views have everything that happened meanwhile.
    let tasks = alice
        .read(&Query::Tasks {
            space,
            assignee: None,
            window: window(),
        })
        .unwrap();
    let han_node::api::ViewEvent::Snapshot { rows, .. } = tasks else {
        panic!("not a snapshot: {tasks:?}")
    };
    assert!(
        rows.iter()
            .any(|r| matches!(r, Row::Task(t) if t.task == task)),
        "the task is in the Tasks view once the engine is free: {rows:?}"
    );
    println!("message round trip and signed append, engines held: {took:?}");
    alice.shutdown();
    bob.shutdown();
}
