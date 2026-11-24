//! Local JSON-RPC over the platform's pipe: a named pipe on Windows (current user only), a Unix socket
//! elsewhere. A client holds the node API as a trait object and cannot tell it from the node itself.

mod common;

use std::sync::Arc;

use common::{World, until, window};
use han_node::api::{
    CallResult, Command, NodeApi, NodeError, Query, Row, SpaceLink, ViewEvent, ViewMirror,
};
use han_node::rpc::{RpcClient, default_endpoint, serve};
use han_node::supervisor::{RoleSpec, RoleStatus, Supervisor, SupervisorError};

const ALICE: &str = "@alice:a.localhost";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_face_drives_the_node_over_the_pipe() {
    let world = World::new(&[(ALICE, 31)]);
    let node = world.node(ALICE, 31);
    let dir = world.dir.join("rpc-test");
    std::fs::create_dir_all(&dir).unwrap();
    let endpoint = default_endpoint(&dir);
    let api: Arc<dyn NodeApi> = Arc::new(node.clone());
    let _server = serve(api, &endpoint).unwrap();

    let face: Box<dyn NodeApi> = Box::new(RpcClient::connect(&endpoint).await.unwrap());

    // A view first: the snapshot arrives before anything else.
    let mut node_view = face.view(Query::NodeStatus { window: window() });
    let Some(ViewEvent::Snapshot { rows, total, .. }) = node_view.next().await else {
        panic!("a snapshot first");
    };
    assert_eq!(total, 1);
    assert!(matches!(&rows[..], [Row::NodeStatus(n)] if n.actor == ALICE && n.spaces == 0));

    // A command with a result, a command that fails with a closed-set error.
    let CallResult::Space { space } = face
        .call(Command::SpaceCreate {
            home: world.home_ref.clone(),
            name: "team".into(),
            visibility: "members".into(),
            join: "invite".into(),
        })
        .await
        .unwrap()
    else {
        panic!("a space");
    };
    let e = face
        .call(Command::MemberSet {
            space: "none:a.localhost".into(),
            actor: ALICE.into(),
            role: "member".into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(e, NodeError::NotFound { .. }), "{e:?}");

    // The node view shows the new space as a diff; mirror it and compare with a fresh read.
    let mut mirror = ViewMirror::new();
    mirror.apply(ViewEvent::Snapshot {
        seq: 1,
        rows,
        total,
        offset: 0,
        next_cursor: None,
        now_ms: 0,
        totals: None,
    });
    until("the node status shows the space", || {
        while let Some(ev) = node_view.try_next() {
            mirror.apply(ev);
        }
        mirror
            .rows()
            .iter()
            .any(|r| matches!(r, Row::NodeStatus(n) if n.spaces == 1))
    })
    .await;

    // Ending a view over the wire ends it on the node.
    let mut status = face.view(Query::SpaceStatus {
        space: space.clone(),
        window: window(),
    });
    assert!(matches!(
        status.next().await,
        Some(ViewEvent::Snapshot { .. })
    ));
    until("the space is live", || {
        while let Some(ViewEvent::Diff { .. } | ViewEvent::Snapshot { .. }) = status.try_next() {}
        matches!(
            node.read(&Query::SpaceStatus { space: space.clone(), window: window() }),
            Ok(ViewEvent::Snapshot { rows, .. }) if matches!(&rows[..], [Row::SpaceStatus(s)] if s.link == SpaceLink::Live)
        )
    })
    .await;
    drop(status);
    drop(node_view);
    until("the node has dropped both views", || {
        // Only the views this test still holds remain; the server cancelled the dropped ones.
        std::thread::sleep(std::time::Duration::from_millis(20));
        node.open_views() == 0
    })
    .await;

    // A view that cannot be served fails over the wire too.
    let mut bad = face.view(Query::Overlaps {
        space: "none:a.localhost".into(),
        window: window(),
    });
    assert!(matches!(
        bad.next().await,
        Some(ViewEvent::Failed {
            error: NodeError::NotFound { .. },
            ..
        })
    ));
    node.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn garbage_gets_a_json_rpc_error_not_a_crash() {
    use interprocess::local_socket::tokio::{Stream, prelude::*};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let world = World::new(&[(ALICE, 31)]);
    let node = world.node(ALICE, 31);
    let dir = world.dir.join("rpc-garbage");
    std::fs::create_dir_all(&dir).unwrap();
    let endpoint = default_endpoint(&dir);
    let _server = serve(Arc::new(node.clone()), &endpoint).unwrap();
    #[cfg(windows)]
    let name = {
        use interprocess::local_socket::{GenericNamespaced, ToNsName};
        endpoint.as_str().to_ns_name::<GenericNamespaced>().unwrap()
    };
    #[cfg(not(windows))]
    let name = {
        use interprocess::local_socket::{GenericFilePath, ToFsName};
        endpoint.as_str().to_fs_name::<GenericFilePath>().unwrap()
    };
    let conn = Stream::connect(name).await.unwrap();
    let (recv, mut send) = conn.split();
    let mut lines = BufReader::new(recv).lines();
    for (input, code) in [
        ("not json", -32700),
        (r#"{"jsonrpc":"2.0","id":1,"method":"nope"}"#, -32601),
        (
            r#"{"jsonrpc":"2.0","id":2,"method":"call","params":{"type":"warp"}}"#,
            -32602,
        ),
    ] {
        send.write_all(format!("{input}\n").as_bytes())
            .await
            .unwrap();
        let line = lines.next_line().await.unwrap().unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["error"]["code"], code, "{line}");
    }
    node.shutdown();
}

/// A supervisor whose `problems` blocks while its gate is shut. `Node::tick` asks it with the view engine
/// locked, so a tick while the gate is shut holds the engine for as long as the test wants: a stand-in for a
/// long publish (every item a session streams recomputes the open views with the engine locked).
#[derive(Default)]
struct Stall {
    shut: std::sync::Mutex<bool>,
    gate: std::sync::Condvar,
    inside: std::sync::atomic::AtomicBool,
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
            self.inside.store(true, std::sync::atomic::Ordering::SeqCst);
            shut = self.gate.wait(shut).unwrap();
        }
        Vec::new()
    }
}

/// On a thread of its own (a poller is another process): connects to `endpoint`, sends `request` and hands
/// over the first message that `done` accepts.
fn ask(
    endpoint: &str,
    request: serde_json::Value,
    done: fn(&serde_json::Value) -> bool,
) -> std::sync::mpsc::Receiver<serde_json::Value> {
    use interprocess::local_socket::{Stream, prelude::*};
    use std::io::{BufRead as _, Write as _};
    let (tx, rx) = std::sync::mpsc::channel();
    let endpoint = endpoint.to_owned();
    std::thread::spawn(move || {
        #[cfg(windows)]
        let name = {
            use interprocess::local_socket::{GenericNamespaced, ToNsName};
            endpoint.as_str().to_ns_name::<GenericNamespaced>().unwrap()
        };
        #[cfg(not(windows))]
        let name = {
            use interprocess::local_socket::{GenericFilePath, ToFsName};
            endpoint.as_str().to_fs_name::<GenericFilePath>().unwrap()
        };
        let conn = Stream::connect(name).unwrap();
        (&conn)
            .write_all(format!("{request}\n").as_bytes())
            .unwrap();
        for line in std::io::BufReader::new(&conn).lines() {
            let msg: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
            if done(&msg) {
                let _ = tx.send(msg);
                return;
            }
        }
    });
    rx
}

/// The live node stopped answering views under three pollers and then refused connections as busy (pipe
/// error 231): every task that waited for the view engine blocked a runtime worker, until none was left to
/// run the pipe's accept loop. A node whose engine is busy keeps serving its pipe; views answer when the
/// engine is free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_view_engine_does_not_stop_the_pipe() {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    let world = World::new(&[(ALICE, 31)]);
    let stall = Arc::new(Stall::default());
    // The node does not tick by itself here: the test ticks it.
    let node = world.node_supervised(ALICE, 31, stall.clone(), |c| {
        c.tick_every = Duration::from_secs(3600);
    });
    let dir = world.dir.join("rpc-busy");
    std::fs::create_dir_all(&dir).unwrap();
    let endpoint = default_endpoint(&dir);
    let _server = serve(Arc::new(node.clone()), &endpoint).unwrap();

    // The engine is held, as a long publish holds it.
    stall.set(true);
    let holder = {
        let node = node.clone();
        std::thread::spawn(move || node.tick())
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !stall.inside.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < deadline,
            "the tick never reached the supervisor"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    // Pollers ask for views meanwhile; each has to wait for the engine.
    let view = |id: u64| {
        serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "view",
            "params": Query::NodeStatus { window: window() }})
    };
    let pollers: Vec<_> = (1..=4)
        .map(|id| ask(&endpoint, view(id), |m| m["method"] == "view.event"))
        .collect();
    std::thread::sleep(Duration::from_millis(300));
    // Another client still gets in and is answered: nothing it asks needs the engine.
    let probe = ask(
        &endpoint,
        serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "nope"}),
        |m| m["id"] == 9,
    );
    let answered = probe.recv_timeout(Duration::from_secs(3));
    stall.set(false);
    holder.join().unwrap();
    let answered = answered.expect("a client of a node with a busy engine was not served");
    assert_eq!(answered["error"]["code"], -32601, "{answered}");
    // Once the engine is free, every view answers.
    for p in pollers {
        let event = p
            .recv_timeout(Duration::from_secs(10))
            .expect("a view was not answered after the engine was free");
        assert_eq!(event["params"]["event"]["type"], "snapshot", "{event}");
    }
    node.shutdown();
}

/// The local socket is reachable by its owner only: mode 0600, with no window where it was wider.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_socket_is_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile_dir("rpc-socket-mode");
    let endpoint = dir.join("node.sock");
    let endpoint = endpoint.to_str().unwrap();
    let _listener = han_node::rpc::listen_local(endpoint).unwrap();
    let mode = std::fs::metadata(endpoint).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "socket mode was {mode:o}");
    // A socket left behind by a dead daemon is replaced, and the replacement is owner-only too.
    drop(_listener);
    let _again = han_node::rpc::listen_local(endpoint).unwrap();
    let mode = std::fs::metadata(endpoint).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "rebound socket mode was {mode:o}");
    // Nothing else is left in the directory on macOS, where the socket is staged in a private subdirectory.
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 1, "stray entries: {names:?}");
}

#[cfg(unix)]
fn tempfile_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("han-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
