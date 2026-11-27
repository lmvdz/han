//! Load on the node API's local pipe: ten clients poll the way the Tern `han.node` block does (one connection
//! per poll, a `view` per query and the first event of each, `unsubscribe`, one `call` that signs and appends
//! an entry, hang up), on a quiet node and on a node whose agent streams items into a session a face watches.
//! The latency of every view (request sent to first event) and of every call (request to answer) is taken as
//! p50/p99/max.
//!
//! The CI tests run two seconds each and hold the node to a conservative bound (a node whose engine stalls
//! views or calls for seconds fails them). The ignored ones run `HAN_BENCH_SECS` seconds (default 10), print
//! the figures and hold them to the target, p99 under 100 ms; measure them on a release build:
//!
//! ```text
//! cargo test -p han-node --release --test rpc_load -- --ignored --nocapture
//! ```

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{World, id_of, session_known, space_of, window};
use han_node::api::{Command, NodeApi, Query, SessionPart, Window};
use han_node::rpc::{default_endpoint, serve};
use interprocess::local_socket::tokio::{Stream, prelude::*};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const ALICE: &str = "@alice:a.localhost";
const CLIENTS: usize = 10;

/// What the CI runs hold the node to (p99, views and calls): far above the target, far below a stall.
const CI_P99: Duration = Duration::from_millis(500);

/// The target (p99, views and calls), for the long runs.
const TARGET_P99: Duration = Duration::from_millis(100);

async fn connect(endpoint: &str) -> Stream {
    #[cfg(windows)]
    let name = {
        use interprocess::local_socket::{GenericNamespaced, ToNsName};
        endpoint.to_ns_name::<GenericNamespaced>().unwrap()
    };
    #[cfg(not(windows))]
    let name = {
        use interprocess::local_socket::{GenericFilePath, ToFsName};
        endpoint.to_fs_name::<GenericFilePath>().unwrap()
    };
    Stream::connect(name).await.unwrap()
}

/// How long each request of a poll took.
#[derive(Default)]
struct Took {
    views: Vec<Duration>,
    calls: Vec<Duration>,
}

/// One poll: a connection, a `view` per query, the first event of each, `unsubscribe`, then `call` (its
/// answer read), hang up. A view's time runs from the poll's start (connecting included) to its first event;
/// the call's from its request to its answer.
async fn poll(endpoint: &str, queries: &[Query], call: &Command) -> Took {
    let start = Instant::now();
    let (recv, mut send) = connect(endpoint).await.split();
    let mut lines = BufReader::new(recv).lines();
    let mut requests = String::new();
    for (i, q) in queries.iter().enumerate() {
        let req = serde_json::json!({"jsonrpc": "2.0", "id": i + 1, "method": "view", "params": q});
        requests.push_str(&format!("{req}\n"));
    }
    send.write_all(requests.as_bytes()).await.unwrap();
    let mut views: Vec<Option<Duration>> = vec![None; queries.len()];
    while views.iter().any(Option::is_none) {
        let line = lines.next_line().await.unwrap().expect("the node hung up");
        let msg: serde_json::Value = serde_json::from_str(&line).unwrap();
        if msg["method"] != "view.event" {
            continue;
        }
        let sub = msg["params"]["sub"].as_u64().unwrap();
        let slot = &mut views[usize::try_from(sub).unwrap() - 1];
        if slot.is_none() {
            *slot = Some(start.elapsed());
            let un = serde_json::json!({"jsonrpc": "2.0", "method": "unsubscribe", "params": {"sub": sub}});
            send.write_all(format!("{un}\n").as_bytes()).await.unwrap();
        }
    }
    let id = queries.len() + 1;
    let req = serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "call", "params": call});
    let asked = Instant::now();
    send.write_all(format!("{req}\n").as_bytes()).await.unwrap();
    loop {
        let line = lines.next_line().await.unwrap().expect("the node hung up");
        let msg: serde_json::Value = serde_json::from_str(&line).unwrap();
        if msg["id"] == id {
            assert!(msg.get("error").is_none(), "the call failed: {msg}");
            break;
        }
    }
    Took {
        views: views.into_iter().flatten().collect(),
        calls: vec![asked.elapsed()],
    }
}

/// p50, p99 and max of `all`.
fn spread(all: &mut [Duration]) -> (Duration, Duration, Duration) {
    all.sort();
    let at = |q: usize| all[(all.len() * q / 100).min(all.len() - 1)];
    (at(50), at(99), all[all.len() - 1])
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

/// Runs `CLIENTS` pollers against `endpoint` for `secs` seconds, prints the latency of their views and calls,
/// and checks the p99 of each is under `p99`.
async fn bench(
    what: &str,
    endpoint: &str,
    queries: Vec<Query>,
    call: Command,
    secs: u64,
    p99: Duration,
) {
    let end = Instant::now() + Duration::from_secs(secs);
    let clients: Vec<_> = (0..CLIENTS)
        .map(|_| {
            let (endpoint, queries, call) = (endpoint.to_owned(), queries.clone(), call.clone());
            tokio::spawn(async move {
                let mut took = Took::default();
                while Instant::now() < end {
                    let poll = tokio::time::timeout(
                        Duration::from_secs(8),
                        poll(&endpoint, &queries, &call),
                    );
                    let one = poll.await.expect("the node did not answer a poll in 8 s");
                    took.views.extend(one.views);
                    took.calls.extend(one.calls);
                }
                took
            })
        })
        .collect();
    let mut all = Took::default();
    for c in clients {
        let one = c.await.unwrap();
        all.views.extend(one.views);
        all.calls.extend(one.calls);
    }
    let (v50, v99, vmax) = spread(&mut all.views);
    let (c50, c99, cmax) = spread(&mut all.calls);
    println!(
        "{what}: {CLIENTS} clients, {secs} s: {} views p50 {:.1} ms, p99 {:.1} ms, max {:.1} ms; \
         {} calls p50 {:.1} ms, p99 {:.1} ms, max {:.1} ms",
        all.views.len(),
        ms(v50),
        ms(v99),
        ms(vmax),
        all.calls.len(),
        ms(c50),
        ms(c99),
        ms(cmax),
    );
    assert!(v99 < p99, "{what}: views p99 {v99:?} is not under {p99:?}");
    assert!(c99 < p99, "{what}: calls p99 {c99:?} is not under {p99:?}");
}

fn long_secs() -> u64 {
    std::env::var("HAN_BENCH_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10)
}

async fn team(
    world: &World,
    name: &str,
) -> (han_node::Node<han_net::MemTransport>, String, String) {
    let node = world.node(ALICE, 31);
    let space = space_of(
        &node
            .call(Command::SpaceCreate {
                home: world.home_ref.clone(),
                name: "team".into(),
                visibility: "members".into(),
                join: "invite".into(),
            })
            .await
            .unwrap(),
    );
    let dir = world.dir.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let endpoint = default_endpoint(&dir);
    (node, space, endpoint)
}

fn queries(space: &str) -> Vec<Query> {
    vec![
        Query::NodeStatus { window: window() },
        Query::Spaces { window: window() },
        Query::SpaceStatus {
            space: space.to_owned(),
            window: window(),
        },
        Query::Board {
            space: space.to_owned(),
            group: Default::default(),
            collapsed: vec![],
            window: window(),
        },
    ]
}

/// The call of a poll: a task, signed, appended at the home and its receipt read back.
fn task(space: &str) -> Command {
    Command::TaskCreate {
        space: space.to_owned(),
        to: vec![ALICE.into()],
        ask: "poll".into(),
        external: None,
    }
}

/// A quiet node: only the pollers.
async fn quiet(name: &str, secs: u64, p99: Duration) {
    let world = World::new(&[(ALICE, 31)]);
    let (node, space, endpoint) = team(&world, name).await;
    let _server = serve(Arc::new(node.clone()), &endpoint).unwrap();
    bench(
        "quiet node",
        &endpoint,
        queries(&space),
        task(&space),
        secs,
        p99,
    )
    .await;
    node.shutdown();
}

/// A node whose agent streams items into a session as fast as it can (what the relay brings a live node),
/// with a face watching that session, while the pollers run.
async fn streaming(name: &str, secs: u64, p99: Duration) {
    let world = World::new(&[(ALICE, 31)]);
    let (node, space, endpoint) = team(&world, name).await;
    let session = id_of(
        &node
            .call(Command::SessionOpen {
                steer_mode: None,
                space: space.clone(),
                task: None,
                title: None,
            })
            .await
            .unwrap(),
    );
    session_known(&node, &space, &session).await;
    let _server = serve(Arc::new(node.clone()), &endpoint).unwrap();
    let items = Query::Session {
        id: session.clone(),
        part: SessionPart::Items,
        window: Window {
            limit: 200,
            from_end: true,
            ..window()
        },
    };
    let face = {
        let mut view = node.view(items.clone());
        tokio::spawn(async move { while view.next().await.is_some() {} })
    };
    let agent = {
        let (node, space, session) = (node.clone(), space.clone(), session.clone());
        tokio::spawn(async move {
            for n in 0u64.. {
                let body = serde_json::json!({"id": format!("m{n}"), "turn": 1, "kind": "message",
                    "role": "agent", "text": format!("line {n}"), "done": true});
                let sent = node
                    .call(Command::StreamPublish {
                        space: space.clone(),
                        session: session.clone(),
                        name: "han.item/1".into(),
                        body: body.to_string(),
                    })
                    .await;
                // The node is shutting down at the end of the run.
                if sent.is_err() {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
    };
    let mut q = queries(&space);
    q.push(items);
    bench("streaming session", &endpoint, q, task(&space), secs, p99).await;
    agent.abort();
    face.abort();
    node.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn ten_clients_on_a_quiet_node_are_answered_in_time() {
    quiet("rpc-load-quiet", 2, CI_P99).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ten_clients_beside_a_streaming_session_are_answered_in_time() {
    streaming("rpc-load-streaming", 2, CI_P99).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark; run on a release build with --ignored --nocapture"]
async fn views_and_calls_with_ten_clients() {
    quiet("rpc-bench-quiet", long_secs(), TARGET_P99).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark; run on a release build with --ignored --nocapture"]
async fn views_and_calls_with_ten_clients_and_a_streaming_session() {
    streaming("rpc-bench-streaming", long_secs(), TARGET_P99).await;
}
