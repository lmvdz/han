//! Load benchmark of the node API's local pipe: ten clients poll views the way the Tern `han.node` block did
//! (one connection per poll, a few `view` requests, the first event of each, `unsubscribe`, hang up) for
//! `HAN_BENCH_SECS` seconds (default 10), and the latency of every view (request sent to first event) is
//! printed as p50/p99/max. Ignored by default; run with
//!
//! ```text
//! cargo test -p han-node --release --test rpc_load -- --ignored --nocapture
//! ```
//!
//! The target is p99 under 100 ms with ten clients.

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

/// One poll: a connection, a `view` per query, the first event of each, `unsubscribe`, hang up. Returns how
/// long each view took from the poll's start (connecting included) to its first event.
async fn poll(endpoint: &str, queries: &[Query]) -> Vec<Duration> {
    let start = Instant::now();
    let (recv, mut send) = connect(endpoint).await.split();
    let mut lines = BufReader::new(recv).lines();
    let mut requests = String::new();
    for (i, q) in queries.iter().enumerate() {
        let req = serde_json::json!({"jsonrpc": "2.0", "id": i + 1, "method": "view", "params": q});
        requests.push_str(&format!("{req}\n"));
    }
    send.write_all(requests.as_bytes()).await.unwrap();
    let mut took: Vec<Option<Duration>> = vec![None; queries.len()];
    while took.iter().any(Option::is_none) {
        let line = lines.next_line().await.unwrap().expect("the node hung up");
        let msg: serde_json::Value = serde_json::from_str(&line).unwrap();
        if msg["method"] != "view.event" {
            continue;
        }
        let sub = msg["params"]["sub"].as_u64().unwrap();
        let slot = &mut took[usize::try_from(sub).unwrap() - 1];
        if slot.is_none() {
            *slot = Some(start.elapsed());
            let un = serde_json::json!({"jsonrpc": "2.0", "method": "unsubscribe", "params": {"sub": sub}});
            send.write_all(format!("{un}\n").as_bytes()).await.unwrap();
        }
    }
    took.into_iter().flatten().collect()
}

/// Runs `CLIENTS` pollers against `endpoint` and prints the latency of their views.
async fn bench(what: &str, endpoint: &str, queries: Vec<Query>) {
    let secs = std::env::var("HAN_BENCH_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    let end = Instant::now() + Duration::from_secs(secs);
    let clients: Vec<_> = (0..CLIENTS)
        .map(|_| {
            let (endpoint, queries) = (endpoint.to_owned(), queries.clone());
            tokio::spawn(async move {
                let mut took = Vec::new();
                while Instant::now() < end {
                    let poll =
                        tokio::time::timeout(Duration::from_secs(8), poll(&endpoint, &queries));
                    took.extend(poll.await.expect("the node did not answer a poll in 8 s"));
                }
                took
            })
        })
        .collect();
    let mut all = Vec::new();
    for c in clients {
        all.extend(c.await.unwrap());
    }
    all.sort();
    let at = |q: usize| all[(all.len() * q / 100).min(all.len() - 1)];
    println!(
        "{what}: {CLIENTS} clients, {} views in {secs} s: p50 {:.1} ms, p99 {:.1} ms, max {:.1} ms",
        all.len(),
        at(50).as_secs_f64() * 1e3,
        at(99).as_secs_f64() * 1e3,
        all[all.len() - 1].as_secs_f64() * 1e3,
    );
}

async fn team(world: &World) -> (han_node::Node<han_net::MemTransport>, String, String) {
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
    let dir = world.dir.join("rpc-load");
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

/// A quiet node: only the pollers.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark; run with --ignored --nocapture"]
async fn views_with_ten_clients() {
    let world = World::new(&[(ALICE, 31)]);
    let (node, space, endpoint) = team(&world).await;
    let _server = serve(Arc::new(node.clone()), &endpoint).unwrap();
    bench("quiet node", &endpoint, queries(&space)).await;
    node.shutdown();
}

/// A node whose agent streams items into a session as fast as it can (what the relay brings a live node),
/// with a face watching that session, while the pollers run.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark; run with --ignored --nocapture"]
async fn views_with_ten_clients_and_a_streaming_session() {
    let world = World::new(&[(ALICE, 31)]);
    let (node, space, endpoint) = team(&world).await;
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
    bench("streaming session", &endpoint, q).await;
    agent.abort();
    face.abort();
    node.shutdown();
}
