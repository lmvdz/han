//! The credits ledger served over a transport: the conformance suite through `CreditsClient`, callers proved by
//! their connections, and the service's bounds.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{CREDIT, Rig, conformance};
use han_net::frame::{read_frame, write_frame};
use han_net::transport::{SendStream as _, close};
use han_net::{Connection, MemNetwork, MemTransport, NodeAddr, Transport};
use han_pay::wire::Answer;
use han_pay::{
    CreditsClient, CreditsLedger, CreditsService, LedgerConfig, ManualClock, PayError, PaymentRail,
    ServiceConfig,
};

const TTL: u64 = 60_000;

fn addr(node: &str) -> NodeAddr {
    NodeAddr {
        node: node.into(),
        addrs: vec![],
        relays: vec![],
    }
}

/// A ledger issued by `ops`, served by the node `bank`.
struct Net {
    net: MemNetwork,
    clock: ManualClock,
    ledger: Arc<CreditsLedger>,
    _service: CreditsService,
}

impl Net {
    fn new(service: ServiceConfig) -> Self {
        let net = MemNetwork::default();
        let clock = ManualClock::new(1_700_000_000_000);
        let config = LedgerConfig {
            hold_ttl_ms: TTL,
            max_open_holds: 64,
            ..LedgerConfig::new("ops")
        };
        let ledger =
            Arc::new(CreditsLedger::open_in_memory(config, Arc::new(clock.clone())).unwrap());
        let svc = CreditsService::start(
            MemTransport::new(&net, "bank"),
            Arc::clone(&ledger),
            service,
        );
        Net {
            net,
            clock,
            ledger,
            _service: svc,
        }
    }

    fn client(&self, node: &str) -> CreditsClient<MemTransport> {
        CreditsClient::new(MemTransport::new(&self.net, node), addr("bank"))
            .with_timeout(Duration::from_secs(10))
    }
}

async fn raw(conn: &impl Connection, frame: &str) -> Answer {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, frame).await.unwrap();
    send.finish().await.unwrap();
    serde_json::from_str(&read_frame(&mut recv).await.unwrap().unwrap()).unwrap()
}

#[tokio::test]
async fn the_client_conforms_over_a_transport() {
    let n = Net::new(ServiceConfig::default());
    n.client("ops")
        .grant("alice", 100 * CREDIT, "g1")
        .await
        .unwrap();
    let rig = Rig {
        alice: n.client("alice"),
        bob: n.client("bob"),
        carol: n.client("carol"),
        clock: n.clock.clone(),
        ttl_ms: TTL,
        currency: "XHC".into(),
    };
    conformance(&rig).await;
    n.ledger.verify_journal().unwrap();
}

#[tokio::test]
async fn only_the_issuers_node_grants_over_the_network() {
    let n = Net::new(ServiceConfig::default());
    let ops = n.client("ops");
    let e = ops.grant("alice", 3 * CREDIT, "g").await.unwrap();
    assert_eq!(
        ops.grant("alice", 3 * CREDIT, "g").await.unwrap(),
        e,
        "a retry"
    );
    assert!(matches!(
        n.client("alice").grant("alice", CREDIT, "g2").await,
        Err(PayError::Forbidden { .. })
    ));
    assert_eq!(
        ops.balance("alice").await.unwrap().balance_micros,
        3 * CREDIT as i64
    );
}

#[tokio::test]
async fn the_caller_is_the_node_its_connection_proved() {
    let n = Net::new(ServiceConfig::default());
    n.client("ops")
        .grant("alice", 10 * CREDIT, "g")
        .await
        .unwrap();
    let mallory = MemTransport::new(&n.net, "mallory");
    let conn = mallory.dial(&addr("bank")).await.unwrap();
    // A member naming another payer is not part of the protocol, and is ignored: mallory pays, from nothing.
    let a = raw(
        &conn,
        r#"{"v":1,"request":{"op":"hold","payer":"alice","payee":"eve","amountMicros":1000000,"currency":"XHC","memo":"","key":"x"}}"#,
    )
    .await;
    assert!(matches!(
        a.error,
        Some(PayError::Insufficient {
            available_micros: 0,
            ..
        })
    ));
    let a = raw(
        &conn,
        r#"{"v":1,"request":{"op":"balance","account":"alice"}}"#,
    )
    .await;
    assert!(matches!(a.error, Some(PayError::Forbidden { .. })));
    let a = raw(
        &conn,
        r#"{"v":1,"request":{"op":"grant","account":"mallory","amountMicros":1,"key":"g"}}"#,
    )
    .await;
    assert!(matches!(a.error, Some(PayError::Forbidden { .. })));
    let a = raw(&conn, r#"{"v":1,"request":{"op":"steal"}}"#).await;
    assert!(matches!(a.error, Some(PayError::Invalid { .. })));
    let b = n.ledger.balance("alice", "alice").unwrap();
    assert_eq!((b.balance_micros, b.held_micros), (10 * CREDIT as i64, 0));
}

#[tokio::test]
async fn requests_are_rate_limited_per_node() {
    let n = Net::new(ServiceConfig {
        requests_per_minute: 3,
        ..ServiceConfig::default()
    });
    let alice = n.client("alice");
    let bob = n.client("bob");
    for _ in 0..3 {
        alice.balance("alice").await.unwrap();
    }
    assert!(matches!(
        alice.balance("alice").await,
        Err(PayError::Limit { .. })
    ));
    // Another node has its own window.
    bob.balance("bob").await.unwrap();
    n.clock.advance(60_000);
    alice.balance("alice").await.unwrap();
}

#[tokio::test]
async fn connections_are_bounded_per_node() {
    let n = Net::new(ServiceConfig {
        max_connections_per_node: 1,
        ..ServiceConfig::default()
    });
    let alice = MemTransport::new(&n.net, "alice");
    let first = alice.dial(&addr("bank")).await.unwrap();
    raw(
        &first,
        r#"{"v":1,"request":{"op":"balance","account":"alice"}}"#,
    )
    .await;
    let second = alice.dial(&addr("bank")).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), second.closed())
        .await
        .unwrap();
    assert_eq!(second.close_reason().map(|r| r.0), Some(close::LIMIT));
    // The first still works; once it closes, another may open.
    let a = raw(
        &first,
        r#"{"v":1,"request":{"op":"balance","account":"alice"}}"#,
    )
    .await;
    assert!(a.ok.is_some());
    first.close(close::OK, "done");
    let frame = r#"{"v":1,"request":{"op":"balance","account":"alice"}}"#;
    let mut again = None;
    for _ in 0..100 {
        let conn = alice.dial(&addr("bank")).await.unwrap();
        tokio::select! {
            a = try_raw(&conn, frame) => if a.is_some() {
                again = a;
                break;
            },
            () = conn.closed() => {}
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        again.is_some_and(|a| a.ok.is_some()),
        "a slot frees when a connection closes"
    );
}

async fn try_raw(conn: &impl Connection, frame: &str) -> Option<Answer> {
    let (mut send, mut recv) = conn.open_bi().await.ok()?;
    write_frame(&mut send, frame).await.ok()?;
    send.finish().await.ok()?;
    serde_json::from_str(&read_frame(&mut recv).await.ok()??).ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_holds_over_the_network_never_overdraw() {
    let n = Net::new(ServiceConfig::default());
    n.client("ops")
        .grant("alice", 5 * CREDIT, "g")
        .await
        .unwrap();
    n.client("ops")
        .grant("bob", 5 * CREDIT, "g2")
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for payer in ["alice", "bob"] {
        // Two clients (two connections) per payer, racing each other.
        for c in 0..2 {
            let client = Arc::new(n.client(payer));
            for i in 0..8 {
                let client = Arc::clone(&client);
                tasks.push(tokio::spawn(async move {
                    let me = client.account().to_owned();
                    client
                        .hold(&me, "carol", CREDIT, "XHC", "", &format!("c{c}-{i}"))
                        .await
                }));
            }
        }
    }
    let mut ok = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(PayError::Insufficient { .. }) => {}
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(ok, 10);
    for payer in ["alice", "bob"] {
        assert_eq!(n.ledger.balance(payer, payer).unwrap().available_micros, 0);
    }
    n.ledger.verify_journal().unwrap();
}
