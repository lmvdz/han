//! `han-pay` between a version-N and a version-N+1 side (G5): a frame of a later version is read for the members
//! this version defines, the rest ignored; a request it can't read is refused `invalid`, naming the version it
//! speaks; an answer it can't read (an error code it doesn't know) is `unavailable`, an unknown outcome.

use std::sync::Arc;
use std::time::Duration;

use han_net::frame::{read_frame, write_frame};
use han_net::transport::SendStream as _;
use han_net::{Connection, MemNetwork, MemTransport, NodeAddr, Transport};
use han_pay::{
    CreditsClient, CreditsLedger, CreditsService, LedgerConfig, ManualClock, PayError, PaymentRail,
    ServiceConfig,
};

const CREDIT: u64 = 1_000_000;

fn addr(node: &str) -> NodeAddr {
    NodeAddr {
        node: node.into(),
        addrs: vec![],
        relays: vec![],
    }
}

async fn raw(conn: &impl Connection, frame: &serde_json::Value) -> serde_json::Value {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, &frame.to_string()).await.unwrap();
    send.finish().await.unwrap();
    serde_json::from_str(&read_frame(&mut recv).await.unwrap().unwrap()).unwrap()
}

#[tokio::test]
async fn a_version_1_issuer_serves_version_2_requests() {
    let net = MemNetwork::default();
    let ledger = Arc::new(
        CreditsLedger::open_in_memory(
            LedgerConfig::new("ops"),
            Arc::new(ManualClock::new(1_700_000_000_000)),
        )
        .unwrap(),
    );
    let _svc = CreditsService::start(
        MemTransport::new(&net, "bank"),
        Arc::clone(&ledger),
        ServiceConfig::default(),
    );
    CreditsClient::new(MemTransport::new(&net, "ops"), addr("bank"))
        .with_timeout(Duration::from_secs(10))
        .grant("alice", 5 * CREDIT, "g1")
        .await
        .unwrap();
    let alice = MemTransport::new(&net, "alice")
        .dial(&addr("bank"))
        .await
        .unwrap();

    // Members version 1 doesn't define, in the envelope and in the request: ignored.
    let balance = serde_json::json!({
        "v": 2, "trace": "t-1",
        "request": {"op": "balance", "account": "alice", "asOf": "2026-11-24T00:00:00Z"}
    });
    let answer = raw(&alice, &balance).await;
    assert_eq!(answer["v"], 1, "answers say version 1");
    assert_eq!(answer["ok"]["type"], "balance", "{answer}");
    assert_eq!(answer["ok"]["availableMicros"], 5 * CREDIT);

    // An op version 1 doesn't have: refused, naming the version the issuer speaks, and nothing happened.
    let refund = serde_json::json!({"v": 2, "request": {"op": "refund", "holdId": "h1"}});
    let answer = raw(&alice, &refund).await;
    assert_eq!(answer["error"]["code"], "invalid", "{answer}");
    assert!(
        answer["error"]["message"]
            .as_str()
            .unwrap()
            .contains("han-pay version 1"),
        "{answer}"
    );

    // Without a version from 1 on, a frame is not a request.
    for frame in [
        serde_json::json!({"request": {"op": "balance", "account": "alice"}}),
        serde_json::json!({"v": 0, "request": {"op": "balance", "account": "alice"}}),
    ] {
        let answer = raw(&alice, &frame).await;
        assert_eq!(answer["error"]["code"], "invalid", "{frame}: {answer}");
    }
    assert_eq!(
        ledger.balance("ops", "alice").unwrap().available_micros,
        i64::try_from(5 * CREDIT).unwrap()
    );
}

/// A stand-in for a version N+1 issuer: it hands back each request frame and answers with `answer`.
fn newer_issuer(
    transport: MemTransport,
    answer: serde_json::Value,
) -> tokio::sync::mpsc::UnboundedReceiver<serde_json::Value> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(conn) = transport.accept().await {
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let Ok(Some(request)) = read_frame(&mut recv).await else {
                    break;
                };
                let _ = tx.send(serde_json::from_str(&request).unwrap());
                write_frame(&mut send, &answer.to_string()).await.unwrap();
                send.finish().await.unwrap();
            }
        }
    });
    rx
}

#[tokio::test]
async fn a_version_1_client_reads_a_version_2_issuer() {
    let net = MemNetwork::default();
    let mut seen = newer_issuer(
        MemTransport::new(&net, "bank"),
        serde_json::json!({
            "v": 2, "served": "edge-1",
            "ok": {"type": "balance", "account": "alice", "currency": "XHC", "balanceMicros": 7,
                   "heldMicros": 0, "availableMicros": 7, "pendingMicros": 3}
        }),
    );
    let client = CreditsClient::new(MemTransport::new(&net, "alice"), addr("bank"))
        .with_timeout(Duration::from_secs(10));
    let b = client.balance("alice").await.unwrap();
    assert_eq!((b.account.as_str(), b.available_micros), ("alice", 7));
    assert_eq!(
        seen.recv().await.unwrap()["v"],
        1,
        "a version-1 client writes version 1"
    );

    // An error code version 1 doesn't know: an unknown outcome, which says what the issuer answered.
    let _seen = newer_issuer(
        MemTransport::new(&net, "bank2"),
        serde_json::json!({"v": 2, "error": {"code": "frozen", "message": "the account is frozen"}}),
    );
    let client = CreditsClient::new(MemTransport::new(&net, "alice2"), addr("bank2"))
        .with_timeout(Duration::from_secs(10));
    let e = client.balance("alice").await.unwrap_err();
    assert!(
        matches!(&e, PayError::Unavailable { message } if message.contains("frozen")),
        "{e}"
    );
}
