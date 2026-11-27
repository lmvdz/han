//! The cards service between a version-N and a version-N+1 side (G5): a frame of a later version is read for the
//! members this version defines, the rest ignored; an `op` it doesn't define is refused `invalid`, naming the
//! version it speaks; and a version-1 client reads a later service's answers the same way.

use std::sync::Arc;

use han_cards::conformance::{node_id, signed};
use han_cards::{
    Audience, Directory as _, DirectoryClient, DirectoryService, Lookup, MemoryDirectory, Query,
};
use han_core::json::{self, Value};
use han_net::frame::{read_frame, write_frame};
use han_net::transport::SendStream as _;
use han_net::{Connection as _, MemNetwork, MemTransport, NodeAddr, Transport as _};

fn addr(node: &str) -> NodeAddr {
    NodeAddr {
        node: node.into(),
        addrs: vec![],
        relays: vec![],
    }
}

fn text(v: &Value) -> String {
    String::from_utf8(json::canonicalize(v).unwrap()).unwrap()
}

fn obj<const N: usize>(members: [(&str, Value); N]) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

async fn ask(conn: &han_net::mem::MemConn, frame: &str) -> Value {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, frame).await.unwrap();
    send.finish().await.unwrap();
    let answer = read_frame(&mut recv).await.unwrap().unwrap();
    json::parse(answer.as_bytes()).unwrap()
}

#[tokio::test]
async fn a_version_1_service_serves_version_2_requests() {
    let net = MemNetwork::default();
    let _svc = DirectoryService::start(
        MemTransport::new(&net, &node_id(9)),
        Arc::new(MemoryDirectory::new()),
        Audience::Public,
    );
    let conn = MemTransport::new(&net, &node_id(1))
        .dial(&addr(&node_id(9)))
        .await
        .unwrap();
    let card = signed(1, "fixer", "Fixes builds", &["rust"], 1);

    // A version-2 publish with members version 1 doesn't define: they are ignored, the card is taken.
    let publish = obj([
        ("v", Value::Int(2)),
        ("op", Value::Str("publish".into())),
        ("card", card.to_value()),
        ("ttlSecs", Value::Int(3600)),
    ]);
    let answer = ask(&conn, &text(&publish)).await;
    assert_eq!(answer["v"].as_u64(), Some(1), "answers say version 1");
    assert_eq!(answer["ok"]["changed"], Value::Bool(true), "{answer:?}");

    let lookup = obj([
        ("v", Value::Int(2)),
        ("op", Value::Str("lookup".into())),
        ("node", Value::Str(node_id(1))),
        ("fields", Value::Array(vec![Value::Str("title".into())])),
    ]);
    let answer = ask(&conn, &text(&lookup)).await;
    assert_eq!(
        answer["ok"]["cards"].as_array().map(<[Value]>::len),
        Some(1),
        "{answer:?}"
    );

    // An op version 1 doesn't have: refused, naming the version this service speaks.
    let subscribe = obj([("v", Value::Int(2)), ("op", Value::Str("subscribe".into()))]);
    let answer = ask(&conn, &text(&subscribe)).await;
    assert_eq!(answer["error"]["code"].as_str(), Some("invalid"));
    assert!(
        answer["error"]["message"]
            .as_str()
            .unwrap()
            .contains("han-cards version 1"),
        "{answer:?}"
    );

    // Without a version from 1 on, a frame is not a request at all.
    for frame in [
        r#"{"op":"lookup","node":"x"}"#,
        r#"{"v":0,"op":"lookup","node":"x"}"#,
    ] {
        let answer = ask(&conn, frame).await;
        assert_eq!(answer["error"]["code"].as_str(), Some("invalid"), "{frame}");
    }
}

#[tokio::test]
async fn a_version_1_client_reads_a_version_2_service() {
    let net = MemNetwork::default();
    let service = MemTransport::new(&net, &node_id(9));
    let card = signed(1, "fixer", "Fixes builds", &["rust"], 1);
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    // A stand-in for a version N+1 service: every answer is version 2 with members version 1 doesn't define.
    let answer = text(&obj([
        ("v", Value::Int(2)),
        (
            "ok",
            obj([
                ("cards", Value::Array(vec![card.to_value()])),
                ("facets", obj([])),
            ]),
        ),
        ("served", Value::Str("edge-3".into())),
    ]));
    tokio::spawn(async move {
        let conn = service.accept().await.unwrap();
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let request = read_frame(&mut recv).await.unwrap().unwrap();
            let _ = seen_tx.send(json::parse(request.as_bytes()).unwrap());
            write_frame(&mut send, &answer).await.unwrap();
            send.finish().await.unwrap();
        }
    });
    let client =
        DirectoryClient::connect(&MemTransport::new(&net, &node_id(2)), &addr(&node_id(9)))
            .await
            .unwrap();
    let cards = client.lookup(&Lookup::Node(node_id(1))).await.unwrap();
    assert_eq!(cards, vec![card.clone()]);
    let request = seen.recv().await.unwrap();
    assert_eq!(
        request["v"].as_u64(),
        Some(1),
        "a version-1 client writes version 1"
    );
    let page = client.search(&Query::new("fixes", 5)).await.unwrap();
    assert_eq!(page.cards, vec![card]);
}
