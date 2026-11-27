//! `han/1` version negotiation between a version-N and a version-N+1 side (G5, R-08): the Challenge lists the
//! server's versions, the client says `hello` in the highest one it speaks too, and a server refuses any other
//! version, or any member its version doesn't define, as `invalid` without spending the challenge.

use std::sync::Arc;
use std::time::Duration;

use han_core::SigningKey;
use han_core::json::{self, Value};
use han_core::types::Durability;
use han_net::control::highest_common;
use han_net::frame::{read_frame, write_frame};
use han_net::transport::SendStream as _;
use han_net::{
    Client, Connection as _, Inbound, MemNetwork, MemTransport, NetError, NodeAddr, RawConn,
    ServeOptions, Transport as _, serve,
};
use han_seq::{Home, HomeConfig, MemStore, SystemClock, VERSIONS, auth};

const SERVER: &str = "a.localhost";
const ALICE: &str = "@alice:a.localhost";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_seed([seed; 32])
}

fn obj<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn text(v: &Value) -> String {
    String::from_utf8(json::canonicalize(v).unwrap()).unwrap()
}

/// A version-N home on the in-process network, with Alice registered under her `d1` key, which is also the node
/// id of the connection she dials from (SR-13).
fn home_on(net: &MemNetwork) -> (Arc<Home>, han_net::ServerHandle, String) {
    let server_id = key(30).public_key().to_base64url();
    let home = Arc::new(
        Home::open(
            HomeConfig {
                server: SERVER.into(),
                key: key(30),
                key_id: "h1".into(),
                durability: Durability::Local,
                hosting: han_seq::HostingPolicy::KnownActors,
            },
            Arc::new(SystemClock::new()),
            Arc::new(MemStore::new()),
        )
        .unwrap(),
    );
    home.register(
        ALICE,
        "human",
        "d1",
        &key(5).public_key().to_base64url(),
        None,
    )
    .unwrap();
    home.set_nodes(vec![server_id.clone()]);
    let handle = serve(
        MemTransport::new(net, &server_id),
        Arc::clone(&home),
        ServeOptions::default(),
    );
    (home, handle, server_id)
}

fn hello_frame(
    id: i64,
    challenge: &str,
    node: &str,
    version: i64,
    extra: Option<(&str, Value)>,
) -> String {
    let proof = auth::make_proof(&key(5), challenge, SERVER, Some(node));
    let mut args = obj([
        ("who", Value::Str(ALICE.into())),
        ("keyId", Value::Str("d1".into())),
        ("proof", Value::Str(proof)),
        ("version", Value::Int(version)),
    ]);
    if let (Value::Object(m), Some((k, v))) = (&mut args, extra) {
        m.insert(k.to_owned(), v);
    }
    text(&obj([
        ("id", Value::Int(id)),
        ("call", Value::Str("hello".into())),
        ("args", args),
    ]))
}

async fn reply(raw: &mut RawConn<han_net::mem::MemConn>) -> Value {
    match raw.recv(Duration::from_secs(5)).await {
        Some(Inbound::Frame(f)) => json::parse(f.as_bytes()).unwrap(),
        other => panic!("no reply: {other:?}"),
    }
}

#[tokio::test]
async fn a_newer_client_says_hello_in_the_highest_version_an_older_home_speaks() {
    // The N+1 client speaks versions 1 and 2; the home speaks 1.
    const NEWER: &[u64] = &[1, 2];
    let net = MemNetwork::default();
    let (_home, _server, server_id) = home_on(&net);
    let alice = MemTransport::new(&net, &key(5).public_key().to_base64url());
    let home_addr = NodeAddr {
        node: server_id.clone(),
        addrs: vec![],
        relays: vec![],
    };
    let mut raw = RawConn::open(alice.dial(&home_addr).await.unwrap())
        .await
        .unwrap();
    let challenge = json::parse(raw.challenge_frame().as_bytes()).unwrap();
    let offered: Vec<u64> = challenge["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    assert_eq!(
        offered, VERSIONS,
        "the Challenge lists what the home speaks"
    );
    let ch = challenge["challenge"].as_str().unwrap().to_owned();

    // Saying hello in version 2 anyway is refused (R-08), and the challenge stays unspent.
    raw.send(&hello_frame(1, &ch, &server_id, 2, None))
        .await
        .unwrap();
    let r = reply(&mut raw).await;
    assert_eq!(r["error"]["code"].as_str(), Some("invalid"), "{r:?}");
    assert_eq!(r["error"]["message"].as_str(), Some("unsupported version"));

    // A version-2 member in a version-1 hello is refused too: arguments are closed per version.
    raw.send(&hello_frame(
        2,
        &ch,
        &server_id,
        1,
        Some(("caps", Value::Array(vec![]))),
    ))
    .await
    .unwrap();
    let r = reply(&mut raw).await;
    assert_eq!(r["error"]["code"].as_str(), Some("invalid"), "{r:?}");

    // Negotiated: the highest version both speak is 1, and that hello is taken on the same challenge.
    let version = highest_common(&offered, NEWER).unwrap();
    assert_eq!(version, 1);
    raw.send(&hello_frame(3, &ch, &server_id, 1, None))
        .await
        .unwrap();
    let r = reply(&mut raw).await;
    assert!(
        r.get("ok").is_some(),
        "the negotiated hello is taken: {r:?}"
    );
}

/// A stand-in for a version N+1 home: it lists `versions` in its Challenge and answers the first call with
/// `{ok: {}}`, handing back the arguments it was sent.
async fn newer_home(
    transport: MemTransport,
    versions: Vec<i64>,
) -> tokio::sync::oneshot::Receiver<Value> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let conn = transport.accept().await.unwrap();
        let mut control = conn.open_uni().await.unwrap();
        let challenge = obj([
            ("challenge", Value::Str("A".repeat(43))),
            ("server", Value::Str(SERVER.into())),
            (
                "versions",
                Value::Array(versions.into_iter().map(Value::Int).collect()),
            ),
            ("time", Value::Str("2026-11-24T12:00:00Z".into())),
        ]);
        write_frame(&mut control, &text(&challenge)).await.unwrap();
        control.finish().await.unwrap();
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            return;
        };
        let request = read_frame(&mut recv).await.unwrap().unwrap();
        let request = json::parse(request.as_bytes()).unwrap();
        let answer = obj([("id", request["id"].clone()), ("ok", obj([]))]);
        write_frame(&mut send, &text(&answer)).await.unwrap();
        send.finish().await.unwrap();
        let _ = tx.send(request["args"].clone());
        conn.closed().await;
    });
    rx
}

#[tokio::test]
async fn an_older_client_says_hello_in_version_1_to_a_newer_home() {
    let net = MemNetwork::default();
    let server_id = key(31).public_key().to_base64url();
    let home_t = MemTransport::new(&net, &server_id);
    let addr = home_t.addr();
    let args = newer_home(home_t, vec![1, 2]).await;
    let alice = MemTransport::new(&net, &key(5).public_key().to_base64url());
    let client = Client::connect(&alice, &addr, SERVER, std::slice::from_ref(&server_id))
        .await
        .unwrap();
    assert_eq!(client.challenge().versions, vec![1, 2]);
    assert_eq!(
        client.challenge().version,
        1,
        "the highest version both speak"
    );
    client.hello(ALICE, "d1", &key(5)).await.unwrap();
    let sent = args.await.unwrap();
    assert_eq!(sent["version"].as_i64(), Some(1));
}

#[tokio::test]
async fn a_client_aborts_before_hello_when_no_version_is_shared() {
    let net = MemNetwork::default();
    let server_id = key(32).public_key().to_base64url();
    let home_t = MemTransport::new(&net, &server_id);
    let addr = home_t.addr();
    let _args = newer_home(home_t, vec![2, 3]).await;
    let alice = MemTransport::new(&net, &key(5).public_key().to_base64url());
    let err = Client::connect(&alice, &addr, SERVER, std::slice::from_ref(&server_id))
        .await
        .err()
        .expect("no common version: no hello");
    assert!(
        matches!(&err, NetError::Protocol(m) if m.contains("no common version")),
        "{err}"
    );
}
