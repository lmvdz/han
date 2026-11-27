//! `han-talk` between a version-N node and a version-N+1 peer (G5): a frame of a later version is read as this
//! version reads it (the members it defines are used, the rest ignored); a value it doesn't define is refused
//! `invalid`, naming the version it speaks; a frame without a version from 1 on is no `han-talk` frame.

use std::sync::{Arc, Mutex};

use han_net::frame::{read_frame, write_frame};
use han_net::transport::SendStream as _;
use han_net::{Connection as _, MemNetwork, MemTransport, NodeAddr, Transport as _};
use han_talk::{Accepted, Busy, Delivery, Kind, Message, Sink, Talk, TalkError, VERSION};
use han_trust::TrustBook;

#[derive(Default)]
struct Kept(Mutex<Vec<Delivery>>);

impl Sink for Kept {
    fn deliver(&self, d: Delivery) -> Result<(), Busy> {
        self.0.lock().unwrap().push(d);
        Ok(())
    }
}

fn addr(node: &str) -> NodeAddr {
    NodeAddr {
        node: node.into(),
        addrs: vec![],
        relays: vec![],
    }
}

/// Sends one raw request frame to `to` from `from` and returns the answer frame as JSON.
async fn raw_request(from: &MemTransport, to: &str, frame: &str) -> serde_json::Value {
    let conn = from.dial(&addr(to)).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, frame).await.unwrap();
    send.finish().await.unwrap();
    let answer = read_frame(&mut recv).await.unwrap().expect("an answer");
    serde_json::from_str(&answer).unwrap()
}

const ID: &str = "AAAAAAAAAAAAAAAAAAAAAA";

#[tokio::test]
async fn a_version_2_request_is_taken_for_what_version_1_understands() {
    let net = MemNetwork::default();
    let kept = Arc::new(Kept::default());
    let _sam = Talk::start(
        MemTransport::new(&net, "sam"),
        TrustBook::default(),
        Arc::clone(&kept) as Arc<dyn Sink>,
    );
    let newer = MemTransport::new(&net, "newer");
    // Members version 1 doesn't define, at every level: the envelope, the message and its terms.
    let frame = serde_json::json!({
        "v": 2,
        "trace": "t-1",
        "message": {
            "id": ID, "kind": "request", "to": "", "text": "quote me a fix",
            "priority": "high",
            "terms": {"priceMicros": 5_000_000, "currency": "USD", "criteria": "tests pass", "escrow": "h1"}
        }
    });
    let answer = raw_request(&newer, "sam", &frame.to_string()).await;
    assert_eq!(
        answer["v"],
        u64::from(VERSION),
        "the answer says which version wrote it"
    );
    assert_eq!(answer["ok"]["held"], true, "{answer}");
    let got = kept.0.lock().unwrap().pop().expect("delivered");
    assert_eq!(got.from, "newer");
    assert_eq!(got.message.kind, Kind::Request);
    assert_eq!(got.message.text, "quote me a fix");
    let terms = got
        .message
        .terms
        .expect("the terms version 1 defines are used");
    assert_eq!(
        (terms.price_micros, terms.currency.as_str()),
        (5_000_000, "USD")
    );
}

#[tokio::test]
async fn a_value_version_1_does_not_define_is_refused_naming_the_version() {
    let net = MemNetwork::default();
    let kept = Arc::new(Kept::default());
    let _sam = Talk::start(
        MemTransport::new(&net, "sam"),
        TrustBook::default(),
        Arc::clone(&kept) as Arc<dyn Sink>,
    );
    let newer = MemTransport::new(&net, "newer");
    let offer = serde_json::json!({
        "v": 2,
        "message": {"id": ID, "kind": "offer", "to": "", "text": "an offer"}
    });
    let answer = raw_request(&newer, "sam", &offer.to_string()).await;
    assert_eq!(answer["error"]["code"], "invalid", "{answer}");
    let why = answer["error"]["message"].as_str().unwrap();
    assert!(why.contains("han-talk version 1"), "{why}");
    // No version, or version 0, is not a han-talk frame at all.
    for v in [serde_json::json!(null), serde_json::json!(0)] {
        let mut frame =
            serde_json::json!({"message": {"id": ID, "kind": "request", "to": "", "text": "hi"}});
        if !v.is_null() {
            frame["v"] = v;
        }
        let answer = raw_request(&newer, "sam", &frame.to_string()).await;
        assert_eq!(answer["error"]["code"], "invalid", "{answer}");
    }
    assert!(kept.0.lock().unwrap().is_empty(), "nothing was delivered");
}

/// A stand-in for a version N+1 receiver: it hands back each request frame it reads and answers with `answer`.
fn newer_receiver(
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
async fn a_version_1_sender_reads_a_version_2_answer() {
    let net = MemNetwork::default();
    let lars = Talk::start(
        MemTransport::new(&net, "lars"),
        TrustBook::default(),
        Arc::new(Kept::default()) as Arc<dyn Sink>,
    );
    let mut seen = newer_receiver(
        MemTransport::new(&net, "newer"),
        serde_json::json!({"v": 2, "ok": {"held": true, "queuePosition": 3}, "trace": "t-2"}),
    );
    let m = Message::request("", "hello from version 1");
    assert_eq!(
        lars.send(&addr("newer"), &m).await.unwrap(),
        Accepted { held: true }
    );
    let request = seen.recv().await.unwrap();
    assert_eq!(request["v"], u64::from(VERSION));
    assert_eq!(request["message"]["text"], "hello from version 1");

    // A refusal code version 1 doesn't know still reaches the sender as a refusal, with its message.
    let lars2 = Talk::start(
        MemTransport::new(&net, "lars2"),
        TrustBook::default(),
        Arc::new(Kept::default()) as Arc<dyn Sink>,
    );
    let _seen = newer_receiver(
        MemTransport::new(&net, "newer2"),
        serde_json::json!({"v": 2, "error": {"code": "moved", "message": "try my other node", "to": "x"}}),
    );
    let e = lars2.send(&addr("newer2"), &m).await.unwrap_err();
    assert!(
        matches!(&e, TalkError::Refused(r) if r.code == "moved" && r.message == "try my other node"),
        "{e}"
    );
}
