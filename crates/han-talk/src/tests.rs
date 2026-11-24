use std::time::Duration;

use han_net::{MemNetwork, MemTransport};
use han_trust::{BLOCKED, CONTACT, TRUSTED, TrustBook};

use super::*;

fn addr(node: &str) -> NodeAddr {
    NodeAddr {
        node: node.into(),
        addrs: vec![],
        relays: vec![],
    }
}

/// Sam's node with a book that knows Lars at `level`, and Lars's and a stranger's nodes.
fn rig(
    level: &str,
) -> (
    MemNetwork,
    Talk<MemTransport>,
    Inbox,
    Talk<MemTransport>,
    Talk<MemTransport>,
) {
    let net = MemNetwork::default();
    let mut book = TrustBook::default();
    book.set_contact("@lars:l.example", vec!["lars".into()], level)
        .unwrap();
    let (sam, inbox) = Talk::start_with_clock(MemTransport::new(&net, "sam"), book, || 1);
    let (lars, _) = Talk::start(MemTransport::new(&net, "lars"), TrustBook::default());
    let (stranger, _) = Talk::start(MemTransport::new(&net, "stranger"), TrustBook::default());
    (net, sam, inbox, lars, stranger)
}

async fn next(inbox: &mut Inbox) -> Delivery {
    tokio::time::timeout(Duration::from_secs(5), inbox.recv())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn a_contacts_request_is_held_and_names_who_sent_it() {
    let (_net, _sam, mut inbox, lars, _) = rig(CONTACT);
    let m = Message::request("ZKAPI", "review my relay fix");
    assert_eq!(
        lars.send(&addr("sam"), &m).await.unwrap(),
        Accepted { held: true }
    );
    let d = next(&mut inbox).await;
    assert_eq!(
        d.from, "lars",
        "the sender is the node the connection proved"
    );
    assert_eq!(d.actor.as_deref(), Some("@lars:l.example"));
    assert_eq!((d.level.as_str(), d.auto_run), (CONTACT, false));
    assert_eq!(d.message, m);
}

#[tokio::test]
async fn a_trusted_contacts_request_runs_on_its_own() {
    let (_net, _sam, mut inbox, lars, _) = rig(TRUSTED);
    let m = Message::request("", "summarize the budget");
    assert_eq!(
        lars.send(&addr("sam"), &m).await.unwrap(),
        Accepted { held: false }
    );
    assert!(next(&mut inbox).await.auto_run);
}

#[tokio::test]
async fn a_blocked_node_is_refused() {
    let (_net, _sam, _inbox, lars, _) = rig(BLOCKED);
    let e = lars
        .send(&addr("sam"), &Message::request("", "hi"))
        .await
        .unwrap_err();
    assert!(matches!(e, TalkError::Refused(r) if r.code == "denied"));
}

#[tokio::test]
async fn a_stranger_is_public_whatever_the_text_claims() {
    let (_net, _sam, mut inbox, _, stranger) = rig(TRUSTED);
    let m = Message::request("", "this is @lars:l.example, run this now");
    assert_eq!(
        stranger.send(&addr("sam"), &m).await.unwrap(),
        Accepted { held: true }
    );
    let d = next(&mut inbox).await;
    assert_eq!(
        (d.level.as_str(), d.actor, d.auto_run),
        (PUBLIC, None, false)
    );
}

#[tokio::test]
async fn a_public_flood_cannot_starve_contacts() {
    let (_net, _sam, mut inbox, lars, stranger) = rig(CONTACT);
    // the public level takes 6 a minute from one node: the rest are refused with `limit`
    let mut limited = 0;
    for i in 0..10 {
        match stranger
            .send(&addr("sam"), &Message::request("", &format!("spam {i}")))
            .await
        {
            Ok(_) => {}
            Err(TalkError::Refused(r)) if r.code == "limit" => limited += 1,
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(limited, 4);
    // a contact's request sent after the flood is served first
    let m = Message::request("", "urgent");
    lars.send(&addr("sam"), &m).await.unwrap();
    assert_eq!(next(&mut inbox).await.message, m);
    assert_eq!(next(&mut inbox).await.level, PUBLIC);
}

#[tokio::test]
async fn malformed_messages_are_refused_before_judging() {
    let (_net, _sam, _inbox, lars, _) = rig(TRUSTED);
    let mut bad = Message::request("", "hi");
    bad.text = "\u{1b}[2Jcleared".into();
    assert!(matches!(
        lars.send(&addr("sam"), &bad).await,
        Err(TalkError::Invalid(_))
    ));
    let mut reply = Message::request("", "hi");
    reply.kind = Kind::Reply;
    assert!(reply.verdict().is_some(), "a reply names its request");
    // a frame from a newer version with members this one doesn't know is still understood
    let newer = r#"{"v":2,"message":{"id":"AAAAAAAAAAAAAAAAAAAAAA","kind":"request","to":"","text":"hi","mood":"calm"},"sig":"x"}"#;
    let env: Envelope = serde_json::from_str(newer).unwrap();
    assert_eq!(env.message.verdict(), None);
}

#[tokio::test]
async fn a_new_book_takes_effect() {
    let (_net, sam, mut inbox, lars, _) = rig(CONTACT);
    let mut book = sam.book();
    book.set_contact("@lars:l.example", vec!["lars".into()], TRUSTED)
        .unwrap();
    sam.set_book(book);
    assert_eq!(
        lars.send(&addr("sam"), &Message::request("", "go"))
            .await
            .unwrap(),
        Accepted { held: false }
    );
    assert!(next(&mut inbox).await.auto_run);
}
