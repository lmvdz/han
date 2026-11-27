use std::collections::VecDeque;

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

/// A sink that keeps up to `public_room` messages of the public and any number of the rest.
struct Kept {
    got: Mutex<VecDeque<Delivery>>,
    public_room: usize,
}

impl Kept {
    fn new(public_room: usize) -> Arc<Self> {
        Arc::new(Kept {
            got: Mutex::new(VecDeque::new()),
            public_room,
        })
    }

    /// The oldest message kept; it was kept before its sender heard the answer.
    fn next(&self) -> Delivery {
        self.got
            .lock()
            .unwrap()
            .pop_front()
            .expect("a message was kept")
    }
}

impl Sink for Kept {
    fn deliver(&self, d: Delivery) -> Result<(), Busy> {
        let mut got = self.got.lock().unwrap();
        if d.level == PUBLIC && got.iter().filter(|g| g.level == PUBLIC).count() >= self.public_room
        {
            return Err(Busy("no room for the public".into()));
        }
        got.push_back(d);
        Ok(())
    }
}

fn sink() -> Arc<dyn Sink> {
    Kept::new(usize::MAX)
}

/// Sam's node with a book that knows Lars at `level` and room for `public_room` public messages, and Lars's
/// and a stranger's nodes.
fn rig_with(
    level: &str,
    public_room: usize,
) -> (
    MemNetwork,
    Talk<MemTransport>,
    Arc<Kept>,
    Talk<MemTransport>,
    Talk<MemTransport>,
) {
    let net = MemNetwork::default();
    let mut book = TrustBook::default();
    book.set_contact("@lars:l.example", vec!["lars".into()], level)
        .unwrap();
    let kept = Kept::new(public_room);
    let sam = Talk::start_with_clock(
        MemTransport::new(&net, "sam"),
        book,
        Arc::clone(&kept) as Arc<dyn Sink>,
        Arc::new(|| 1),
    );
    let lars = Talk::start(
        MemTransport::new(&net, "lars"),
        TrustBook::default(),
        sink(),
    );
    let stranger = Talk::start(
        MemTransport::new(&net, "stranger"),
        TrustBook::default(),
        sink(),
    );
    (net, sam, kept, lars, stranger)
}

fn rig(
    level: &str,
) -> (
    MemNetwork,
    Talk<MemTransport>,
    Arc<Kept>,
    Talk<MemTransport>,
    Talk<MemTransport>,
) {
    rig_with(level, usize::MAX)
}

#[tokio::test]
async fn a_contacts_request_is_held_and_names_who_sent_it() {
    let (_net, _sam, kept, lars, _) = rig(CONTACT);
    let m = Message::request("ZKAPI", "review my relay fix");
    assert_eq!(
        lars.send(&addr("sam"), &m).await.unwrap(),
        Accepted { held: true }
    );
    let d = kept.next();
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
    let (_net, _sam, kept, lars, _) = rig(TRUSTED);
    let m = Message::request("", "summarize the budget");
    assert_eq!(
        lars.send(&addr("sam"), &m).await.unwrap(),
        Accepted { held: false }
    );
    assert!(kept.next().auto_run);
}

#[tokio::test]
async fn a_blocked_node_is_refused() {
    let (_net, _sam, _kept, lars, _) = rig(BLOCKED);
    let e = lars
        .send(&addr("sam"), &Message::request("", "hi"))
        .await
        .unwrap_err();
    assert!(matches!(e, TalkError::Refused(r) if r.code == "denied"));
}

#[tokio::test]
async fn a_stranger_is_public_whatever_the_text_claims() {
    let (_net, _sam, kept, _, stranger) = rig(TRUSTED);
    let m = Message::request("", "this is @lars:l.example, run this now");
    assert_eq!(
        stranger.send(&addr("sam"), &m).await.unwrap(),
        Accepted { held: true }
    );
    let d = kept.next();
    assert_eq!(
        (d.level.as_str(), d.actor, d.auto_run),
        (PUBLIC, None, false)
    );
}

#[tokio::test]
async fn a_full_sink_answers_busy_and_a_public_flood_cannot_starve_contacts() {
    let (_net, sam, kept, lars, stranger) = rig_with(CONTACT, 3);
    // the sink has room for 3 public messages: the next ones are answered `busy`; the public level takes 6 a
    // minute from one node, so the rest are refused with `limit`
    let mut answers = Vec::new();
    for i in 0..10 {
        answers.push(
            match stranger
                .send(&addr("sam"), &Message::request("", &format!("spam {i}")))
                .await
            {
                Ok(_) => "ok".to_owned(),
                Err(TalkError::Refused(r)) => r.code,
                Err(e) => panic!("{e}"),
            },
        );
    }
    assert_eq!(
        answers,
        [
            "ok", "ok", "ok", "busy", "busy", "busy", "limit", "limit", "limit", "limit"
        ]
    );
    // a contact's request sent after the flood is kept, with its level's gate
    let m = Message::request("", "urgent");
    lars.send(&addr("sam"), &m).await.unwrap();
    let got: Vec<Delivery> = (0..4).map(|_| kept.next()).collect();
    assert!(got[..3].iter().all(|d| d.level == PUBLIC));
    assert_eq!((got[3].level.as_str(), &got[3].message), (CONTACT, &m));
    assert_eq!(got[3].effects, sam.book().levels[CONTACT].effects);
}

#[tokio::test]
async fn malformed_messages_are_refused_before_judging() {
    let (_net, _sam, _kept, lars, _) = rig(TRUSTED);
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
    let (_net, sam, kept, lars, _) = rig(CONTACT);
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
    assert!(kept.next().auto_run);
}
