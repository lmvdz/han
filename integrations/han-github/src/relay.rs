//! The webhook relay: GitHub pushes each repository event once, to one receiver per team, and the receiver fans
//! it out to every subscriber of that repository, so the cost in GitHub API calls no longer grows with the number
//! of agents that want to know (README, "Webhook relay").
//!
//! * [`Inbox`] takes a delivery as GitHub sends it: the HMAC-SHA256 of the raw body under the webhook secret must
//!   match `X-Hub-Signature-256` (compared in constant time), the repository must be one of the config's, and a
//!   delivery id seen before (GitHub redelivers) is acknowledged and dropped.
//! * [`Fanout`] hands an accepted [`Event`] to every subscriber of its repository. The process subscribes its
//!   own syncer, which applies an `issues` event from the payload (no API call) and publishes a `github.event/1`
//!   item on the repository's session stream: every node and agent that follows the space receives it from
//!   HAN, not from GitHub.
//! * [`router`] is the HTTP side: `POST /webhook`.
//!
//! Nothing here calls GitHub, and nothing logs the secret or a payload.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use serde_json::Value;
use tokio::sync::mpsc;

/// The largest delivery taken. GitHub caps payloads at 25 MB; the events the relay carries (issues, pull
/// requests, checks, pushes) are far smaller, and a bigger body is refused before it is read whole.
pub const MAX_BODY: usize = 5 * 1024 * 1024;

/// Delivery ids remembered to drop GitHub's redeliveries.
const SEEN_DELIVERIES: usize = 4096;

/// What a subscriber's queue holds before it counts as lagging (its events are dropped and counted; the
/// reconcile poll catches it up).
pub const QUEUE: usize = 1024;

/// One verified delivery.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    /// `X-GitHub-Delivery`.
    pub delivery: String,
    /// `X-GitHub-Event` (`issues`, `pull_request`, `check_run`, ...).
    pub kind: String,
    /// The payload's `action`, when it has one.
    pub action: Option<String>,
    /// `owner/repo`.
    pub repo: String,
    /// The payload, untrusted text.
    pub payload: Value,
}

/// How a delivery was taken: the HTTP status GitHub sees.
#[derive(Debug, PartialEq)]
pub enum Taken {
    /// Verified and new: fanned out (202).
    Accepted(Arc<Event>),
    /// Verified, but seen before: acknowledged, not fanned out again (200).
    Duplicate,
    /// Verified, but not for a configured repository, or a `ping` (202, nothing done).
    Ignored,
    /// The signature is missing or wrong (401).
    Unsigned,
    /// Signed, but not a delivery the relay can read (400).
    Malformed(&'static str),
}

impl Taken {
    /// The HTTP status of the answer.
    pub fn status(&self) -> StatusCode {
        match self {
            Taken::Accepted(_) | Taken::Ignored => StatusCode::ACCEPTED,
            Taken::Duplicate => StatusCode::OK,
            Taken::Unsigned => StatusCode::UNAUTHORIZED,
            Taken::Malformed(_) => StatusCode::BAD_REQUEST,
        }
    }
}

/// Whether `header` (`sha256=<hex>`) is the HMAC-SHA256 of `body` under `secret`, compared in constant time.
pub fn signature_ok(secret: &[u8], body: &[u8], header: Option<&str>) -> bool {
    let Some(tag) = header
        .and_then(|h| h.strip_prefix("sha256="))
        .and_then(decode_hex)
    else {
        return false;
    };
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    ring::hmac::verify(&key, body, &tag).is_ok()
}

/// The `X-Hub-Signature-256` value GitHub sends for `body` (what a test or a simulated GitHub signs with).
pub fn sign(secret: &[u8], body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let tag = ring::hmac::sign(&key, body);
    let mut out = String::from("sha256=");
    for b in tag.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() != 64 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// The receiving side: the secret, the repositories, and the deliveries already taken.
pub struct Inbox {
    secret: Vec<u8>,
    repos: HashSet<String>,
    seen: Mutex<(HashSet<String>, VecDeque<String>)>,
}

impl std::fmt::Debug for Inbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inbox")
            .field("repos", &self.repos)
            .finish_non_exhaustive()
    }
}

impl Inbox {
    /// An inbox for deliveries signed with `secret` about `repos` (`owner/repo`).
    pub fn new(secret: Vec<u8>, repos: impl IntoIterator<Item = String>) -> Inbox {
        Inbox {
            secret,
            repos: repos.into_iter().collect(),
            seen: Mutex::default(),
        }
    }

    /// Takes one delivery: its headers and its raw body.
    pub fn take(&self, headers: &HeaderMap, body: &[u8]) -> Taken {
        let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
        if !signature_ok(&self.secret, body, header("x-hub-signature-256")) {
            return Taken::Unsigned;
        }
        let (Some(delivery), Some(kind)) = (header("x-github-delivery"), header("x-github-event"))
        else {
            return Taken::Malformed("a delivery names its id and its event");
        };
        if delivery.is_empty() || delivery.len() > 128 || kind.is_empty() || kind.len() > 64 {
            return Taken::Malformed("a delivery names its id and its event");
        }
        let Ok(payload) = serde_json::from_slice::<Value>(body) else {
            return Taken::Malformed("the body is not JSON");
        };
        if kind == "ping" {
            return Taken::Ignored;
        }
        let Some(repo) = payload
            .pointer("/repository/full_name")
            .and_then(Value::as_str)
        else {
            return Taken::Ignored;
        };
        if !self.repos.contains(repo) {
            return Taken::Ignored;
        }
        {
            let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
            let (set, order) = &mut *seen;
            if !set.insert(delivery.to_owned()) {
                return Taken::Duplicate;
            }
            order.push_back(delivery.to_owned());
            if order.len() > SEEN_DELIVERIES
                && let Some(old) = order.pop_front()
            {
                set.remove(&old);
            }
        }
        Taken::Accepted(Arc::new(Event {
            delivery: delivery.to_owned(),
            kind: kind.to_owned(),
            action: payload
                .get("action")
                .and_then(Value::as_str)
                .map(str::to_owned),
            repo: repo.to_owned(),
            payload,
        }))
    }
}

/// The subscribers of each repository: queues the relay pushes every accepted event of that repository into.
#[derive(Default)]
pub struct Fanout {
    subs: RwLock<HashMap<String, Vec<mpsc::Sender<Arc<Event>>>>>,
    lagged: std::sync::atomic::AtomicU64,
}

impl Fanout {
    /// A new subscriber of `repo`: the receiving end of its queue. It is dropped from the fan-out once the
    /// receiver is gone.
    pub fn subscribe(&self, repo: &str) -> mpsc::Receiver<Arc<Event>> {
        self.subscribe_all(std::slice::from_ref(&repo.to_owned()))
    }

    /// One subscriber of every repository of `repos`, with one queue.
    pub fn subscribe_all(&self, repos: &[String]) -> mpsc::Receiver<Arc<Event>> {
        let (tx, rx) = mpsc::channel(QUEUE);
        let mut subs = self.subs.write().unwrap_or_else(|e| e.into_inner());
        for repo in repos {
            subs.entry(repo.clone()).or_default().push(tx.clone());
        }
        rx
    }

    /// Hands `ev` to every subscriber of its repository; returns how many took it. A subscriber whose queue
    /// is full misses it (counted in [`Fanout::lagged`]); one that is gone is dropped.
    pub fn publish(&self, ev: &Arc<Event>) -> usize {
        let mut subs = self.subs.write().unwrap_or_else(|e| e.into_inner());
        let Some(list) = subs.get_mut(&ev.repo) else {
            return 0;
        };
        let mut delivered = 0;
        list.retain(|tx| match tx.try_send(ev.clone()) {
            Ok(()) => {
                delivered += 1;
                true
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.lagged
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        });
        delivered
    }

    /// Events a lagging subscriber missed so far.
    pub fn lagged(&self) -> u64 {
        self.lagged.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Subscribers of `repo` now.
    pub fn subscribers(&self, repo: &str) -> usize {
        self.subs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(repo)
            .map_or(0, Vec::len)
    }
}

#[derive(Clone)]
struct Relay {
    inbox: Arc<Inbox>,
    fanout: Arc<Fanout>,
}

/// The HTTP side: `POST /webhook` takes a delivery (see [`Inbox::take`]) and fans it out.
pub fn router(inbox: Arc<Inbox>, fanout: Arc<Fanout>) -> Router {
    Router::new()
        .route("/webhook", post(webhook))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(Relay { inbox, fanout })
}

async fn webhook(State(r): State<Relay>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let taken = r.inbox.take(&headers, &body);
    match &taken {
        Taken::Accepted(ev) => {
            let n = r.fanout.publish(ev);
            tracing::debug!(repo = %ev.repo, event = %ev.kind, subscribers = n, "delivery fanned out");
        }
        Taken::Unsigned => {
            tracing::warn!("a delivery with a missing or wrong signature was refused")
        }
        Taken::Malformed(why) => tracing::warn!(why, "a signed delivery could not be read"),
        Taken::Duplicate | Taken::Ignored => {}
    }
    taken.status()
}

/// Listens on `bind` and serves [`router`] until the task is dropped; returns the address it listens on.
pub async fn serve(
    bind: SocketAddr,
    inbox: Arc<Inbox>,
    fanout: Arc<Fanout>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let addr = listener.local_addr()?;
    let app = router(inbox, fanout);
    let task = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::warn!(error = %e, "the webhook receiver stopped");
        }
    });
    Ok((addr, task))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"a-webhook-secret-of-some-length";

    fn headers(event: &str, delivery: &str, sig: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-github-event", event.parse().unwrap());
        h.insert("x-github-delivery", delivery.parse().unwrap());
        if let Some(s) = sig {
            h.insert("x-hub-signature-256", s.parse().unwrap());
        }
        h
    }

    fn body(repo: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "action": "labeled", "repository": {"full_name": repo},
            "issue": {"number": 7, "title": "t", "state": "open", "labels": [], "updated_at": "2026-11-24T00:00:00Z"}
        }))
        .unwrap()
    }

    #[test]
    fn github_s_published_example_signature_verifies() {
        // docs.github.com, "Validating webhook deliveries": secret "It's a Secret to Everybody", payload
        // "Hello, World!", signature sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17
        let sig = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
        assert!(signature_ok(
            b"It's a Secret to Everybody",
            b"Hello, World!",
            Some(sig)
        ));
        assert_eq!(sign(b"It's a Secret to Everybody", b"Hello, World!"), sig);
        assert!(!signature_ok(
            b"It's a Secret to Everybody",
            b"Hello, World?",
            Some(sig)
        ));
        assert!(!signature_ok(
            b"another secret",
            b"Hello, World!",
            Some(sig)
        ));
        assert!(!signature_ok(
            b"It's a Secret to Everybody",
            b"Hello, World!",
            None
        ));
        assert!(!signature_ok(
            b"It's a Secret to Everybody",
            b"Hello, World!",
            Some(&sig[..70])
        ));
        let sha1 = "sha1=01dc10d0c83e72ed246219cdd91669667fe2ca59";
        assert!(!signature_ok(
            b"It's a Secret to Everybody",
            b"Hello, World!",
            Some(sha1)
        ));
    }

    #[test]
    fn only_signed_new_deliveries_of_configured_repositories_are_accepted() {
        let inbox = Inbox::new(SECRET.to_vec(), ["o/r".to_owned()]);
        let b = body("o/r");
        let good = sign(SECRET, &b);
        assert_eq!(
            inbox.take(&headers("issues", "d1", None), &b),
            Taken::Unsigned
        );
        assert_eq!(
            inbox.take(
                &headers("issues", "d1", Some(&sign(b"wrong-secret-xxxxxxxx", &b))),
                &b
            ),
            Taken::Unsigned
        );
        let Taken::Accepted(ev) = inbox.take(&headers("issues", "d1", Some(&good)), &b) else {
            panic!("a signed delivery is accepted")
        };
        assert_eq!(
            (ev.repo.as_str(), ev.kind.as_str(), ev.action.as_deref()),
            ("o/r", "issues", Some("labeled"))
        );
        assert_eq!(
            inbox.take(&headers("issues", "d1", Some(&good)), &b),
            Taken::Duplicate,
            "a redelivery is acknowledged once and not fanned out again"
        );
        let other = body("o/elsewhere");
        assert_eq!(
            inbox.take(
                &headers("issues", "d2", Some(&sign(SECRET, &other))),
                &other
            ),
            Taken::Ignored
        );
        let junk = b"not json".to_vec();
        assert!(matches!(
            inbox.take(&headers("issues", "d3", Some(&sign(SECRET, &junk))), &junk),
            Taken::Malformed(_)
        ));
    }

    #[tokio::test]
    async fn an_event_reaches_every_subscriber_of_its_repository_and_no_other() {
        let fanout = Fanout::default();
        let mut subs: Vec<_> = (0..150).map(|_| fanout.subscribe("o/r")).collect();
        let mut elsewhere = fanout.subscribe("o/other");
        let ev = Arc::new(Event {
            delivery: "d".into(),
            kind: "issues".into(),
            action: None,
            repo: "o/r".into(),
            payload: Value::Null,
        });
        assert_eq!(fanout.publish(&ev), 150);
        for rx in &mut subs {
            assert_eq!(rx.try_recv().unwrap().delivery, "d");
        }
        assert!(elsewhere.try_recv().is_err());
        // a subscriber that went away is dropped
        subs.truncate(100);
        assert_eq!(fanout.publish(&ev), 100);
        assert_eq!(fanout.subscribers("o/r"), 100);
    }
}
