//! `han-talk`: messages between people's nodes, with no home in between (round 33, G3).
//!
//! Each node accepts `han-talk/1` connections on the same endpoint it uses for `han/1`. A connection's peer is the
//! node id its handshake proved; nothing in a message says who sent it. For every message the receiver asks its
//! [`TrustBook`] what the peer's level allows: refuse it, take it and hold it for the person (or their front door)
//! to accept, or take it and let the addressed agent start on its own. Accepted messages arrive in an [`Inbox`],
//! where contacts' messages are served before strangers', so a flood of public requests can't starve contacts.
//!
//! One message per bidirectional stream: the sender writes a request frame and finishes; the receiver answers
//! `ok {held}` or `error {code, message}` and finishes.

mod message;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use han_net::frame::{read_frame, write_frame};
use han_net::transport::SendStream as _;
use han_net::{Connection, NodeAddr, NodeId, Transport};
use han_trust::{Action, PUBLIC, TrustBook, Verdict};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub use message::{Accepted, Kind, MAX_TEXT_BYTES, Message, Refusal, Terms, VERSION, new_id};
use message::{Answer, Envelope};

/// Messages from known peers a node holds before it answers `busy`.
pub const KNOWN_QUEUE: usize = 1024;
/// Messages from the public a node holds before it answers `busy`.
pub const PUBLIC_QUEUE: usize = 256;
/// Messages per minute a node takes from all public peers together.
pub const PUBLIC_PER_MINUTE: u32 = 600;
/// Rate windows kept before old ones are dropped.
const MAX_RATE_ENTRIES: usize = 65_536;

/// A message a node took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// The node id the sender's connection proved.
    pub from: NodeId,
    /// The contact the trust book knows that node as.
    pub actor: Option<String>,
    /// The level the message was judged at.
    pub level: String,
    /// The addressed agent may start on it without the person accepting it first.
    pub auto_run: bool,
    /// The message.
    pub message: Message,
}

/// What failed when sending.
#[derive(Debug, thiserror::Error)]
pub enum TalkError {
    /// The network.
    #[error(transparent)]
    Net(#[from] han_net::NetError),
    /// The receiver refused the message.
    #[error("refused: {0}")]
    Refused(Refusal),
    /// The message, or the answer, is not well formed.
    #[error("{0}")]
    Invalid(String),
}

/// Where accepted messages arrive.
pub struct Inbox {
    known: mpsc::Receiver<Delivery>,
    public: mpsc::Receiver<Delivery>,
}

impl Inbox {
    /// The next message: a known peer's first, if any is waiting. `None` once the node stopped.
    pub async fn recv(&mut self) -> Option<Delivery> {
        tokio::select! {
            biased;
            Some(d) = self.known.recv() => Some(d),
            Some(d) = self.public.recv() => Some(d),
            else => None,
        }
    }
}

struct Rates {
    per_node: HashMap<NodeId, (u64, u32)>,
    public: (u64, u32),
}

struct Inner<T: Transport> {
    transport: T,
    book: RwLock<TrustBook>,
    conns: Mutex<HashMap<NodeId, T::Conn>>,
    rates: Mutex<Rates>,
    known: mpsc::Sender<Delivery>,
    public: mpsc::Sender<Delivery>,
    /// The current minute, for the rate windows.
    minute: fn() -> u64,
}

/// A node's side of `han-talk/1`: it accepts messages and sends them.
pub struct Talk<T: Transport> {
    inner: Arc<Inner<T>>,
    accept: JoinHandle<()>,
}

impl<T: Transport> Drop for Talk<T> {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

fn wall_minute() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 60)
}

impl<T: Transport> Talk<T> {
    /// Starts accepting on `transport` (a `han-talk/1` transport), judging by `book`.
    pub fn start(transport: T, book: TrustBook) -> (Self, Inbox) {
        Self::start_with_clock(transport, book, wall_minute)
    }

    /// As [`Talk::start`], with `minute` telling the current minute of the rate windows.
    pub fn start_with_clock(transport: T, book: TrustBook, minute: fn() -> u64) -> (Self, Inbox) {
        let (known, known_rx) = mpsc::channel(KNOWN_QUEUE);
        let (public, public_rx) = mpsc::channel(PUBLIC_QUEUE);
        let inner = Arc::new(Inner {
            transport,
            book: RwLock::new(book),
            conns: Mutex::new(HashMap::new()),
            rates: Mutex::new(Rates {
                per_node: HashMap::new(),
                public: (0, 0),
            }),
            known,
            public,
            minute,
        });
        let accept = tokio::spawn(accept_loop(Arc::clone(&inner)));
        let inbox = Inbox {
            known: known_rx,
            public: public_rx,
        };
        (Talk { inner, accept }, inbox)
    }

    /// The trust book in force.
    pub fn book(&self) -> TrustBook {
        self.inner
            .book
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Replaces the trust book; messages judged after this use the new one.
    pub fn set_book(&self, book: TrustBook) {
        *self
            .inner
            .book
            .write()
            .unwrap_or_else(PoisonError::into_inner) = book;
    }

    /// This node's id.
    pub fn node_id(&self) -> NodeId {
        self.inner.transport.node_id()
    }

    /// Sends `message` to the node at `to`, and returns what the receiver did with it.
    pub async fn send(&self, to: &NodeAddr, message: &Message) -> Result<Accepted, TalkError> {
        if let Some(why) = message.verdict() {
            return Err(TalkError::Invalid(why.into()));
        }
        let frame = serde_json::to_string(&Envelope {
            v: VERSION,
            message: message.clone(),
        })
        .map_err(|e| TalkError::Invalid(e.to_string()))?;
        let cached = self
            .inner
            .conns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&to.node)
            .cloned();
        let answer = match cached {
            Some(conn) => match exchange(&conn, &frame).await {
                Ok(a) => a,
                Err(_) => self.redial(to, &frame).await?, // a cached connection may have gone away
            },
            None => self.redial(to, &frame).await?,
        };
        match (answer.ok, answer.error) {
            (Some(ok), None) => Ok(ok),
            (None, Some(refusal)) => Err(TalkError::Refused(refusal)),
            _ => Err(TalkError::Invalid("an answer is ok or error".into())),
        }
    }

    async fn redial(&self, to: &NodeAddr, frame: &str) -> Result<Answer, TalkError> {
        let conn = self.inner.transport.dial(to).await?;
        if conn.peer() != to.node {
            return Err(TalkError::Invalid("reached another node".into()));
        }
        self.inner
            .conns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(to.node.clone(), conn.clone());
        exchange(&conn, frame).await
    }
}

async fn exchange<C: Connection>(conn: &C, frame: &str) -> Result<Answer, TalkError> {
    let (mut send, mut recv) = conn.open_bi().await?;
    write_frame(&mut send, frame).await?;
    send.finish().await?;
    let text = read_frame(&mut recv)
        .await?
        .ok_or_else(|| TalkError::Invalid("no answer".into()))?;
    serde_json::from_str(&text).map_err(|e| TalkError::Invalid(e.to_string()))
}

async fn accept_loop<T: Transport>(inner: Arc<Inner<T>>) {
    while let Some(conn) = inner.transport.accept().await {
        let inner = Arc::clone(&inner);
        tokio::spawn(async move {
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let answer = match read_frame(&mut recv).await {
                    Ok(Some(text)) => take(&inner, &conn.peer(), &text),
                    _ => Err(Refusal::new("invalid", "not a frame")),
                };
                let answer = match answer {
                    Ok(ok) => Answer {
                        v: VERSION,
                        ok: Some(ok),
                        error: None,
                    },
                    Err(e) => Answer {
                        v: VERSION,
                        ok: None,
                        error: Some(e),
                    },
                };
                let text = serde_json::to_string(&answer).unwrap_or_default();
                if write_frame(&mut send, &text).await.is_err() || send.finish().await.is_err() {
                    break;
                }
            }
        });
    }
}

/// Judges one request frame from `peer`.
fn take<T: Transport>(inner: &Inner<T>, peer: &str, text: &str) -> Result<Accepted, Refusal> {
    let env: Envelope = serde_json::from_str(text)
        .map_err(|_| Refusal::new("invalid", "not a han-talk request"))?;
    if let Some(why) = env.message.verdict() {
        return Err(Refusal::new("invalid", why));
    }
    let (decision, run, rate) = {
        let book = inner.book.read().unwrap_or_else(PoisonError::into_inner);
        let d = book.decide(peer, Action::Message);
        let run = book.decide(peer, Action::Run).verdict;
        let rate = book.levels[&d.level].requests_per_minute;
        (d, run, rate)
    };
    if decision.verdict != Verdict::Allow {
        return Err(Refusal::new("denied", decision.reason));
    }
    let public = decision.level == PUBLIC;
    admit_rate(inner, peer, rate, public)?;
    let held = run != Verdict::Allow;
    let delivery = Delivery {
        from: peer.to_owned(),
        actor: decision.actor,
        level: decision.level,
        auto_run: !held,
        message: env.message,
    };
    let queue = if public { &inner.public } else { &inner.known };
    queue
        .try_send(delivery)
        .map_err(|_| Refusal::new("busy", "the inbox is full: try later"))?;
    Ok(Accepted { held })
}

fn admit_rate<T: Transport>(
    inner: &Inner<T>,
    peer: &str,
    per_minute: u32,
    public: bool,
) -> Result<(), Refusal> {
    let now = (inner.minute)();
    let mut r = inner.rates.lock().unwrap_or_else(PoisonError::into_inner);
    if public {
        if r.public.0 != now {
            r.public = (now, 0);
        }
        if r.public.1 >= PUBLIC_PER_MINUTE {
            return Err(Refusal::new("limit", "too many public requests: try later"));
        }
    }
    if r.per_node.len() >= MAX_RATE_ENTRIES {
        r.per_node.retain(|_, (m, _)| *m == now);
    }
    let slot = r.per_node.entry(peer.to_owned()).or_insert((now, 0));
    if slot.0 != now {
        *slot = (now, 0);
    }
    if slot.1 >= per_minute {
        return Err(Refusal::new(
            "limit",
            "too many requests from this node: try later",
        ));
    }
    slot.1 += 1;
    if public {
        r.public.1 += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
