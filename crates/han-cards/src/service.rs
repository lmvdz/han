//! A [`Directory`] over a HAN [`Transport`]: [`DirectoryService`] serves one, [`DirectoryClient`] is one.
//!
//! One request per bidirectional stream, as `han-talk/1` does: the client writes a request frame
//! ([`han_net::frame`]) and finishes; the service answers one frame and finishes. Frames:
//!
//! ```text
//! {"v":1,"op":"publish","card":Card}               -> {"v":1,"ok":{"changed":bool}}
//! {"v":1,"op":"remove","removal":Removal}          -> {"v":1,"ok":{"removed":bool}}
//! {"v":1,"op":"lookup","node":NodeId}              -> {"v":1,"ok":{"cards":[Card]}}
//! {"v":1,"op":"lookup","owner":ActorId}            -> {"v":1,"ok":{"cards":[Card]}}
//! {"v":1,"op":"search","query":s,"limit":n,"cursor"?:s} -> {"v":1,"ok":{"cards":[Card],"next"?:s}}
//! any                                              -> {"v":1,"error":{"code":s,"message":s}}
//! ```
//!
//! Who publishes is the connection's proven node id, never a member of a message: a card or a removal is taken
//! only from its own `node`. What else is allowed is the [`Audience`], configuration rather than wire: a public
//! directory and a person's own node speak the same frames.
//!
//! Versions (G5): `v` says which version wrote a frame, and a frame of any version from 1 on is read as this
//! version reads it: the members it defines are used and the others ignored. An `op` this version does not define
//! is refused `invalid`, naming the version it speaks; every answer says `"v":1`.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use han_core::json::{self, Value};
use han_net::frame::{read_frame, write_frame};
use han_net::transport::{SendStream as _, close};
use han_net::{Connection, NodeAddr, Transport};
use han_trust::{OWN, TrustBook};
use tokio::io::AsyncReadExt as _;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::card::{AgentCard, Removal, SignedCard, VERSION, Visibility};
use crate::directory::{DirError, Directory, Lookup, MAX_LOOKUP, MAX_PAGE, Page, Query};
use crate::visible::{may_see, no_groups};

/// Connections a service holds at once; more are closed with [`close::LIMIT`].
pub const MAX_CONNECTIONS: usize = 1024;
/// The largest request frame, in bytes.
pub const MAX_REQUEST_BYTES: usize = 8 * 1024;

/// Whether a node is a device of a fellow member of one of the owner's groups: what the book's `group` level and a
/// [`Visibility::Group`] card go by. Shared with whatever else judges by the same book (`han-talk`).
pub type GroupPredicate = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// The owner's side of an [`Audience::Owner`] service: their trust book and their groups.
pub struct OwnerGate {
    book: RwLock<TrustBook>,
    in_group: GroupPredicate,
}

impl OwnerGate {
    /// A gate judging by `book`, with `in_group` telling group membership.
    pub fn new(book: TrustBook, in_group: GroupPredicate) -> Self {
        OwnerGate {
            book: RwLock::new(book),
            in_group,
        }
    }

    /// Replaces the trust book; requests judged after this use the new one.
    pub fn set_book(&self, book: TrustBook) {
        *self.book.write().unwrap_or_else(PoisonError::into_inner) = book;
    }

    fn book(&self) -> std::sync::RwLockReadGuard<'_, TrustBook> {
        self.book.read().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Who may write to a served directory and what each reader sees. The same frames serve every audience.
#[derive(Clone)]
pub enum Audience {
    /// A public directory: any node publishes and removes its own public cards; anyone reads public cards.
    Public,
    /// A person's node serving its own cards: only the owner's own devices publish and remove (cards of any
    /// visibility); each reader sees what [`may_see`] allows it by the owner's book.
    Owner(Arc<OwnerGate>),
}

impl Audience {
    fn may_write(&self, peer: &str, node: &str, card: Option<&AgentCard>) -> Result<(), DirError> {
        if peer != node {
            return Err(DirError::Denied(
                "a node publishes and removes only its own cards".into(),
            ));
        }
        match self {
            Audience::Public if card.is_some_and(|c| c.visibility != Visibility::Public) => Err(
                DirError::Denied("this directory holds public cards only".into()),
            ),
            Audience::Owner(gate) if gate.book().level_of(peer, &no_groups).0 != OWN => Err(
                DirError::Denied("only the owner's devices publish here".into()),
            ),
            _ => Ok(()),
        }
    }

    fn visible(&self, peer: &str, cards: Vec<SignedCard>) -> Vec<SignedCard> {
        match self {
            Audience::Public => cards
                .into_iter()
                .filter(|c| c.card().visibility == Visibility::Public)
                .collect(),
            Audience::Owner(gate) => {
                let book = gate.book();
                cards
                    .into_iter()
                    .filter(|c| may_see(&book, peer, c.card(), &*gate.in_group))
                    .collect()
            }
        }
    }
}

/// Serves a [`Directory`] on a transport until dropped.
pub struct DirectoryService {
    accept: JoinHandle<()>,
}

impl Drop for DirectoryService {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

impl DirectoryService {
    /// Starts accepting on `transport`, serving `directory` to `audience`.
    pub fn start<T: Transport, D: Directory + 'static>(
        transport: T,
        directory: Arc<D>,
        audience: Audience,
    ) -> Self {
        let accept = tokio::spawn(accept_loop(transport, directory, audience));
        DirectoryService { accept }
    }
}

async fn accept_loop<T: Transport, D: Directory + 'static>(
    transport: T,
    directory: Arc<D>,
    audience: Audience,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    while let Some(conn) = transport.accept().await {
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            conn.close(close::LIMIT, "too many connections");
            continue;
        };
        let directory = Arc::clone(&directory);
        let audience = audience.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let peer = conn.peer();
            // One stream at a time per connection: a peer can't hold more than one request in flight.
            while let Ok((mut send, recv)) = conn.accept_bi().await {
                // A request never needs more than its bound: a longer frame ends early and is refused.
                let mut recv = recv.take(MAX_REQUEST_BYTES as u64 + 4);
                let answer = match read_frame(&mut recv).await {
                    Ok(Some(text)) => handle(&*directory, &audience, &peer, &text).await,
                    _ => Err(DirError::Invalid("not a frame of at most 8 KiB".into())),
                };
                let text = answer_text(answer);
                if write_frame(&mut send, &text).await.is_err() || send.finish().await.is_err() {
                    break;
                }
            }
        });
    }
}

fn obj<const N: usize>(members: [(&str, Value); N]) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect::<BTreeMap<_, _>>(),
    )
}

fn text(v: &Value) -> String {
    json::canonicalize(v)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default()
}

fn answer_text(answer: Result<Value, DirError>) -> String {
    let v = Value::Int(i64::from(VERSION));
    text(&match answer {
        Ok(ok) => obj([("v", v), ("ok", ok)]),
        Err(e) => obj([
            ("v", v),
            (
                "error",
                obj([
                    ("code", Value::Str(e.code().into())),
                    ("message", Value::Str(e.to_string())),
                ]),
            ),
        ]),
    })
}

fn cards_value(cards: &[SignedCard]) -> Value {
    Value::Array(cards.iter().map(SignedCard::to_value).collect())
}

fn str_member<'a>(req: &'a Value, key: &str) -> Result<Option<&'a str>, DirError> {
    match req.get(key) {
        None => Ok(None),
        Some(Value::Str(s)) => Ok(Some(s)),
        Some(_) => Err(DirError::Invalid(format!("{key}: a string"))),
    }
}

/// Answers one request from `peer`.
async fn handle<D: Directory>(
    directory: &D,
    audience: &Audience,
    peer: &str,
    text: &str,
) -> Result<Value, DirError> {
    if text.len() > MAX_REQUEST_BYTES {
        return Err(DirError::Invalid("request over 8 KiB".into()));
    }
    let req = json::parse(text.as_bytes()).map_err(|e| DirError::Invalid(e.to_string()))?;
    let v = req
        .get("v")
        .and_then(Value::as_u64)
        .filter(|v| *v >= 1)
        .ok_or_else(|| DirError::Invalid("v: a version from 1 on".into()))?;
    match str_member(&req, "op")? {
        Some("publish") => {
            let card = SignedCard::from_value(&req["card"])?;
            audience.may_write(peer, &card.card().node, Some(card.card()))?;
            let changed = directory.publish(&card).await?;
            Ok(obj([("changed", Value::Bool(changed))]))
        }
        Some("remove") => {
            let removal = Removal::from_value(&req["removal"])?;
            audience.may_write(peer, removal.node(), None)?;
            let removed = directory.remove(&removal).await?;
            Ok(obj([("removed", Value::Bool(removed))]))
        }
        Some("lookup") => {
            let key = match (str_member(&req, "node")?, str_member(&req, "owner")?) {
                (Some(n), None) => Lookup::Node(n.to_owned()),
                (None, Some(o)) => Lookup::Owner(o.to_owned()),
                _ => return Err(DirError::Invalid("lookup: node or owner".into())),
            };
            let cards = audience.visible(peer, directory.lookup(&key).await?);
            Ok(obj([("cards", cards_value(&cards))]))
        }
        Some("search") => {
            let limit = req
                .get("limit")
                .and_then(Value::as_u64)
                .ok_or_else(|| DirError::Invalid("limit: a count".into()))?;
            let query = Query {
                text: str_member(&req, "query")?.unwrap_or_default().to_owned(),
                limit: usize::try_from(limit).unwrap_or(usize::MAX),
                cursor: str_member(&req, "cursor")?.map(str::to_owned),
            };
            let page = directory.search(&query).await?;
            let cards = audience.visible(peer, page.cards);
            let mut ok = obj([("cards", cards_value(&cards))]);
            if let (Value::Object(m), Some(next)) = (&mut ok, page.next) {
                m.insert("next".into(), Value::Str(next));
            }
            Ok(ok)
        }
        _ => Err(DirError::Invalid(if v > u64::from(VERSION) {
            format!("op: han-cards version {VERSION} has publish, remove, lookup and search")
        } else {
            "op: publish, remove, lookup or search".into()
        })),
    }
}

/// A [`Directory`] on another node, over one connection. Every card it returns is verified here, and checked
/// against the request (the key looked up, the order and bounds of a page): the remote directory is trusted for
/// what it has, never for what a card says.
pub struct DirectoryClient<C: Connection> {
    conn: C,
}

impl<C: Connection> DirectoryClient<C> {
    /// Dials the directory at `addr` over `transport`.
    pub async fn connect<T: Transport<Conn = C>>(
        transport: &T,
        addr: &NodeAddr,
    ) -> Result<Self, DirError> {
        let conn = transport
            .dial(addr)
            .await
            .map_err(|e| DirError::Unavailable(e.to_string()))?;
        if conn.peer() != addr.node {
            return Err(DirError::Unavailable("reached another node".into()));
        }
        Ok(DirectoryClient { conn })
    }

    /// A client on a connection already made.
    pub fn new(conn: C) -> Self {
        DirectoryClient { conn }
    }

    /// Sends one request; the `ok` member of the answer, or its error.
    async fn call(
        &self,
        op: &str,
        mut members: BTreeMap<String, Value>,
    ) -> Result<Value, DirError> {
        let net = |e: han_net::NetError| DirError::Unavailable(e.to_string());
        members.insert("v".into(), Value::Int(i64::from(VERSION)));
        members.insert("op".into(), Value::Str(op.into()));
        let frame = text(&Value::Object(members));
        let (mut send, mut recv) = self.conn.open_bi().await.map_err(net)?;
        write_frame(&mut send, &frame).await.map_err(net)?;
        send.finish().await.map_err(net)?;
        let answer = read_frame(&mut recv)
            .await
            .map_err(net)?
            .ok_or_else(|| DirError::Unavailable("no answer".into()))?;
        let answer =
            json::parse(answer.as_bytes()).map_err(|e| DirError::Unavailable(e.to_string()))?;
        if answer
            .get("v")
            .and_then(Value::as_u64)
            .is_none_or(|v| v < 1)
        {
            return Err(DirError::Unavailable(
                "an answer says its version, from 1 on".into(),
            ));
        }
        match (answer.get("ok"), answer.get("error")) {
            (Some(ok), None) => Ok(ok.clone()),
            (None, Some(e)) => Err(DirError::from_wire(
                e["code"].as_str().unwrap_or_default(),
                e["message"].as_str().unwrap_or_default(),
            )),
            _ => Err(DirError::Unavailable("an answer is ok or error".into())),
        }
    }
}

fn bad_answer(why: &str) -> DirError {
    DirError::Unavailable(format!("bad answer: {why}"))
}

/// The verified cards of an answer, at most `max`, strictly ascending by key.
fn answer_cards(ok: &Value, max: usize) -> Result<Vec<SignedCard>, DirError> {
    let items = ok["cards"].as_array().ok_or_else(|| bad_answer("cards"))?;
    if items.len() > max {
        return Err(bad_answer("too many cards"));
    }
    let cards = items
        .iter()
        .map(SignedCard::from_value)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| bad_answer(&e.to_string()))?;
    if !cards.windows(2).all(|w| w[0].key() < w[1].key()) {
        return Err(bad_answer("cards out of order"));
    }
    Ok(cards)
}

fn bool_member(ok: &Value, key: &str) -> Result<bool, DirError> {
    match ok.get(key) {
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(bad_answer(key)),
    }
}

impl<C: Connection> Directory for DirectoryClient<C> {
    async fn publish(&self, card: &SignedCard) -> Result<bool, DirError> {
        let ok = self
            .call(
                "publish",
                BTreeMap::from([("card".into(), card.to_value())]),
            )
            .await?;
        bool_member(&ok, "changed")
    }

    async fn remove(&self, removal: &Removal) -> Result<bool, DirError> {
        let ok = self
            .call(
                "remove",
                BTreeMap::from([("removal".into(), removal.to_value())]),
            )
            .await?;
        bool_member(&ok, "removed")
    }

    async fn lookup(&self, key: &Lookup) -> Result<Vec<SignedCard>, DirError> {
        key.check()?;
        let (member, value) = match key {
            Lookup::Node(n) => ("node", n),
            Lookup::Owner(o) => ("owner", o),
        };
        let ok = self
            .call(
                "lookup",
                BTreeMap::from([(member.into(), Value::Str(value.clone()))]),
            )
            .await?;
        let cards = answer_cards(&ok, MAX_LOOKUP.max(crate::directory::MAX_ENTRIES_PER_NODE))?;
        if !cards.iter().all(|c| key.matches(c)) {
            return Err(bad_answer("a card that does not match the lookup"));
        }
        Ok(cards)
    }

    async fn search(&self, query: &Query) -> Result<Page, DirError> {
        let plan = query.plan()?;
        let mut members = BTreeMap::from([
            ("query".to_owned(), Value::Str(query.text.clone())),
            ("limit".to_owned(), Value::Int(plan.limit as i64)),
        ]);
        if let Some(c) = &query.cursor {
            members.insert("cursor".into(), Value::Str(c.clone()));
        }
        let ok = self.call("search", members).await?;
        let cards = answer_cards(&ok, plan.limit.min(MAX_PAGE))?;
        let after = plan.after.as_ref();
        if !cards.iter().all(|c| {
            let (n, m) = c.key();
            after.is_none_or(|(an, am)| (n, m) > (an.as_str(), am.as_str()))
        }) {
            return Err(bad_answer("a card before the cursor"));
        }
        let next = match ok.get("next") {
            None => None,
            Some(Value::Str(s)) => Some(s.clone()),
            Some(_) => return Err(bad_answer("next")),
        };
        Ok(Page { cards, next })
    }
}
