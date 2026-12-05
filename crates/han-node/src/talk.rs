//! Messages between people's nodes on the node (`han-talk/1`, round 33): the trust book kept in `node.db`, the
//! messages the `Talk` view shows, the `Contacts` view, the commands that send, accept, decline and reply, and
//! the contacts an invite makes. None of it needs a home: two nodes that can reach each other talk directly.
//!
//! The book is the one source of who is what: han-talk judges every incoming message by it (the key the
//! connection proved, never a name in the message), and every change of it is kept in `node.db` first.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, PoisonError};

use han_core::json::{self, Value};
use han_core::policy::{Body, PolicyEntry};
use han_core::{LogRecord, PublicKey, grammar};
use han_net::{Client, NodeAddr, Transport};
use han_seq::time::format_time;
use han_talk::{Accepted, Busy, Delivery, Kind, Message, TalkError, Terms};
use han_trust::{Action, BookError, EffectGate, Level, TrustBook, Verdict};

use crate::api::{
    CallResult, Command, ContactRow, Facets, NodeError, Row, TalkDroppedRow, TalkRow, TalkState,
    TalkTerms, TrustBookInfo, TrustEffects, TrustLevel,
};
use crate::db::NodeDb;
use crate::node::Inner;

/// The `config` key under which the trust book is kept in `node.db`, as JSON.
pub(crate) const BOOK_KEY: &str = "trust-book";

/// The most messages of the public (`public` level) the `Talk` view holds. Strangers share it: a flood of them,
/// from however many node ids, fills only this quota.
pub const MAX_PUBLIC_TALK_ITEMS: usize = 256;

/// The most messages of each other level (a contact level, the person's own devices and questions) the `Talk`
/// view holds. When a level's quota is full the oldest settled message of that level goes, counted; when none
/// of them is settled (each still needs the person, or work on it has not started), the sender is answered
/// `busy` instead.
pub const MAX_LEVEL_TALK_ITEMS: usize = 1000;

/// The quotes of one request the node remembers (newest kept): an accept names one of them.
const MAX_QUOTES: usize = 8;

/// The longest question the front door asks the person (`TalkAsk`), in bytes.
pub const MAX_ASK_BYTES: usize = 4 * 1024;

/// A message another node sent (or a question of the front door), as the node keeps it.
#[derive(Clone, Debug)]
pub(crate) struct TalkItem {
    /// The arrival number.
    n: u64,
    pub from: String,
    pub actor: Option<String>,
    pub level: String,
    auto_run: bool,
    pub effects: TrustEffects,
    pub state: TalkState,
    pub message: Message,
    routed_from: Option<String>,
    at: String,
    pub replied: bool,
    /// The quotes this node sent in reply, `(reply id, terms)`, at most [`MAX_QUOTES`].
    quotes: Vec<(String, Terms)>,
    /// The task `TalkWork` made for it.
    pub task: Option<String>,
    /// A `TalkWork` on it is under way.
    starting: bool,
    /// A session was started on it.
    pub started: bool,
    /// A bridge claimed it (`TalkClaim`).
    claimed: bool,
}

impl TalkItem {
    fn row(&self) -> TalkRow {
        let m = &self.message;
        TalkRow {
            key: format!("{:012}", self.n),
            id: m.id.clone(),
            from: self.from.clone(),
            actor: self.actor.clone(),
            level: self.level.clone(),
            auto_run: self.auto_run,
            effects: self.effects,
            state: self.state,
            to: m.to.clone(),
            routed_from: self.routed_from.clone(),
            text: m.text.clone(),
            in_reply_to: m.in_reply_to.clone(),
            terms: m.terms.as_ref().map(|t| TalkTerms {
                price_micros: t.price_micros,
                currency: t.currency.clone(),
                due: t.due,
                criteria: t.criteria.clone(),
            }),
            deadline: m.deadline,
            hold: (m.kind == Kind::Request && m.terms.is_some() && m.in_reply_to.is_some())
                .then(|| han_pay::hold_id(&self.from, &m.id)),
            at: self.at.clone(),
            replied: self.replied,
            task: self.task.clone(),
            started: self.started,
            claimed: self.claimed,
        }
    }

    /// Where to send a reply: the node the message came from.
    fn sender(&self) -> NodeAddr {
        NodeAddr {
            node: self.from.clone(),
            addrs: Vec::new(),
            relays: Vec::new(),
        }
    }

    /// Whether the view may let it go to make room: nothing waits on it. A reply, a declined request, and a
    /// request whose session started or that was answered with no quote are settled; a held request, a question
    /// for the person, and a request that may run but has not started (or was quoted: an accept names the quote)
    /// are not.
    fn settled(&self) -> bool {
        !self.starting
            && match self.state {
                TalkState::Reply | TalkState::Declined | TalkState::Joined => true,
                TalkState::Runnable => self.started || (self.replied && self.quotes.is_empty()),
                TalkState::Held | TalkState::Ask => false,
            }
    }
}

/// What the `Talk` and `Contacts` views show: the messages that arrived (at most [`MAX_PUBLIC_TALK_ITEMS`] of
/// the public, at most [`MAX_LEVEL_TALK_ITEMS`] of each other level) and the contacts of the book.
#[derive(Default)]
pub(crate) struct TalkBox {
    items: VecDeque<TalkItem>,
    /// How many of `items` are of each level.
    per_level: HashMap<String, usize>,
    next: u64,
    dropped: u64,
    contacts: Vec<ContactRow>,
}

/// The `Talk` view has no room for one more message of `level`: each of the `quota` it keeps still needs the
/// person, or work on it has not started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Full {
    pub level: String,
    pub quota: usize,
}

impl std::fmt::Display for Full {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the {} messages of level {} waiting here all need the person: try later",
            self.quota, self.level
        )
    }
}

/// The most messages of `level` the `Talk` view holds.
fn quota(level: &str) -> usize {
    if level == han_trust::PUBLIC {
        MAX_PUBLIC_TALK_ITEMS
    } else {
        MAX_LEVEL_TALK_ITEMS
    }
}

impl TalkBox {
    /// Takes a message that arrived at `at`. A message whose id is held already is not taken twice. A request that
    /// accepts a quote this node sent (`inReplyTo` names the quote, `terms` are the quote's, from the node it was
    /// sent to) for a request that may run may run too: the person (or the sender's level) let that work start,
    /// and the quote came from here. Refused when its level's quota is full of messages that are not settled.
    fn take(&mut self, d: Delivery, at: String) -> Result<(), Full> {
        if self.items.iter().any(|i| i.message.id == d.message.id) {
            return Ok(());
        }
        self.make_room(&d.level)?;
        let state = match d.message.kind {
            Kind::Reply => TalkState::Reply,
            Kind::Request if d.auto_run || self.accepts_quote(&d) => TalkState::Runnable,
            Kind::Request => TalkState::Held,
            Kind::Introduce => TalkState::Joined,
        };
        self.push(TalkItem {
            n: 0,
            from: d.from,
            actor: d.actor,
            level: d.level,
            auto_run: d.auto_run,
            effects: effects_to_api(d.effects),
            state,
            message: d.message,
            routed_from: None,
            at,
            replied: false,
            quotes: Vec::new(),
            task: None,
            starting: false,
            started: false,
            claimed: false,
        });
        Ok(())
    }

    /// Adds `item` as the newest, numbered.
    fn push(&mut self, mut item: TalkItem) {
        self.next += 1;
        item.n = self.next;
        *self.per_level.entry(item.level.clone()).or_default() += 1;
        self.items.push_back(item);
    }

    /// Makes room for one more message of `level`: when its quota is full, the oldest settled message of that
    /// level goes (counted). Nothing of another level ever goes, and nothing that still needs the person, except
    /// that a new question of the person's own front door replaces the oldest one it asked.
    fn make_room(&mut self, level: &str) -> Result<(), Full> {
        let quota = quota(level);
        if self.per_level.get(level).copied().unwrap_or(0) < quota {
            return Ok(());
        }
        let gone = self
            .items
            .iter()
            .position(|i| i.level == level && i.settled())
            .or_else(|| {
                (level == han_trust::OWN)
                    .then(|| {
                        self.items
                            .iter()
                            .position(|i| i.level == level && i.state == TalkState::Ask)
                    })
                    .flatten()
            })
            .ok_or_else(|| Full {
                level: level.to_owned(),
                quota,
            })?;
        self.items.remove(gone);
        if let Some(n) = self.per_level.get_mut(level) {
            *n -= 1;
        }
        self.dropped += 1;
        Ok(())
    }

    /// Whether `d` accepts, unchanged, a quote this node sent its sender for a request that may run.
    fn accepts_quote(&self, d: &Delivery) -> bool {
        let (Some(quote), Some(terms)) = (&d.message.in_reply_to, &d.message.terms) else {
            return false;
        };
        self.items.iter().any(|i| {
            i.from == d.from
                && i.state == TalkState::Runnable
                && i.quotes.iter().any(|(q, t)| q == quote && t == terms)
        })
    }

    /// Puts a question of the front door for the person in the view, from `own` (this node), and returns its id.
    fn ask(
        &mut self,
        own: String,
        about: Option<String>,
        text: String,
        at: String,
    ) -> Result<String, Full> {
        let level = han_trust::OWN;
        self.make_room(level)?;
        let message = Message {
            id: han_talk::new_id(),
            kind: Kind::Reply,
            to: String::new(),
            text,
            in_reply_to: about,
            terms: None,
            deadline: None,
            invite: None,
        };
        let id = message.id.clone();
        self.push(TalkItem {
            n: 0,
            from: own,
            actor: None,
            level: level.to_owned(),
            auto_run: false,
            effects: TrustEffects::Ask,
            state: TalkState::Ask,
            message,
            routed_from: None,
            at,
            replied: false,
            quotes: Vec::new(),
            task: None,
            starting: false,
            started: false,
            claimed: false,
        });
        Ok(id)
    }

    /// Claims request `id` for `TalkWork`: it is a request that may run, its sender's level allows outside
    /// effects, and no work on it started or is starting. Returns the item as it is and the task it already has.
    pub fn claim_work(&mut self, id: &str) -> Result<TalkItem, NodeError> {
        let item = self
            .find_mut(id)
            .ok_or_else(|| NodeError::not_found(format!("no message {id}")))?;
        if item.message.kind != Kind::Request {
            return Err(NodeError::invalid("only a request is worked on"));
        }
        if item.state != TalkState::Runnable {
            return Err(NodeError::conflict(format!(
                "the request is {}: work starts only on what the person accepted",
                state_name(item.state)
            )));
        }
        if item.effects == TrustEffects::Deny {
            return Err(NodeError::denied(format!(
                "the sender's level ({}) allows no outside effects: work for it would have no way out",
                item.level
            )));
        }
        if item.started || item.starting || item.claimed {
            return Err(NodeError::conflict(
                "work on this request has started: a request starts at most one session",
            ));
        }
        if !item.quotes.is_empty() {
            return Err(NodeError::conflict(
                "this request was quoted: work starts on the request that accepts the quote",
            ));
        }
        item.starting = true;
        Ok(item.clone())
    }

    /// Claims request `id` for a bridge (`TalkClaim`): a request for an agent that may run, which nothing has
    /// taken yet (no claim, no work, no quote). Once.
    fn claim(&mut self, id: &str) -> Result<(), NodeError> {
        let item = self
            .find_mut(id)
            .ok_or_else(|| NodeError::not_found(format!("no message {id}")))?;
        if item.message.kind != Kind::Request {
            return Err(NodeError::invalid("only a request is claimed"));
        }
        if item.state != TalkState::Runnable {
            return Err(NodeError::invalid(format!(
                "the request is {}: only a request that may run is claimed",
                state_name(item.state)
            )));
        }
        if item.message.to.is_empty() {
            return Err(NodeError::invalid(
                "the request is for the front door: it routes it (TalkRoute) to an agent, which claims it",
            ));
        }
        if item.claimed {
            return Err(NodeError::conflict("the request is claimed already"));
        }
        if item.started || item.starting || !item.quotes.is_empty() {
            return Err(NodeError::conflict(
                "work on this request has started, or it was quoted",
            ));
        }
        item.claimed = true;
        Ok(())
    }

    /// Records the task `TalkWork` made for request `id`.
    pub fn work_task(&mut self, id: &str, task: &str) {
        if let Some(i) = self.find_mut(id) {
            i.task = Some(task.to_owned());
        }
    }

    /// Ends a `TalkWork` on request `id`: `started` when the session started.
    pub fn work_done(&mut self, id: &str, started: bool) {
        if let Some(i) = self.find_mut(id) {
            i.starting = false;
            i.started |= started;
        }
    }

    /// The message with this id.
    pub fn find(&self, id: &str) -> Option<&TalkItem> {
        self.items.iter().find(|i| i.message.id == id)
    }

    fn find_mut(&mut self, id: &str) -> Option<&mut TalkItem> {
        self.items.iter_mut().find(|i| i.message.id == id)
    }

    /// Takes the contacts of `book`.
    pub fn set_contacts(&mut self, book: &TrustBook) {
        self.contacts = contact_rows(book);
    }

    /// The rows of the `Talk` view.
    pub fn rows(&self) -> Vec<(Facets, Row)> {
        let mut out = Vec::with_capacity(self.items.len() + 1);
        if self.dropped > 0 {
            out.push((
                Facets::default(),
                Row::TalkDropped(TalkDroppedRow {
                    key: String::new(),
                    dropped: self.dropped,
                }),
            ));
        }
        out.extend(self.items.iter().map(|i| {
            (
                Facets {
                    actors: i.actor.iter().cloned().collect(),
                    needs_me: matches!(i.state, TalkState::Held | TalkState::Ask),
                    text: i.message.text.clone(),
                    ..Facets::default()
                },
                Row::Talk(i.row()),
            )
        }));
        out
    }

    /// The rows of the `Contacts` view.
    pub fn contact_rows(&self) -> Vec<(Facets, Row)> {
        self.contacts
            .iter()
            .map(|c| {
                (
                    Facets {
                        actors: vec![c.actor.clone()],
                        text: format!("{} {}", c.actor, c.level),
                        ..Facets::default()
                    },
                    Row::Contact(c.clone()),
                )
            })
            .collect()
    }
}

fn contact_rows(book: &TrustBook) -> Vec<ContactRow> {
    book.contacts
        .values()
        .map(|c| ContactRow {
            key: c.actor.clone(),
            actor: c.actor.clone(),
            nodes: c.nodes.clone(),
            level: c.level.clone(),
        })
        .collect()
}

fn level_to_api(l: &Level) -> TrustLevel {
    TrustLevel {
        find: l.find,
        message: l.message,
        auto_run: l.auto_run,
        watch: l.watch,
        steer: l.steer,
        effects: effects_to_api(l.effects),
        spend_micros_per_day: l.spend_micros_per_day,
        requests_per_minute: l.requests_per_minute,
        asks_per_day: l.asks_per_day,
    }
}

/// The API's name for an effect gate.
pub(crate) fn effects_to_api(e: EffectGate) -> TrustEffects {
    match e {
        EffectGate::Deny => TrustEffects::Deny,
        EffectGate::Ask => TrustEffects::Ask,
        EffectGate::Policy => TrustEffects::Policy,
    }
}

fn level_from_api(l: TrustLevel) -> Level {
    Level {
        find: l.find,
        message: l.message,
        auto_run: l.auto_run,
        watch: l.watch,
        steer: l.steer,
        effects: match l.effects {
            TrustEffects::Deny => EffectGate::Deny,
            TrustEffects::Ask => EffectGate::Ask,
            TrustEffects::Policy => EffectGate::Policy,
        },
        spend_micros_per_day: l.spend_micros_per_day,
        requests_per_minute: l.requests_per_minute,
        asks_per_day: l.asks_per_day,
    }
}

fn book_info(book: &TrustBook, fellows: Vec<String>) -> TrustBookInfo {
    TrustBookInfo {
        levels: book
            .levels
            .iter()
            .map(|(name, l)| (name.clone(), level_to_api(l)))
            .collect(),
        own: book.own.clone(),
        contacts: contact_rows(book),
        invite_level: book.invite_level.clone(),
        fellows,
    }
}

fn book_error(e: BookError) -> NodeError {
    NodeError::invalid(e.to_string())
}

fn unavailable(e: impl std::fmt::Display) -> NodeError {
    NodeError::unavailable(e.to_string())
}

fn talk_error(e: TalkError) -> NodeError {
    match e {
        TalkError::Refused(r) => match r.code.as_str() {
            "denied" => NodeError::denied(format!("the receiver refused it: {}", r.message)),
            "invalid" => NodeError::invalid(format!("the receiver refused it: {}", r.message)),
            // the receiver's rate windows are wall minutes: the next one takes it
            "limit" => NodeError::Unavailable {
                message: format!("the receiver refused it: {r}"),
                retry_after_ms: Some(60_000),
                pending: None,
            },
            // `busy`: the receiver's room for the sender's level is full until its person deals with it
            _ => NodeError::unavailable(format!("the receiver refused it: {r}")),
        },
        TalkError::Invalid(why) => NodeError::invalid(why),
        TalkError::Net(e) => NodeError::unavailable(e.to_string()),
    }
}

fn state_name(s: TalkState) -> &'static str {
    match s {
        TalkState::Held => "held",
        TalkState::Runnable => "runnable",
        TalkState::Declined => "declined",
        TalkState::Reply => "a reply",
        TalkState::Ask => "a question for the person",
        TalkState::Joined => "joined",
    }
}

fn terms_to_talk(t: TalkTerms) -> Terms {
    Terms {
        price_micros: t.price_micros,
        currency: t.currency,
        due: t.due,
        criteria: t.criteria,
    }
}

/// Reads the trust book from `node.db` (a new one when there is none) with this node among its own devices.
pub(crate) fn load_book(db: &NodeDb, node_id: &str) -> Result<TrustBook, NodeError> {
    let mut book = match db.config(BOOK_KEY).map_err(unavailable)? {
        Some(text) => TrustBook::from_json(&text)
            .map_err(|e| NodeError::invalid(format!("node.db {BOOK_KEY}: {e}")))?,
        None => TrustBook::default(),
    };
    if !book.own.iter().any(|n| n == node_id) {
        book.own.push(node_id.to_owned());
        db.set_config(BOOK_KEY, &book.to_json())
            .map_err(unavailable)?;
    }
    Ok(book)
}

/// `to`, or when it carries no address and no relay, `to` on the relays `own` (this node's).
pub(crate) fn with_own_relays(to: &NodeAddr, own: &[String]) -> NodeAddr {
    let mut to = to.clone();
    if to.addrs.is_empty() && to.relays.is_empty() {
        to.relays = own.to_vec();
    }
    to
}

/// The node ids of the valid Ed25519 keys a profile space's records name (a passkey is no node). What the home
/// says is taken as it is, as for the rest of a profile read this way.
pub(crate) fn profile_nodes(items: &[Value]) -> Vec<String> {
    let mut keys: BTreeMap<String, String> = BTreeMap::new();
    let mut revoked: BTreeSet<String> = BTreeSet::new();
    for item in items {
        if item["type"].as_str() != Some("record") {
            continue;
        }
        let Ok(rec) = json::from_value::<LogRecord>(&item["record"]) else {
            continue;
        };
        let Ok(entry) = PolicyEntry::from_entry(&rec.entry) else {
            continue;
        };
        match entry.body {
            Body::SpaceCreate(b) => {
                if let Some(p) = b.profile {
                    keys.entry(p.key.key_id).or_insert(p.key.public_key);
                }
            }
            Body::KeyAdd(k) => {
                keys.entry(k.key_id).or_insert(k.public_key);
            }
            Body::KeyRevoke(k) => {
                revoked.insert(k.key_id);
            }
            _ => {}
        }
    }
    keys.into_iter()
        .filter(|(id, pk)| !revoked.contains(id) && PublicKey::from_base64url(pk).is_ok())
        .map(|(_, pk)| pk)
        .collect()
}

/// Where han-talk puts the messages it takes: the `Talk` view, while the sender waits, so a sender whose level
/// has no room left there hears `busy`.
pub(crate) struct TalkSink {
    /// The engine of the `Talk` and `Contacts` views.
    pub views: Arc<crate::views::EngineCell>,
    pub clock: Arc<dyn han_seq::Clock>,
}

impl han_talk::Sink for TalkSink {
    fn deliver(&self, d: Delivery) -> Result<(), Busy> {
        let at = format_time(i64::try_from(self.clock.now_ms() / 1000).unwrap_or(0));
        self.views
            .lock()
            .talk_change(|t| t.take(d, at))
            .map_err(|full| Busy(full.to_string()))
    }
}

impl<T: Transport> Inner<T> {
    /// The trust book in force.
    pub(crate) fn book(&self) -> TrustBook {
        self.book
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Changes the trust book: checks the result, keeps it in `node.db`, and hands it to han-talk, the cards
    /// service and the `Contacts` view. Nothing changes when `change` fails or the result is not a valid book.
    pub(crate) fn change_book(
        &self,
        change: impl FnOnce(&mut TrustBook) -> Result<(), NodeError>,
    ) -> Result<(), NodeError> {
        let mut book = self.book.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = book.clone();
        change(&mut next)?;
        next.validate().map_err(book_error)?;
        if next == *book {
            return Ok(());
        }
        self.db
            .set_config(BOOK_KEY, &next.to_json())
            .map_err(unavailable)?;
        if let Some(talk) = &self.talk {
            talk.set_book(next.clone());
        }
        self.cards.set_book(next.clone());
        self.talk_change(|t| t.set_contacts(&next));
        *book = next;
        Ok(())
    }

    /// Makes `actor`, on `nodes`, a contact at the book's invite level, unless the book knows them already.
    fn add_invite_contact(&self, actor: &str, nodes: Vec<String>) {
        if nodes.is_empty() || actor == self.cfg.actor {
            return;
        }
        let added = self.change_book(|b| {
            if b.contacts.contains_key(actor) {
                return Ok(());
            }
            let level = b.invite_level.clone();
            b.set_contact(actor, nodes, &level).map_err(book_error)
        });
        if let Err(e) = added {
            tracing::warn!("trust book: {actor} from an invite: {e}");
        }
    }

    /// Reads `actor`'s profile from the home behind `client`, in the background, and makes them a contact at
    /// the invite level on the node ids of its valid keys, unless the book knows them already.
    fn contact_from_profile(self: &Arc<Self>, client: Arc<Client<T::Conn>>, actor: String) {
        if actor == self.cfg.actor
            || self
                .book
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contacts
                .contains_key(&actor)
        {
            return;
        }
        let inner = Arc::downgrade(self);
        tokio::spawn(async move {
            match client.read(&format!("profile:{actor}"), 0).await {
                Ok(items) => {
                    if let Some(inner) = inner.upgrade() {
                        inner.add_invite_contact(&actor, profile_nodes(&items));
                    }
                }
                Err(e) => tracing::warn!("trust book: the profile of {actor}: {e}"),
            }
        });
    }

    /// A `join` signal of a space this node's person owns (the caller checked): whoever joined by its invite
    /// becomes a contact at the invite level.
    pub(crate) fn contact_from_join(self: &Arc<Self>, client: &Arc<Client<T::Conn>>, actor: &str) {
        self.contact_from_profile(Arc::clone(client), actor.to_owned());
    }

    /// After joining `space` by an invite: once its records say who owns it, its owners become contacts at the
    /// invite level. Waits on the engine's changes (never a timer) for as long as the space is followed.
    pub(crate) fn contacts_from_owners(self: &Arc<Self>, space: &str) {
        let inner = Arc::downgrade(self);
        let space = space.to_owned();
        let mut changes = self.engine().watch();
        tokio::spawn(async move {
            loop {
                let found = {
                    let Some(inner) = inner.upgrade() else { return };
                    let engine = inner.engine();
                    if !engine.has_space(&space) {
                        return;
                    }
                    let owners = engine.owners_of(&space);
                    (!owners.is_empty()).then(|| (owners, engine.home_of(&space)))
                };
                if let Some((owners, Some(server))) = found {
                    let Some(inner) = inner.upgrade() else { return };
                    match inner.client_for(&server, inner.cfg.connect_wait).await {
                        Ok(client) => {
                            for owner in owners {
                                inner.contact_from_profile(Arc::clone(&client), owner);
                            }
                        }
                        Err(e) => tracing::warn!("trust book: the owners of {space}: {e}"),
                    }
                    return;
                }
                if changes.changed().await.is_err() {
                    return;
                }
            }
        });
    }

    /// Sends `message` to the first of `targets` that takes it. A node that cannot be reached is skipped; a
    /// refusal is the answer (another device of the same person judges by the same book).
    pub(crate) async fn talk_to(
        &self,
        targets: &[NodeAddr],
        message: &Message,
    ) -> Result<Accepted, NodeError> {
        let talk = self.talk.as_ref().ok_or_else(|| {
            NodeError::unavailable("this node's endpoint was bound without han-talk")
        })?;
        if let Some(why) = message.verdict() {
            return Err(NodeError::invalid(why));
        }
        let mut last = NodeError::not_found("no node to send it to");
        // a peer known only by its node id is looked for on this node's own relays (a team shares one), since
        // discovery may be out of reach (a cloud instance reaches its relay and nothing else)
        let own = self.transport.addr().relays;
        for to in targets {
            let to = with_own_relays(to, &own);
            match talk.send(&to, message).await {
                Ok(accepted) => return Ok(accepted),
                Err(TalkError::Net(e)) => {
                    last = NodeError::unavailable(format!("{}: {e}", to.node))
                }
                Err(e) => return Err(talk_error(e)),
            }
        }
        Err(last)
    }

    /// The message `id` of the `Talk` view.
    fn talk_item(&self, id: &str) -> Result<TalkItem, NodeError> {
        self.talk_views()
            .talk()
            .find(id)
            .cloned()
            .ok_or_else(|| NodeError::not_found(format!("no message {id}")))
    }

    /// Holds the price of the quote `message` accepts (`terms`, unchanged), for the node the quote came from,
    /// keyed by the message's id; `targets` keeps only that node. Refused when the person's book allows no spend
    /// on that peer. A face command asks it, so the person is the one deciding: a spend the level leaves to the
    /// owner (`ask`) goes ahead. A price of 0 holds nothing.
    async fn hold_for_accept(
        &self,
        message: &Message,
        terms: &Terms,
        targets: &mut Vec<NodeAddr>,
    ) -> Result<Option<String>, NodeError> {
        if let Some(why) = message.verdict() {
            return Err(NodeError::invalid(why));
        }
        let quote_id = message
            .in_reply_to
            .as_deref()
            .ok_or_else(|| NodeError::invalid("terms accept a quote: in_reply_to names it"))?;
        let quote = self.talk_item(quote_id)?;
        if quote.message.kind != Kind::Reply || quote.message.terms.as_ref() != Some(terms) {
            return Err(NodeError::invalid(
                "the terms are not those of the quote in_reply_to names: accept a quote unchanged",
            ));
        }
        let payee = quote.from;
        targets.retain(|t| t.node == payee);
        if targets.is_empty() {
            return Err(NodeError::invalid(format!(
                "the quote came from node {payee}, which `to` does not name"
            )));
        }
        if terms.price_micros == 0 {
            return Ok(None);
        }
        let spent = self.spent_today(&payee)?;
        let groups = &self.groups;
        let decision = self.book().decide(
            &payee,
            Action::Spend {
                amount: terms.price_micros,
                spent,
            },
            &|n| groups.contains(n),
        );
        if decision.verdict == Verdict::Deny {
            return Err(NodeError::denied(format!(
                "{}: the quote's node is at level {} in your trust book",
                decision.reason, decision.level
            )));
        }
        let memo = format!("han-talk accept {} of quote {quote_id}", message.id);
        let hold = self
            .pay_hold(
                &payee,
                terms.price_micros,
                &terms.currency,
                &memo,
                &message.id,
            )
            .await?;
        self.add_spent(&payee, terms.price_micros)?;
        Ok(Some(hold.id))
    }

    /// The trust book and `han-talk` commands.
    pub(crate) async fn talk_execute(&self, cmd: Command) -> Result<CallResult, NodeError> {
        match cmd {
            Command::ContactSet {
                actor,
                nodes,
                level,
            } => {
                if !grammar::is_actor_id(&actor) {
                    return Err(NodeError::invalid("not an ActorId"));
                }
                if actor == self.cfg.actor {
                    return Err(NodeError::invalid(
                        "this node's own actor is no contact: its devices are `own`",
                    ));
                }
                if let Some(nodes) = &nodes {
                    if nodes.is_empty() {
                        return Err(NodeError::invalid("a contact has at least one node id"));
                    }
                    if let Some(bad) = nodes.iter().find(|n| PublicKey::from_base64url(n).is_err())
                    {
                        return Err(NodeError::invalid(format!("{bad:?} is not a node id")));
                    }
                }
                self.change_book(|b| {
                    let nodes =
                        match nodes {
                            Some(n) => n,
                            None => b.contacts.get(&actor).map(|c| c.nodes.clone()).ok_or_else(
                                || {
                                    NodeError::invalid(format!(
                                        "{actor} is not a contact yet: give their node ids"
                                    ))
                                },
                            )?,
                        };
                    b.set_contact(&actor, nodes, &level).map_err(book_error)
                })?;
                Ok(CallResult::Done)
            }
            Command::LevelSet { name, level } => {
                self.change_book(|b| {
                    b.set_level(&name, level_from_api(level))
                        .map_err(book_error)
                })?;
                Ok(CallResult::Done)
            }
            Command::ContactInvite { ttl_secs, uses } => self.contact_invite(ttl_secs, uses),
            Command::ContactJoin { ticket } => self.contact_join(&ticket).await,
            Command::InviteLevelSet { level } => self.invite_level_set(&level),
            Command::TrustBookGet => Ok(CallResult::TrustBook {
                book: book_info(&self.book(), self.groups.nodes()),
            }),
            Command::TalkSend {
                to,
                addrs,
                relays,
                agent,
                text,
                in_reply_to,
                terms,
            } => {
                let mut targets: Vec<NodeAddr> = if to.starts_with('@') {
                    let book = self.book();
                    let contact = book
                        .contacts
                        .get(&to)
                        .ok_or_else(|| NodeError::not_found(format!("{to} is not a contact")))?;
                    contact
                        .nodes
                        .iter()
                        .map(|node| NodeAddr {
                            node: node.clone(),
                            addrs: addrs.clone(),
                            relays: relays.clone(),
                        })
                        .collect()
                } else if PublicKey::from_base64url(&to).is_ok() {
                    vec![NodeAddr {
                        node: to,
                        addrs,
                        relays,
                    }]
                } else {
                    return Err(NodeError::invalid("to: a contact's actor or a node id"));
                };
                let mut message = Message::request(agent.as_deref().unwrap_or_default(), &text);
                message.in_reply_to = in_reply_to;
                message.terms = terms.map(terms_to_talk);
                let hold = match &message.terms {
                    Some(terms) => self.hold_for_accept(&message, terms, &mut targets).await?,
                    None => None,
                };
                let accepted = match self.talk_to(&targets, &message).await {
                    Ok(a) => a,
                    Err(e) => {
                        // nothing was accepted: the price is the person's again (a failed release leaves the hold
                        // to expire)
                        if let Some(h) = &hold {
                            let _ = self.pay_release(h).await;
                        }
                        return Err(e);
                    }
                };
                Ok(CallResult::TalkSent {
                    id: message.id,
                    held: accepted.held,
                    hold,
                })
            }
            Command::TalkAccept { id } => self.talk_change(|t| {
                let item = t
                    .find_mut(&id)
                    .ok_or_else(|| NodeError::not_found(format!("no message {id}")))?;
                if item.state != TalkState::Held {
                    return Err(NodeError::conflict(format!(
                        "the message is {}, not held",
                        state_name(item.state)
                    )));
                }
                item.state = TalkState::Runnable;
                Ok(CallResult::Done)
            }),
            Command::TalkDecline { id, reason } => {
                let item = self.talk_item(&id)?;
                if item.state != TalkState::Held {
                    return Err(NodeError::conflict(format!(
                        "the message is {}, not held",
                        state_name(item.state)
                    )));
                }
                let text = match reason.as_deref().map(str::trim) {
                    Some(r) if !r.is_empty() => format!("declined: {r}"),
                    _ => "declined".to_owned(),
                };
                let reply = Message::reply(&item.message, &text);
                self.talk_to(&[item.sender()], &reply).await?;
                self.talk_change(|t| {
                    if let Some(i) = t.find_mut(&id)
                        && i.state == TalkState::Held
                    {
                        i.state = TalkState::Declined;
                        i.replied = true;
                    }
                });
                Ok(CallResult::Done)
            }
            Command::TalkReply { id, text, terms } => {
                let item = self.talk_item(&id)?;
                if item.message.kind != Kind::Request {
                    return Err(NodeError::invalid("only a request is replied to"));
                }
                // A price commits the person: only a request they accepted (or whose sender's level lets it run)
                // is quoted.
                if terms.is_some() && item.state != TalkState::Runnable {
                    return Err(NodeError::conflict(format!(
                        "the request is {}: only a request that may run is quoted",
                        state_name(item.state)
                    )));
                }
                let mut reply = Message::reply(&item.message, &text);
                reply.terms = terms.map(terms_to_talk);
                let accepted = self.talk_to(&[item.sender()], &reply).await?;
                self.talk_change(|t| {
                    if let Some(i) = t.find_mut(&id) {
                        i.replied = true;
                        if let Some(terms) = &reply.terms {
                            if i.quotes.len() == MAX_QUOTES {
                                i.quotes.remove(0);
                            }
                            i.quotes.push((reply.id.clone(), terms.clone()));
                        }
                    }
                });
                Ok(CallResult::TalkSent {
                    id: reply.id,
                    held: accepted.held,
                    hold: None,
                })
            }
            Command::TalkRoute { id, agent } => {
                let name_ok = (1..=64).contains(&agent.len())
                    && agent
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
                if !name_ok {
                    return Err(NodeError::invalid(
                        "agent: an agent's card name, 1 to 64 of A-Z a-z 0-9 _ . -",
                    ));
                }
                self.talk_change(|t| {
                    let item = t
                        .find_mut(&id)
                        .ok_or_else(|| NodeError::not_found(format!("no message {id}")))?;
                    if item.message.kind != Kind::Request {
                        return Err(NodeError::invalid("only a request is routed"));
                    }
                    if item.state != TalkState::Runnable {
                        return Err(NodeError::conflict(format!(
                            "the request is {}: a held request waits for the person to accept it",
                            state_name(item.state)
                        )));
                    }
                    if item.started || item.starting || item.claimed {
                        return Err(NodeError::conflict("work on this request has started"));
                    }
                    let before = std::mem::replace(&mut item.message.to, agent);
                    if item.routed_from.is_none() {
                        item.routed_from = Some(before);
                    }
                    Ok(CallResult::Done)
                })
            }
            Command::TalkClaim { id } => self.talk_change(|t| {
                t.claim(&id)?;
                Ok(CallResult::Done)
            }),
            Command::TalkAsk { about, text } => {
                let text_ok = !text.trim().is_empty()
                    && text.len() <= MAX_ASK_BYTES
                    && !text.chars().any(|c| {
                        (c.is_control() && c != '\n' && c != '\t')
                            || ('\u{80}'..='\u{9f}').contains(&c)
                    });
                if !text_ok {
                    return Err(NodeError::invalid(
                        "text: 1 to 4 KiB, no control characters",
                    ));
                }
                if let Some(a) = &about {
                    self.talk_item(a)?;
                }
                let own = self.key.public_key().to_base64url();
                let at = format_time(self.now_secs());
                let day = self.now_secs() / 86_400;
                let book = self.book();
                // the budget is read, checked and counted under the talk box's lock: two asks cannot both take the last one
                let id = self.talk_change(|t| {
                    let (level, bucket) = ask_subject(t, about.as_deref(), &own);
                    let key = format!("asks/{day}/{bucket}");
                    let asked: u32 = self
                        .db
                        .config(&key)
                        .map_err(|e| NodeError::unavailable(e.to_string()))?
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let budget = book.levels.get(&level).map_or(0, |l| l.asks_per_day);
                    let allowed = book.levels.get(&level).is_some_and(|l| {
                        l.judge(han_trust::Action::AskOwner { asked }).0 == han_trust::Verdict::Allow
                    });
                    if !allowed {
                        return Err(NodeError::denied(format!(
                            "the front door's ask budget is spent: {asked} of {budget} questions today about requests at level {level}; answer the peer without the person, or wait for tomorrow"
                        )));
                    }
                    let id = t
                        .ask(own, about, text, at)
                        .map_err(|full| NodeError::unavailable(full.to_string()))?;
                    self.db
                        .set_config(&key, &(asked + 1).to_string())
                        .map_err(|e| NodeError::unavailable(e.to_string()))?;
                    Ok::<_, NodeError>(id)
                })?;
                Ok(CallResult::TalkSent {
                    id,
                    held: false,
                    hold: None,
                })
            }
            other => Err(NodeError::invalid(format!(
                "not a trust book or talk command: {other:?}"
            ))),
        }
    }
}

/// Whose ask budget a question of the front door draws on (`TalkAsk`), and at which level: the peer of the
/// message it is about. A message this node sent (`own`, a quote) stands for the peer it replied to. A question
/// about no peer's message is judged as one from anyone: it shares the `public` budget, so the front door cannot
/// ask without bound by naming nobody.
fn ask_subject(t: &TalkBox, about: Option<&str>, own: &str) -> (String, String) {
    let mut item = about.and_then(|a| t.find(a));
    if let Some(mine) = item.filter(|i| i.from == own) {
        item = mine.message.in_reply_to.as_deref().and_then(|r| t.find(r));
    }
    match item.filter(|i| i.from != own) {
        Some(i) => (
            i.level.clone(),
            han_trust::ask_bucket(&i.level, i.actor.as_deref(), &i.from),
        ),
        None => (
            han_trust::PUBLIC.to_owned(),
            han_trust::ask_bucket(han_trust::PUBLIC, None, ""),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_known_by_its_id_alone_is_looked_for_on_our_relays() {
        let own = vec!["https://relay.example/".to_owned()];
        let bare = NodeAddr {
            node: "n1".into(),
            addrs: vec![],
            relays: vec![],
        };
        assert_eq!(with_own_relays(&bare, &own).relays, own);
        // what the sender gave is kept as it is
        let given = NodeAddr {
            relays: vec!["https://other.example/".into()],
            ..bare.clone()
        };
        assert_eq!(with_own_relays(&given, &own), given);
        let direct = NodeAddr {
            addrs: vec!["10.0.0.1:1".into()],
            ..bare
        };
        assert_eq!(with_own_relays(&direct, &own), direct);
    }

    fn delivery_at(level: &str, text: &str, auto_run: bool, effects: EffectGate) -> Delivery {
        Delivery {
            from: "n".into(),
            actor: None,
            level: level.into(),
            auto_run,
            effects,
            message: Message::request("", text),
        }
    }

    fn delivery(text: &str, auto_run: bool) -> Delivery {
        delivery_at(han_trust::PUBLIC, text, auto_run, EffectGate::Ask)
    }

    fn put(t: &mut TalkBox, d: Delivery) {
        t.take(d, String::new()).unwrap();
    }

    fn dropped(t: &TalkBox) -> u64 {
        match &t.rows()[0].1 {
            Row::TalkDropped(d) => d.dropped,
            _ => 0,
        }
    }

    #[test]
    fn each_level_has_its_own_room_and_what_needs_the_person_is_kept() {
        let mut t = TalkBox::default();
        // the public fills its own room with held requests; one more is refused, nothing goes
        for i in 0..MAX_PUBLIC_TALK_ITEMS {
            put(&mut t, delivery(&format!("p{i}"), false));
        }
        let full = t
            .take(delivery("one more", false), String::new())
            .unwrap_err();
        assert_eq!(
            full,
            Full {
                level: han_trust::PUBLIC.into(),
                quota: MAX_PUBLIC_TALK_ITEMS
            }
        );
        assert_eq!(dropped(&t), 0);
        // a contact still has all of its level's room; its held requests fill it, and then it hears busy too
        let contact = |text: &str| delivery_at(han_trust::CONTACT, text, false, EffectGate::Ask);
        let first = contact("c0");
        let first_id = first.message.id.clone();
        put(&mut t, first);
        for i in 1..MAX_LEVEL_TALK_ITEMS {
            put(&mut t, contact(&format!("c{i}")));
        }
        assert!(t.take(contact("c-more"), String::new()).is_err());
        assert_eq!(t.items.len(), MAX_PUBLIC_TALK_ITEMS + MAX_LEVEL_TALK_ITEMS);
        // once the person declined one, it is settled: the next contact message takes its place, counted
        t.find_mut(&first_id).unwrap().state = TalkState::Declined;
        put(&mut t, contact("c-next"));
        assert!(t.find(&first_id).is_none());
        assert_eq!(dropped(&t), 1);
        // the public's refusals never touched the contact level: every contact request is there, held
        assert!(t.take(delivery("again", false), String::new()).is_err());
        assert_eq!(
            t.items
                .iter()
                .filter(|i| i.level == han_trust::CONTACT && i.state == TalkState::Held)
                .count(),
            MAX_LEVEL_TALK_ITEMS
        );
    }

    #[test]
    fn the_oldest_settled_message_of_the_level_goes_first() {
        let mut t = TalkBox::default();
        let held = delivery("held", false);
        let held_id = held.message.id.clone();
        put(&mut t, held);
        let mut replies = Vec::new();
        for i in 1..MAX_PUBLIC_TALK_ITEMS {
            let request = Message::request("", "q");
            let mut d = delivery("", false);
            d.message = Message::reply(&request, &format!("r{i}"));
            replies.push(d.message.id.clone());
            put(&mut t, d);
        }
        put(&mut t, delivery("new", false));
        assert!(t.find(&held_id).is_some(), "a held request is never let go");
        assert!(t.find(&replies[0]).is_none(), "the oldest reply went");
        assert!(t.find(&replies[1]).is_some());
        assert_eq!(dropped(&t), 1);
        // a request that may run and has not started is not settled; once its session started, it is
        let mut t = TalkBox::default();
        let mut ids = Vec::new();
        for i in 0..MAX_PUBLIC_TALK_ITEMS {
            let d = delivery(&format!("run {i}"), true);
            ids.push(d.message.id.clone());
            put(&mut t, d);
        }
        assert!(t.take(delivery("more", true), String::new()).is_err());
        t.claim_work(&ids[5]).unwrap();
        assert!(
            t.take(delivery("more", true), String::new()).is_err(),
            "it is starting"
        );
        t.work_done(&ids[5], true);
        put(&mut t, delivery("more", true));
        assert!(t.find(&ids[5]).is_none());
    }

    #[test]
    fn a_new_question_of_the_front_door_replaces_its_oldest() {
        let mut t = TalkBox::default();
        let first = t
            .ask("own".into(), None, "q0".into(), String::new())
            .unwrap();
        for i in 1..MAX_LEVEL_TALK_ITEMS {
            t.ask("own".into(), None, format!("q{i}"), String::new())
                .unwrap();
        }
        let last = t
            .ask("own".into(), None, "newest".into(), String::new())
            .unwrap();
        assert!(t.find(&first).is_none() && t.find(&last).is_some());
        assert_eq!(t.items.len(), MAX_LEVEL_TALK_ITEMS);
    }

    #[test]
    fn a_message_id_is_taken_once() {
        let mut t = TalkBox::default();
        let d = delivery("x", true);
        put(&mut t, d.clone());
        put(&mut t, d);
        assert_eq!(t.rows().len(), 1);
    }

    fn terms(price: u64) -> Terms {
        Terms {
            price_micros: price,
            currency: "XHC".into(),
            due: None,
            criteria: "tests pass".into(),
        }
    }

    /// An accept of `quote` with `terms`, from node `from`.
    fn accept(from: &str, quote: &str, terms: Terms) -> Delivery {
        let mut message = Message::request("", "I accept");
        message.in_reply_to = Some(quote.into());
        message.terms = Some(terms);
        Delivery {
            from: from.into(),
            actor: None,
            level: "contact".into(),
            auto_run: false,
            effects: EffectGate::Ask,
            message,
        }
    }

    fn state_of(t: &TalkBox, id: &str) -> TalkState {
        t.find(id).unwrap().state
    }

    #[test]
    fn an_accept_of_this_nodes_quote_for_a_runnable_request_may_run() {
        let mut t = TalkBox::default();
        let d = delivery("fix the bug", false);
        let request = d.message.id.clone();
        put(&mut t, d);
        t.find_mut(&request)
            .unwrap()
            .quotes
            .push(("Q".repeat(22), terms(5)));

        // the quoted request is held: an accept of its quote is held too
        let a = accept("n", &"Q".repeat(22), terms(5));
        let held = a.message.id.clone();
        put(&mut t, a);
        assert_eq!(state_of(&t, &held), TalkState::Held);

        t.find_mut(&request).unwrap().state = TalkState::Runnable;
        // other terms, another quote, another sender: held
        for a in [
            accept("n", &"Q".repeat(22), terms(4)),
            accept("n", &"R".repeat(22), terms(5)),
            accept("other", &"Q".repeat(22), terms(5)),
        ] {
            let id = a.message.id.clone();
            put(&mut t, a);
            assert_eq!(state_of(&t, &id), TalkState::Held);
        }
        // the quote unchanged, from the node it went to: may run
        let a = accept("n", &"Q".repeat(22), terms(5));
        let ok = a.message.id.clone();
        put(&mut t, a);
        assert_eq!(state_of(&t, &ok), TalkState::Runnable);

        // the quoted request itself is not worked on: the accept is
        let e = t.claim_work(&request).unwrap_err();
        assert!(matches!(e, NodeError::Conflict { .. }), "{e:?}");
        t.claim_work(&ok).unwrap();
    }

    #[test]
    fn work_is_claimed_once_and_only_for_what_may_run_with_effects() {
        let mut t = TalkBox::default();
        let held = delivery("held", false);
        let held_id = held.message.id.clone();
        put(&mut t, held);
        let e = t.claim_work(&held_id).unwrap_err();
        assert!(matches!(e, NodeError::Conflict { .. }), "{e:?}");

        let mut deny = delivery("no effects", true);
        deny.effects = EffectGate::Deny;
        let deny_id = deny.message.id.clone();
        put(&mut t, deny);
        let e = t.claim_work(&deny_id).unwrap_err();
        assert!(matches!(e, NodeError::Denied { .. }), "{e:?}");

        let ok = delivery("go", true);
        let ok_id = ok.message.id.clone();
        put(&mut t, ok);
        t.claim_work(&ok_id).unwrap();
        // while it starts, and once it started, there is no second start
        assert!(t.claim_work(&ok_id).is_err());
        t.work_done(&ok_id, false);
        t.claim_work(&ok_id).unwrap();
        t.work_done(&ok_id, true);
        assert!(t.claim_work(&ok_id).is_err());
        assert!(t.find(&ok_id).unwrap().row().started);
    }

    #[test]
    fn a_bridge_claims_a_runnable_request_for_an_agent_once() {
        let mut t = TalkBox::default();
        let for_agent = |text: &str, auto_run: bool| {
            let mut d = delivery(text, auto_run);
            d.message.to = "echo".into();
            d
        };
        let held = for_agent("held", false);
        let held_id = held.message.id.clone();
        put(&mut t, held);
        let e = t.claim(&held_id).unwrap_err();
        assert!(matches!(e, NodeError::Invalid { .. }), "{e:?}");

        let front = delivery("for the front door", true);
        let front_id = front.message.id.clone();
        put(&mut t, front);
        let e = t.claim(&front_id).unwrap_err();
        assert!(matches!(e, NodeError::Invalid { .. }), "{e:?}");

        let ok = for_agent("go", true);
        let ok_id = ok.message.id.clone();
        put(&mut t, ok);
        t.claim(&ok_id).unwrap();
        let e = t.claim(&ok_id).unwrap_err();
        assert!(matches!(e, NodeError::Conflict { .. }), "{e:?}");
        assert!(t.find(&ok_id).unwrap().row().claimed);
        // claimed is in hand: no session starts on it, and it is not let go to make room
        assert!(t.claim_work(&ok_id).is_err());
        assert!(!t.find(&ok_id).unwrap().settled());

        // work that started is not claimed
        let worked = for_agent("worked", true);
        let worked_id = worked.message.id.clone();
        put(&mut t, worked);
        t.claim_work(&worked_id).unwrap();
        let e = t.claim(&worked_id).unwrap_err();
        assert!(matches!(e, NodeError::Conflict { .. }), "{e:?}");
    }

    #[test]
    fn a_question_for_the_person_needs_them_and_runs_nothing() {
        let mut t = TalkBox::default();
        let id = t
            .ask("own".into(), None, "accept?".into(), String::new())
            .unwrap();
        let rows = t.rows();
        let (facets, Row::Talk(row)) = &rows[0] else {
            panic!("a message")
        };
        assert!(facets.needs_me);
        assert_eq!(row.id, id);
        assert_eq!(row.state, TalkState::Ask);
        assert!(t.claim_work(&id).is_err());
    }
}
