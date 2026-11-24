//! Messages between people's nodes on the node (`han-talk/1`, round 33): the trust book kept in `node.db`, the
//! messages the `Talk` view shows, the `Contacts` view, the commands that send, accept, decline and reply, and
//! the contacts an invite makes. None of it needs a home: two nodes that can reach each other talk directly.
//!
//! The book is the one source of who is what: han-talk judges every incoming message by it (the key the
//! connection proved, never a name in the message), and every change of it is kept in `node.db` first.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, PoisonError, Weak};

use han_core::json::{self, Value};
use han_core::policy::{Body, PolicyEntry};
use han_core::{LogRecord, PublicKey, grammar};
use han_net::{Client, NodeAddr, Transport};
use han_seq::time::format_time;
use han_talk::{Accepted, Delivery, Inbox, Kind, Message, TalkError};
use han_trust::{BookError, EffectGate, Level, TrustBook};
use tokio::task::JoinHandle;

use crate::api::{
    CallResult, Command, ContactRow, Facets, NodeError, Row, TalkDroppedRow, TalkRow, TalkState,
    TalkTerms, TrustBookInfo, TrustEffects, TrustLevel,
};
use crate::db::NodeDb;
use crate::node::Inner;

/// The `config` key under which the trust book is kept in `node.db`, as JSON.
pub(crate) const BOOK_KEY: &str = "trust-book";

/// The most messages the `Talk` view holds; the oldest go first, counted.
pub const MAX_TALK_ITEMS: usize = 1000;

/// A message another node sent, as the node keeps it.
#[derive(Clone, Debug)]
pub(crate) struct TalkItem {
    /// The arrival number.
    n: u64,
    from: String,
    actor: Option<String>,
    level: String,
    auto_run: bool,
    pub state: TalkState,
    pub message: Message,
    at: String,
    pub replied: bool,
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
            state: self.state,
            to: m.to.clone(),
            text: m.text.clone(),
            in_reply_to: m.in_reply_to.clone(),
            terms: m.terms.as_ref().map(|t| TalkTerms {
                price_micros: t.price_micros,
                currency: t.currency.clone(),
                due: t.due,
                criteria: t.criteria.clone(),
            }),
            deadline: m.deadline,
            at: self.at.clone(),
            replied: self.replied,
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
}

/// What the `Talk` and `Contacts` views show: the messages that arrived (at most [`MAX_TALK_ITEMS`]) and the
/// contacts of the book.
#[derive(Default)]
pub(crate) struct TalkBox {
    items: VecDeque<TalkItem>,
    next: u64,
    dropped: u64,
    contacts: Vec<ContactRow>,
}

impl TalkBox {
    /// Takes a message that arrived at `at`. A message whose id is held already is not taken twice.
    fn take(&mut self, d: Delivery, at: String) {
        if self.items.iter().any(|i| i.message.id == d.message.id) {
            return;
        }
        let state = match d.message.kind {
            Kind::Reply => TalkState::Reply,
            Kind::Request if d.auto_run => TalkState::Runnable,
            Kind::Request => TalkState::Held,
        };
        self.next += 1;
        self.items.push_back(TalkItem {
            n: self.next,
            from: d.from,
            actor: d.actor,
            level: d.level,
            auto_run: d.auto_run,
            state,
            message: d.message,
            at,
            replied: false,
        });
        while self.items.len() > MAX_TALK_ITEMS {
            self.items.pop_front();
            self.dropped += 1;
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
                    needs_me: i.state == TalkState::Held,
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
        effects: match l.effects {
            EffectGate::Deny => TrustEffects::Deny,
            EffectGate::Ask => TrustEffects::Ask,
            EffectGate::Policy => TrustEffects::Policy,
        },
        spend_micros_per_day: l.spend_micros_per_day,
        requests_per_minute: l.requests_per_minute,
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
    }
}

fn book_info(book: &TrustBook) -> TrustBookInfo {
    TrustBookInfo {
        levels: book
            .levels
            .iter()
            .map(|(name, l)| (name.clone(), level_to_api(l)))
            .collect(),
        own: book.own.clone(),
        contacts: contact_rows(book),
        invite_level: book.invite_level.clone(),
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

/// The node ids of the valid Ed25519 keys a profile space's records name (a passkey is no node). What the home
/// says is taken as it is, as for the rest of a profile read this way.
fn profile_nodes(items: &[Value]) -> Vec<String> {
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

/// Moves the messages han-talk took into the `Talk` view, until the node is gone.
pub(crate) fn spawn_pump<T: Transport>(inner: Weak<Inner<T>>, mut inbox: Inbox) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(d) = inbox.recv().await {
            let Some(inner) = inner.upgrade() else { return };
            let at = format_time(inner.now_secs());
            inner.engine().talk_change(|t| t.take(d, at));
        }
    })
}

impl<T: Transport> Inner<T> {
    /// The trust book in force.
    pub(crate) fn book(&self) -> TrustBook {
        self.book
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Changes the trust book: checks the result, keeps it in `node.db`, and hands it to han-talk and the
    /// `Contacts` view. Nothing changes when `change` fails or the result is not a valid book.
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
        self.engine().talk_change(|t| t.set_contacts(&next));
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

    /// A `join` signal of `space`: whoever joined by an invite of a space this node's person owns becomes a
    /// contact at the invite level.
    pub(crate) fn contact_from_join(
        self: &Arc<Self>,
        client: &Arc<Client<T::Conn>>,
        space: &str,
        actor: &str,
    ) {
        if self.engine().role_is(space, &self.cfg.actor, "owner") {
            self.contact_from_profile(Arc::clone(client), actor.to_owned());
        }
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
    async fn talk_to(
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
        for to in targets {
            match talk.send(to, message).await {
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
        self.engine()
            .talk()
            .find(id)
            .cloned()
            .ok_or_else(|| NodeError::not_found(format!("no message {id}")))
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
            Command::TrustBookGet => Ok(CallResult::TrustBook {
                book: book_info(&self.book()),
            }),
            Command::TalkSend {
                to,
                addrs,
                relays,
                agent,
                text,
            } => {
                let targets: Vec<NodeAddr> = if to.starts_with('@') {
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
                let message = Message::request(agent.as_deref().unwrap_or_default(), &text);
                let accepted = self.talk_to(&targets, &message).await?;
                Ok(CallResult::TalkSent {
                    id: message.id,
                    held: accepted.held,
                })
            }
            Command::TalkAccept { id } => self.engine().talk_change(|t| {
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
                self.engine().talk_change(|t| {
                    if let Some(i) = t.find_mut(&id)
                        && i.state == TalkState::Held
                    {
                        i.state = TalkState::Declined;
                        i.replied = true;
                    }
                });
                Ok(CallResult::Done)
            }
            Command::TalkReply { id, text } => {
                let item = self.talk_item(&id)?;
                if item.message.kind != Kind::Request {
                    return Err(NodeError::invalid("only a request is replied to"));
                }
                let reply = Message::reply(&item.message, &text);
                let accepted = self.talk_to(&[item.sender()], &reply).await?;
                self.engine().talk_change(|t| {
                    if let Some(i) = t.find_mut(&id) {
                        i.replied = true;
                    }
                });
                Ok(CallResult::TalkSent {
                    id: reply.id,
                    held: accepted.held,
                })
            }
            other => Err(NodeError::invalid(format!(
                "not a trust book or talk command: {other:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delivery(id_text: &str, auto_run: bool) -> Delivery {
        Delivery {
            from: "n".into(),
            actor: None,
            level: "public".into(),
            auto_run,
            message: Message::request("", id_text),
        }
    }

    #[test]
    fn the_talk_box_is_bounded_and_counts_what_it_lets_go() {
        let mut t = TalkBox::default();
        for i in 0..MAX_TALK_ITEMS + 3 {
            t.take(delivery(&format!("m{i}"), i % 2 == 0), String::new());
        }
        let rows = t.rows();
        assert_eq!(rows.len(), MAX_TALK_ITEMS + 1);
        let Row::TalkDropped(d) = &rows[0].1 else {
            panic!("the dropped row comes first")
        };
        assert_eq!(d.dropped, 3);
        let Row::Talk(first) = &rows[1].1 else {
            panic!("a message")
        };
        assert_eq!(first.text, "m3");
        assert_eq!(first.state, TalkState::Held);
    }

    #[test]
    fn a_message_id_is_taken_once() {
        let mut t = TalkBox::default();
        let d = delivery("x", true);
        t.take(d.clone(), String::new());
        t.take(d, String::new());
        assert_eq!(t.rows().len(), 1);
    }
}
