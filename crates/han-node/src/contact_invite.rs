//! Contact invites: two people become contacts with no home in between.
//!
//! `ContactInvite` makes a ticket (`han1contact.` + base64url JSON) carrying this node's actor, node id,
//! addresses and relays, and a fresh secret; `node.db` keeps only the secret's hash, when the invite ends and how
//! many uses it has left. Whoever gets the ticket sends `ContactJoin`: their node files the inviter as a contact at
//! its book's invite level, then introduces itself over `han-talk/1` (an `introduce` message with the secret).
//! The inviter's node checks the secret ([`Inner::introduce`], han-talk's introductions hook) and files the
//! newcomer, on the node id their connection proved, at its own invite level. Which level that is stays each
//! person's choice (`InviteLevelSet`).

use std::sync::PoisonError;

use han_core::{PublicKey, base64url, grammar, ids};
use han_net::{NodeAddr, Transport};
use han_talk::{Message, Refusal};
use han_trust::{BLOCKED, Contact, TrustBook};
use serde::{Deserialize, Serialize};

use crate::api::{CallResult, NodeError};
use crate::db::NodeDb;
use crate::node::Inner;

/// The prefix of a contact invite's text.
pub const TICKET_PREFIX: &str = "han1contact.";
/// The `config` key under which the open invites are kept in `node.db`, as JSON.
const INVITES_KEY: &str = "contact-invites";
/// How long an invite lives by default, and at most.
const DEFAULT_TTL_SECS: u64 = 7 * 24 * 3600;
const MAX_TTL_SECS: u64 = 30 * 24 * 3600;
/// How many people may use one invite, at most.
const MAX_USES: u32 = 100;
/// The most invites open at once: making one more drops the one that ends first.
const MAX_OPEN_INVITES: usize = 256;

/// What a contact invite's text carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Ticket {
    v: u32,
    /// The inviter.
    actor: String,
    /// The inviter's node id.
    node: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    addrs: Vec<String>,
    #[serde(default)]
    relays: Vec<String>,
    /// The secret an introduction proves it has the invite with.
    secret: String,
    /// When it ends, in seconds since the epoch.
    expires: i64,
}

impl Ticket {
    fn to_text(&self) -> String {
        let json = serde_json::to_vec(self).expect("a ticket serializes");
        format!("{TICKET_PREFIX}{}", base64url::encode(&json))
    }

    fn parse(text: &str) -> Result<Ticket, NodeError> {
        let bad = || NodeError::invalid("not a contact invite (han1contact.…)");
        let body = text.trim().strip_prefix(TICKET_PREFIX).ok_or_else(bad)?;
        let bytes = base64url::decode(body).map_err(|_| bad())?;
        let t: Ticket = serde_json::from_slice(&bytes).map_err(|_| bad())?;
        if t.v != 1
            || !grammar::is_actor_id(&t.actor)
            || PublicKey::from_base64url(&t.node).is_err()
            || t.secret.is_empty()
        {
            return Err(bad());
        }
        Ok(t)
    }
}

/// An open invite as `node.db` keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Open {
    /// `sha256_hex` of the secret.
    hash: String,
    expires: i64,
    uses: u32,
}

fn load_open(db: &NodeDb) -> Result<Vec<Open>, NodeError> {
    match db
        .config(INVITES_KEY)
        .map_err(|e| NodeError::unavailable(e.to_string()))?
    {
        Some(text) => serde_json::from_str(&text)
            .map_err(|e| NodeError::invalid(format!("node.db {INVITES_KEY}: {e}"))),
        None => Ok(Vec::new()),
    }
}

fn save_open(db: &NodeDb, open: &[Open]) -> Result<(), NodeError> {
    let text = serde_json::to_string(open).expect("invites serialize");
    db.set_config(INVITES_KEY, &text)
        .map_err(|e| NodeError::unavailable(e.to_string()))
}

/// `actor` with `-n` after its name: `@bob:server` is `@bob-2:server`.
fn numbered(actor: &str, n: u32) -> Option<String> {
    let (name, server) = actor.strip_prefix('@')?.split_once(':')?;
    let suffix = format!("-{n}");
    let keep = name.len().min(64 - suffix.len());
    Some(format!("@{}{suffix}:{server}", &name[..keep]))
}

/// Files the peer `node`, who calls themselves `actor`, in `book` at `level` and returns the actor it is filed
/// as. A node a contact lists already is that contact, now at `level` (one the person blocked stays blocked and
/// is refused). A name the book (or the person) has for someone else is numbered: the node, not the name, is who
/// they are.
fn file_contact(
    book: &mut TrustBook,
    own_actor: &str,
    actor: &str,
    node: &str,
    level: &str,
) -> Result<String, NodeError> {
    if book.own.iter().any(|n| n == node) {
        return Err(NodeError::invalid("that is one of your own devices"));
    }
    let known = book
        .contacts
        .values()
        .find(|c| c.nodes.iter().any(|n| n == node))
        .map(|c| (c.actor.clone(), c.level.clone(), c.nodes.clone()));
    if let Some((filed, was, nodes)) = known {
        if was == BLOCKED {
            return Err(NodeError::denied(format!("{filed} is blocked")));
        }
        book.set_contact(&filed, nodes, level)
            .map_err(|e| NodeError::invalid(e.to_string()))?;
        return Ok(filed);
    }
    let taken = |a: &str| a == own_actor || book.contacts.contains_key(a);
    let filed = if taken(actor) {
        (2..1000)
            .filter_map(|n| numbered(actor, n))
            .find(|a| !taken(a))
            .ok_or_else(|| NodeError::conflict(format!("no free name for {actor}")))?
    } else {
        actor.to_owned()
    };
    book.set_contact(&filed, vec![node.to_owned()], level)
        .map_err(|e| NodeError::invalid(e.to_string()))?;
    Ok(filed)
}

impl<T: Transport> Inner<T> {
    /// `ContactInvite`: a ticket for `uses` people (default 1) that lives `ttl_secs` (default 7 days).
    pub(crate) fn contact_invite(
        &self,
        ttl_secs: Option<u64>,
        uses: Option<u32>,
    ) -> Result<CallResult, NodeError> {
        let ttl = ttl_secs.unwrap_or(DEFAULT_TTL_SECS);
        if ttl == 0 || ttl > MAX_TTL_SECS {
            return Err(NodeError::invalid("ttl_secs: 1 second to 30 days"));
        }
        let uses = uses.unwrap_or(1);
        if !(1..=MAX_USES).contains(&uses) {
            return Err(NodeError::invalid("uses: 1 to 100"));
        }
        let now = self.now_secs();
        let secret = han_talk::new_id();
        let expires = now.saturating_add(i64::try_from(ttl).unwrap_or(i64::MAX));
        {
            // the book's lock orders every change of the open invites
            let _book = self.book.lock().unwrap_or_else(PoisonError::into_inner);
            let mut open = load_open(&self.db)?;
            open.retain(|o| o.expires > now);
            open.sort_by_key(|o| std::cmp::Reverse(o.expires));
            open.truncate(MAX_OPEN_INVITES - 1);
            open.push(Open {
                hash: ids::sha256_hex(secret.as_bytes()),
                expires,
                uses,
            });
            save_open(&self.db, &open)?;
        }
        let addr = self.transport.addr();
        let ticket = Ticket {
            v: 1,
            actor: self.cfg.actor.clone(),
            node: addr.node,
            // a relay and the node id are enough to be found (and keep the text short and the person's own
            // addresses out of it); with no relay, the direct addresses are the only way
            addrs: if addr.relays.is_empty() {
                addr.addrs
            } else {
                Vec::new()
            },
            relays: addr.relays,
            secret,
            expires,
        };
        Ok(CallResult::Ticket {
            text: ticket.to_text(),
        })
    }

    /// han-talk's introductions hook: `peer` (the node id its connection proved), who calls themselves `actor`,
    /// uses the invite whose secret is `secret`. A valid invite loses a use and `peer` becomes a contact at the
    /// book's invite level.
    pub(crate) fn introduce(&self, peer: &str, actor: &str, secret: &str) -> Result<(), Refusal> {
        let now = self.now_secs();
        let hash = ids::sha256_hex(secret.as_bytes());
        self.change_book(|book| {
            let mut open = load_open(&self.db)?;
            open.retain(|o| o.expires > now);
            let i = open
                .iter()
                .position(|o| o.hash == hash)
                .ok_or_else(|| NodeError::denied("no such invite, or it has ended"))?;
            open[i].uses -= 1;
            if open[i].uses == 0 {
                open.remove(i);
            }
            save_open(&self.db, &open)?;
            let level = book.invite_level.clone();
            file_contact(book, &self.cfg.actor, actor, peer, &level).map(drop)
        })
        .map_err(|e| {
            let code = if e.code() == "denied" { "denied" } else { "invalid" };
            Refusal::new(code, e.to_string())
        })
    }

    /// `ContactJoin`: files the inviter at the book's invite level, then introduces this node to theirs. When the
    /// introduction fails, the book is as it was.
    pub(crate) async fn contact_join(&self, text: &str) -> Result<CallResult, NodeError> {
        let t = Ticket::parse(text)?;
        if t.expires <= self.now_secs() {
            return Err(NodeError::invalid(
                "this invite has ended: ask for a new one",
            ));
        }
        if t.actor == self.cfg.actor && self.book().own.contains(&t.node) {
            return Err(NodeError::invalid("this is your own invite"));
        }
        let mut filed = String::new();
        let mut before: Option<Contact> = None;
        self.change_book(|book| {
            let level = book.invite_level.clone();
            let was = book
                .contacts
                .values()
                .find(|c| c.nodes.contains(&t.node))
                .cloned();
            filed = file_contact(book, &self.cfg.actor, &t.actor, &t.node, &level)?;
            before = was;
            Ok(())
        })?;
        let to = NodeAddr {
            node: t.node.clone(),
            addrs: t.addrs,
            relays: t.relays,
        };
        let hello = Message::introduce(&self.cfg.actor, &t.secret);
        if let Err(e) = self.talk_to(&[to], &hello).await {
            let undo = self.change_book(|book| {
                match before.take() {
                    Some(c) => {
                        book.contacts.insert(c.actor.clone(), c);
                    }
                    None => {
                        book.contacts.remove(&filed);
                    }
                }
                Ok(())
            });
            if let Err(u) = undo {
                tracing::warn!("contact invite: undoing {filed}: {u}");
            }
            return Err(e);
        }
        Ok(CallResult::Contact {
            actor: filed,
            node: t.node,
        })
    }

    /// `InviteLevelSet`.
    pub(crate) fn invite_level_set(&self, level: &str) -> Result<CallResult, NodeError> {
        self.change_book(|book| {
            if !book.levels.contains_key(level) {
                return Err(NodeError::invalid(format!("the book has no level {level:?}")));
            }
            book.invite_level = level.to_owned();
            Ok(())
        })?;
        Ok(CallResult::Done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use han_trust::{CONTACT, TRUSTED};

    const A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const B: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    #[test]
    fn a_ticket_reads_back_as_it_was_written_and_nothing_else_reads_as_one() {
        let t = Ticket {
            v: 1,
            actor: "@lars:p2p.han.arpa".into(),
            node: han_core::SigningKey::from_seed([7; 32])
                .public_key()
                .to_base64url(),
            addrs: vec!["192.168.1.2:4433".into()],
            relays: vec!["https://relay.example/".into()],
            secret: han_talk::new_id(),
            expires: 1_900_000_000,
        };
        assert_eq!(Ticket::parse(&t.to_text()).unwrap(), t);
        assert_eq!(Ticket::parse(&format!("  {}\n", t.to_text())).unwrap(), t);
        assert!(Ticket::parse("han1home.abc").is_err());
        assert!(Ticket::parse("han1contact.!!!").is_err());
        let mut bad = t.clone();
        bad.actor = "lars".into();
        assert!(Ticket::parse(&bad.to_text()).is_err());
    }

    #[test]
    fn a_name_someone_else_has_is_numbered_and_a_known_node_keeps_its_name() {
        let mut book = TrustBook::default();
        book.set_contact("@bob:x.arpa", vec![A.into()], CONTACT)
            .unwrap();
        // the same device: the contact it is, raised to the invite's level
        assert_eq!(
            file_contact(&mut book, "@me:x.arpa", "@robert:x.arpa", A, TRUSTED).unwrap(),
            "@bob:x.arpa"
        );
        assert_eq!(book.contacts["@bob:x.arpa"].level, TRUSTED);
        // another device calling itself bob, or calling itself what the person is called
        assert_eq!(
            file_contact(&mut book, "@me:x.arpa", "@bob:x.arpa", B, TRUSTED).unwrap(),
            "@bob-2:x.arpa"
        );
        let mut book = TrustBook::default();
        assert_eq!(
            file_contact(&mut book, "@me:x.arpa", "@me:x.arpa", B, TRUSTED).unwrap(),
            "@me-2:x.arpa"
        );
    }

    #[test]
    fn a_blocked_device_is_not_filed_again_by_an_invite() {
        let mut book = TrustBook::default();
        book.set_contact("@eve:x.arpa", vec![A.into()], BLOCKED)
            .unwrap();
        assert!(file_contact(&mut book, "@me:x.arpa", "@eve:x.arpa", A, TRUSTED).is_err());
        assert_eq!(book.contacts["@eve:x.arpa"].level, BLOCKED);
    }
}
