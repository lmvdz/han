//! The directory plug-in point: where cards are published, withdrawn, looked up by key and searched.
//!
//! # Contract
//!
//! Every [`Directory`] keeps at most one entry per key `(node, name)`: a card, or a tombstone left by a
//! [`Removal`]. Entries are ordered by key (byte order of `node`, then of `name`).
//!
//! * [`Directory::publish`] stores a card when its key is new, or when its `updated` is later than the entry held
//!   (card or tombstone). Publishing the identical card again is `Ok(false)`; anything else at the same or an
//!   earlier time is [`DirError::Stale`]. A new key beyond [`MAX_ENTRIES_PER_NODE`] for its node first evicts that
//!   node's oldest tombstone, and is [`DirError::Limit`] when there is none; a new key when the directory holds
//!   its capacity is [`DirError::Full`].
//! * [`Directory::remove`] replaces a card with a tombstone when the removal's `at` is at or after the card's
//!   `updated` (`Ok(true)`), else [`DirError::Stale`]. A removal for a tombstone or an unknown key is `Ok(false)`;
//!   it leaves a tombstone at the later time when there is room.
//! * [`Directory::lookup`] returns the cards of a node (all of them: at most [`MAX_ENTRIES_PER_NODE`]) or the
//!   first [`MAX_LOOKUP`] cards claiming an owner, in key order. Lookups by node are index lookups.
//! * [`Directory::search`] returns, in key order and strictly after the cursor, the cards whose
//!   [search tokens](crate::card::AgentCard::search_tokens) include every token of the query; a query with no
//!   tokens matches every card. A page holds at most `min(limit, MAX_PAGE)` cards; `next` is the cursor of the
//!   following page, `None` at the end.
//!
//! A directory stores what it is given: it does not check who publishes (a [`SignedCard`] and a [`Removal`] are
//! verified by construction), nor visibility. Those are the network boundary's, [`crate::DirectoryService`].
//! [`crate::conformance::run`] checks an implementation against this contract.

use han_core::grammar::is_actor_id;
use han_core::sign::is_node_id;

use crate::card::{MAX_NAME_BYTES, MAX_TOKEN_BYTES, Removal, SignedCard, tokens};

/// Entries (cards and tombstones) one node may hold in a directory.
pub const MAX_ENTRIES_PER_NODE: usize = 64;
/// The most cards a lookup by owner returns.
pub const MAX_LOOKUP: usize = 200;
/// The most cards a search page holds.
pub const MAX_PAGE: usize = 100;
/// The most tokens a query has.
pub const MAX_QUERY_TOKENS: usize = 8;
/// The longest query, in bytes.
pub const MAX_QUERY_BYTES: usize = 256;
/// The entries a directory holds unless configured otherwise.
pub const DEFAULT_CAPACITY: usize = 1_000_000;

/// Why a directory refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DirError {
    /// A malformed card, removal, query, cursor or key.
    #[error("invalid: {0}")]
    Invalid(String),
    /// The directory holds a newer entry for the key.
    #[error("stale: a newer entry is held")]
    Stale,
    /// The requester may not do this.
    #[error("denied: {0}")]
    Denied(String),
    /// Over a per-node bound.
    #[error("limit: {0}")]
    Limit(String),
    /// The directory holds its capacity.
    #[error("full: the directory holds as many entries as it may")]
    Full,
    /// Storage or the network failed.
    #[error("unavailable: {0}")]
    Unavailable(String),
}

impl DirError {
    /// The wire code: `invalid`, `stale`, `denied`, `limit`, `full` or `unavailable`.
    pub fn code(&self) -> &'static str {
        match self {
            DirError::Invalid(_) => "invalid",
            DirError::Stale => "stale",
            DirError::Denied(_) => "denied",
            DirError::Limit(_) => "limit",
            DirError::Full => "full",
            DirError::Unavailable(_) => "unavailable",
        }
    }

    /// The error a wire `code` and `message` stand for; an unknown code is [`DirError::Unavailable`].
    pub fn from_wire(code: &str, message: &str) -> Self {
        match code {
            "invalid" => DirError::Invalid(message.to_owned()),
            "stale" => DirError::Stale,
            "denied" => DirError::Denied(message.to_owned()),
            "limit" => DirError::Limit(message.to_owned()),
            "full" => DirError::Full,
            _ => DirError::Unavailable(format!("{code}: {message}")),
        }
    }
}

impl From<crate::card::CardError> for DirError {
    fn from(e: crate::card::CardError) -> Self {
        DirError::Invalid(e.to_string())
    }
}

/// What to look up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// The cards a node serves.
    Node(String),
    /// The cards claiming an owner.
    Owner(String),
}

impl Lookup {
    /// Refuses a node that is not a node id and an owner that is not an actor id.
    pub fn check(&self) -> Result<(), DirError> {
        match self {
            Lookup::Node(n) if !is_node_id(n) => Err(DirError::Invalid("node: a node id".into())),
            Lookup::Owner(o) if !is_actor_id(o) => {
                Err(DirError::Invalid("owner: an actor id".into()))
            }
            _ => Ok(()),
        }
    }

    /// Whether `card` answers this lookup.
    pub fn matches(&self, card: &SignedCard) -> bool {
        match self {
            Lookup::Node(n) => card.card().node == *n,
            Lookup::Owner(o) => card.card().owner == *o,
        }
    }
}

/// A search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// Words to match, split as card tokens are; at most [`MAX_QUERY_TOKENS`] tokens of at most
    /// [`MAX_TOKEN_BYTES`] bytes in [`MAX_QUERY_BYTES`].
    pub text: String,
    /// The page size wanted: 1 or more; above [`MAX_PAGE`] is taken as [`MAX_PAGE`].
    pub limit: usize,
    /// The `next` of the previous page, or `None` for the first.
    pub cursor: Option<String>,
}

/// A checked query.
pub(crate) struct Plan {
    /// The distinct tokens, sorted.
    pub tokens: Vec<String>,
    /// The page size.
    pub limit: usize,
    /// Results come strictly after this key.
    pub after: Option<(String, String)>,
}

impl Query {
    /// The first page of `text`, `limit` cards per page.
    pub fn new(text: &str, limit: usize) -> Self {
        Query {
            text: text.to_owned(),
            limit,
            cursor: None,
        }
    }

    /// The page after `page`'s, if there is one.
    pub fn after(&self, page: &Page) -> Option<Self> {
        page.next.as_ref().map(|c| Query {
            cursor: Some(c.clone()),
            ..self.clone()
        })
    }

    pub(crate) fn plan(&self) -> Result<Plan, DirError> {
        if self.text.len() > MAX_QUERY_BYTES {
            return Err(DirError::Invalid("query over 256 bytes".into()));
        }
        let mut toks: Vec<String> = tokens(&self.text).collect();
        toks.sort();
        toks.dedup();
        if toks.len() > MAX_QUERY_TOKENS || toks.iter().any(|t| t.len() > MAX_TOKEN_BYTES) {
            return Err(DirError::Invalid(
                "query: at most 8 tokens of at most 32 bytes".into(),
            ));
        }
        if self.limit == 0 {
            return Err(DirError::Invalid("limit: 1 or more".into()));
        }
        let after = self.cursor.as_deref().map(parse_cursor).transpose()?;
        Ok(Plan {
            tokens: toks,
            limit: self.limit.min(MAX_PAGE),
            after,
        })
    }
}

/// The cursor after `card`: its node (43 characters) followed by its name.
pub(crate) fn cursor_of(card: &SignedCard) -> String {
    let (node, name) = card.key();
    format!("{node}{name}")
}

fn parse_cursor(c: &str) -> Result<(String, String), DirError> {
    let bad = || DirError::Invalid("cursor".into());
    let (node, name) = c.split_at_checked(43).ok_or_else(bad)?;
    let name_ok = name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    if !is_node_id(node) || !name_ok {
        return Err(bad());
    }
    Ok((node.to_owned(), name.to_owned()))
}

/// One page of search results.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// The cards, in key order.
    pub cards: Vec<SignedCard>,
    /// The cursor of the next page; `None` when this is the last.
    pub next: Option<String>,
}

impl Page {
    /// A page from up to `limit + 1` matches in key order: the extra one only says that more follow.
    pub(crate) fn from_matches(mut cards: Vec<SignedCard>, limit: usize) -> Self {
        let more = cards.len() > limit;
        cards.truncate(limit);
        let next = if more {
            cards.last().map(cursor_of)
        } else {
            None
        };
        Page { cards, next }
    }
}

/// Where cards are published and found. See the [module documentation](self) for the contract every
/// implementation keeps.
pub trait Directory: Send + Sync {
    /// Stores `card`; `Ok(true)` when the directory changed.
    fn publish(&self, card: &SignedCard) -> impl Future<Output = Result<bool, DirError>> + Send;

    /// Withdraws a card; `Ok(true)` when a card was replaced by a tombstone.
    fn remove(&self, removal: &Removal) -> impl Future<Output = Result<bool, DirError>> + Send;

    /// The cards of a node or an owner, in key order.
    fn lookup(
        &self,
        key: &Lookup,
    ) -> impl Future<Output = Result<Vec<SignedCard>, DirError>> + Send;

    /// One page of the cards matching a query.
    fn search(&self, query: &Query) -> impl Future<Output = Result<Page, DirError>> + Send;
}

/// The entry a directory holds for a key: its time, and the card's canonical JSON unless it is a tombstone.
pub(crate) struct Held<'a> {
    pub time: i64,
    pub raw: Option<&'a str>,
}

/// What a write does to the entry of its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Leave it.
    Keep,
    /// Write the new entry.
    Write,
}

/// The publish rule: a later card replaces, the identical card is a no-op, anything else is stale.
pub(crate) fn publish_step(held: Option<Held<'_>>, card: &SignedCard) -> Result<Step, DirError> {
    let t = card.card().updated_epoch();
    match held {
        None => Ok(Step::Write),
        Some(h) if t > h.time => Ok(Step::Write),
        Some(h) if t == h.time && h.raw == Some(card.as_json()) => Ok(Step::Keep),
        Some(_) => Err(DirError::Stale),
    }
}

/// The remove rule, and whether a card goes.
pub(crate) fn remove_step(
    held: Option<Held<'_>>,
    removal: &Removal,
) -> Result<(Step, bool), DirError> {
    let at = removal.at_epoch();
    match held {
        None => Ok((Step::Write, false)),
        Some(Held { time, raw: Some(_) }) if at >= time => Ok((Step::Write, true)),
        Some(Held { raw: Some(_), .. }) => Err(DirError::Stale),
        Some(Held { time, raw: None }) if at > time => Ok((Step::Write, false)),
        Some(Held { raw: None, .. }) => Ok((Step::Keep, false)),
    }
}

/// Room for a new key: what the directory must do first, given the node's entry count, whether it has a
/// tombstone to evict, and the directory's size and capacity.
pub(crate) fn room(
    node_entries: usize,
    has_tombstone: bool,
    total: usize,
    capacity: usize,
) -> Result<bool, DirError> {
    if node_entries >= MAX_ENTRIES_PER_NODE {
        if has_tombstone {
            Ok(true)
        } else {
            Err(DirError::Limit(format!(
                "a node holds at most {MAX_ENTRIES_PER_NODE} cards"
            )))
        }
    } else if total >= capacity {
        Err(DirError::Full)
    } else {
        Ok(false)
    }
}
