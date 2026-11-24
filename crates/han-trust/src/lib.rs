//! `han-trust`: trust levels as data.
//!
//! A person's node keeps a [`TrustBook`]: named [`Level`]s, each a table of capabilities, and who sits at which
//! level (its own devices, contacts, the members of groups). Every incoming request is judged by [`TrustBook::decide`],
//! a pure function of the book, the peer's node id (the key its connection proved, never a name in a message), the
//! action and the spend so far. Six levels are built in (`blocked`, `public`, `contact`, `trusted`, `group`, `own`);
//! a book may change them or add its own.
//!
//! What a level does not allow is denied: there are no implicit grants. A message from someone else's agent is input,
//! never an instruction (R-24); this crate only decides whether it may arrive and whether it may start work on its own.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// How an outside effect (a push, a deploy, a payment) requested by a peer is gated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectGate {
    /// Never.
    Deny,
    /// Only with the owner's approval of the exact plan.
    Ask,
    /// As the space's Policy decides (a group).
    Policy,
}

/// What a peer at a level may do. Every member is required: a level states all of its capabilities.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Level {
    /// See the agent cards shared at this level.
    pub find: bool,
    /// Send requests to the agents shared at this level.
    pub message: bool,
    /// A request starts work on its own; otherwise it waits for the owner (or the front door) to accept it.
    pub auto_run: bool,
    /// Watch the sessions of shared agents.
    pub watch: bool,
    /// Steer them.
    pub steer: bool,
    /// Outside effects the peer's requests lead to.
    pub effects: EffectGate,
    /// Spend allowed on the peer's requests per day, in millionths of the owner's currency unit.
    pub spend_micros_per_day: u64,
    /// Requests accepted per minute from one peer at this level; 0 is none.
    pub requests_per_minute: u32,
}

/// The built-in level names.
pub const BLOCKED: &str = "blocked";
/// Anyone the book does not know.
pub const PUBLIC: &str = "public";
/// A person met by invite.
pub const CONTACT: &str = "contact";
/// A contact the owner trusts to start work.
pub const TRUSTED: &str = "trusted";
/// A fellow member of a group (a HAN space).
pub const GROUP: &str = "group";
/// The owner's own devices.
pub const OWN: &str = "own";

/// The six built-in levels, as a new book has them.
pub fn builtin_levels() -> BTreeMap<String, Level> {
    use EffectGate::{Ask, Deny, Policy};
    // name, [find, message, auto_run, watch, steer], effects, spend per day, requests per minute
    let rows: [(&str, [bool; 5], EffectGate, u64, u32); 6] = [
        (BLOCKED, [false, false, false, false, false], Deny, 0, 0),
        (PUBLIC, [true, true, false, false, false], Deny, 0, 6),
        (CONTACT, [true, true, false, false, false], Ask, 0, 30),
        (
            TRUSTED,
            [true, true, true, true, false],
            Ask,
            5_000_000,
            120,
        ),
        (
            GROUP,
            [true, true, true, true, true],
            Policy,
            20_000_000,
            600,
        ),
        (OWN, [true, true, true, true, true], Ask, u64::MAX, u32::MAX),
    ];
    rows.into_iter()
        .map(
            |(name, [find, message, auto_run, watch, steer], effects, spend, rate)| {
                let level = Level {
                    find,
                    message,
                    auto_run,
                    watch,
                    steer,
                    effects,
                    spend_micros_per_day: spend,
                    requests_per_minute: rate,
                };
                (name.to_owned(), level)
            },
        )
        .collect()
}

/// Someone the owner knows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Contact {
    /// Their actor, `@name:server`.
    pub actor: String,
    /// The node ids of their devices: the keys their connections prove.
    pub nodes: Vec<String>,
    /// The level they are at.
    pub level: String,
}

/// A person's trust book.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustBook {
    /// Every level by name: the built-in ones (possibly changed) and the owner's own.
    pub levels: BTreeMap<String, Level>,
    /// The owner's own devices.
    pub own: Vec<String>,
    /// Known people, by actor.
    pub contacts: BTreeMap<String, Contact>,
    /// The level a new contact made by invite starts at.
    pub invite_level: String,
}

impl Default for TrustBook {
    fn default() -> Self {
        TrustBook {
            levels: builtin_levels(),
            own: Vec::new(),
            contacts: BTreeMap::new(),
            invite_level: CONTACT.to_owned(),
        }
    }
}

/// Why a book is not valid.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BookError {
    /// A built-in level is missing.
    #[error("the built-in level {0} is missing")]
    MissingBuiltin(String),
    /// A level name outside the grammar.
    #[error("{0:?} is not a level name: 1 to 32 of a-z, 0-9 and -")]
    BadName(String),
    /// A contact, or the invite level, names a level the book does not have.
    #[error("unknown level {0:?}")]
    UnknownLevel(String),
    /// `blocked` was given a capability.
    #[error("the blocked level allows nothing")]
    BlockedAllows,
    /// The JSON is not a book.
    #[error("not a trust book: {0}")]
    Json(String),
}

fn name_ok(n: &str) -> bool {
    (1..=32).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl TrustBook {
    /// Parses and validates a book.
    pub fn from_json(text: &str) -> Result<Self, BookError> {
        let book: TrustBook =
            serde_json::from_str(text).map_err(|e| BookError::Json(e.to_string()))?;
        book.validate()?;
        Ok(book)
    }

    /// The book as JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    /// Checks the book: every built-in level present, names in grammar, every reference resolvable, and `blocked`
    /// allowing nothing.
    pub fn validate(&self) -> Result<(), BookError> {
        for b in [BLOCKED, PUBLIC, CONTACT, TRUSTED, GROUP, OWN] {
            if !self.levels.contains_key(b) {
                return Err(BookError::MissingBuiltin(b.to_owned()));
            }
        }
        if let Some(bad) = self.levels.keys().find(|n| !name_ok(n)) {
            return Err(BookError::BadName(bad.clone()));
        }
        if self.levels[BLOCKED] != builtin_levels()[BLOCKED] {
            return Err(BookError::BlockedAllows);
        }
        let named =
            std::iter::once(&self.invite_level).chain(self.contacts.values().map(|c| &c.level));
        if let Some(unknown) = named.into_iter().find(|l| !self.levels.contains_key(*l)) {
            return Err(BookError::UnknownLevel(unknown.clone()));
        }
        Ok(())
    }

    /// Adds or replaces a level of the owner's own.
    pub fn set_level(&mut self, name: &str, level: Level) -> Result<(), BookError> {
        if !name_ok(name) {
            return Err(BookError::BadName(name.to_owned()));
        }
        if name == BLOCKED && level != builtin_levels()[BLOCKED] {
            return Err(BookError::BlockedAllows);
        }
        self.levels.insert(name.to_owned(), level);
        Ok(())
    }

    /// Puts `actor`, on `nodes`, at `level`.
    pub fn set_contact(
        &mut self,
        actor: &str,
        nodes: Vec<String>,
        level: &str,
    ) -> Result<(), BookError> {
        if !self.levels.contains_key(level) {
            return Err(BookError::UnknownLevel(level.to_owned()));
        }
        self.contacts.insert(
            actor.to_owned(),
            Contact {
                actor: actor.to_owned(),
                nodes,
                level: level.to_owned(),
            },
        );
        Ok(())
    }

    /// The level of the peer whose connection proved `node`, and the actor the book knows it as. The owner's own
    /// devices are `own`; a node no contact lists is `public`; a node listed by two contacts takes the lower of the
    /// two (the one that allows less), so a shared device never gains by being shared.
    pub fn level_of(&self, node: &str) -> (&str, Option<&str>) {
        if self.own.iter().any(|n| n == node) {
            return (OWN, None);
        }
        let mut best: Option<(&str, &str)> = None;
        for c in self
            .contacts
            .values()
            .filter(|c| c.nodes.iter().any(|n| n == node))
        {
            let lower = match best {
                None => true,
                Some((l, _)) => self.rank(&c.level) < self.rank(l),
            };
            if lower {
                best = Some((c.level.as_str(), c.actor.as_str()));
            }
        }
        best.map_or((PUBLIC, None), |(l, a)| (l, Some(a)))
    }

    /// How much a level allows, to order levels: blocked is 0; otherwise one point per capability.
    fn rank(&self, name: &str) -> u32 {
        let Some(l) = self.levels.get(name) else {
            return 0;
        };
        [
            l.find,
            l.message,
            l.auto_run,
            l.watch,
            l.steer,
            l.effects != EffectGate::Deny,
        ]
        .into_iter()
        .map(u32::from)
        .sum()
    }

    /// The decision for one action of the peer whose connection proved `node`.
    pub fn decide(&self, node: &str, action: Action) -> Decision {
        let (name, actor) = self.level_of(node);
        let level = &self.levels[name];
        let (verdict, reason) = verdict(level, action);
        Decision {
            verdict,
            level: name.to_owned(),
            actor: actor.map(str::to_owned),
            reason,
        }
    }
}

/// What a peer asks to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// See an agent card.
    Find,
    /// Deliver a request to an agent.
    Message,
    /// Start work on a request without the owner accepting it first.
    Run,
    /// Watch a session.
    Watch,
    /// Steer a session.
    Steer,
    /// An outside effect a request led to.
    Effect,
    /// Spend `amount` micros, `spent` already spent today on this peer's requests.
    Spend {
        /// The amount asked for.
        amount: u64,
        /// The amount spent so far today.
        spent: u64,
    },
}

/// The answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Go ahead.
    Allow,
    /// Hold it for the owner (or the front door) to accept.
    Ask,
    /// Refuse it.
    Deny,
}

/// A decision and what it rests on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// The verdict.
    pub verdict: Verdict,
    /// The level the peer was judged at.
    pub level: String,
    /// The contact the peer is, when the book knows it.
    pub actor: Option<String>,
    /// Why, in a few words.
    pub reason: &'static str,
}

fn verdict(l: &Level, action: Action) -> (Verdict, &'static str) {
    use Verdict::{Allow, Ask, Deny};
    let yes = |b: bool, no: &'static str| if b { (Allow, "allowed") } else { (Deny, no) };
    match action {
        Action::Find => yes(l.find, "cards are not shared at this level"),
        Action::Message => yes(l.message, "requests are not accepted at this level"),
        Action::Run if !l.message => (Deny, "requests are not accepted at this level"),
        Action::Run if l.auto_run => (Allow, "allowed"),
        Action::Run => (Ask, "waits for the owner to accept"),
        Action::Watch => yes(l.watch, "sessions are not watched at this level"),
        Action::Steer => yes(l.steer, "sessions are not steered at this level"),
        Action::Effect => match l.effects {
            EffectGate::Deny => (Deny, "no outside effects at this level"),
            EffectGate::Ask => (Ask, "the owner approves the exact plan"),
            EffectGate::Policy => (Allow, "the space's Policy decides"),
        },
        Action::Spend { amount, spent } => {
            if spent.saturating_add(amount) <= l.spend_micros_per_day {
                (Allow, "within the daily limit")
            } else if l.spend_micros_per_day == 0 {
                (Deny, "no spending at this level")
            } else {
                (Ask, "over the daily limit: the owner decides")
            }
        }
    }
}

#[cfg(test)]
mod tests;
