//! Messages between people's nodes (`han-talk/1`) and the trust book that judges them, as the node API shows
//! them: the `Contacts` and `Talk` views, and the book `TrustBookGet` returns.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// How an outside effect (a push, a deploy, a payment) requested by a peer is gated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum TrustEffects {
    /// Never.
    Deny,
    /// Only with the owner's approval of the exact plan.
    Ask,
    /// As the space's Policy decides (a group).
    Policy,
}

/// What a peer at a level may do. Every member is required: a level states all of its capabilities.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct TrustLevel {
    /// See the agent cards shared at this level.
    pub find: bool,
    /// Send requests to the agents shared at this level.
    pub message: bool,
    /// A request starts work on its own; otherwise it is held until the person accepts it.
    pub auto_run: bool,
    /// Watch the sessions of shared agents.
    pub watch: bool,
    /// Steer them.
    pub steer: bool,
    /// Outside effects the peer's requests lead to.
    pub effects: TrustEffects,
    /// Spend allowed on the peer's requests per day, in millionths of the owner's currency unit.
    pub spend_micros_per_day: u64,
    /// Requests accepted per minute from one peer at this level; 0 is none.
    pub requests_per_minute: u32,
    /// Questions the front door may put to the person per day about one peer's requests (`TalkAsk`); at `public`,
    /// of all unknown peers together. 0 is none.
    pub asks_per_day: u32,
}

/// Someone the person knows, at a trust level (a row of the `Contacts` view).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ContactRow {
    /// Orders and identifies the row: the actor.
    pub key: String,
    /// Their actor, `@name:server`.
    pub actor: String,
    /// The node ids of their devices: the keys their connections prove.
    pub nodes: Vec<String>,
    /// The level they are at.
    pub level: String,
}

/// The person's trust book: the levels, their own devices, their contacts and the level an invite gives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct TrustBookInfo {
    /// Every level by name: the built-in ones (`blocked`, `public`, `contact`, `trusted`, `group`, `own`),
    /// possibly changed, and the person's own.
    pub levels: BTreeMap<String, TrustLevel>,
    /// The node ids of the person's own devices (this node's among them).
    pub own: Vec<String>,
    /// The contacts, by actor.
    pub contacts: Vec<ContactRow>,
    /// The level a contact made by an invite starts at.
    pub invite_level: String,
    /// The node ids of the devices of fellow members: people and agents holding an owner or member role in a
    /// space where the person does too. They are at `group` at least (a contact at a level that allows less is
    /// raised to it; `blocked` stays blocked), so their requests may start work here on their own.
    pub fellows: Vec<String>,
}

/// Where a message that arrived stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum TalkState {
    /// A request that waits for the person to accept it (`TalkAccept`) or decline it (`TalkDecline`).
    Held,
    /// A request the addressed agent may start on: its sender's level lets it run on its own, or the person
    /// accepted it.
    Runnable,
    /// A request the person declined; the sender was told.
    Declined,
    /// A reply to a request: nothing to run.
    Reply,
    /// A question the person's front door asks the person (`TalkAsk`): nothing to run, nothing sent to anyone.
    /// `in_reply_to` names the message it is about.
    Ask,
    /// Someone used one of the person's contact invites (`ContactInvite`) and is now a contact: the text is
    /// their actor. Nothing to run.
    Joined,
}

/// What a message quotes, or the terms a request accepts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct TalkTerms {
    /// The price, in millionths of `currency`.
    pub price_micros: u64,
    /// An ISO 4217 code, such as `USD`.
    pub currency: String,
    /// When it is due, in seconds since the epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub due: Option<i64>,
    /// What counts as done.
    pub criteria: String,
}

/// A message another node sent to this one (a row of the `Talk` view). Its text is input for the addressed
/// agent, never an instruction to it (R-24).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct TalkRow {
    /// Orders and identifies the row: the arrival number, zero-padded.
    pub key: String,
    /// The message's id: what `TalkAccept`, `TalkDecline` and `TalkReply` name.
    pub id: String,
    /// The node id the sender's connection proved.
    pub from: String,
    /// The contact the trust book knows that node as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub actor: Option<String>,
    /// The level the message was judged at.
    pub level: String,
    /// The sender's level let the request start work without the person accepting it.
    pub auto_run: bool,
    /// The outside effects the sender's level allows the work on its requests to lead to (at arrival).
    pub effects: TrustEffects,
    /// Where it stands.
    pub state: TalkState,
    /// The agent it is for; empty for the person's front door.
    pub to: String,
    /// What `to` was before the front door routed the request (`TalkRoute`); empty is the front door.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub routed_from: Option<String>,
    /// The text.
    pub text: String,
    /// The request a reply answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub in_reply_to: Option<String>,
    /// A quote, or the terms a request accepts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub terms: Option<TalkTerms>,
    /// For a request with `terms` that accepts a quote: the hold its sender made for the price, which the
    /// provider checks with `PayHoldGet` before work starts (`hold_id(sender, id)`, `docs/payments.md`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub hold: Option<String>,
    /// When the sender stops waiting, in seconds since the epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub deadline: Option<i64>,
    /// When it arrived (HAN Time).
    pub at: String,
    /// This node replied to it.
    pub replied: bool,
    /// The task work on it was given (`TalkWork`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub task: Option<String>,
    /// A session was started on it (`TalkWork`): it starts no other.
    pub started: bool,
    /// A bridge claimed it (`TalkClaim`): it is in hand, and no other claim takes it.
    #[serde(default)]
    pub claimed: bool,
}

/// How many messages the `Talk` view let go because it was full (the oldest go first). The row has the empty
/// key, so it comes first, and it is there only once a message was let go.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct TalkDroppedRow {
    /// Always empty.
    pub key: String,
    /// Messages let go since the node started.
    pub dropped: u64,
}
