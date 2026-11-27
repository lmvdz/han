//! Agent cards as the node API shows them (`docs/cards.md`): the person's own cards, signed by this node and
//! served to peers by what each may see; the cards a peer's node lets this one see; and a public directory's
//! search results.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// What an agent costs, as its card says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct CardPricing {
    /// `free` (no price), `quoted` (per request, by quote; a price is a starting point) or `fixed` (a price
    /// per request).
    pub model: String,
    /// The price in millionths of `currency`; absent for `free`, required for `fixed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub price_micros: Option<u64>,
    /// An ISO 4217 code such as `USD`, present exactly when `price_micros` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub currency: Option<String>,
}

/// One agent card, checked: its signature is its node's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct CardRow {
    /// The person, `@name:server`: the card's claim (the node signs it; the person's profile vouches for the
    /// node).
    pub owner: String,
    /// The node that serves the agent and signed the card.
    pub node: String,
    /// The agent's name: the `agent` of a `TalkSend` to `node`; empty for the person's front door.
    pub name: String,
    /// A line for people.
    pub title: String,
    /// What it does.
    pub skills: Vec<String>,
    /// Who may see it: `private`, `contacts`, `group` or `public`.
    pub visibility: String,
    /// What it costs, when the card says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub pricing: Option<CardPricing>,
    /// When its owner last changed it, a HAN Time.
    pub updated: String,
    /// The signed card as it travels (canonical JSON), for whoever wants to check it again.
    pub signed: String,
}

/// A node that serves cards on `han-cards/1`: a peer's node, or a public directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct CardsPeer {
    /// Its node id.
    pub node: String,
    /// Direct addresses, when the network cannot find it by its id alone.
    #[serde(default)]
    pub addrs: Vec<String>,
    /// Relay URLs, likewise.
    #[serde(default)]
    pub relays: Vec<String>,
}

/// What became of a card at the person's public directory when it was published or removed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum DirectoryNote {
    /// The directory holds the public card now.
    Listed,
    /// The directory no longer lists the card (removed, or no longer public).
    Unlisted,
    /// The directory could not be reached or refused; the node keeps and serves the card all the same.
    Failed {
        /// Why.
        error: String,
    },
}
