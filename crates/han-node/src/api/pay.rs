//! Payments of priced outcomes as the node API shows them (`docs/payments.md`): a hold, a capture's receipt and
//! an account's balance on the credits rail the node is configured with. The node acts for its own account, its
//! node id: the one a `han-pay/1` connection proves.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Where a hold is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum HoldStatus {
    /// Reserving the payer's funds.
    Held,
    /// Paid: the funds moved to the payee. Final.
    Captured,
    /// Given up by a party: the funds are the payer's again. Final.
    Released,
    /// Its expiry passed while it was held: the funds are the payer's again. Final.
    Expired,
}

/// A reservation of the payer's funds for the payee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct HoldInfo {
    /// Its id: derived from the payer and the idempotency key (for an accepted quote, the accept's message id).
    pub id: String,
    /// Whose funds it reserves (a node id).
    pub payer: String,
    /// Who is paid when it is captured (a node id).
    pub payee: String,
    /// How much, in millionths of `currency`.
    pub amount_micros: u64,
    /// The currency code.
    pub currency: String,
    /// What it is for, as the payer wrote it.
    pub memo: String,
    /// Where it is.
    pub state: HoldStatus,
    /// When it was made, in milliseconds since the epoch.
    pub created_at_ms: u64,
    /// When it expires if it is still held, in milliseconds since the epoch.
    pub expires_at_ms: u64,
    /// When it reached its final state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub closed_at_ms: Option<u64>,
}

/// Proof of a capture: the hold's terms and the journal entry that moved the funds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ReceiptInfo {
    /// The captured hold.
    pub hold_id: String,
    /// Who paid.
    pub payer: String,
    /// Who was paid.
    pub payee: String,
    /// How much, in millionths of `currency`.
    pub amount_micros: u64,
    /// The currency code.
    pub currency: String,
    /// The hold's memo.
    pub memo: String,
    /// When it was captured, in milliseconds since the epoch.
    pub captured_at_ms: u64,
    /// The journal entry's sequence number.
    pub seq: u64,
    /// The journal entry's hash, which chains every earlier entry.
    pub hash: String,
}

/// An account's funds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct BalanceInfo {
    /// The account (a node id).
    pub account: String,
    /// The currency code.
    pub currency: String,
    /// Everything credited minus everything debited, in millionths.
    pub balance_micros: i64,
    /// What open holds reserve.
    pub held_micros: u64,
    /// What a new hold may reserve: `balance - held`.
    pub available_micros: i64,
}
