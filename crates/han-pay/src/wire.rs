//! The frames of `han-pay/1`: one request frame and one answer frame per bidirectional stream, each a `han/1`
//! frame (a 4-byte big-endian length, then UTF-8 JSON).
//!
//! The caller's account is the node id the connection proved: no request names the account it acts for, and a
//! member that tried to would be ignored, as readers ignore members they don't know (`v` says which version wrote
//! a frame, so a later version may add members and still be understood).
//!
//! ```text
//! {"v":1,"request":{"op":"hold","payee":"…","amountMicros":5000000,"currency":"XHC","memo":"…","key":"…"}}
//! {"v":1,"request":{"op":"capture","holdId":"h…"}}          also "release" and "get"
//! {"v":1,"request":{"op":"balance","account":"…"}}
//! {"v":1,"request":{"op":"grant","account":"…","amountMicros":100000000,"key":"…"}}
//!
//! {"v":1,"ok":{"type":"hold", …Hold}}                         also "receipt", "balance" and "entry"
//! {"v":1,"error":{"code":"insufficient","availableMicros":0,"requestedMicros":5000000}}
//! ```

use serde::{Deserialize, Serialize};

use crate::{Balance, Hold, JournalEntry, PayError, Receipt};

/// The version this crate writes.
pub const VERSION: u32 = 1;

/// What a caller asks of the ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", rename_all_fields = "camelCase")]
pub enum Request {
    /// [`crate::PaymentRail::hold`], with the caller as the payer.
    Hold {
        /// Who is paid on capture.
        payee: String,
        /// How much, in micros.
        amount_micros: u64,
        /// The currency code.
        currency: String,
        /// What it is for.
        #[serde(default)]
        memo: String,
        /// The caller's idempotency key.
        key: String,
    },
    /// [`crate::PaymentRail::capture`].
    Capture {
        /// The hold.
        hold_id: String,
    },
    /// [`crate::PaymentRail::release`].
    Release {
        /// The hold.
        hold_id: String,
    },
    /// [`crate::PaymentRail::get_hold`].
    Get {
        /// The hold.
        hold_id: String,
    },
    /// [`crate::PaymentRail::balance`].
    Balance {
        /// The account.
        account: String,
    },
    /// [`crate::CreditsLedger::grant`]: only from the issuer's node.
    Grant {
        /// Who receives the credits.
        account: String,
        /// How many, in micros.
        amount_micros: u64,
        /// The issuer's idempotency key.
        key: String,
    },
}

/// A request frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// The version that wrote it.
    pub v: u32,
    /// The request.
    pub request: Request,
}

/// What an operation returned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Reply {
    /// From `hold`, `release` and `get`.
    Hold(Hold),
    /// From `capture`.
    Receipt(Receipt),
    /// From `balance`.
    Balance(Balance),
    /// From `grant`.
    Entry(JournalEntry),
}

/// An answer frame: `ok` or `error`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    /// The version that wrote it.
    pub v: u32,
    /// What the operation returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<Reply>,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PayError>,
}

impl Answer {
    /// The answer for `result`.
    pub fn of(result: Result<Reply, PayError>) -> Self {
        match result {
            Ok(r) => Answer {
                v: VERSION,
                ok: Some(r),
                error: None,
            },
            Err(e) => Answer {
                v: VERSION,
                ok: None,
                error: Some(e),
            },
        }
    }
}
