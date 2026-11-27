//! The frames of `han-pay/1`: one request frame and one answer frame per bidirectional stream, each a `han/1`
//! frame (a 4-byte big-endian length, then UTF-8 JSON).
//!
//! The caller's account is the node id the connection proved: no request names the account it acts for, and a
//! member that tried to would be ignored, as readers ignore members they don't know.
//!
//! Versions (G5): `v` says which version wrote a frame, and a frame of any version from 1 on is read as this
//! version reads it ([`read_request`], [`read_answer`]): the members it defines are used and the others ignored,
//! so a later version may add members and still be understood. A request this version can't read (an `op` it
//! doesn't define) is refused `invalid`, naming the version it speaks; an answer it can't read (an error code it
//! doesn't know) is `unavailable`, an unknown outcome, which the caller retries with the same idempotency key.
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

fn version(frame: &serde_json::Value) -> Option<u64> {
    frame
        .get("v")
        .and_then(serde_json::Value::as_u64)
        .filter(|v| *v >= 1)
}

/// Reads a request frame of any version from 1 on, as this version understands it.
pub fn read_request(text: &str) -> Result<Envelope, PayError> {
    let frame: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| PayError::invalid(format!("not a han-pay request: {e}")))?;
    let v = version(&frame).ok_or_else(|| PayError::invalid("v: a version from 1 on"))?;
    serde_json::from_value(frame).map_err(|e| {
        PayError::invalid(if v > u64::from(VERSION) {
            format!("a version {v} request han-pay version {VERSION} can't read: {e}")
        } else {
            format!("not a han-pay request: {e}")
        })
    })
}

/// Reads an answer frame of any version from 1 on, as this version understands it. One it can't read is
/// `Err(unavailable)`; one whose error it can't read is an answer with an `unavailable` error that says what the
/// issuer wrote.
pub fn read_answer(text: &str) -> Result<Answer, PayError> {
    let frame: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| PayError::unavailable(format!("unreadable answer: {e}")))?;
    let v = version(&frame)
        .ok_or_else(|| PayError::unavailable("an answer without a version from 1 on"))?;
    let unknown_error = frame.get("error").map(|e| {
        let code = e.get("code").and_then(serde_json::Value::as_str);
        format!(
            "the issuer answered {} (version {v}), which han-pay version {VERSION} doesn't know",
            code.unwrap_or("an error without a code")
        )
    });
    match serde_json::from_value::<Answer>(frame) {
        Ok(answer) => Ok(answer),
        Err(e) => match unknown_error {
            Some(why) => Ok(Answer {
                v: VERSION,
                ok: None,
                error: Some(PayError::unavailable(why)),
            }),
            None => Err(PayError::unavailable(format!("unreadable answer: {e}"))),
        },
    }
}
