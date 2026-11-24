//! The credits ledger's journal: append-only, every entry hash-chained to the one before it.
//!
//! An entry's hash is `sha256(prev "\n" body)`, in lower-case hex, where `prev` is the previous entry's hash (the
//! first entry's is [`GENESIS`]) and `body` is the JSON object, with no white space and in this order, of
//! `seq`, `atMs`, `kind`, `holdId`, `debit`, `credit`, `amountMicros`, `currency`, `memo` (strings escaped as
//! `serde_json` writes them). Changing, removing, inserting or reordering an entry breaks every hash after it.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The `prev` of the first entry: 64 zeros.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// What an entry records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    /// The issuer (`debit`) issues `amount` to an account (`credit`). Moves funds.
    Grant,
    /// The payer (`debit`) reserves `amount` for the payee (`credit`). Moves nothing.
    Hold,
    /// The hold is paid: `amount` moves from the payer (`debit`) to the payee (`credit`).
    Capture,
    /// A party gave the hold up; its reservation ends. Moves nothing.
    Release,
    /// The hold's expiry passed; its reservation ends. Moves nothing.
    Expire,
}

impl EntryKind {
    /// Its name in the store and on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            EntryKind::Grant => "grant",
            EntryKind::Hold => "hold",
            EntryKind::Capture => "capture",
            EntryKind::Release => "release",
            EntryKind::Expire => "expire",
        }
    }

    /// The kind named `s`.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "grant" => EntryKind::Grant,
            "hold" => EntryKind::Hold,
            "capture" => EntryKind::Capture,
            "release" => EntryKind::Release,
            "expire" => EntryKind::Expire,
            _ => return None,
        })
    }
}

/// One journal entry. Funds move only in `grant` and `capture` entries, always from `debit` to `credit` and by the
/// same amount on both sides (double entry), so the balances of all accounts always add up to zero.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalEntry {
    /// Its position: 1, 2, 3, … with no gaps.
    pub seq: u64,
    /// When it was written, in milliseconds since the epoch.
    pub at_ms: u64,
    /// What it records.
    pub kind: EntryKind,
    /// The hold it concerns; empty for a grant.
    pub hold_id: String,
    /// The account debited (the issuer, or the payer).
    pub debit: String,
    /// The account credited (the grantee, or the payee).
    pub credit: String,
    /// The amount, in micros.
    pub amount_micros: u64,
    /// The currency code.
    pub currency: String,
    /// The hold's memo; empty for a grant.
    pub memo: String,
    /// The previous entry's hash ([`GENESIS`] for the first).
    pub prev: String,
    /// This entry's hash.
    pub hash: String,
}

/// The last entry of a journal: publish it (or sign it) to detect a journal cut short.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalHead {
    /// The last entry's `seq`; 0 for an empty journal.
    pub seq: u64,
    /// Its hash; [`GENESIS`] for an empty journal.
    pub hash: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Body<'a> {
    seq: u64,
    at_ms: u64,
    kind: EntryKind,
    hold_id: &'a str,
    debit: &'a str,
    credit: &'a str,
    amount_micros: u64,
    currency: &'a str,
    memo: &'a str,
}

/// The hash `entry` must have, from its `prev` and its body (its own `hash` is not read).
pub fn entry_hash(entry: &JournalEntry) -> String {
    let body = Body {
        seq: entry.seq,
        at_ms: entry.at_ms,
        kind: entry.kind,
        hold_id: &entry.hold_id,
        debit: &entry.debit,
        credit: &entry.credit,
        amount_micros: entry.amount_micros,
        currency: &entry.currency,
        memo: &entry.memo,
    };
    // Serializing a struct of strings and integers cannot fail.
    let body = serde_json::to_vec(&body).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(entry.prev.as_bytes());
    h.update(b"\n");
    h.update(&body);
    hex(&h.finalize())
}

/// `sha256(bytes)` in lower-case hex.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0xf)]));
    }
    s
}
