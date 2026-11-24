//! `han-pay`: the payment rail of priced outcomes (see `docs/payments.md`).
//!
//! A priced outcome is paid in two steps: the payer **holds** the price when it accepts a quote, and **captures** the
//! hold when it confirms delivery. A [`PaymentRail`] is that contract; [`CreditsLedger`] (through [`LedgerRail`]) and
//! [`CreditsClient`] are its two implementations: the ledger in process, and the same ledger reached over the network
//! through a [`CreditsService`] on the issuer's node.
//!
//! # The contract
//!
//! **Accounts.** An account is a HAN node id (or an actor id): 1 to [`MAX_ACCOUNT_BYTES`] bytes of printable ASCII,
//! no spaces. A rail acts for one account, [`PaymentRail::account`]; over the network that account is the node id the
//! connection proved, never a member of a request.
//!
//! **Amounts** are whole millionths ("micros") of the currency unit, from 1 to [`MAX_AMOUNT_MICROS`] (2^53 - 1, so
//! every amount is an exact JSON number). **Currencies** are three upper-case ASCII letters, ISO 4217 style; a rail
//! keeps one currency and refuses others with [`PayError::Currency`]. The credits ledger's default unit is
//! [`CREDITS_CURRENCY`] (`XHC`: an `X` code, which ISO 4217 never gives a national currency).
//!
//! **Holds.** A hold reserves `amount` of the payer's balance for the payee: `available = balance - open holds`, and a
//! hold larger than `available` is refused ([`PayError::Insufficient`]), so open holds can never overdraw an account,
//! however many are made at once. A hold moves through these states, and never leaves a final one:
//!
//! ```text
//! held --capture (by the payer)----------------> captured   funds moved payer -> payee
//!      --release (by the payer or the payee)---> released   funds available to the payer again
//!      --its expiry passes--------------------> expired    funds available to the payer again
//! ```
//!
//! Only the **payer** captures: capturing is the payer's confirmation that the outcome was delivered. Either party
//! releases: the payee when it declines or cannot deliver, the payer when it withdraws (it could equally let the hold
//! expire). Anyone else is [`PayError::Forbidden`]. Every hold has an expiry, set by the rail's configuration; once it
//! passes, the hold is expired, whether or not anything has looked at it yet.
//!
//! **Idempotency.** A hold names an idempotency key, scoped to its payer: the same key with the same request returns
//! the same hold (in its current state) and reserves nothing more; the same key with a different request is
//! [`PayError::Conflict`]. A hold's id is derived from its payer and key ([`hold_id`]), so the payee can name the
//! hold from the key alone. Capture and release are idempotent by hold id: capturing a captured hold returns the same
//! [`Receipt`], releasing a released (or expired) hold returns it as it is. So after any failure, including
//! [`PayError::Unavailable`], a caller retries with the same arguments: every effect happens at most once.
//!
//! **Errors**, by [`PayError`] variant: `Invalid` (the request is malformed; nothing happened), `Insufficient` (too
//! little available; nothing happened), `NotFound` (no such hold), `Forbidden` (the caller may not do this),
//! `State` (the hold is in a state that does not allow this), `Conflict` (the key was used for another request),
//! `Currency` (not the rail's currency), `Limit` (a bound was reached: open holds, request rate, connections; retry
//! later), `Unavailable` (the rail could not be reached or did not answer: the outcome is unknown, retry with the same
//! arguments), `Storage` (the store failed; the operation was rolled back), `Tampered` (from
//! [`CreditsLedger::verify_journal`] only: the records disagree with the hash chain).
//!
//! # Plug-in points
//!
//! * [`PaymentRail`]: [`LedgerRail`] and [`CreditsClient`]; the crate's tests run one conformance suite against both.
//! * [`Clock`]: [`SystemClock`] and [`ManualClock`].

mod client;
pub mod journal;
mod ledger;
mod service;
pub mod wire;

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub use client::CreditsClient;
pub use journal::{EntryKind, GENESIS, JournalEntry, JournalHead};
pub use ledger::{CreditsLedger, HoldRequest, LedgerConfig, LedgerRail};
pub use service::{CreditsService, ServiceConfig};

/// The ALPN a transport for [`CreditsService`] and [`CreditsClient`] speaks (`han_net::IrohTransport::pay`).
pub const PAY_ALPN: &[u8] = han_net::PAY_ALPN;

/// The credits ledger's default currency code.
pub const CREDITS_CURRENCY: &str = "XHC";

/// The largest amount, in micros: 2^53 - 1, the largest integer JSON carries exactly.
pub const MAX_AMOUNT_MICROS: u64 = (1 << 53) - 1;

/// The longest account id, in bytes.
pub const MAX_ACCOUNT_BYTES: usize = 256;

/// The longest idempotency key, in bytes.
pub const MAX_KEY_BYTES: usize = 128;

/// The longest memo, in bytes.
pub const MAX_MEMO_BYTES: usize = 1024;

/// Where a hold is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HoldState {
    /// Reserving the payer's funds.
    Held,
    /// Paid: the funds moved to the payee. Final.
    Captured,
    /// Given up by a party: the funds are the payer's again. Final.
    Released,
    /// Its expiry passed while it was held: the funds are the payer's again. Final.
    Expired,
}

impl HoldState {
    /// Its name on the wire and in the store.
    pub fn as_str(self) -> &'static str {
        match self {
            HoldState::Held => "held",
            HoldState::Captured => "captured",
            HoldState::Released => "released",
            HoldState::Expired => "expired",
        }
    }

    /// The state named `s`.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "held" => HoldState::Held,
            "captured" => HoldState::Captured,
            "released" => HoldState::Released,
            "expired" => HoldState::Expired,
            _ => return None,
        })
    }
}

impl fmt::Display for HoldState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A reservation of the payer's funds for the payee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hold {
    /// Its id: derived from the payer and the idempotency key, so a retry names the same hold.
    pub id: String,
    /// Whose funds it reserves.
    pub payer: String,
    /// Who is paid when it is captured.
    pub payee: String,
    /// How much, in micros.
    pub amount_micros: u64,
    /// The currency code.
    pub currency: String,
    /// What it is for, as the payer wrote it.
    pub memo: String,
    /// Where it is.
    pub state: HoldState,
    /// When it was made, in milliseconds since the epoch.
    pub created_at_ms: u64,
    /// When it expires if it is still held, in milliseconds since the epoch.
    pub expires_at_ms: u64,
    /// When it reached its final state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at_ms: Option<u64>,
}

/// Proof of a capture: the hold's terms and the journal entry that moved the funds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    /// The captured hold.
    pub hold_id: String,
    /// Who paid.
    pub payer: String,
    /// Who was paid.
    pub payee: String,
    /// How much, in micros.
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Balance {
    /// The account.
    pub account: String,
    /// The currency code.
    pub currency: String,
    /// Everything credited minus everything debited, in micros. Only the issuer's is ever negative: it is minus
    /// the credits in circulation.
    pub balance_micros: i64,
    /// What open holds reserve, in micros.
    pub held_micros: u64,
    /// What a new hold may reserve: `balance - held`.
    pub available_micros: i64,
}

/// Why a payment operation failed. See the crate documentation for what each means to a caller.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(
    tag = "code",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum PayError {
    /// The request is malformed. Nothing happened.
    #[error("invalid: {message}")]
    Invalid {
        /// What is wrong.
        message: String,
    },
    /// The payer's available funds are less than the amount. Nothing happened.
    #[error("insufficient funds: {available_micros} available, {requested_micros} asked")]
    Insufficient {
        /// What was available, in micros (0 when none).
        available_micros: u64,
        /// What was asked for, in micros.
        requested_micros: u64,
    },
    /// No such hold.
    #[error("no hold {hold_id}")]
    NotFound {
        /// The id asked for.
        hold_id: String,
    },
    /// The caller may not do this.
    #[error("forbidden: {message}")]
    Forbidden {
        /// Why.
        message: String,
    },
    /// The hold's state does not allow this.
    #[error("hold {hold_id} is {state}")]
    State {
        /// The hold.
        hold_id: String,
        /// Its state.
        state: HoldState,
    },
    /// The idempotency key was already used for a different request.
    #[error("idempotency key {key} was used for another request")]
    Conflict {
        /// The key.
        key: String,
    },
    /// The rail does not keep this currency.
    #[error("currency: the rail keeps {expected}, not {got}")]
    Currency {
        /// The rail's currency.
        expected: String,
        /// The currency asked for.
        got: String,
    },
    /// A bound was reached (open holds, request rate, connections). Nothing happened; retry later.
    #[error("over a limit: {message}")]
    Limit {
        /// Which bound.
        message: String,
    },
    /// The rail could not be reached or did not answer. The outcome is unknown: retry with the same arguments.
    #[error("unavailable: {message}")]
    Unavailable {
        /// What failed.
        message: String,
    },
    /// The store failed. The operation was rolled back.
    #[error("storage: {message}")]
    Storage {
        /// What failed.
        message: String,
    },
    /// The journal or the balances derived from it were changed outside the ledger.
    #[error("journal tampered at entry {seq}: {reason}")]
    Tampered {
        /// The first entry that fails verification; 0 when the entries verify but the balances or holds kept
        /// beside them disagree with them.
        seq: u64,
        /// What disagrees.
        reason: String,
    },
}

impl PayError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        PayError::Invalid {
            message: message.into(),
        }
    }

    pub(crate) fn forbidden(message: impl Into<String>) -> Self {
        PayError::Forbidden {
            message: message.into(),
        }
    }

    pub(crate) fn limit(message: impl Into<String>) -> Self {
        PayError::Limit {
            message: message.into(),
        }
    }

    pub(crate) fn unavailable(message: impl Into<String>) -> Self {
        PayError::Unavailable {
            message: message.into(),
        }
    }
}

impl From<rusqlite::Error> for PayError {
    fn from(e: rusqlite::Error) -> Self {
        PayError::Storage {
            message: e.to_string(),
        }
    }
}

impl From<han_net::NetError> for PayError {
    fn from(e: han_net::NetError) -> Self {
        PayError::unavailable(e.to_string())
    }
}

/// The payment rail of priced outcomes. See the crate documentation for the full contract.
///
/// Every method is safe to retry with the same arguments: effects happen at most once.
pub trait PaymentRail: Send + Sync {
    /// The account this rail acts for: the only payer it may hold for, and the caller every check is made against.
    fn account(&self) -> &str;

    /// Reserves `amount_micros` of `payer`'s available funds for `payee`, until the hold is captured, released or
    /// expires. `payer` must be [`PaymentRail::account`]. `idempotency_key` (1 to [`MAX_KEY_BYTES`] bytes of
    /// printable ASCII) makes a retry return the same hold.
    fn hold(
        &self,
        payer: &str,
        payee: &str,
        amount_micros: u64,
        currency: &str,
        memo: &str,
        idempotency_key: &str,
    ) -> impl Future<Output = Result<Hold, PayError>> + Send;

    /// Pays a held hold to its payee: the payer's confirmation of delivery. Only the payer captures. Capturing a
    /// captured hold returns the same receipt.
    fn capture(&self, hold_id: &str) -> impl Future<Output = Result<Receipt, PayError>> + Send;

    /// Gives up a held hold, so its funds are the payer's again. The payer or the payee may release. Releasing a
    /// released or expired hold returns it as it is; a captured hold is [`PayError::State`].
    fn release(&self, hold_id: &str) -> impl Future<Output = Result<Hold, PayError>> + Send;

    /// A hold as it is now. Its payer and payee (and the issuer of a credits ledger) may look.
    fn get_hold(&self, hold_id: &str) -> impl Future<Output = Result<Hold, PayError>> + Send;

    /// An account's funds. An account may see its own (the issuer of a credits ledger, any). An account the rail
    /// has never seen has nothing.
    fn balance(&self, account: &str) -> impl Future<Output = Result<Balance, PayError>> + Send;
}

/// The time, for hold expiry and rate windows.
///
/// Contract: milliseconds since the Unix epoch, never decreasing while a ledger uses it.
pub trait Clock: Send + Sync + 'static {
    /// Now, in milliseconds since the Unix epoch.
    fn now_ms(&self) -> u64;
}

/// The system's wall clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

/// A clock that moves only when told: for tests and simulations. Clones share the time.
#[derive(Clone, Debug, Default)]
pub struct ManualClock(Arc<AtomicU64>);

impl ManualClock {
    /// A clock reading `ms`.
    pub fn new(ms: u64) -> Self {
        ManualClock(Arc::new(AtomicU64::new(ms)))
    }

    /// Moves the clock forward by `ms`.
    pub fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn printable(s: &str) -> bool {
    s.bytes().all(|b| (b'!'..=b'~').contains(&b))
}

/// Checks an account id: 1 to [`MAX_ACCOUNT_BYTES`] bytes of printable ASCII, no spaces.
pub fn check_account(account: &str) -> Result<(), PayError> {
    if account.is_empty() || account.len() > MAX_ACCOUNT_BYTES || !printable(account) {
        return Err(PayError::invalid(
            "an account is 1 to 256 bytes of printable ASCII",
        ));
    }
    Ok(())
}

/// Checks an amount: 1 to [`MAX_AMOUNT_MICROS`].
pub fn check_amount(amount_micros: u64) -> Result<(), PayError> {
    if amount_micros == 0 || amount_micros > MAX_AMOUNT_MICROS {
        return Err(PayError::invalid("an amount is 1 to 2^53 - 1 micros"));
    }
    Ok(())
}

/// Checks a currency code: three upper-case ASCII letters.
pub fn check_currency(currency: &str) -> Result<(), PayError> {
    if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(PayError::invalid(
            "a currency is three upper-case letters (ISO 4217)",
        ));
    }
    Ok(())
}

/// Checks an idempotency key: 1 to [`MAX_KEY_BYTES`] bytes of printable ASCII, no spaces.
pub fn check_key(key: &str) -> Result<(), PayError> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES || !printable(key) {
        return Err(PayError::invalid(
            "an idempotency key is 1 to 128 bytes of printable ASCII",
        ));
    }
    Ok(())
}

/// Checks a memo: at most [`MAX_MEMO_BYTES`] bytes, no control characters but newline and tab.
pub fn check_memo(memo: &str) -> Result<(), PayError> {
    let control = memo
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t');
    if memo.len() > MAX_MEMO_BYTES || control {
        return Err(PayError::invalid(
            "a memo is at most 1 KiB, with no control characters",
        ));
    }
    Ok(())
}

/// The id of the hold `payer` makes with idempotency key `key`: `h` and the first 32 hex digits of
/// `sha256(payer "\n" key)`. The same for every retry, and computable by the payee from the key alone.
pub fn hold_id(payer: &str, key: &str) -> String {
    let digest = journal::sha256_hex(format!("{payer}\n{key}").as_bytes());
    format!("h{}", &digest[..32])
}
