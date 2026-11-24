//! The credits ledger: an issuer's internal unit of account, kept double-entry in SQLite.
//!
//! Tables: `accounts` (each account's balance, what open holds reserve, how many are open), `holds`, `idem` (the
//! idempotency keys each caller used, with a digest of the request) and `journal`, the append-only record from which
//! the other tables follow; triggers refuse to update or delete its rows, and every row is hash-chained (see
//! [`crate::journal`]), so [`CreditsLedger::verify_journal`] detects a row changed by any other means.
//!
//! Every operation is one `BEGIN IMMEDIATE` transaction: it takes SQLite's write lock before reading a balance, so
//! two holds, from this process or another one on the same file, can never both spend the same funds. Holds whose
//! expiry passed are expired at the start of every transaction, before the operation sees any balance.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSqlOutput, ValueRef};
use rusqlite::{Connection, OptionalExtension, ToSql, TransactionBehavior, params};
use rusqlite_migration::{M, Migrations};

use crate::journal::{EntryKind, GENESIS, JournalEntry, JournalHead, entry_hash, sha256_hex};
use crate::{
    Balance, CREDITS_CURRENCY, Clock, Hold, HoldState, MAX_AMOUNT_MICROS, PayError, PaymentRail,
    Receipt, check_account, check_amount, check_currency, check_key, check_memo, hold_id,
};

/// How long a hold lasts by default: 72 hours.
pub const DEFAULT_HOLD_TTL_MS: u64 = 72 * 60 * 60 * 1000;

/// Open holds an account may have by default.
pub const DEFAULT_MAX_OPEN_HOLDS: u32 = 256;

/// The most entries [`CreditsLedger::journal`] returns at once.
pub const MAX_JOURNAL_PAGE: usize = 1000;

/// How long a transaction waits for another connection's write lock.
const BUSY_TIMEOUT: Duration = Duration::from_secs(10);

const SCHEMA: &str = "
CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL) STRICT;
CREATE TABLE accounts (
    id TEXT PRIMARY KEY,
    issuer INTEGER NOT NULL DEFAULT 0,
    balance INTEGER NOT NULL DEFAULT 0,
    held INTEGER NOT NULL DEFAULT 0,
    open_holds INTEGER NOT NULL DEFAULT 0,
    CHECK (held >= 0 AND open_holds >= 0),
    CHECK (issuer = 1 OR (balance >= 0 AND held <= balance))
) STRICT;
CREATE TABLE holds (
    id TEXT PRIMARY KEY,
    payer TEXT NOT NULL,
    payee TEXT NOT NULL,
    amount INTEGER NOT NULL CHECK (amount > 0),
    currency TEXT NOT NULL,
    memo TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('held', 'captured', 'released', 'expired')),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    closed_ms INTEGER,
    receipt_seq INTEGER
) STRICT;
CREATE INDEX holds_due ON holds (state, expires_ms);
CREATE TABLE idem (
    caller TEXT NOT NULL,
    key TEXT NOT NULL,
    digest TEXT NOT NULL,
    result TEXT NOT NULL,
    PRIMARY KEY (caller, key)
) STRICT;
CREATE TABLE journal (
    seq INTEGER PRIMARY KEY,
    at_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    hold_id TEXT NOT NULL,
    debit TEXT NOT NULL,
    credit TEXT NOT NULL,
    amount INTEGER NOT NULL,
    currency TEXT NOT NULL,
    memo TEXT NOT NULL,
    prev TEXT NOT NULL,
    hash TEXT NOT NULL
) STRICT;
CREATE TRIGGER journal_no_update BEFORE UPDATE ON journal
    BEGIN SELECT RAISE(ABORT, 'the journal is append-only'); END;
CREATE TRIGGER journal_no_delete BEFORE DELETE ON journal
    BEGIN SELECT RAISE(ABORT, 'the journal is append-only'); END;
";

const HOLD_COLS: &str = "id, payer, payee, amount, currency, memo, state, created_ms, expires_ms, closed_ms, receipt_seq";

const ENTRY_COLS: &str =
    "seq, at_ms, kind, hold_id, debit, credit, amount, currency, memo, prev, hash";

fn migrations() -> Migrations<'static> {
    Migrations::new(vec![M::up(SCHEMA)])
}

/// How a credits ledger is run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerConfig {
    /// The issuer's account (its node id): the only account that grants credits, and whose balance is minus the
    /// credits in circulation. Fixed when the ledger is created.
    pub issuer: String,
    /// The ledger's one currency code. Fixed when the ledger is created.
    pub currency: String,
    /// How long a hold lasts before it expires, in milliseconds.
    pub hold_ttl_ms: u64,
    /// Open holds an account may have at once.
    pub max_open_holds: u32,
}

impl LedgerConfig {
    /// A ledger issued by `issuer`, in [`CREDITS_CURRENCY`], with the default hold lifetime and bound.
    pub fn new(issuer: &str) -> Self {
        LedgerConfig {
            issuer: issuer.to_owned(),
            currency: CREDITS_CURRENCY.to_owned(),
            hold_ttl_ms: DEFAULT_HOLD_TTL_MS,
            max_open_holds: DEFAULT_MAX_OPEN_HOLDS,
        }
    }

    fn check(&self) -> Result<(), PayError> {
        check_account(&self.issuer)?;
        check_currency(&self.currency)?;
        if self.hold_ttl_ms == 0 || self.max_open_holds == 0 {
            return Err(PayError::invalid(
                "a hold lifetime and the open holds bound are at least 1",
            ));
        }
        Ok(())
    }
}

/// A hold, as [`CreditsLedger::hold`] takes it.
#[derive(Clone, Copy, Debug)]
pub struct HoldRequest<'a> {
    /// Whose funds to reserve.
    pub payer: &'a str,
    /// Who is paid on capture.
    pub payee: &'a str,
    /// How much, in micros.
    pub amount_micros: u64,
    /// The currency code; must be the ledger's.
    pub currency: &'a str,
    /// What it is for.
    pub memo: &'a str,
    /// The payer's idempotency key.
    pub idempotency_key: &'a str,
}

/// An issuer's credits ledger. Every method takes the `caller`: the account on whose authority it runs (over the
/// network, the node id the connection proved). Safe to share between threads; operations are serialized.
pub struct CreditsLedger {
    conn: Mutex<Connection>,
    config: LedgerConfig,
    clock: Arc<dyn Clock>,
}

struct Account {
    balance: i64,
    held: i64,
    open_holds: i64,
}

struct HoldRow {
    hold: Hold,
    receipt_seq: Option<u64>,
}

fn storage(message: &str) -> PayError {
    PayError::Storage {
        message: message.to_owned(),
    }
}

fn i64_of(v: u64) -> i64 {
    // Every amount was checked to be at most 2^53 - 1.
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// A non-negative integer as SQLite keeps it: an `INTEGER` of at most `i64::MAX`.
#[derive(Clone, Copy)]
struct U(u64);

impl ToSql for U {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        i64::try_from(self.0)
            .map(ToSqlOutput::from)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
    }
}

impl FromSql for U {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let v = i64::column_result(value)?;
        u64::try_from(v)
            .map(U)
            .map_err(|_| FromSqlError::OutOfRange(v))
    }
}

fn request_digest(parts: &impl serde::Serialize) -> String {
    sha256_hex(serde_json::to_string(parts).unwrap_or_default().as_bytes())
}

impl CreditsLedger {
    /// Opens (or creates) the ledger at `path`. Fails with [`PayError::Invalid`] when the file belongs to another
    /// issuer or keeps another currency.
    pub fn open(
        path: &Path,
        config: LedgerConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, PayError> {
        config.check()?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| storage(&e.to_string()))?;
        }
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        Self::init(conn, config, clock)
    }

    /// A ledger that lives in memory only.
    pub fn open_in_memory(config: LedgerConfig, clock: Arc<dyn Clock>) -> Result<Self, PayError> {
        config.check()?;
        Self::init(Connection::open_in_memory()?, config, clock)
    }

    fn init(
        mut conn: Connection,
        config: LedgerConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, PayError> {
        conn.busy_timeout(BUSY_TIMEOUT)?;
        migrations()
            .to_latest(&mut conn)
            .map_err(|e| storage(&e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (k, v) in [("issuer", &config.issuer), ("currency", &config.currency)] {
            tx.execute(
                "INSERT OR IGNORE INTO meta (k, v) VALUES (?1, ?2)",
                params![k, v],
            )?;
            let stored: String =
                tx.query_row("SELECT v FROM meta WHERE k = ?1", [k], |r| r.get(0))?;
            if stored != *v {
                return Err(PayError::invalid(format!(
                    "this ledger's {k} is {stored}, not {v}"
                )));
            }
        }
        tx.execute(
            "INSERT OR IGNORE INTO accounts (id, issuer) VALUES (?1, 1)",
            [&config.issuer],
        )?;
        tx.commit()?;
        Ok(CreditsLedger {
            conn: Mutex::new(conn),
            config,
            clock,
        })
    }

    /// How the ledger runs.
    pub fn config(&self) -> &LedgerConfig {
        &self.config
    }

    /// Its clock.
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// A [`PaymentRail`] acting for `account` on this ledger, in process.
    pub fn rail(self: &Arc<Self>, account: &str) -> LedgerRail {
        LedgerRail {
            ledger: Arc::clone(self),
            account: account.to_owned(),
        }
    }

    /// Runs `f` in one immediate transaction, after expiring the holds that are due. A failed `f` is rolled back;
    /// the expiries are kept.
    fn with_tx<R>(
        &self,
        f: impl FnOnce(&Connection, u64) -> Result<R, PayError>,
    ) -> Result<R, PayError> {
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = self.clock.now_ms();
        sweep(&tx, now)?;
        let out = {
            let sp = tx.savepoint()?;
            let out = f(&sp, now);
            if out.is_ok() {
                sp.commit()?;
            }
            out
        };
        tx.commit()?;
        out
    }

    /// Expires every hold whose expiry has passed. Every operation does this first; call it to expire holds
    /// while nothing else happens.
    pub fn expire_due(&self) -> Result<(), PayError> {
        self.with_tx(|_, _| Ok(()))
    }

    /// Reserves funds: see [`PaymentRail::hold`]. `caller` must be the payer.
    pub fn hold(&self, caller: &str, req: &HoldRequest<'_>) -> Result<Hold, PayError> {
        check_account(req.payer)?;
        check_account(req.payee)?;
        check_amount(req.amount_micros)?;
        check_currency(req.currency)?;
        check_memo(req.memo)?;
        check_key(req.idempotency_key)?;
        if req.payer == req.payee {
            return Err(PayError::invalid("the payer and the payee are one account"));
        }
        if req.currency != self.config.currency {
            return Err(PayError::Currency {
                expected: self.config.currency.clone(),
                got: req.currency.to_owned(),
            });
        }
        if caller != req.payer {
            return Err(PayError::forbidden("only the payer holds its funds"));
        }
        let digest =
            request_digest(&("hold", req.payee, req.amount_micros, req.currency, req.memo));
        self.with_tx(|c, now| {
            if let Some(id) = idem(c, req.payer, req.idempotency_key, &digest)? {
                return read_hold(c, &id)?
                    .map(|h| h.hold)
                    .ok_or_else(|| storage("a recorded hold is missing"));
            }
            ensure_account(c, req.payer)?;
            ensure_account(c, req.payee)?;
            let a = account(c, req.payer)?;
            if a.open_holds >= i64::from(self.config.max_open_holds) {
                return Err(PayError::limit(format!(
                    "{} open holds per account",
                    self.config.max_open_holds
                )));
            }
            let available = a.balance - a.held;
            if available < i64_of(req.amount_micros) {
                return Err(PayError::Insufficient {
                    available_micros: u64::try_from(available).unwrap_or(0),
                    requested_micros: req.amount_micros,
                });
            }
            let hold = Hold {
                id: hold_id(req.payer, req.idempotency_key),
                payer: req.payer.to_owned(),
                payee: req.payee.to_owned(),
                amount_micros: req.amount_micros,
                currency: req.currency.to_owned(),
                memo: req.memo.to_owned(),
                state: HoldState::Held,
                created_at_ms: now,
                expires_at_ms: now.saturating_add(self.config.hold_ttl_ms),
                closed_at_ms: None,
            };
            c.execute(
                &format!(
                    "INSERT INTO holds ({HOLD_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'held', ?7, ?8, NULL, NULL)"
                ),
                params![
                    hold.id,
                    hold.payer,
                    hold.payee,
                    U(hold.amount_micros),
                    hold.currency,
                    hold.memo,
                    U(hold.created_at_ms),
                    U(hold.expires_at_ms)
                ],
            )?;
            c.execute(
                "UPDATE accounts SET held = held + ?2, open_holds = open_holds + 1 WHERE id = ?1",
                params![hold.payer, U(hold.amount_micros)],
            )?;
            append(c, hold_entry(now, EntryKind::Hold, &hold))?;
            c.execute(
                "INSERT INTO idem (caller, key, digest, result) VALUES (?1, ?2, ?3, ?4)",
                params![req.payer, req.idempotency_key, digest, hold.id],
            )?;
            Ok(hold)
        })
    }

    /// Pays a hold to its payee: see [`PaymentRail::capture`]. `caller` must be the payer.
    pub fn capture(&self, caller: &str, hold_id: &str) -> Result<Receipt, PayError> {
        self.with_tx(|c, now| {
            let row = read_hold(c, hold_id)?.ok_or_else(|| not_found(hold_id))?;
            let mut hold = row.hold;
            if caller != hold.payer {
                return Err(PayError::forbidden(if caller == hold.payee {
                    "only the payer captures: capturing confirms delivery"
                } else {
                    "not a party to this hold"
                }));
            }
            match hold.state {
                HoldState::Captured => {
                    let entry = row
                        .receipt_seq
                        .map(|seq| entry_at(c, seq))
                        .transpose()?
                        .flatten()
                        .ok_or_else(|| storage("a captured hold's journal entry is missing"))?;
                    Ok(receipt(&hold, &entry))
                }
                HoldState::Held => {
                    c.execute(
                        "UPDATE accounts SET balance = balance - ?2, held = held - ?2,
                             open_holds = open_holds - 1 WHERE id = ?1",
                        params![hold.payer, U(hold.amount_micros)],
                    )?;
                    c.execute(
                        "UPDATE accounts SET balance = balance + ?2 WHERE id = ?1",
                        params![hold.payee, U(hold.amount_micros)],
                    )?;
                    let entry = append(c, hold_entry(now, EntryKind::Capture, &hold))?;
                    c.execute(
                        "UPDATE holds SET state = 'captured', closed_ms = ?2, receipt_seq = ?3 WHERE id = ?1",
                        params![hold.id, U(now), U(entry.seq)],
                    )?;
                    hold.state = HoldState::Captured;
                    hold.closed_at_ms = Some(now);
                    Ok(receipt(&hold, &entry))
                }
                state => Err(PayError::State {
                    hold_id: hold.id,
                    state,
                }),
            }
        })
    }

    /// Gives a hold up: see [`PaymentRail::release`]. `caller` must be the payer or the payee.
    pub fn release(&self, caller: &str, hold_id: &str) -> Result<Hold, PayError> {
        self.with_tx(|c, now| {
            let hold = read_hold(c, hold_id)?
                .ok_or_else(|| not_found(hold_id))?
                .hold;
            if caller != hold.payer && caller != hold.payee {
                return Err(PayError::forbidden("not a party to this hold"));
            }
            match hold.state {
                HoldState::Held => close(c, hold, HoldState::Released, now, now),
                HoldState::Released | HoldState::Expired => Ok(hold),
                HoldState::Captured => Err(PayError::State {
                    hold_id: hold.id,
                    state: HoldState::Captured,
                }),
            }
        })
    }

    /// A hold as it is now: see [`PaymentRail::get_hold`]. `caller` must be its payer, its payee or the issuer.
    pub fn get_hold(&self, caller: &str, hold_id: &str) -> Result<Hold, PayError> {
        self.with_tx(|c, _| {
            let hold = read_hold(c, hold_id)?
                .ok_or_else(|| not_found(hold_id))?
                .hold;
            if caller != hold.payer && caller != hold.payee && caller != self.config.issuer {
                return Err(PayError::forbidden("not a party to this hold"));
            }
            Ok(hold)
        })
    }

    /// An account's funds: see [`PaymentRail::balance`]. `caller` must be the account or the issuer.
    pub fn balance(&self, caller: &str, account_id: &str) -> Result<Balance, PayError> {
        check_account(account_id)?;
        if caller != account_id && caller != self.config.issuer {
            return Err(PayError::forbidden(
                "an account sees its own balance; the issuer sees all",
            ));
        }
        self.with_tx(|c, _| {
            let a = account(c, account_id)?;
            Ok(Balance {
                account: account_id.to_owned(),
                currency: self.config.currency.clone(),
                balance_micros: a.balance,
                held_micros: u64::try_from(a.held).unwrap_or(0),
                available_micros: a.balance - a.held,
            })
        })
    }

    /// Issues `amount_micros` new credits to `account_id`: the issuer's balance goes down by as much. Only the
    /// issuer grants. `idempotency_key` makes a retry return the same journal entry.
    pub fn grant(
        &self,
        caller: &str,
        account_id: &str,
        amount_micros: u64,
        idempotency_key: &str,
    ) -> Result<JournalEntry, PayError> {
        check_account(account_id)?;
        check_amount(amount_micros)?;
        check_key(idempotency_key)?;
        let issuer = self.config.issuer.as_str();
        if caller != issuer {
            return Err(PayError::forbidden("only the issuer grants credits"));
        }
        if account_id == issuer {
            return Err(PayError::invalid("the issuer does not grant to itself"));
        }
        let digest = request_digest(&("grant", account_id, amount_micros));
        self.with_tx(|c, now| {
            if let Some(seq) = idem(c, issuer, idempotency_key, &digest)? {
                let seq = seq
                    .parse()
                    .map_err(|_| storage("a recorded grant is not a sequence number"))?;
                return entry_at(c, seq)?.ok_or_else(|| storage("a recorded grant is missing"));
            }
            let outstanding = -account(c, issuer)?.balance;
            if outstanding.saturating_add(i64_of(amount_micros)) > i64_of(MAX_AMOUNT_MICROS) {
                return Err(PayError::limit(
                    "credits in circulation are at most 2^53 - 1 micros",
                ));
            }
            ensure_account(c, account_id)?;
            c.execute(
                "UPDATE accounts SET balance = balance - ?2 WHERE id = ?1",
                params![issuer, U(amount_micros)],
            )?;
            c.execute(
                "UPDATE accounts SET balance = balance + ?2 WHERE id = ?1",
                params![account_id, U(amount_micros)],
            )?;
            let entry = append(
                c,
                JournalEntry {
                    seq: 0,
                    at_ms: now,
                    kind: EntryKind::Grant,
                    hold_id: String::new(),
                    debit: issuer.to_owned(),
                    credit: account_id.to_owned(),
                    amount_micros,
                    currency: self.config.currency.clone(),
                    memo: String::new(),
                    prev: String::new(),
                    hash: String::new(),
                },
            )?;
            c.execute(
                "INSERT INTO idem (caller, key, digest, result) VALUES (?1, ?2, ?3, ?4)",
                params![issuer, idempotency_key, digest, entry.seq.to_string()],
            )?;
            Ok(entry)
        })
    }

    /// Up to `limit` (at most [`MAX_JOURNAL_PAGE`]) journal entries from `from_seq` on, in order.
    pub fn journal(&self, from_seq: u64, limit: usize) -> Result<Vec<JournalEntry>, PayError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let limit = u64::try_from(limit.min(MAX_JOURNAL_PAGE)).unwrap_or(0);
        let mut st = conn.prepare_cached(&format!(
            "SELECT {ENTRY_COLS} FROM journal WHERE seq >= ?1 ORDER BY seq LIMIT ?2"
        ))?;
        let raws = st
            .query_map(params![U(from_seq), U(limit)], raw_entry)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        raws.into_iter()
            .map(|r| {
                r.entry()
                    .ok_or_else(|| storage("a journal entry has an unknown kind"))
            })
            .collect()
    }

    /// The journal's last entry.
    pub fn journal_head(&self) -> Result<JournalHead, PayError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(head(&conn)?)
    }

    /// Checks the whole journal: every entry's hash, the chain from [`GENESIS`], `seq` without gaps, every entry
    /// a legal step (a capture, release or expiry of a held hold with the same terms; a grant by the issuer); and
    /// that the balances, reservations and holds kept beside the journal are exactly what replaying it gives.
    /// Returns the head, to compare with one published earlier (a journal cut short verifies, but ends early).
    pub fn verify_journal(&self) -> Result<JournalHead, PayError> {
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn.transaction()?;
        let mut replay = Replay::new(&self.config);
        {
            let mut st = tx.prepare(&format!("SELECT {ENTRY_COLS} FROM journal ORDER BY seq"))?;
            let mut rows = st.query([])?;
            while let Some(row) = rows.next()? {
                let raw = raw_entry(row)?;
                let seq = raw.seq;
                let entry = raw.entry().ok_or_else(|| tampered(seq, "unknown kind"))?;
                replay.step(&entry)?;
            }
        }
        let head = JournalHead {
            seq: replay.seq,
            hash: replay.prev.clone(),
        };
        replay.compare(&tx)?;
        Ok(head)
    }
}

fn not_found(hold_id: &str) -> PayError {
    PayError::NotFound {
        hold_id: hold_id.to_owned(),
    }
}

fn tampered(seq: u64, reason: impl Into<String>) -> PayError {
    PayError::Tampered {
        seq,
        reason: reason.into(),
    }
}

fn idem(c: &Connection, caller: &str, key: &str, digest: &str) -> Result<Option<String>, PayError> {
    let found: Option<(String, String)> = c
        .prepare_cached("SELECT digest, result FROM idem WHERE caller = ?1 AND key = ?2")?
        .query_row(params![caller, key], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    match found {
        None => Ok(None),
        Some((d, result)) if d == digest => Ok(Some(result)),
        Some(_) => Err(PayError::Conflict {
            key: key.to_owned(),
        }),
    }
}

fn ensure_account(c: &Connection, id: &str) -> Result<(), PayError> {
    c.prepare_cached("INSERT OR IGNORE INTO accounts (id) VALUES (?1)")?
        .execute([id])?;
    Ok(())
}

fn account(c: &Connection, id: &str) -> Result<Account, PayError> {
    let a = c
        .prepare_cached("SELECT balance, held, open_holds FROM accounts WHERE id = ?1")?
        .query_row([id], |r| {
            Ok(Account {
                balance: r.get(0)?,
                held: r.get(1)?,
                open_holds: r.get(2)?,
            })
        })
        .optional()?;
    Ok(a.unwrap_or(Account {
        balance: 0,
        held: 0,
        open_holds: 0,
    }))
}

struct RawHold {
    hold: Hold,
    state: String,
    receipt_seq: Option<u64>,
}

fn raw_hold(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawHold> {
    Ok(RawHold {
        hold: Hold {
            id: r.get(0)?,
            payer: r.get(1)?,
            payee: r.get(2)?,
            amount_micros: r.get::<_, U>(3)?.0,
            currency: r.get(4)?,
            memo: r.get(5)?,
            state: HoldState::Held,
            created_at_ms: r.get::<_, U>(7)?.0,
            expires_at_ms: r.get::<_, U>(8)?.0,
            closed_at_ms: r.get::<_, Option<U>>(9)?.map(|u| u.0),
        },
        state: r.get(6)?,
        receipt_seq: r.get::<_, Option<U>>(10)?.map(|u| u.0),
    })
}

impl RawHold {
    fn row(mut self) -> Result<HoldRow, PayError> {
        self.hold.state =
            HoldState::parse(&self.state).ok_or_else(|| storage("a hold has an unknown state"))?;
        Ok(HoldRow {
            hold: self.hold,
            receipt_seq: self.receipt_seq,
        })
    }
}

fn read_hold(c: &Connection, id: &str) -> Result<Option<HoldRow>, PayError> {
    c.prepare_cached(&format!("SELECT {HOLD_COLS} FROM holds WHERE id = ?1"))?
        .query_row([id], raw_hold)
        .optional()?
        .map(RawHold::row)
        .transpose()
}

/// Expires the held holds whose expiry is at or before `now`.
fn sweep(c: &Connection, now: u64) -> Result<(), PayError> {
    let due = c
        .prepare_cached(&format!(
            "SELECT {HOLD_COLS} FROM holds WHERE state = 'held' AND expires_ms <= ?1 ORDER BY expires_ms, id"
        ))?
        .query_map([U(now)], raw_hold)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for raw in due {
        let hold = raw.row()?.hold;
        let at = hold.expires_at_ms;
        close(c, hold, HoldState::Expired, now, at)?;
    }
    Ok(())
}

/// Ends a held hold's reservation: released or expired, closed at `closed_at`, journalled at `now`.
fn close(
    c: &Connection,
    mut hold: Hold,
    to: HoldState,
    now: u64,
    closed_at: u64,
) -> Result<Hold, PayError> {
    let kind = if to == HoldState::Expired {
        EntryKind::Expire
    } else {
        EntryKind::Release
    };
    c.prepare_cached(
        "UPDATE accounts SET held = held - ?2, open_holds = open_holds - 1 WHERE id = ?1",
    )?
    .execute(params![hold.payer, U(hold.amount_micros)])?;
    c.prepare_cached("UPDATE holds SET state = ?2, closed_ms = ?3 WHERE id = ?1")?
        .execute(params![hold.id, to.as_str(), U(closed_at)])?;
    append(c, hold_entry(now, kind, &hold))?;
    hold.state = to;
    hold.closed_at_ms = Some(closed_at);
    Ok(hold)
}

fn hold_entry(now: u64, kind: EntryKind, hold: &Hold) -> JournalEntry {
    JournalEntry {
        seq: 0,
        at_ms: now,
        kind,
        hold_id: hold.id.clone(),
        debit: hold.payer.clone(),
        credit: hold.payee.clone(),
        amount_micros: hold.amount_micros,
        currency: hold.currency.clone(),
        memo: hold.memo.clone(),
        prev: String::new(),
        hash: String::new(),
    }
}

fn receipt(hold: &Hold, entry: &JournalEntry) -> Receipt {
    Receipt {
        hold_id: hold.id.clone(),
        payer: hold.payer.clone(),
        payee: hold.payee.clone(),
        amount_micros: hold.amount_micros,
        currency: hold.currency.clone(),
        memo: hold.memo.clone(),
        captured_at_ms: entry.at_ms,
        seq: entry.seq,
        hash: entry.hash.clone(),
    }
}

fn head(c: &Connection) -> rusqlite::Result<JournalHead> {
    Ok(
        c.prepare_cached("SELECT seq, hash FROM journal ORDER BY seq DESC LIMIT 1")?
            .query_row([], |r| {
                Ok(JournalHead {
                    seq: r.get::<_, U>(0)?.0,
                    hash: r.get(1)?,
                })
            })
            .optional()?
            .unwrap_or_else(|| JournalHead {
                seq: 0,
                hash: GENESIS.to_owned(),
            }),
    )
}

/// Appends `entry` after the journal's head: its `seq`, `prev` and `hash` are filled in.
fn append(c: &Connection, mut entry: JournalEntry) -> Result<JournalEntry, PayError> {
    let h = head(c)?;
    entry.seq = h.seq + 1;
    entry.prev = h.hash;
    entry.hash = entry_hash(&entry);
    c.prepare_cached(&format!(
        "INSERT INTO journal ({ENTRY_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
    ))?
    .execute(params![
        U(entry.seq),
        U(entry.at_ms),
        entry.kind.as_str(),
        entry.hold_id,
        entry.debit,
        entry.credit,
        U(entry.amount_micros),
        entry.currency,
        entry.memo,
        entry.prev,
        entry.hash
    ])?;
    Ok(entry)
}

struct RawEntry {
    seq: u64,
    at_ms: u64,
    kind: String,
    hold_id: String,
    debit: String,
    credit: String,
    amount_micros: u64,
    currency: String,
    memo: String,
    prev: String,
    hash: String,
}

fn raw_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawEntry> {
    Ok(RawEntry {
        seq: r.get::<_, U>(0)?.0,
        at_ms: r.get::<_, U>(1)?.0,
        kind: r.get(2)?,
        hold_id: r.get(3)?,
        debit: r.get(4)?,
        credit: r.get(5)?,
        amount_micros: r.get::<_, U>(6)?.0,
        currency: r.get(7)?,
        memo: r.get(8)?,
        prev: r.get(9)?,
        hash: r.get(10)?,
    })
}

impl RawEntry {
    fn entry(self) -> Option<JournalEntry> {
        Some(JournalEntry {
            seq: self.seq,
            at_ms: self.at_ms,
            kind: EntryKind::parse(&self.kind)?,
            hold_id: self.hold_id,
            debit: self.debit,
            credit: self.credit,
            amount_micros: self.amount_micros,
            currency: self.currency,
            memo: self.memo,
            prev: self.prev,
            hash: self.hash,
        })
    }
}

fn entry_at(c: &Connection, seq: u64) -> Result<Option<JournalEntry>, PayError> {
    c.prepare_cached(&format!("SELECT {ENTRY_COLS} FROM journal WHERE seq = ?1"))?
        .query_row([U(seq)], raw_entry)
        .optional()?
        .map(|r| {
            r.entry()
                .ok_or_else(|| storage("a journal entry has an unknown kind"))
        })
        .transpose()
}

/// The state the journal implies, rebuilt entry by entry.
struct Replay<'a> {
    config: &'a LedgerConfig,
    seq: u64,
    prev: String,
    /// Balance, held, open holds.
    accounts: HashMap<String, (i64, i64, i64)>,
    /// State, payer, payee, amount.
    holds: HashMap<String, (HoldState, String, String, u64)>,
}

impl<'a> Replay<'a> {
    fn new(config: &'a LedgerConfig) -> Self {
        Replay {
            config,
            seq: 0,
            prev: GENESIS.to_owned(),
            accounts: HashMap::new(),
            holds: HashMap::new(),
        }
    }

    fn acct(&mut self, id: &str) -> &mut (i64, i64, i64) {
        self.accounts.entry(id.to_owned()).or_insert((0, 0, 0))
    }

    fn step(&mut self, e: &JournalEntry) -> Result<(), PayError> {
        let seq = e.seq;
        if seq != self.seq + 1 {
            return Err(tampered(seq, format!("follows entry {}", self.seq)));
        }
        if e.prev != self.prev {
            return Err(tampered(seq, "prev is not the previous entry's hash"));
        }
        if entry_hash(e) != e.hash {
            return Err(tampered(seq, "the hash does not match the entry"));
        }
        if e.currency != self.config.currency || check_amount(e.amount_micros).is_err() {
            return Err(tampered(seq, "currency or amount"));
        }
        let amount = i64_of(e.amount_micros);
        match e.kind {
            EntryKind::Grant => {
                if e.debit != self.config.issuer
                    || e.credit == self.config.issuer
                    || !e.hold_id.is_empty()
                {
                    return Err(tampered(
                        seq,
                        "a grant is from the issuer to another account",
                    ));
                }
                self.acct(&e.debit).0 -= amount;
                self.acct(&e.credit).0 += amount;
            }
            EntryKind::Hold => {
                if self.holds.contains_key(&e.hold_id) {
                    return Err(tampered(seq, "a hold is made twice"));
                }
                self.holds.insert(
                    e.hold_id.clone(),
                    (
                        HoldState::Held,
                        e.debit.clone(),
                        e.credit.clone(),
                        e.amount_micros,
                    ),
                );
                let payer = self.acct(&e.debit);
                payer.1 += amount;
                payer.2 += 1;
                self.acct(&e.credit);
            }
            EntryKind::Capture | EntryKind::Release | EntryKind::Expire => {
                let to = match e.kind {
                    EntryKind::Capture => HoldState::Captured,
                    EntryKind::Release => HoldState::Released,
                    _ => HoldState::Expired,
                };
                match self.holds.get_mut(&e.hold_id) {
                    Some(h)
                        if h.0 == HoldState::Held
                            && h.1 == e.debit
                            && h.2 == e.credit
                            && h.3 == e.amount_micros =>
                    {
                        h.0 = to;
                    }
                    _ => {
                        return Err(tampered(
                            seq,
                            "it ends a hold that is not held on these terms",
                        ));
                    }
                }
                let payer = self.acct(&e.debit);
                payer.1 -= amount;
                payer.2 -= 1;
                if to == HoldState::Captured {
                    payer.0 -= amount;
                    self.acct(&e.credit).0 += amount;
                }
            }
        }
        self.seq = seq;
        self.prev.clone_from(&e.hash);
        Ok(())
    }

    fn compare(mut self, c: &Connection) -> Result<(), PayError> {
        let mut st = c.prepare("SELECT id, balance, held, open_holds FROM accounts")?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            let kept: (i64, i64, i64) = (r.get(1)?, r.get(2)?, r.get(3)?);
            let derived = self.accounts.remove(&id).unwrap_or((0, 0, 0));
            if kept != derived {
                return Err(tampered(
                    0,
                    format!("account {id} disagrees with the journal"),
                ));
            }
        }
        if let Some(id) = self.accounts.keys().next() {
            return Err(tampered(0, format!("account {id} is missing")));
        }
        let mut st = c.prepare("SELECT id, state, payer, payee, amount FROM holds")?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            let state: String = r.get(1)?;
            let kept = (
                HoldState::parse(&state),
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, U>(4)?.0,
            );
            let same = self
                .holds
                .remove(&id)
                .is_some_and(|d| (Some(d.0), d.1, d.2, d.3) == kept);
            if !same {
                return Err(tampered(0, format!("hold {id} disagrees with the journal")));
            }
        }
        if let Some(id) = self.holds.keys().next() {
            return Err(tampered(0, format!("hold {id} is missing")));
        }
        Ok(())
    }
}

/// A [`PaymentRail`] acting for one account on a [`CreditsLedger`] in this process: the issuer's own node, or a
/// test. Each operation runs on tokio's blocking pool.
#[derive(Clone)]
pub struct LedgerRail {
    ledger: Arc<CreditsLedger>,
    account: String,
}

async fn blocking<R, F>(f: F) -> Result<R, PayError>
where
    F: FnOnce() -> Result<R, PayError> + Send + 'static,
    R: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| storage(&format!("the ledger task failed: {e}")))?
}

impl LedgerRail {
    /// The ledger.
    pub fn ledger(&self) -> &Arc<CreditsLedger> {
        &self.ledger
    }

    /// Issues credits: see [`CreditsLedger::grant`]. Only the issuer's rail may.
    pub async fn grant(
        &self,
        account: &str,
        amount_micros: u64,
        idempotency_key: &str,
    ) -> Result<JournalEntry, PayError> {
        let (l, caller) = (Arc::clone(&self.ledger), self.account.clone());
        let (account, key) = (account.to_owned(), idempotency_key.to_owned());
        blocking(move || l.grant(&caller, &account, amount_micros, &key)).await
    }
}

impl PaymentRail for LedgerRail {
    fn account(&self) -> &str {
        &self.account
    }

    async fn hold(
        &self,
        payer: &str,
        payee: &str,
        amount_micros: u64,
        currency: &str,
        memo: &str,
        idempotency_key: &str,
    ) -> Result<Hold, PayError> {
        let (l, caller) = (Arc::clone(&self.ledger), self.account.clone());
        let (payer, payee, currency, memo, key) = (
            payer.to_owned(),
            payee.to_owned(),
            currency.to_owned(),
            memo.to_owned(),
            idempotency_key.to_owned(),
        );
        blocking(move || {
            l.hold(
                &caller,
                &HoldRequest {
                    payer: &payer,
                    payee: &payee,
                    amount_micros,
                    currency: &currency,
                    memo: &memo,
                    idempotency_key: &key,
                },
            )
        })
        .await
    }

    async fn capture(&self, hold_id: &str) -> Result<Receipt, PayError> {
        let (l, caller, id) = (
            Arc::clone(&self.ledger),
            self.account.clone(),
            hold_id.to_owned(),
        );
        blocking(move || l.capture(&caller, &id)).await
    }

    async fn release(&self, hold_id: &str) -> Result<Hold, PayError> {
        let (l, caller, id) = (
            Arc::clone(&self.ledger),
            self.account.clone(),
            hold_id.to_owned(),
        );
        blocking(move || l.release(&caller, &id)).await
    }

    async fn get_hold(&self, hold_id: &str) -> Result<Hold, PayError> {
        let (l, caller, id) = (
            Arc::clone(&self.ledger),
            self.account.clone(),
            hold_id.to_owned(),
        );
        blocking(move || l.get_hold(&caller, &id)).await
    }

    async fn balance(&self, account: &str) -> Result<Balance, PayError> {
        let (l, caller, a) = (
            Arc::clone(&self.ledger),
            self.account.clone(),
            account.to_owned(),
        );
        blocking(move || l.balance(&caller, &a)).await
    }
}
