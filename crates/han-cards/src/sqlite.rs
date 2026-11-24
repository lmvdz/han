//! [`SqliteDirectory`]: the directory in one SQLite file, for a self-hosted public directory.
//!
//! Two tables, both keyed for the lookups they serve (`WITHOUT ROWID`, so a key is the row's place in its tree):
//!
//! * `cards(node, name, time, owner, raw)`, primary key `(node, name)`, and an index on `(owner, node, name)`.
//!   A tombstone has `owner` and `raw` NULL.
//! * `tokens(token, node, name)`, primary key `(token, node, name)`: one row per search token of a live card.
//!
//! A lookup by node is a range of the primary key; by owner, a range of the owner index; a search walks the
//! rarest query token's range of `tokens` from the cursor, in key order, and probes the others by primary key.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use rusqlite::{Connection, OptionalExtension, params, params_from_iter};

use crate::card::{Removal, SignedCard};
use crate::directory::{
    DEFAULT_CAPACITY, DirError, Directory, Held, Lookup, MAX_LOOKUP, Page, Query, Step,
    publish_step, remove_step, room,
};

/// The schema version this crate writes.
const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS cards (
    node  TEXT NOT NULL,
    name  TEXT NOT NULL,
    time  INTEGER NOT NULL,
    owner TEXT,
    raw   TEXT,
    PRIMARY KEY (node, name)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS cards_by_owner ON cards (owner, node, name);
CREATE TABLE IF NOT EXISTS tokens (
    token TEXT NOT NULL,
    node  TEXT NOT NULL,
    name  TEXT NOT NULL,
    PRIMARY KEY (token, node, name)
) WITHOUT ROWID;
";

const SQL_LOOKUP_NODE: &str =
    "SELECT raw FROM cards WHERE node = ?1 AND raw IS NOT NULL ORDER BY name";
const SQL_LOOKUP_OWNER: &str =
    "SELECT raw FROM cards WHERE owner = ?1 ORDER BY node, name LIMIT ?2";
const SQL_LIST: &str = "SELECT raw FROM cards WHERE (node, name) > (?1, ?2) AND raw IS NOT NULL \
     ORDER BY node, name LIMIT ?3";
/// Rows of a token counted, at most, to choose the rarest token of a query.
const COUNT_CAP: i64 = 2_000;

/// The search over `n` tokens (n >= 1): `?1` the driving token, `?2`/`?3` the cursor, `?4` the limit, then the
/// other tokens.
fn search_sql(n: usize) -> String {
    let mut sql = String::from(
        "SELECT c.raw FROM tokens t JOIN cards c ON c.node = t.node AND c.name = t.name \
         WHERE t.token = ?1 AND (t.node, t.name) > (?2, ?3) AND c.raw IS NOT NULL",
    );
    for i in 0..n - 1 {
        sql.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM tokens u{i} WHERE u{i}.token = ?{p} \
             AND u{i}.node = t.node AND u{i}.name = t.name)",
            p = i + 5
        ));
    }
    sql.push_str(" ORDER BY t.node, t.name LIMIT ?4");
    sql
}

fn db_err(e: impl std::fmt::Display) -> DirError {
    DirError::Unavailable(e.to_string())
}

struct Db {
    conn: Connection,
    /// Rows of `cards`, kept so a publish need not count them.
    total: usize,
}

/// A [`Directory`] in SQLite. Calls run on tokio's blocking pool, one at a time.
pub struct SqliteDirectory {
    db: Arc<Mutex<Db>>,
    capacity: usize,
}

impl SqliteDirectory {
    /// Opens (creating if need be) the directory in the file at `path`, holding at most [`DEFAULT_CAPACITY`]
    /// entries.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DirError> {
        let conn = Connection::open(path).map_err(db_err)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(db_err)?;
        Self::init(conn)
    }

    /// A directory in memory only, gone when dropped.
    pub fn open_in_memory() -> Result<Self, DirError> {
        Self::init(Connection::open_in_memory().map_err(db_err)?)
    }

    fn init(conn: Connection) -> Result<Self, DirError> {
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(db_err)?;
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(db_err)?;
        if version > SCHEMA_VERSION {
            return Err(DirError::Unavailable(format!(
                "directory schema {version} is newer than {SCHEMA_VERSION}"
            )));
        }
        conn.execute_batch(SCHEMA).map_err(db_err)?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)
            .map_err(db_err)?;
        let total: i64 = conn
            .query_row("SELECT count(*) FROM cards", [], |r| r.get(0))
            .map_err(db_err)?;
        Ok(SqliteDirectory {
            db: Arc::new(Mutex::new(Db {
                conn,
                total: usize::try_from(total).unwrap_or(usize::MAX),
            })),
            capacity: DEFAULT_CAPACITY,
        })
    }

    /// The same directory, holding at most `capacity` entries (cards and tombstones).
    pub fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity;
        self
    }

    /// The entries held, cards and tombstones.
    pub fn len(&self) -> usize {
        self.db.lock().unwrap_or_else(PoisonError::into_inner).total
    }

    /// Whether it holds nothing.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    async fn run<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Db, usize) -> Result<R, DirError> + Send + 'static,
    ) -> Result<R, DirError> {
        let db = Arc::clone(&self.db);
        let capacity = self.capacity;
        tokio::task::spawn_blocking(move || {
            let mut db = db.lock().unwrap_or_else(PoisonError::into_inner);
            f(&mut db, capacity)
        })
        .await
        .map_err(db_err)?
    }
}

fn read_cards(
    rows: impl Iterator<Item = rusqlite::Result<String>>,
) -> Result<Vec<SignedCard>, DirError> {
    rows.map(|raw| SignedCard::from_trusted_json(&raw.map_err(db_err)?).map_err(db_err))
        .collect()
}

/// The search tokens of a stored card's JSON.
fn stored_tokens(raw: &str) -> Result<std::collections::BTreeSet<String>, DirError> {
    Ok(SignedCard::from_trusted_json(raw)
        .map_err(db_err)?
        .card()
        .search_tokens())
}

impl Db {
    fn held(
        tx: &Connection,
        node: &str,
        name: &str,
    ) -> Result<Option<(i64, Option<String>)>, DirError> {
        tx.query_row(
            "SELECT time, raw FROM cards WHERE node = ?1 AND name = ?2",
            params![node, name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(db_err)
    }

    /// Makes room for a new key of `node`; returns the change in the row count.
    fn make_room(&self, tx: &Connection, node: &str, capacity: usize) -> Result<isize, DirError> {
        let count: i64 = tx
            .query_row("SELECT count(*) FROM cards WHERE node = ?1", [node], |r| {
                r.get(0)
            })
            .map_err(db_err)?;
        let oldest: Option<String> = tx
            .query_row(
                "SELECT name FROM cards WHERE node = ?1 AND raw IS NULL ORDER BY time, name LIMIT 1",
                [node],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        if room(count, oldest.is_some(), self.total, capacity)? {
            tx.execute(
                "DELETE FROM cards WHERE node = ?1 AND name = ?2",
                params![node, oldest.unwrap_or_default()],
            )
            .map_err(db_err)?;
            return Ok(-1);
        }
        Ok(0)
    }

    /// Writes the entry of `(node, name)`, replacing the tokens of the card it held (`old`).
    fn put(
        tx: &Connection,
        node: &str,
        name: &str,
        time: i64,
        card: Option<&SignedCard>,
        old: Option<&str>,
    ) -> Result<(), DirError> {
        if let Some(old) = old {
            let mut del = tx
                .prepare_cached("DELETE FROM tokens WHERE token = ?1 AND node = ?2 AND name = ?3")
                .map_err(db_err)?;
            for t in stored_tokens(old)? {
                del.execute(params![t, node, name]).map_err(db_err)?;
            }
        }
        tx.execute(
            "INSERT INTO cards (node, name, time, owner, raw) VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (node, name) DO UPDATE SET time = ?3, owner = ?4, raw = ?5",
            params![
                node,
                name,
                time,
                card.map(|c| c.card().owner.as_str()),
                card.map(SignedCard::as_json)
            ],
        )
        .map_err(db_err)?;
        if let Some(card) = card {
            let mut ins = tx
                .prepare_cached("INSERT INTO tokens (token, node, name) VALUES (?1, ?2, ?3)")
                .map_err(db_err)?;
            for t in card.card().search_tokens() {
                ins.execute(params![t, node, name]).map_err(db_err)?;
            }
        }
        Ok(())
    }

    fn publish(&mut self, card: &SignedCard, capacity: usize) -> Result<bool, DirError> {
        let (node, name) = card.key();
        let tx = self.conn.unchecked_transaction().map_err(db_err)?;
        let held = Self::held(&tx, node, name)?;
        let step = publish_step(
            held.as_ref().map(|(time, raw)| Held {
                time: *time,
                raw: raw.as_deref(),
            }),
            card,
        )?;
        if step == Step::Keep {
            return Ok(false);
        }
        let delta = match &held {
            None => self.make_room(&tx, node, capacity)? + 1,
            Some(_) => 0,
        };
        let old = held.as_ref().and_then(|(_, raw)| raw.as_deref());
        Self::put(
            &tx,
            node,
            name,
            card.card().updated_epoch(),
            Some(card),
            old,
        )?;
        tx.commit().map_err(db_err)?;
        self.total = self.total.saturating_add_signed(delta);
        Ok(true)
    }

    fn remove(&mut self, removal: &Removal, capacity: usize) -> Result<bool, DirError> {
        let (node, name) = (removal.node(), removal.name());
        let tx = self.conn.unchecked_transaction().map_err(db_err)?;
        let held = Self::held(&tx, node, name)?;
        let (step, removed) = remove_step(
            held.as_ref().map(|(time, raw)| Held {
                time: *time,
                raw: raw.as_deref(),
            }),
            removal,
        )?;
        if step == Step::Keep {
            return Ok(removed);
        }
        let delta = match &held {
            None => match self.make_room(&tx, node, capacity) {
                Ok(d) => d + 1,
                Err(_) => return Ok(removed), // no room for a tombstone of an unknown key: keep nothing
            },
            Some(_) => 0,
        };
        let old = held.as_ref().and_then(|(_, raw)| raw.as_deref());
        Self::put(&tx, node, name, removal.at_epoch(), None, old)?;
        tx.commit().map_err(db_err)?;
        self.total = self.total.saturating_add_signed(delta);
        Ok(removed)
    }

    fn lookup(&self, key: &Lookup) -> Result<Vec<SignedCard>, DirError> {
        match key {
            Lookup::Node(node) => {
                let mut st = self.conn.prepare_cached(SQL_LOOKUP_NODE).map_err(db_err)?;
                let rows = st.query_map([node], |r| r.get(0)).map_err(db_err)?;
                read_cards(rows)
            }
            Lookup::Owner(owner) => {
                let mut st = self.conn.prepare_cached(SQL_LOOKUP_OWNER).map_err(db_err)?;
                let rows = st
                    .query_map(params![owner, MAX_LOOKUP as i64], |r| r.get(0))
                    .map_err(db_err)?;
                read_cards(rows)
            }
        }
    }

    fn search(&self, query: &Query) -> Result<Page, DirError> {
        let plan = query.plan()?;
        let (node, name) = plan.after.clone().unwrap_or_default();
        let want = (plan.limit + 1) as i64;
        if plan.tokens.is_empty() {
            let mut st = self.conn.prepare_cached(SQL_LIST).map_err(db_err)?;
            let rows = st
                .query_map(params![node, name, want], |r| r.get(0))
                .map_err(db_err)?;
            return Ok(Page::from_matches(read_cards(rows)?, plan.limit));
        }
        // Drive by the rarest token; a single token needs no counting.
        let mut counted: Vec<(i64, &String)> = plan.tokens.iter().map(|t| (0, t)).collect();
        if counted.len() > 1 {
            let mut count = self
                .conn
                .prepare_cached(
                    "SELECT count(*) FROM (SELECT 1 FROM tokens WHERE token = ?1 LIMIT ?2)",
                )
                .map_err(db_err)?;
            for (n, t) in &mut counted {
                *n = count
                    .query_row(params![*t, COUNT_CAP], |r| r.get(0))
                    .map_err(db_err)?;
                if *n == 0 {
                    return Ok(Page::from_matches(Vec::new(), plan.limit));
                }
            }
            counted.sort();
        }
        let mut args: Vec<rusqlite::types::Value> = vec![
            counted[0].1.clone().into(),
            node.into(),
            name.into(),
            want.into(),
        ];
        args.extend(counted[1..].iter().map(|(_, t)| (*t).clone().into()));
        let mut st = self
            .conn
            .prepare_cached(&search_sql(counted.len()))
            .map_err(db_err)?;
        let rows = st
            .query_map(params_from_iter(args), |r| r.get(0))
            .map_err(db_err)?;
        Ok(Page::from_matches(read_cards(rows)?, plan.limit))
    }
}

impl Directory for SqliteDirectory {
    async fn publish(&self, card: &SignedCard) -> Result<bool, DirError> {
        let card = card.clone();
        self.run(move |db, capacity| db.publish(&card, capacity))
            .await
    }

    async fn remove(&self, removal: &Removal) -> Result<bool, DirError> {
        let removal = removal.clone();
        self.run(move |db, capacity| db.remove(&removal, capacity))
            .await
    }

    async fn lookup(&self, key: &Lookup) -> Result<Vec<SignedCard>, DirError> {
        key.check()?;
        let key = key.clone();
        self.run(move |db, _| db.lookup(&key)).await
    }

    async fn search(&self, query: &Query) -> Result<Page, DirError> {
        let query = query.clone();
        self.run(move |db, _| db.search(&query)).await
    }
}

#[cfg(test)]
mod tests;
