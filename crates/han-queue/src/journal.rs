//! The queue's journal: SQLite (`journal_mode=WAL`, `synchronous=FULL`), one file per queue, written in one
//! transaction before every step that the outside world could see.
//!
//! * `entries`: one row per enqueued pull request, `queued` → `batched` → `landed` | `failed` | `unknown`
//!   (`batched` → `queued` again when its batch is red with others, or lost to a moved base branch).
//! * `batches`: one row per batch, `built` → `testing` → `landing` → `landed`, or `red`, `lost`, `unknown`.
//!   `built` is written with the batch's base, tip and members before the tip is pushed; `landing` before the
//!   base branch is moved. `cleaned` says the batch's branch is deleted.
//! * `events`: what happened, in order, per batch and entry: the record an outcome's evidence carries.
//! * `meta`: the bisection's state (`suspects`, `limit`) and the next batch number.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use rusqlite_migration::{M, Migrations};
use serde::{Deserialize, Serialize};

/// Why a journal operation failed.
#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    /// SQLite.
    #[error("queue journal: {0}")]
    Db(String),
    /// I/O.
    #[error("queue journal io: {0}")]
    Io(#[from] std::io::Error),
    /// A row the journal should hold is missing.
    #[error("queue journal: no {0}")]
    Missing(String),
}

impl From<rusqlite::Error> for JournalError {
    fn from(e: rusqlite::Error) -> Self {
        JournalError::Db(e.to_string())
    }
}

/// Where an entry stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryState {
    /// Waiting for a batch.
    Queued,
    /// In the live batch.
    Batched,
    /// The base branch holds it (final).
    Landed,
    /// It will not land (final): red alone, a conflict, or its head is gone.
    Failed,
    /// The queue could not tell whether it landed (final).
    Unknown,
}

impl EntryState {
    fn as_str(self) -> &'static str {
        match self {
            EntryState::Queued => "queued",
            EntryState::Batched => "batched",
            EntryState::Landed => "landed",
            EntryState::Failed => "failed",
            EntryState::Unknown => "unknown",
        }
    }

    fn parse(s: &str) -> EntryState {
        match s {
            "queued" => EntryState::Queued,
            "batched" => EntryState::Batched,
            "landed" => EntryState::Landed,
            "failed" => EntryState::Failed,
            _ => EntryState::Unknown,
        }
    }

    /// Whether nothing more will happen to it.
    pub fn is_final(self) -> bool {
        matches!(
            self,
            EntryState::Landed | EntryState::Failed | EntryState::Unknown
        )
    }
}

/// One enqueued pull request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Its position: entries are batched in this order.
    pub id: u64,
    /// The caller's key (the executor's attempt).
    pub key: String,
    /// The caller's group: at most one entry of a group is live or landed (the executor's effect).
    pub group: String,
    /// The pull request.
    pub pr: u64,
    /// Its web address.
    pub url: String,
    /// Its head branch.
    pub branch: String,
    /// The approved head commit: what lands, whatever the branch holds later.
    pub head: String,
    /// Its title.
    pub title: String,
    /// Where it stands.
    pub state: EntryState,
    /// Its live (or last) batch.
    pub batch: Option<u64>,
    /// The commit of the base branch that holds it, once landed.
    pub landed: Option<String>,
    /// Why it failed or is unknown; for a landed one, how.
    pub reason: String,
    /// When it was enqueued (wall ms).
    pub enqueued_ms: i64,
    /// When it last changed (wall ms).
    pub updated_ms: i64,
}

/// Where a batch stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchState {
    /// Journalled; its tip may not be pushed yet.
    Built,
    /// Its tip is on its branch; CI is read.
    Testing,
    /// Green; the base branch is being moved to its tip.
    Landing,
    /// The base branch holds its tip (final).
    Landed,
    /// CI failed or timed out (final).
    Red,
    /// The base branch moved; nothing landed, its members are queued again (final).
    Lost,
    /// Whether it landed could not be told (final).
    Unknown,
}

impl BatchState {
    fn as_str(self) -> &'static str {
        match self {
            BatchState::Built => "built",
            BatchState::Testing => "testing",
            BatchState::Landing => "landing",
            BatchState::Landed => "landed",
            BatchState::Red => "red",
            BatchState::Lost => "lost",
            BatchState::Unknown => "unknown",
        }
    }

    fn parse(s: &str) -> BatchState {
        match s {
            "built" => BatchState::Built,
            "testing" => BatchState::Testing,
            "landing" => BatchState::Landing,
            "landed" => BatchState::Landed,
            "red" => BatchState::Red,
            "lost" => BatchState::Lost,
            _ => BatchState::Unknown,
        }
    }

    /// Whether the batch is over.
    pub fn is_final(self) -> bool {
        !matches!(
            self,
            BatchState::Built | BatchState::Testing | BatchState::Landing
        )
    }
}

/// One batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Batch {
    /// Its number (its branch is `<prefix><n>`).
    pub n: u64,
    /// The repository its commits are in (the executor's own).
    pub dir: String,
    /// The base branch's tip it was built on.
    pub base: String,
    /// Its tip: `base` plus one merge commit per member.
    pub tip: String,
    /// Its members, in order.
    pub members: Vec<u64>,
    /// Where it stands.
    pub state: BatchState,
    /// Whether it was built from suspects of a red batch.
    pub bisect: bool,
    /// When it was built (wall ms).
    pub created_ms: i64,
    /// When CI must have answered by (wall ms).
    pub deadline_ms: i64,
    /// When to look next (wall ms).
    pub next_ms: i64,
    /// The current pause between two looks (ms).
    pub delay_ms: i64,
    /// When it entered `landing` (wall ms; 0 before).
    pub landing_ms: i64,
    /// What decided its last state.
    pub detail: String,
    /// Whether its branch is deleted.
    pub cleaned: bool,
}

/// One journalled event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// When (wall ms).
    pub at_ms: i64,
    /// The batch it is about, if any.
    pub batch: Option<u64>,
    /// The entry it is about, if any.
    pub entry: Option<u64>,
    /// What.
    pub event: String,
    /// Details.
    pub detail: String,
}

fn migrations() -> Migrations<'static> {
    Migrations::new(vec![M::up(
        "CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
         CREATE TABLE entries (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             key TEXT NOT NULL UNIQUE,
             grp TEXT NOT NULL,
             pr INTEGER NOT NULL,
             url TEXT NOT NULL,
             branch TEXT NOT NULL,
             head TEXT NOT NULL,
             title TEXT NOT NULL,
             state TEXT NOT NULL,
             batch INTEGER,
             landed TEXT,
             reason TEXT NOT NULL DEFAULT '',
             notified INTEGER NOT NULL DEFAULT 0,
             enqueued_ms INTEGER NOT NULL,
             updated_ms INTEGER NOT NULL
         );
         CREATE INDEX entries_grp ON entries (grp);
         CREATE INDEX entries_state ON entries (state);
         CREATE TABLE batches (
             n INTEGER PRIMARY KEY,
             dir TEXT NOT NULL,
             base TEXT NOT NULL,
             tip TEXT NOT NULL,
             members TEXT NOT NULL,
             state TEXT NOT NULL,
             bisect INTEGER NOT NULL,
             created_ms INTEGER NOT NULL,
             deadline_ms INTEGER NOT NULL,
             next_ms INTEGER NOT NULL,
             delay_ms INTEGER NOT NULL,
             landing_ms INTEGER NOT NULL DEFAULT 0,
             detail TEXT NOT NULL DEFAULT '',
             cleaned INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE events (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             at_ms INTEGER NOT NULL,
             batch INTEGER,
             entry INTEGER,
             event TEXT NOT NULL,
             detail TEXT NOT NULL
         );
         CREATE INDEX events_entry ON events (entry);
         CREATE INDEX events_batch ON events (batch);",
    )])
}

/// What becomes of one member when its batch ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberEnd {
    /// The entry.
    pub id: u64,
    /// Its new state: `queued` again, or final.
    pub state: EntryState,
    /// Why (for `failed` and `unknown`; for `queued`, the event's detail).
    pub reason: String,
}

/// The journal.
pub struct Journal {
    conn: Connection,
}

const ENTRY_COLS: &str = "id, key, grp, pr, url, branch, head, title, state, batch, landed, reason, enqueued_ms, updated_ms";
const BATCH_COLS: &str = "n, dir, base, tip, members, state, bisect, created_ms, deadline_ms, next_ms, delay_ms, landing_ms, detail, cleaned";

fn entry_of(r: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    Ok(Entry {
        id: r.get::<_, i64>(0)? as u64,
        key: r.get(1)?,
        group: r.get(2)?,
        pr: r.get::<_, i64>(3)? as u64,
        url: r.get(4)?,
        branch: r.get(5)?,
        head: r.get(6)?,
        title: r.get(7)?,
        state: EntryState::parse(&r.get::<_, String>(8)?),
        batch: r.get::<_, Option<i64>>(9)?.map(|b| b as u64),
        landed: r.get(10)?,
        reason: r.get(11)?,
        enqueued_ms: r.get(12)?,
        updated_ms: r.get(13)?,
    })
}

fn batch_of(r: &rusqlite::Row<'_>) -> rusqlite::Result<Batch> {
    let members: String = r.get(4)?;
    Ok(Batch {
        n: r.get::<_, i64>(0)? as u64,
        dir: r.get(1)?,
        base: r.get(2)?,
        tip: r.get(3)?,
        members: serde_json::from_str(&members).unwrap_or_default(),
        state: BatchState::parse(&r.get::<_, String>(5)?),
        bisect: r.get::<_, i64>(6)? != 0,
        created_ms: r.get(7)?,
        deadline_ms: r.get(8)?,
        next_ms: r.get(9)?,
        delay_ms: r.get(10)?,
        landing_ms: r.get(11)?,
        detail: r.get(12)?,
        cleaned: r.get::<_, i64>(13)? != 0,
    })
}

fn event(
    tx: &Connection,
    at_ms: i64,
    batch: Option<u64>,
    entry: Option<u64>,
    what: &str,
    detail: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO events (at_ms, batch, entry, event, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            at_ms,
            batch.map(|b| b as i64),
            entry.map(|e| e as i64),
            what,
            detail
        ],
    )?;
    Ok(())
}

/// A new batch, as [`Journal::create_batch`] writes it.
pub struct NewBatch<'a> {
    /// The repository its commits are in.
    pub dir: &'a str,
    /// The base branch's tip it is built on.
    pub base: &'a str,
    /// Its tip.
    pub tip: &'a str,
    /// Its members, in order.
    pub members: &'a [u64],
    /// Whether it tests suspects of a red batch.
    pub bisect: bool,
    /// When CI must have answered by.
    pub deadline_ms: i64,
    /// When to push and look first.
    pub next_ms: i64,
    /// The first pause between two looks.
    pub delay_ms: i64,
}

impl Journal {
    /// Opens (or creates) the journal at `path`.
    pub fn open(path: &Path) -> Result<Journal, JournalError> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        migrations()
            .to_latest(&mut conn)
            .map_err(|e| JournalError::Db(e.to_string()))?;
        Ok(Journal { conn })
    }

    /// Adds an entry, unless its key or a live or landed entry of its group is there already: then that
    /// one is returned with `false`.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &self,
        key: &str,
        group: &str,
        pr: u64,
        url: &str,
        branch: &str,
        head: &str,
        title: &str,
        now_ms: i64,
    ) -> Result<(Entry, bool), JournalError> {
        let tx = self.conn.unchecked_transaction()?;
        let existing = tx
            .query_row(
                &format!(
                    "SELECT {ENTRY_COLS} FROM entries
                     WHERE key = ?1 OR (grp = ?2 AND state IN ('queued', 'batched', 'landed', 'unknown'))
                     ORDER BY id LIMIT 1"
                ),
                params![key, group],
                entry_of,
            )
            .optional()?;
        if let Some(e) = existing {
            return Ok((e, false));
        }
        tx.execute(
            "INSERT INTO entries (key, grp, pr, url, branch, head, title, state, enqueued_ms, updated_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'queued', ?8, ?8)",
            params![key, group, pr as i64, url, branch, head, title, now_ms],
        )?;
        let id = tx.last_insert_rowid() as u64;
        event(
            &tx,
            now_ms,
            None,
            Some(id),
            "enqueued",
            &format!("pull request #{pr} at {head}"),
        )?;
        tx.commit()?;
        let e = self
            .entry(id)?
            .ok_or_else(|| JournalError::Missing(format!("entry {id}")))?;
        Ok((e, true))
    }

    /// How many entries wait.
    pub fn queued_count(&self) -> Result<usize, JournalError> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM entries WHERE state = 'queued'",
            [],
            |r| r.get::<_, i64>(0),
        )? as usize)
    }

    /// One entry.
    pub fn entry(&self, id: u64) -> Result<Option<Entry>, JournalError> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {ENTRY_COLS} FROM entries WHERE id = ?1"),
                params![id as i64],
                entry_of,
            )
            .optional()?)
    }

    /// The entry of a key.
    pub fn entry_by_key(&self, key: &str) -> Result<Option<Entry>, JournalError> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {ENTRY_COLS} FROM entries WHERE key = ?1"),
                params![key],
                entry_of,
            )
            .optional()?)
    }

    /// The latest entry of a group.
    pub fn entry_by_group(&self, group: &str) -> Result<Option<Entry>, JournalError> {
        Ok(self
            .conn
            .query_row(
                &format!(
                    "SELECT {ENTRY_COLS} FROM entries WHERE grp = ?1 ORDER BY id DESC LIMIT 1"
                ),
                params![group],
                entry_of,
            )
            .optional()?)
    }

    fn entries_where(
        &self,
        tail: &str,
        p: impl rusqlite::Params,
    ) -> Result<Vec<Entry>, JournalError> {
        let mut st = self
            .conn
            .prepare(&format!("SELECT {ENTRY_COLS} FROM entries {tail}"))?;
        let rows = st.query_map(p, entry_of)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Every entry, in queue order.
    pub fn entries(&self) -> Result<Vec<Entry>, JournalError> {
        self.entries_where("ORDER BY id", [])
    }

    /// The waiting entries, in queue order.
    pub fn queued(&self) -> Result<Vec<Entry>, JournalError> {
        self.entries_where("WHERE state = 'queued' ORDER BY id", [])
    }

    /// Final entries whose pull request has not been told yet.
    pub fn unnotified(&self) -> Result<Vec<Entry>, JournalError> {
        self.entries_where(
            "WHERE state IN ('landed', 'failed', 'unknown') AND notified = 0 ORDER BY id",
            [],
        )
    }

    /// The pull request of a final entry has been told (merged, closed or commented).
    pub fn notified(&self, id: u64, how: &str, now_ms: i64) -> Result<(), JournalError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE entries SET notified = 1 WHERE id = ?1",
            params![id as i64],
        )?;
        event(&tx, now_ms, None, Some(id), "pull request", how)?;
        tx.commit()?;
        Ok(())
    }

    /// Ends an entry outside any batch (its head is gone, it conflicts, or the base branch already holds it).
    pub fn end_entry(
        &self,
        id: u64,
        state: EntryState,
        landed: Option<&str>,
        reason: &str,
        now_ms: i64,
    ) -> Result<(), JournalError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE entries SET state = ?2, landed = ?3, reason = ?4, updated_ms = ?5 WHERE id = ?1",
            params![id as i64, state.as_str(), landed, reason, now_ms],
        )?;
        event(&tx, now_ms, None, Some(id), state.as_str(), reason)?;
        tx.commit()?;
        Ok(())
    }

    /// The live batch, if any.
    pub fn active_batch(&self) -> Result<Option<Batch>, JournalError> {
        Ok(self
            .conn
            .query_row(
                &format!(
                    "SELECT {BATCH_COLS} FROM batches WHERE state IN ('built', 'testing', 'landing')
                     ORDER BY n LIMIT 1"
                ),
                [],
                batch_of,
            )
            .optional()?)
    }

    /// One batch.
    pub fn batch(&self, n: u64) -> Result<Option<Batch>, JournalError> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {BATCH_COLS} FROM batches WHERE n = ?1"),
                params![n as i64],
                batch_of,
            )
            .optional()?)
    }

    /// Every batch, in order.
    pub fn batches(&self) -> Result<Vec<Batch>, JournalError> {
        let mut st = self
            .conn
            .prepare(&format!("SELECT {BATCH_COLS} FROM batches ORDER BY n"))?;
        let rows = st.query_map([], batch_of)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Final batches whose branch is not deleted yet.
    pub fn uncleaned(&self) -> Result<Vec<Batch>, JournalError> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {BATCH_COLS} FROM batches
             WHERE state NOT IN ('built', 'testing', 'landing') AND cleaned = 0 ORDER BY n"
        ))?;
        let rows = st.query_map([], batch_of)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// A batch's branch is deleted.
    pub fn cleaned(&self, n: u64) -> Result<(), JournalError> {
        self.conn.execute(
            "UPDATE batches SET cleaned = 1 WHERE n = ?1",
            params![n as i64],
        )?;
        Ok(())
    }

    /// Journals a batch in `built`, its members `batched`: before its tip leaves the machine.
    pub fn create_batch(&self, b: &NewBatch<'_>, now_ms: i64) -> Result<u64, JournalError> {
        let tx = self.conn.unchecked_transaction()?;
        let n: i64 = tx.query_row("SELECT COALESCE(MAX(n), 0) + 1 FROM batches", [], |r| {
            r.get(0)
        })?;
        let members =
            serde_json::to_string(b.members).map_err(|e| JournalError::Db(e.to_string()))?;
        tx.execute(
            "INSERT INTO batches (n, dir, base, tip, members, state, bisect, created_ms, deadline_ms, next_ms, delay_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, 'built', ?6, ?7, ?8, ?9, ?10)",
            params![
                n,
                b.dir,
                b.base,
                b.tip,
                members,
                b.bisect as i64,
                now_ms,
                b.deadline_ms,
                b.next_ms,
                b.delay_ms
            ],
        )?;
        for m in b.members {
            let changed = tx.execute(
                "UPDATE entries SET state = 'batched', batch = ?2, updated_ms = ?3 WHERE id = ?1 AND state = 'queued'",
                params![*m as i64, n, now_ms],
            )?;
            if changed != 1 {
                // An entry is in at most one live batch: never build on one that is not waiting.
                return Err(JournalError::Missing(format!("queued entry {m}")));
            }
        }
        event(
            &tx,
            now_ms,
            Some(n as u64),
            None,
            "built",
            &format!(
                "base {} tip {} members {:?}{}",
                b.base,
                b.tip,
                b.members,
                if b.bisect { " (bisecting)" } else { "" }
            ),
        )?;
        tx.commit()?;
        Ok(n as u64)
    }

    /// Moves a live batch to another live state, with when to look next.
    pub fn advance(
        &self,
        n: u64,
        state: BatchState,
        next_ms: i64,
        delay_ms: i64,
        detail: &str,
        now_ms: i64,
    ) -> Result<(), JournalError> {
        let tx = self.conn.unchecked_transaction()?;
        let landing = if state == BatchState::Landing {
            "landing_ms = CASE WHEN landing_ms = 0 THEN ?5 ELSE landing_ms END,"
        } else {
            ""
        };
        tx.execute(
            &format!(
                "UPDATE batches SET state = ?2, next_ms = ?3, delay_ms = ?4, {landing} detail = ?6 WHERE n = ?1"
            ),
            params![
                n as i64,
                state.as_str(),
                next_ms,
                delay_ms,
                now_ms,
                detail
            ],
        )?;
        event(&tx, now_ms, Some(n), None, state.as_str(), detail)?;
        tx.commit()?;
        Ok(())
    }

    /// Schedules the next look at a live batch, without changing its state.
    pub fn schedule(&self, n: u64, next_ms: i64, delay_ms: i64) -> Result<(), JournalError> {
        self.conn.execute(
            "UPDATE batches SET next_ms = ?2, delay_ms = ?3 WHERE n = ?1",
            params![n as i64, next_ms, delay_ms],
        )?;
        Ok(())
    }

    /// Ends a live batch in a final state, with what becomes of each member and the queue's small state
    /// (`meta`, the bisection's), in one transaction. A `landed` member records `landed`.
    #[allow(clippy::too_many_arguments)]
    pub fn end_batch(
        &self,
        n: u64,
        state: BatchState,
        detail: &str,
        landed: Option<&str>,
        ends: &[MemberEnd],
        meta: &[(&str, String)],
        now_ms: i64,
    ) -> Result<(), JournalError> {
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE batches SET state = ?2, detail = ?3 WHERE n = ?1 AND state IN ('built', 'testing', 'landing')",
            params![n as i64, state.as_str(), detail],
        )?;
        if changed != 1 {
            return Err(JournalError::Missing(format!("live batch {n}")));
        }
        event(&tx, now_ms, Some(n), None, state.as_str(), detail)?;
        for (k, v) in meta {
            tx.execute(
                "INSERT INTO meta (k, v) VALUES (?1, ?2) ON CONFLICT (k) DO UPDATE SET v = ?2",
                params![k, v],
            )?;
        }
        for m in ends {
            let (batch, landed_sha) = match m.state {
                EntryState::Queued => (None, None),
                EntryState::Landed => (Some(n as i64), landed),
                _ => (Some(n as i64), None),
            };
            tx.execute(
                "UPDATE entries SET state = ?2, batch = ?3, landed = ?4, reason = ?5, updated_ms = ?6
                 WHERE id = ?1 AND state = 'batched'",
                params![
                    m.id as i64,
                    m.state.as_str(),
                    batch,
                    landed_sha,
                    if m.state == EntryState::Queued { "" } else { m.reason.as_str() },
                    now_ms
                ],
            )?;
            event(
                &tx,
                now_ms,
                Some(n),
                Some(m.id),
                m.state.as_str(),
                &m.reason,
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Appends an event.
    pub fn log(
        &self,
        batch: Option<u64>,
        entry: Option<u64>,
        what: &str,
        detail: &str,
        now_ms: i64,
    ) -> Result<(), JournalError> {
        event(&self.conn, now_ms, batch, entry, what, detail)?;
        Ok(())
    }

    /// The events about an entry and the batches it was in, in order (at most 500).
    pub fn events_of(&self, entry: u64) -> Result<Vec<Event>, JournalError> {
        let mut st = self.conn.prepare(
            "SELECT at_ms, batch, entry, event, detail FROM events
             WHERE entry = ?1 OR (entry IS NULL AND batch IN (SELECT DISTINCT batch FROM events WHERE entry = ?1 AND batch IS NOT NULL))
             ORDER BY id LIMIT 500",
        )?;
        let rows = st.query_map(params![entry as i64], |r| {
            Ok(Event {
                at_ms: r.get(0)?,
                batch: r.get::<_, Option<i64>>(1)?.map(|b| b as u64),
                entry: r.get::<_, Option<i64>>(2)?.map(|e| e as u64),
                event: r.get(3)?,
                detail: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// A value of the queue's small state.
    pub fn meta_get(&self, k: &str) -> Result<Option<String>, JournalError> {
        Ok(self
            .conn
            .query_row("SELECT v FROM meta WHERE k = ?1", params![k], |r| r.get(0))
            .optional()?)
    }

    /// Sets a value of the queue's small state.
    pub fn meta_put(&self, k: &str, v: &str) -> Result<(), JournalError> {
        self.conn.execute(
            "INSERT INTO meta (k, v) VALUES (?1, ?2) ON CONFLICT (k) DO UPDATE SET v = ?2",
            params![k, v],
        )?;
        Ok(())
    }
}
