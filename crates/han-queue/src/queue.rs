//! The engine: one [`Queue`] per repository, advanced by [`Queue::step`] (or [`Queue::run`], which steps when
//! something is due). Every step reads the journal first and journals before it acts, so a step that is cut
//! short at any point is carried on by the next one, in this process or after a restart.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use han_vcs::{LandOutcome, LandSpec, MergeOutcome, RemoteAuth, Vcs};
use serde_json::{Value, json};

use crate::forge::{Check, Credential, Forge, Verdict, verdict};
use crate::journal::{
    Batch, BatchState, Entry, EntryState, Event, Journal, JournalError, MemberEnd, NewBatch,
};
use crate::{Clock, MAX_QUEUED, QueueConfig, branch_ok};

/// How many transitions one [`Queue::step`] makes at most.
const MAX_TRANSITIONS: usize = 16;

/// How many pull requests one step tells about their end at most.
const MAX_NOTICES: usize = 8;

/// The pause after a forge or git failure outside a batch's own pacing, ms (doubles to `poll_max_secs`).
const RETRY_MS: i64 = 5_000;

/// Why a queue operation failed.
#[derive(Debug, thiserror::Error)]
pub enum QueueError {
    /// The journal.
    #[error(transparent)]
    Journal(#[from] JournalError),
    /// The configuration.
    #[error("queue configuration: {0}")]
    Config(String),
    /// [`MAX_QUEUED`] entries wait already.
    #[error("the queue is full ({MAX_QUEUED} entries wait)")]
    Full,
    /// An enqueue request that can't be queued.
    #[error("cannot enqueue: {0}")]
    Invalid(String),
}

/// What a queue is made of.
pub struct QueueParts {
    /// The queue's configuration.
    pub config: QueueConfig,
    /// The repository's remote (an `https://` URL; a path or `file://` URL in tests).
    pub remote: String,
    /// The journal file (one per queue).
    pub journal: PathBuf,
    /// The pull-request and CI side.
    pub forge: Arc<dyn Forge>,
    /// The version-control backend (git): the queue's commits live in its repository for `remote`.
    pub vcs: Arc<dyn Vcs>,
    /// The write credential for `remote` (none for a local remote), asked for afresh at each step so that a
    /// minted token is renewed before it expires.
    pub auth: Option<Arc<dyn Credential>>,
    /// The wall clock.
    pub clock: Arc<dyn Clock>,
}

/// A pull request to queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enqueue {
    /// The caller's key: the same key always names the same entry.
    pub key: String,
    /// The caller's group: while one entry of a group is queued, in a batch, landed or unknown, enqueueing
    /// another of the group returns that one (an effect lands at most once, whatever its attempts).
    pub group: String,
    /// The pull request.
    pub pr: u64,
    /// Its web address.
    pub url: String,
    /// Its head branch.
    pub branch: String,
    /// The approved head commit: exactly what lands.
    pub head: String,
    /// Its title.
    pub title: String,
}

/// What one [`Queue::step`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pass {
    /// When something is due next (wall ms); `None`: nothing until an enqueue.
    pub wake_ms: Option<i64>,
    /// What happened, one line each.
    pub log: Vec<String>,
}

impl Pass {
    fn wake(&mut self, at: i64) {
        self.wake_ms = Some(self.wake_ms.map_or(at, |w| w.min(at)));
    }
}

enum Next {
    /// Something changed: look again at once.
    Again,
    /// Nothing to do before this time (wall ms).
    At(i64),
    /// Nothing to do until an enqueue.
    Idle,
}

/// The bisection's state: the members of a red batch not yet landed or failed, and how many of them the
/// next batch takes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Bisect {
    suspects: Vec<u64>,
    limit: usize,
}

/// One repository's merge queue.
pub struct Queue {
    cfg: QueueConfig,
    remote: String,
    journal: Mutex<Journal>,
    forge: Arc<dyn Forge>,
    vcs: Arc<dyn Vcs>,
    credential: Option<Arc<dyn Credential>>,
    /// What `credential` gave at the start of the current step.
    auth: Mutex<Option<RemoteAuth>>,
    clock: Arc<dyn Clock>,
    wake: tokio::sync::Notify,
    /// Pacing of failures outside a batch: (not before, current pause).
    retry: Mutex<(i64, i64)>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn is_commit_id(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn short(s: &str) -> &str {
    &s[..s.len().min(12)]
}

fn describe(failed: &[Check]) -> String {
    failed
        .iter()
        .take(8)
        .map(|c| {
            let state = serde_json::to_value(c.state)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            if c.url.is_empty() {
                format!("{} {state}", c.name)
            } else {
                format!("{} {state} ({})", c.name, c.url)
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

impl Queue {
    /// Opens the queue and its journal.
    pub fn open(parts: QueueParts) -> Result<Queue, QueueError> {
        parts.config.validate().map_err(QueueError::Config)?;
        let journal = Journal::open(&parts.journal)?;
        Ok(Queue {
            cfg: parts.config,
            remote: parts.remote,
            journal: Mutex::new(journal),
            forge: parts.forge,
            vcs: parts.vcs,
            credential: parts.auth,
            auth: Mutex::new(None),
            clock: parts.clock,
            wake: tokio::sync::Notify::new(),
            retry: Mutex::new((0, 0)),
        })
    }

    /// The queue's configuration.
    pub fn config(&self) -> &QueueConfig {
        &self.cfg
    }

    /// The repository's remote.
    pub fn remote(&self) -> &str {
        &self.remote
    }

    /// The forge.
    pub fn forge(&self) -> &Arc<dyn Forge> {
        &self.forge
    }

    /// The write credential of the current step.
    fn auth(&self) -> Option<RemoteAuth> {
        lock(&self.auth).clone()
    }

    fn j<R>(&self, f: impl FnOnce(&Journal) -> Result<R, JournalError>) -> Result<R, QueueError> {
        Ok(f(&lock(&self.journal))?)
    }

    /// Queues a pull request by its approved head commit, durably, and returns its entry: a new one, or the
    /// one its key or group already names.
    pub fn enqueue(&self, req: &Enqueue) -> Result<Entry, QueueError> {
        if req.key.is_empty() || req.key.len() > 512 || req.group.len() > 512 {
            return Err(QueueError::Invalid("a key of 1 to 512 bytes".into()));
        }
        if !is_commit_id(&req.head) {
            return Err(QueueError::Invalid(
                "the head is not a full commit id".into(),
            ));
        }
        if !branch_ok(&req.branch) || req.branch == self.cfg.base {
            return Err(QueueError::Invalid(format!(
                "not a head branch: {}",
                req.branch
            )));
        }
        if req.pr == 0 || req.title.len() > 1024 || req.url.len() > 1024 {
            return Err(QueueError::Invalid(
                "a pull request number, a title and a URL".into(),
            ));
        }
        let now = self.clock.now_ms();
        let entry = self.j(|j| {
            if let Some(e) = j.entry_by_key(&req.key)? {
                return Ok(Some(e));
            }
            if j.queued_count()? >= MAX_QUEUED {
                return Ok(None);
            }
            j.enqueue(
                &req.key,
                &req.group,
                req.pr,
                &req.url,
                &req.branch,
                &req.head,
                &req.title,
                now,
            )
            .map(|(e, _)| Some(e))
        })?;
        let entry = entry.ok_or(QueueError::Full)?;
        self.wake.notify_one();
        Ok(entry)
    }

    /// The entry of a key.
    pub fn entry(&self, key: &str) -> Result<Option<Entry>, QueueError> {
        self.j(|j| j.entry_by_key(key))
    }

    /// The latest entry of a group.
    pub fn group_entry(&self, group: &str) -> Result<Option<Entry>, QueueError> {
        self.j(|j| j.entry_by_group(group))
    }

    /// Every entry, in queue order.
    pub fn entries(&self) -> Result<Vec<Entry>, QueueError> {
        self.j(|j| j.entries())
    }

    /// Every batch, in order.
    pub fn batches(&self) -> Result<Vec<Batch>, QueueError> {
        self.j(|j| j.batches())
    }

    /// The events of an entry and its batches.
    pub fn events_of(&self, entry: u64) -> Result<Vec<Event>, QueueError> {
        self.j(|j| j.events_of(entry))
    }

    /// The record of an entry as an outcome's evidence carries it: the queue, the entry, its last batch and
    /// the journal's events about them.
    pub fn record(&self, key: &str) -> Result<Option<Value>, QueueError> {
        let Some(e) = self.entry(key)? else {
            return Ok(None);
        };
        let batch = match e.batch {
            Some(n) => self.j(|j| j.batch(n))?,
            None => None,
        };
        let events = self.events_of(e.id)?;
        Ok(Some(json!({
            "queue": {"repo": self.cfg.repo, "base": self.cfg.base, "required": self.cfg.required},
            "entry": e,
            "batch": batch,
            "events": events,
        })))
    }

    fn bisect(&self) -> Result<Bisect, QueueError> {
        self.j(|j| {
            let suspects = j
                .meta_get("suspects")?
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            let limit = j
                .meta_get("limit")?
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            Ok(Bisect { suspects, limit })
        })
    }

    fn bisect_meta(b: &Bisect) -> Vec<(&'static str, String)> {
        vec![
            (
                "suspects",
                serde_json::to_string(&b.suspects).unwrap_or_else(|_| "[]".into()),
            ),
            ("limit", b.limit.to_string()),
        ]
    }

    fn fail_later(&self) -> i64 {
        let now = self.clock.now_ms();
        let mut r = lock(&self.retry);
        let delay = (r.1 * 2).clamp(RETRY_MS, self.cfg.poll_max_secs as i64 * 1000);
        *r = (now + delay, delay);
        now + delay
    }

    fn succeeded(&self) {
        *lock(&self.retry) = (0, 0);
    }

    /// Advances the queue as far as it can go now: tells pull requests how they ended, deletes the branches
    /// of finished batches, then moves the live batch on (or builds one). A step whose credential cannot be had
    /// does nothing and is tried again after the failure pause.
    pub async fn step(&self) -> Result<Pass, QueueError> {
        let mut pass = Pass::default();
        if let Some(c) = &self.credential {
            match c.get().await {
                Ok(a) => *lock(&self.auth) = Some(a),
                Err(e) => {
                    pass.log.push(format!("credential: {e}"));
                    pass.wake(self.fail_later());
                    return Ok(pass);
                }
            }
        }
        self.notify_pulls(&mut pass).await?;
        self.clean_branches(&mut pass)?;
        for _ in 0..MAX_TRANSITIONS {
            let next = match self.j(|j| j.active_batch())? {
                None => self.form(&mut pass)?,
                Some(b) => match b.state {
                    BatchState::Built => self.push_batch(&b, &mut pass)?,
                    BatchState::Testing => self.poll(&b, &mut pass).await?,
                    BatchState::Landing => self.land(&b, &mut pass)?,
                    _ => Next::Again,
                },
            };
            match next {
                Next::Again => {}
                Next::At(t) => {
                    pass.wake(t);
                    return Ok(pass);
                }
                Next::Idle => return Ok(pass),
            }
        }
        pass.wake(self.clock.now_ms());
        Ok(pass)
    }

    /// Steps whenever something is due, an entry arrives, or every minute, until `shutdown` turns true.
    pub async fn run(&self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                return;
            }
            let wait = match self.step().await {
                Ok(p) => p.wake_ms.map_or(60_000, |w| w - self.clock.now_ms()),
                Err(e) => {
                    tracing::warn!(repo = %self.cfg.repo, "merge queue: {e}");
                    RETRY_MS
                }
            };
            let wait = Duration::from_millis(wait.clamp(100, 60_000) as u64);
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = self.wake.notified() => {}
                _ = shutdown.changed() => {}
            }
        }
    }

    // ───────────────────────── building a batch ─────────────────────────

    fn has_commit(&self, dir: &std::path::Path, sha: &str) -> bool {
        self.vcs.parents(dir, sha).is_ok()
    }

    /// Makes sure the repository holds an entry's approved head: fetched from its branch or its pull
    /// request's head ref when it does not.
    fn ensure_head(&self, dir: &std::path::Path, e: &Entry) -> bool {
        if self.has_commit(dir, &e.head) {
            return true;
        }
        for r in [
            format!("refs/heads/{}", e.branch),
            format!("refs/pull/{}/head", e.pr),
        ] {
            if let Ok(Some(_)) = self.vcs.fetch_ref(&self.remote, self.auth().as_ref(), &r)
                && self.has_commit(dir, &e.head)
            {
                return true;
            }
        }
        false
    }

    fn form(&self, pass: &mut Pass) -> Result<Next, QueueError> {
        let queued = self.j(|j| j.queued())?;
        if queued.is_empty() {
            return Ok(Next::Idle);
        }
        let now = self.clock.now_ms();
        let not_before = lock(&self.retry).0;
        if now < not_before {
            return Ok(Next::At(not_before));
        }
        let mut bisect = self.bisect()?;
        let live: Vec<&Entry> = queued
            .iter()
            .filter(|e| bisect.suspects.contains(&e.id))
            .collect();
        if live.is_empty() && !bisect.suspects.is_empty() {
            bisect = Bisect::default();
            self.j(|j| {
                for (k, v) in Self::bisect_meta(&bisect) {
                    j.meta_put(k, &v)?;
                }
                Ok(())
            })?;
        }
        let (candidates, bisecting): (Vec<&Entry>, bool) = if live.is_empty() {
            (queued.iter().take(self.cfg.batch_max).collect(), false)
        } else {
            (live.into_iter().take(bisect.limit.max(1)).collect(), true)
        };
        let base_ref = self.cfg.base_ref();
        let (dir, main) = match self
            .vcs
            .fetch_ref(&self.remote, self.auth().as_ref(), &base_ref)
        {
            Ok(Some(t)) => t,
            Ok(None) => {
                pass.log
                    .push(format!("{base_ref} does not exist on the remote"));
                return Ok(Next::At(self.fail_later()));
            }
            Err(e) => {
                pass.log.push(format!("fetching {base_ref}: {e}"));
                return Ok(Next::At(self.fail_later()));
            }
        };
        let mut tip = main.clone();
        let mut members = Vec::new();
        for e in candidates {
            if !self.ensure_head(&dir, e) {
                let why = format!(
                    "the approved head {} is neither on {} nor in the queue's repository",
                    short(&e.head),
                    e.branch
                );
                self.j(|j| j.end_entry(e.id, EntryState::Failed, None, &why, now))?;
                pass.log.push(format!("entry {} failed: {why}", e.id));
                continue;
            }
            match self.vcs.is_ancestor(&dir, &e.head, &main) {
                Ok(true) => {
                    let why = format!("{} already holds it at {}", self.cfg.base, main);
                    self.j(|j| j.end_entry(e.id, EntryState::Landed, Some(&main), &why, now))?;
                    pass.log.push(format!("entry {} landed already", e.id));
                    continue;
                }
                Ok(false) => {}
                Err(err) => {
                    pass.log.push(format!("ancestry of entry {}: {err}", e.id));
                    return Ok(Next::At(self.fail_later()));
                }
            }
            let message = format!(
                "Merge pull request #{} from {}\n\n{}\n\nHAN-Queue-Entry: {}\n",
                e.pr, e.branch, e.title, e.key
            );
            match self.vcs.merge_commit(
                &dir,
                &tip,
                &e.head,
                &message,
                &self.cfg.author,
                (now / 1000).max(0),
            ) {
                Ok(MergeOutcome::Merged { commit }) => {
                    tip = commit;
                    members.push(e.id);
                }
                Ok(MergeOutcome::Conflict(record)) => {
                    let paths: Vec<&str> = record
                        .conflicts
                        .iter()
                        .take(8)
                        .map(|c| c.path.as_str())
                        .collect();
                    // Against the base branch alone too? Then it can never land as it is; otherwise it waits
                    // for the next batch, on top of what this one lands.
                    let alone = members.is_empty()
                        || matches!(
                            self.vcs.merge_commit(
                                &dir,
                                &main,
                                &e.head,
                                &message,
                                &self.cfg.author,
                                (now / 1000).max(0)
                            ),
                            Ok(MergeOutcome::Conflict(_))
                        );
                    if alone {
                        let why = format!(
                            "conflicts with {} at {}: {}",
                            self.cfg.base,
                            short(&main),
                            paths.join(", ")
                        );
                        self.j(|j| j.end_entry(e.id, EntryState::Failed, None, &why, now))?;
                        pass.log.push(format!("entry {} failed: {why}", e.id));
                    } else {
                        pass.log
                            .push(format!("entry {} waits: conflicts with the batch", e.id));
                    }
                }
                Err(err) => {
                    pass.log.push(format!("merging entry {}: {err}", e.id));
                    return Ok(Next::At(self.fail_later()));
                }
            }
        }
        self.succeeded();
        if members.is_empty() {
            return Ok(Next::Again);
        }
        let dir_text = dir.to_string_lossy().into_owned();
        let n = self.j(|j| {
            j.create_batch(
                &NewBatch {
                    dir: &dir_text,
                    base: &main,
                    tip: &tip,
                    members: &members,
                    bisect: bisecting,
                    deadline_ms: now + self.cfg.ci_timeout_secs as i64 * 1000,
                    next_ms: now,
                    delay_ms: self.cfg.poll_initial_secs as i64 * 1000,
                },
                now,
            )
        })?;
        pass.log.push(format!(
            "batch {n}: {} on {} as {}{}",
            members
                .iter()
                .map(|m| m.to_string())
                .collect::<Vec<_>>()
                .join(","),
            short(&main),
            short(&tip),
            if bisecting { " (bisecting)" } else { "" }
        ));
        Ok(Next::Again)
    }

    // ───────────────────────── testing ─────────────────────────

    fn push_batch(&self, b: &Batch, pass: &mut Pass) -> Result<Next, QueueError> {
        let now = self.clock.now_ms();
        if now < b.next_ms {
            return Ok(Next::At(b.next_ms));
        }
        if now >= b.deadline_ms {
            return self.red(b, "the batch could not be pushed for testing in time", pass);
        }
        let dir = PathBuf::from(&b.dir);
        let refname = format!("refs/heads/{}", self.cfg.batch_branch(b.n));
        let current = match self
            .vcs
            .remote_ref(&dir, &self.remote, &refname, self.auth().as_ref())
        {
            Ok(c) => c,
            Err(e) => {
                pass.log
                    .push(format!("batch {}: reading {refname}: {e}", b.n));
                return self.later(b, now);
            }
        };
        let spec = LandSpec {
            remote: self.remote.clone(),
            refname: refname.clone(),
            expected: current,
            new: b.tip.clone(),
        };
        match self.vcs.land(&dir, &spec, self.auth().as_ref()) {
            Ok(LandOutcome::Landed | LandOutcome::AlreadyThere) => {
                let delay = self.cfg.poll_initial_secs as i64 * 1000;
                self.j(|j| {
                    j.advance(
                        b.n,
                        BatchState::Testing,
                        now + delay,
                        delay,
                        &format!("pushed {} to {refname}", b.tip),
                        now,
                    )
                })?;
                pass.log
                    .push(format!("batch {}: testing on {refname}", b.n));
                Ok(Next::Again)
            }
            Ok(LandOutcome::Conflict { .. }) => self.later(b, now),
            Err(e) => {
                pass.log.push(format!("batch {}: pushing: {e}", b.n));
                self.later(b, now)
            }
        }
    }

    /// Looks again after the batch's pause, which then doubles (capped).
    fn later(&self, b: &Batch, now: i64) -> Result<Next, QueueError> {
        let max = self.cfg.poll_max_secs as i64 * 1000;
        let delay = b.delay_ms.clamp(1000, max);
        let next = now + delay;
        self.j(|j| j.schedule(b.n, next, (delay * 2).min(max)))?;
        Ok(Next::At(next))
    }

    async fn poll(&self, b: &Batch, pass: &mut Pass) -> Result<Next, QueueError> {
        let now = self.clock.now_ms();
        if now < b.next_ms {
            return Ok(Next::At(b.next_ms));
        }
        match self.forge.checks(&b.tip).await {
            Ok(checks) => match verdict(&self.cfg.required, &checks) {
                Verdict::Green => {
                    let names: Vec<&str> = checks.iter().map(|c| c.name.as_str()).collect();
                    self.j(|j| {
                        j.advance(
                            b.n,
                            BatchState::Landing,
                            now,
                            self.cfg.poll_initial_secs as i64 * 1000,
                            &format!("checks green on {}: {}", b.tip, names.join(", ")),
                            now,
                        )
                    })?;
                    pass.log.push(format!("batch {}: green", b.n));
                    return Ok(Next::Again);
                }
                Verdict::Red(failed) => {
                    return self.red(b, &format!("CI failed: {}", describe(&failed)), pass);
                }
                Verdict::Pending => {}
            },
            Err(e) => pass.log.push(format!("batch {}: reading checks: {e}", b.n)),
        }
        if now >= b.deadline_ms {
            return self.red(
                b,
                &format!("CI did not finish within {} s", self.cfg.ci_timeout_secs),
                pass,
            );
        }
        self.later(b, now)
    }

    /// A red batch: alone, its member fails; otherwise the batch is bisected.
    fn red(&self, b: &Batch, why: &str, pass: &mut Pass) -> Result<Next, QueueError> {
        let now = self.clock.now_ms();
        let mut bisect = self.bisect()?;
        let ends: Vec<MemberEnd> = if let [only] = b.members.as_slice() {
            let reason = format!(
                "{why} (batch {} at {}{})",
                b.n,
                b.tip,
                if b.bisect {
                    ", isolated by bisecting a red batch"
                } else {
                    ""
                }
            );
            // The culprit is found: the other suspects were never tested without it, so they go back to
            // ordinary batches (a second culprit among them is bisected the same way).
            bisect = Bisect::default();
            vec![MemberEnd {
                id: *only,
                state: EntryState::Failed,
                reason,
            }]
        } else {
            if !b.members.iter().all(|m| bisect.suspects.contains(m)) {
                bisect.suspects = b.members.clone();
            }
            bisect.limit = (b.members.len() / 2).max(1);
            b.members
                .iter()
                .map(|m| MemberEnd {
                    id: *m,
                    state: EntryState::Queued,
                    reason: format!("batch {} red; bisecting", b.n),
                })
                .collect()
        };
        self.j(|j| {
            j.end_batch(
                b.n,
                BatchState::Red,
                why,
                None,
                &ends,
                &Self::bisect_meta(&bisect),
                now,
            )
        })?;
        pass.log.push(format!("batch {}: red: {why}", b.n));
        Ok(Next::Again)
    }

    // ───────────────────────── landing ─────────────────────────

    fn land(&self, b: &Batch, pass: &mut Pass) -> Result<Next, QueueError> {
        let now = self.clock.now_ms();
        if now < b.next_ms {
            return Ok(Next::At(b.next_ms));
        }
        let dir = PathBuf::from(&b.dir);
        let base_ref = self.cfg.base_ref();
        let observed = self
            .vcs
            .remote_ref(&dir, &self.remote, &base_ref, self.auth().as_ref());
        match observed {
            Ok(Some(x)) if x == b.tip => self.landed(b, "the base branch is at the tip", pass),
            Ok(Some(x)) if x == b.base => {
                let spec = LandSpec {
                    remote: self.remote.clone(),
                    refname: base_ref.clone(),
                    expected: Some(b.base.clone()),
                    new: b.tip.clone(),
                };
                match self.vcs.land(&dir, &spec, self.auth().as_ref()) {
                    Ok(LandOutcome::Landed) => self.landed(
                        b,
                        &format!("moved {base_ref} from {} to {}", b.base, b.tip),
                        pass,
                    ),
                    Ok(LandOutcome::AlreadyThere) => {
                        self.landed(b, "the base branch is at the tip", pass)
                    }
                    // It moved under the push: the next look tells whether it holds the tip.
                    Ok(LandOutcome::Conflict { .. }) => Ok(Next::Again),
                    Err(e) => {
                        pass.log
                            .push(format!("batch {}: moving {base_ref}: {e}", b.n));
                        self.unresolved(b, now, pass)
                    }
                }
            }
            Ok(moved) => {
                // Elsewhere: landed only if what it holds now has the tip in its history.
                match self
                    .vcs
                    .fetch_ref(&self.remote, self.auth().as_ref(), &base_ref)
                {
                    Ok(Some((d, x))) => match self.vcs.is_ancestor(&d, &b.tip, &x) {
                        Ok(true) => {
                            self.landed(b, &format!("{base_ref} moved past the tip to {x}"), pass)
                        }
                        Ok(false) => self.lost(
                            b,
                            &format!(
                                "{base_ref} moved from {} to {x}; nothing landed, the batch goes back to the queue",
                                b.base
                            ),
                            pass,
                        ),
                        Err(e) => {
                            pass.log.push(format!("batch {}: ancestry: {e}", b.n));
                            self.unresolved(b, now, pass)
                        }
                    },
                    Ok(None) => self.lost(
                        b,
                        &format!("{base_ref} is gone (it was {:?}); nothing landed", moved),
                        pass,
                    ),
                    Err(e) => {
                        pass.log.push(format!("batch {}: fetching {base_ref}: {e}", b.n));
                        self.unresolved(b, now, pass)
                    }
                }
            }
            Err(e) => {
                pass.log
                    .push(format!("batch {}: reading {base_ref}: {e}", b.n));
                self.unresolved(b, now, pass)
            }
        }
    }

    /// The base branch could not be read or moved: try again later, until `resolve_secs` after the batch
    /// went green; then its members end `unknown`.
    fn unresolved(&self, b: &Batch, now: i64, pass: &mut Pass) -> Result<Next, QueueError> {
        let since = if b.landing_ms > 0 { b.landing_ms } else { now };
        if now - since < self.cfg.resolve_secs as i64 * 1000 {
            return self.later(b, now);
        }
        let why = format!(
            "could not read or move {} for {} s after batch {} went green; whether it landed is unknown",
            self.cfg.base, self.cfg.resolve_secs, b.n
        );
        let ends: Vec<MemberEnd> = b
            .members
            .iter()
            .map(|m| MemberEnd {
                id: *m,
                state: EntryState::Unknown,
                reason: why.clone(),
            })
            .collect();
        let mut bisect = self.bisect()?;
        bisect.suspects.retain(|s| !b.members.contains(s));
        self.j(|j| {
            j.end_batch(
                b.n,
                BatchState::Unknown,
                &why,
                None,
                &ends,
                &Self::bisect_meta(&bisect),
                now,
            )
        })?;
        pass.log.push(format!("batch {}: unknown", b.n));
        Ok(Next::Again)
    }

    fn landed(&self, b: &Batch, how: &str, pass: &mut Pass) -> Result<Next, QueueError> {
        let now = self.clock.now_ms();
        let mut bisect = self.bisect()?;
        if !bisect.suspects.is_empty() {
            bisect.suspects.retain(|s| !b.members.contains(s));
            bisect.limit = (bisect.suspects.len() / 2).max(1);
            if bisect.suspects.is_empty() {
                bisect = Bisect::default();
            }
        }
        let reason = format!("landed in {} as {} (batch {})", self.cfg.base, b.tip, b.n);
        let ends: Vec<MemberEnd> = b
            .members
            .iter()
            .map(|m| MemberEnd {
                id: *m,
                state: EntryState::Landed,
                reason: reason.clone(),
            })
            .collect();
        self.j(|j| {
            j.end_batch(
                b.n,
                BatchState::Landed,
                how,
                Some(&b.tip),
                &ends,
                &Self::bisect_meta(&bisect),
                now,
            )
        })?;
        pass.log.push(format!("batch {}: landed {}", b.n, b.tip));
        Ok(Next::Again)
    }

    fn lost(&self, b: &Batch, why: &str, pass: &mut Pass) -> Result<Next, QueueError> {
        let now = self.clock.now_ms();
        let ends: Vec<MemberEnd> = b
            .members
            .iter()
            .map(|m| MemberEnd {
                id: *m,
                state: EntryState::Queued,
                reason: why.to_owned(),
            })
            .collect();
        let bisect = self.bisect()?;
        self.j(|j| {
            j.end_batch(
                b.n,
                BatchState::Lost,
                why,
                None,
                &ends,
                &Self::bisect_meta(&bisect),
                now,
            )
        })?;
        pass.log.push(format!("batch {}: lost: {why}", b.n));
        Ok(Next::Again)
    }

    // ───────────────────────── telling ─────────────────────────

    /// Tells each final entry's pull request how it ended: a landed one GitHub marked merged is left as it
    /// is, one it did not mark within `merged_mark_secs` is closed with a comment naming the commit; a failed
    /// or unknown one gets a comment with the reason and stays open.
    async fn notify_pulls(&self, pass: &mut Pass) -> Result<(), QueueError> {
        let pending = self.j(|j| j.unnotified())?;
        let now = self.clock.now_ms();
        for e in pending.into_iter().take(MAX_NOTICES) {
            let done = match e.state {
                EntryState::Landed => match self.forge.pull(e.pr).await {
                    Ok(p) if p.merged => Ok(Some("merged".to_owned())),
                    Ok(p) if !p.open => Ok(Some("closed already".to_owned())),
                    Ok(_) if now - e.updated_ms < self.cfg.merged_mark_secs as i64 * 1000 => {
                        pass.wake(now.max(e.updated_ms + self.cfg.merged_mark_secs as i64 * 1000));
                        pass.wake(now + RETRY_MS);
                        Ok(None)
                    }
                    Ok(_) => {
                        let body = format!(
                            "Landed by the HAN merge queue: {} now holds `{}`. {}",
                            self.cfg.base,
                            e.landed.as_deref().unwrap_or("?"),
                            e.reason
                        );
                        match self.forge.comment(e.pr, &body).await {
                            Ok(()) => self
                                .forge
                                .close(e.pr)
                                .await
                                .map(|()| Some("closed with a comment".to_owned())),
                            Err(err) => Err(err),
                        }
                    }
                    Err(err) => Err(err),
                },
                EntryState::Failed | EntryState::Unknown => {
                    let verb = if e.state == EntryState::Failed {
                        "did not land this pull request"
                    } else {
                        "cannot tell whether this pull request landed"
                    };
                    let body = format!("The HAN merge queue {verb}: {}", e.reason);
                    self.forge
                        .comment(e.pr, &body)
                        .await
                        .map(|()| Some("commented".to_owned()))
                }
                _ => Ok(None),
            };
            match done {
                Ok(Some(how)) => self.j(|j| j.notified(e.id, &how, now))?,
                Ok(None) => {}
                Err(err) => {
                    pass.log.push(format!("pull request #{}: {err}", e.pr));
                    pass.wake(now + RETRY_MS);
                }
            }
        }
        Ok(())
    }

    /// Deletes the branches of finished batches.
    fn clean_branches(&self, pass: &mut Pass) -> Result<(), QueueError> {
        for b in self.j(|j| j.uncleaned())? {
            let refname = format!("refs/heads/{}", self.cfg.batch_branch(b.n));
            match self.vcs.delete_branch(
                std::path::Path::new(&b.dir),
                &self.remote,
                &refname,
                self.auth().as_ref(),
            ) {
                Ok(()) => self.j(|j| j.cleaned(b.n))?,
                Err(e) => {
                    pass.log.push(format!("deleting {refname}: {e}"));
                    pass.wake(self.clock.now_ms() + RETRY_MS);
                    break;
                }
            }
        }
        Ok(())
    }
}
