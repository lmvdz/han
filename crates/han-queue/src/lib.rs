//! `han-queue`: HAN's own merge queue, for repositories that cannot use GitHub's (a personal repository has none).
//!
//! It runs inside the executor, the one process that holds the repository's write credential, and lands the
//! pull requests HAN approved onto a base branch (`main`) **at most once each**:
//!
//! 1. **Enqueue** ([`Queue::enqueue`]): an approved pull request, by its exact head commit. Durable before it
//!    returns, deduplicated by the caller's key (the executor's effect), so a retry never queues it twice.
//! 2. **Batch**: up to [`QueueConfig::batch_max`] entries, in queue order, are merged onto the base branch's
//!    tip, one merge commit each ([`han_vcs::Vcs::merge_commit`]); the last one is the batch's **tip**. The
//!    batch (its base, tip and members) is journalled before anything leaves the machine.
//! 3. **Test**: the tip is pushed to `queue/<n>`, where CI runs (`on: push: branches: [queue/**]`). The queue
//!    reads the tip's check runs and commit statuses, paced by a doubling back-off and bounded by
//!    [`QueueConfig::ci_timeout_secs`].
//! 4. **Land**: green journals `landing`, then moves the base branch from the batch's base to its tip by
//!    compare-and-swap (`git push --force-with-lease=refs/heads/main:<base> <tip>:refs/heads/main`): exactly the
//!    commit CI tested lands, or nothing does. Each member's head commit is then in the base branch's history,
//!    so GitHub marks its pull request merged; one that is not marked in time is closed with a comment.
//! 5. **Red**: a batch of one fails its entry with the failing checks as the reason. A larger batch is
//!    **bisected**: its members become suspects, and the next batches take the first half of the suspects
//!    still unresolved, so a culprit is isolated in about `log2(batch)` rounds while the green halves land.
//! 6. **Base moved**: a lost compare-and-swap lands nothing; the batch's members go back to the queue, in
//!    order, and are batched again on the new tip.
//!
//! **Exactly once.** The base branch only moves by compare-and-swap from a batch's journalled base to its
//! journalled tip, and only from the `landing` state; an entry is in at most one live batch; it becomes `landed`
//! only once the base branch holds its batch's tip, and goes back to the queue only when the base branch
//! provably does not hold it. After a crash, a batch in `landing` is resolved by reading the base branch: it
//! holds the tip (landed), is still at the base (the move is made again: same lease, same tip), or is elsewhere
//! without the tip (requeued). When the base branch cannot be read for [`QueueConfig::resolve_secs`], the
//! members end `unknown`: the queue never guesses.
//!
//! The pieces: [`Queue`] (the engine), [`journal::Journal`] (SQLite), [`Forge`] (the pull-request and CI
//! side: [`GithubForge`] over GitHub's REST API with a [`Credential`], or a double in tests).

pub mod forge;
pub mod journal;
mod queue;

use serde::{Deserialize, Serialize};

pub use forge::{
    Check, CheckState, Credential, Forge, ForgeError, GithubForge, Pull, Verdict, verdict,
};
pub use journal::{Batch, BatchState, Entry, EntryState, Event, Journal, JournalError};
pub use queue::{Enqueue, Pass, Queue, QueueError, QueueParts};

/// The environment variable the executor reads the GitHub token from (a fine-grained token scoped to the
/// repository: contents, pull requests and commit statuses read/write, actions and checks read).
pub const TOKEN_ENV: &str = "HAN_GITHUB_TOKEN";

/// How many entries may wait in one queue; [`Queue::enqueue`] refuses more.
pub const MAX_QUEUED: usize = 256;

/// The largest batch a configuration may ask for.
pub const MAX_BATCH: usize = 32;

/// One repository's merge queue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueueConfig {
    /// The repository, by the name the executor's plans use (an `ExecConfig` repository, for example
    /// `github:lmvdz/han-journey`). Its remote and its GitHub `owner/name` come from there.
    pub repo: String,
    /// The branch the queue lands on (default `main`).
    #[serde(default = "default_base")]
    pub base: String,
    /// The most entries one batch holds (default 4, at most [`MAX_BATCH`]).
    #[serde(default = "default_batch_max")]
    pub batch_max: usize,
    /// The checks that must be green on a batch's tip. Default `["full"]`. A check run named `<name> (…)` (a
    /// matrix job) counts as `<name>`. Empty: every check run and status on the tip must pass, and at least
    /// one must exist.
    #[serde(default = "default_required")]
    pub required: Vec<String>,
    /// The prefix of the branches batches are tested on (default `queue/`).
    #[serde(default = "default_prefix")]
    pub branch_prefix: String,
    /// The first pause between two reads of a tip's checks, seconds (default 10); it doubles each read.
    #[serde(default = "default_poll_initial")]
    pub poll_initial_secs: u64,
    /// The longest pause between two reads, seconds (default 60).
    #[serde(default = "default_poll_max")]
    pub poll_max_secs: u64,
    /// How long a batch may wait for its checks, from when it was built, seconds (default 2700). Past it the
    /// batch is red (`ci timed out`).
    #[serde(default = "default_ci_timeout")]
    pub ci_timeout_secs: u64,
    /// How long a batch in `landing` may go on without the queue being able to read the base branch,
    /// seconds (default 900). Past it, its members end `unknown`.
    #[serde(default = "default_resolve")]
    pub resolve_secs: u64,
    /// How long after landing GitHub may take to mark a pull request merged before the queue closes it with a
    /// comment, seconds (default 120).
    #[serde(default = "default_merged_mark")]
    pub merged_mark_secs: u64,
    /// The author and committer of the queue's merge commits.
    #[serde(default = "default_author")]
    pub author: String,
}

fn default_base() -> String {
    "main".into()
}
fn default_batch_max() -> usize {
    4
}
fn default_required() -> Vec<String> {
    vec!["full".into()]
}
fn default_prefix() -> String {
    "queue/".into()
}
fn default_poll_initial() -> u64 {
    10
}
fn default_poll_max() -> u64 {
    60
}
fn default_ci_timeout() -> u64 {
    2700
}
fn default_resolve() -> u64 {
    900
}
fn default_merged_mark() -> u64 {
    120
}
fn default_author() -> String {
    "HAN merge queue <merge-queue@han.invalid>".into()
}

impl QueueConfig {
    /// A queue for `repo` with every default.
    pub fn new(repo: impl Into<String>) -> QueueConfig {
        QueueConfig {
            repo: repo.into(),
            base: default_base(),
            batch_max: default_batch_max(),
            required: default_required(),
            branch_prefix: default_prefix(),
            poll_initial_secs: default_poll_initial(),
            poll_max_secs: default_poll_max(),
            ci_timeout_secs: default_ci_timeout(),
            resolve_secs: default_resolve(),
            merged_mark_secs: default_merged_mark(),
            author: default_author(),
        }
    }

    /// Checks the bounds and the names.
    pub fn validate(&self) -> Result<(), String> {
        if self.repo.is_empty() {
            return Err("a queue names its repository".into());
        }
        if !(1..=MAX_BATCH).contains(&self.batch_max) {
            return Err(format!("batchMax is 1 to {MAX_BATCH}"));
        }
        if !branch_ok(&self.base) {
            return Err(format!("not a branch name: {:?}", self.base));
        }
        if self.branch_prefix.is_empty()
            || !self.branch_prefix.ends_with('/')
            || !branch_ok(self.branch_prefix.trim_end_matches('/'))
            || self.base.starts_with(&self.branch_prefix)
        {
            return Err(format!(
                "branchPrefix {:?} must be a branch path ending in / that does not hold the base",
                self.branch_prefix
            ));
        }
        if self.poll_initial_secs == 0 || self.poll_max_secs < self.poll_initial_secs {
            return Err("pollInitialSecs is at least 1 and at most pollMaxSecs".into());
        }
        if self.ci_timeout_secs == 0 || self.resolve_secs == 0 {
            return Err("ciTimeoutSecs and resolveSecs are at least 1".into());
        }
        if self.required.len() > 32 || self.required.iter().any(|r| r.is_empty() || r.len() > 128) {
            return Err("required names 0 to 32 checks of 1 to 128 bytes".into());
        }
        Ok(())
    }

    /// The full ref of the base branch.
    pub fn base_ref(&self) -> String {
        format!("refs/heads/{}", self.base)
    }

    /// The branch batch `n` is tested on.
    pub fn batch_branch(&self, n: u64) -> String {
        format!("{}{n}", self.branch_prefix)
    }
}

/// The executor's queue file (`han exec --queue <file>`): one queue per repository.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueueFile {
    /// The queues.
    #[serde(default)]
    pub queues: Vec<QueueConfig>,
}

impl QueueFile {
    /// Checks every queue, and that no repository has two.
    pub fn validate(&self) -> Result<(), String> {
        for (i, q) in self.queues.iter().enumerate() {
            q.validate().map_err(|e| format!("queue {}: {e}", q.repo))?;
            if self.queues[..i].iter().any(|p| p.repo == q.repo) {
                return Err(format!("two queues for {}", q.repo));
            }
        }
        Ok(())
    }

    /// The queue of a repository.
    pub fn queue(&self, repo: &str) -> Option<&QueueConfig> {
        self.queues.iter().find(|q| q.repo == repo)
    }
}

/// A branch name git accepts (no `..`, no control or special characters, no leading or trailing `/`).
pub fn branch_ok(b: &str) -> bool {
    !(b.is_empty()
        || b.len() > 255
        || b.starts_with('/')
        || b.ends_with('/')
        || b.starts_with('-')
        || b.ends_with(".lock")
        || b.contains("..")
        || b.contains("//")
        || b.contains("@{")
        || b.chars().any(|c| c.is_control() || " ~^:?*[\\".contains(c)))
}

/// The queue's clock: wall time in milliseconds since the Unix epoch. Deadlines are journalled in it, so they
/// survive a restart.
pub trait Clock: Send + Sync + 'static {
    /// Now.
    fn now_ms(&self) -> i64;
}

/// The system's wall clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}
