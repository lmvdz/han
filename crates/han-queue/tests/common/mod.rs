//! A fixture for the queue: a bare repository as the remote, real git, a fake forge whose CI reads the
//! commit it tests, a clock the test moves, and a version-control wrapper that fails on demand.

#![allow(dead_code, missing_docs)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use han_proc::NoWindow as _;
use han_queue::{
    Check, CheckState, Clock, Enqueue, EntryState, Forge, ForgeError, Pull, Queue, QueueConfig,
    QueueParts,
};
use han_vcs::{
    ChangeSet, GitVcs, LandOutcome, LandSpec, MergeOutcome, MergeSim, RemoteAuth, Vcs, VcsError,
    Workspace, WorkspaceSpec,
};

/// Runs the test's own git with no user or system configuration.
pub fn git(dir: &Path, args: &[&str]) -> String {
    let empty = std::env::temp_dir().join("han-queue-test-empty.gitconfig");
    if !empty.exists() {
        std::fs::write(&empty, b"").unwrap();
    }
    let out = Command::new("git")
        .no_window()
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", &empty)
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "init.defaultBranch=main",
            "-c",
            "core.autocrlf=false",
            "-c",
            "safe.directory=*",
            "-c",
            "protocol.file.allow=always",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Whether `a` is an ancestor of `b` in `dir`.
pub fn is_ancestor(dir: &Path, a: &str, b: &str) -> bool {
    Command::new("git")
        .no_window()
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["merge-base", "--is-ancestor", a, b])
        .status()
        .unwrap()
        .success()
}

// ───────────────────────── the clock ─────────────────────────

pub struct ManualClock(pub AtomicI64);

impl ManualClock {
    pub fn new() -> Arc<ManualClock> {
        Arc::new(ManualClock(AtomicI64::new(1_792_000_000_000)))
    }
    pub fn set(&self, ms: i64) {
        self.0.fetch_max(ms, Ordering::SeqCst);
    }
    pub fn advance(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

// ───────────────────────── the forge ─────────────────────────

/// A hook run once, the first time CI reports green.
pub type Hook = Box<dyn FnOnce() + Send>;

#[derive(Default)]
pub struct ForgeState {
    pub pulls: BTreeMap<u64, Pull>,
    pub comments: Vec<(u64, String)>,
    /// Commits CI has run on, in order (each counted once).
    pub ci_runs: Vec<String>,
    /// Reads of checks per commit.
    pub reads: BTreeMap<String, u32>,
    /// How many reads of a commit say "pending" before CI finishes.
    pub pending_reads: u32,
    /// CI never finishes.
    pub hang: bool,
    pub on_green: Option<Hook>,
}

/// GitHub in memory. CI runs on commits pushed to a `queue/` branch of the remote: `full` fails when the
/// commit's tree has a file whose name ends in `.BROKEN`. A pull request counts merged once the remote's
/// `main` holds its head, as GitHub counts it.
#[derive(Clone)]
pub struct FakeForge {
    pub remote: PathBuf,
    pub state: Arc<Mutex<ForgeState>>,
}

impl FakeForge {
    pub fn st(&self) -> std::sync::MutexGuard<'_, ForgeState> {
        self.state.lock().unwrap()
    }

    pub fn add_pull(&self, branch: &str, head: &str) -> u64 {
        let mut st = self.st();
        let n = st.pulls.len() as u64 + 1;
        st.pulls.insert(
            n,
            Pull {
                number: n,
                url: format!("https://github.invalid/o/r/pull/{n}"),
                open: true,
                merged: false,
                head_sha: head.into(),
                head_ref: branch.into(),
                base_ref: "main".into(),
            },
        );
        n
    }

    fn main(&self) -> String {
        git(&self.remote, &["rev-parse", "refs/heads/main"])
    }

    fn refresh(&self, p: &mut Pull) {
        if p.open && !p.merged && is_ancestor(&self.remote, &p.head_sha, &self.main()) {
            p.merged = true;
            p.open = false;
        }
    }
}

#[async_trait::async_trait]
impl Forge for FakeForge {
    async fn ensure_pull(
        &self,
        head: &str,
        _base: &str,
        _title: &str,
        _body: &str,
    ) -> Result<Pull, ForgeError> {
        let sha = git(&self.remote, &["rev-parse", &format!("refs/heads/{head}")]);
        if let Some(p) = self
            .st()
            .pulls
            .values()
            .find(|p| p.head_ref == head && p.open)
        {
            return Ok(p.clone());
        }
        let n = self.add_pull(head, &sha);
        Ok(self.st().pulls[&n].clone())
    }

    async fn pull(&self, number: u64) -> Result<Pull, ForgeError> {
        let mut p = self
            .st()
            .pulls
            .get(&number)
            .cloned()
            .ok_or(ForgeError::Http {
                status: 404,
                message: "Not Found".into(),
            })?;
        self.refresh(&mut p);
        self.st().pulls.insert(number, p.clone());
        Ok(p)
    }

    async fn checks(&self, sha: &str) -> Result<Vec<Check>, ForgeError> {
        let pushed = git(
            &self.remote,
            &["for-each-ref", "--points-at", sha, "refs/heads/queue/"],
        );
        if pushed.is_empty() {
            return Ok(Vec::new()); // CI runs on pushes to queue/** only
        }
        let (hang, pending) = {
            let mut st = self.st();
            let reads = st.reads.entry(sha.to_owned()).or_default();
            *reads += 1;
            let r = *reads;
            if !st.ci_runs.iter().any(|c| c == sha) {
                st.ci_runs.push(sha.to_owned());
            }
            (st.hang, r <= st.pending_reads)
        };
        let skipped = Check {
            name: "quick".into(),
            state: CheckState::Skipped,
            url: String::new(),
        };
        if hang || pending {
            return Ok(vec![
                skipped,
                Check {
                    name: "full".into(),
                    state: CheckState::Pending,
                    url: String::new(),
                },
            ]);
        }
        let files = git(&self.remote, &["ls-tree", "-r", "--name-only", sha]);
        let broken = files.lines().any(|f| f.ends_with(".BROKEN"));
        if !broken && let Some(h) = self.st().on_green.take() {
            h();
        }
        Ok(vec![
            skipped,
            Check {
                name: "full".into(),
                state: if broken {
                    CheckState::Failure
                } else {
                    CheckState::Success
                },
                url: format!("https://github.invalid/o/r/runs/{}", &sha[..8]),
            },
        ])
    }

    async fn comment(&self, number: u64, body: &str) -> Result<(), ForgeError> {
        self.st().comments.push((number, body.to_owned()));
        Ok(())
    }

    async fn close(&self, number: u64) -> Result<(), ForgeError> {
        if let Some(p) = self.st().pulls.get_mut(&number) {
            p.open = false;
        }
        Ok(())
    }
}

// ───────────────────────── version control that fails on demand ─────────────────────────

/// [`GitVcs`] with faults: `offline` fails every remote operation; `lose_main_reply` pushes the base branch
/// and then reports an error (a reply lost, or a crash right after the push); `fail_main_push` fails the
/// push of the base branch before anything is sent.
#[derive(Clone)]
pub struct FaultVcs {
    pub inner: Arc<GitVcs>,
    pub offline: Arc<AtomicBool>,
    pub lose_main_reply: Arc<AtomicBool>,
    pub fail_main_push: Arc<AtomicBool>,
    /// Pushes that moved the base branch.
    pub main_moves: Arc<AtomicU32>,
}

fn offline() -> VcsError {
    VcsError::Tool {
        tool: "git".into(),
        message: "network is unreachable".into(),
    }
}

impl FaultVcs {
    fn off(&self) -> bool {
        self.offline.load(Ordering::SeqCst)
    }
}

impl Vcs for FaultVcs {
    fn name(&self) -> &'static str {
        "git"
    }
    fn create_workspace(&self, spec: &WorkspaceSpec) -> han_vcs::Result<Workspace> {
        self.inner.create_workspace(spec)
    }
    fn changeset(&self, dir: &Path, base: &str) -> han_vcs::Result<ChangeSet> {
        self.inner.changeset(dir, base)
    }
    fn changeset_between(&self, dir: &Path, base: &str, head: &str) -> han_vcs::Result<ChangeSet> {
        self.inner.changeset_between(dir, base, head)
    }
    fn commit_all(&self, dir: &Path, message: &str, author: &str) -> han_vcs::Result<String> {
        self.inner.commit_all(dir, message, author)
    }
    fn remote_ref(
        &self,
        dir: &Path,
        remote: &str,
        refname: &str,
        auth: Option<&RemoteAuth>,
    ) -> han_vcs::Result<Option<String>> {
        if self.off() {
            return Err(offline());
        }
        self.inner.remote_ref(dir, remote, refname, auth)
    }
    fn land(
        &self,
        dir: &Path,
        spec: &LandSpec,
        auth: Option<&RemoteAuth>,
    ) -> han_vcs::Result<LandOutcome> {
        if self.off() {
            return Err(offline());
        }
        let main = spec.refname == "refs/heads/main";
        if main && self.fail_main_push.load(Ordering::SeqCst) {
            return Err(offline());
        }
        let out = self.inner.land(dir, spec, auth)?;
        if main && out == LandOutcome::Landed {
            self.main_moves.fetch_add(1, Ordering::SeqCst);
        }
        if main && self.lose_main_reply.load(Ordering::SeqCst) {
            return Err(offline());
        }
        Ok(out)
    }
    fn delete_branch(
        &self,
        dir: &Path,
        remote: &str,
        refname: &str,
        auth: Option<&RemoteAuth>,
    ) -> han_vcs::Result<()> {
        if self.off() {
            return Err(offline());
        }
        self.inner.delete_branch(dir, remote, refname, auth)
    }
    fn fetch_ref(
        &self,
        remote: &str,
        auth: Option<&RemoteAuth>,
        refname: &str,
    ) -> han_vcs::Result<Option<(PathBuf, String)>> {
        if self.off() {
            return Err(offline());
        }
        self.inner.fetch_ref(remote, auth, refname)
    }
    fn merge_simulate(&self, dir: &Path, ours: &str, theirs: &str) -> han_vcs::Result<MergeSim> {
        self.inner.merge_simulate(dir, ours, theirs)
    }
    fn parents(&self, dir: &Path, commit: &str) -> han_vcs::Result<Vec<String>> {
        self.inner.parents(dir, commit)
    }
    fn is_ancestor(&self, dir: &Path, ancestor: &str, descendant: &str) -> han_vcs::Result<bool> {
        self.inner.is_ancestor(dir, ancestor, descendant)
    }
    fn merge_commit(
        &self,
        dir: &Path,
        ours: &str,
        theirs: &str,
        message: &str,
        author: &str,
        committer_time: i64,
    ) -> han_vcs::Result<MergeOutcome> {
        self.inner
            .merge_commit(dir, ours, theirs, message, author, committer_time)
    }
    fn remove_workspace(&self, ws: &Workspace) -> han_vcs::Result<()> {
        self.inner.remove_workspace(ws)
    }
}

// ───────────────────────── the fixture ─────────────────────────

pub struct Fixture {
    _tmp: tempfile::TempDir,
    pub root: PathBuf,
    /// The bare repository the queue lands on.
    pub remote: PathBuf,
    /// A clone the test makes pull requests in.
    pub work: PathBuf,
    pub forge: FakeForge,
    pub vcs: FaultVcs,
    pub clock: Arc<ManualClock>,
    pub config: QueueConfig,
}

fn write(p: &Path, s: &str) {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(p, s).unwrap();
}

impl Fixture {
    pub fn new() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let remote = root.join("remote.git");
        let work = root.join("work");
        std::fs::create_dir_all(&remote).unwrap();
        git(&remote, &["init", "--bare", "--quiet"]);
        std::fs::create_dir_all(&work).unwrap();
        git(&work, &["init", "--quiet"]);
        write(&work.join("lib.txt"), "one\ntwo\nthree\n");
        git(&work, &["add", "-A"]);
        git(&work, &["commit", "--quiet", "-m", "first"]);
        git(
            &work,
            &[
                "push",
                "--quiet",
                remote.to_str().unwrap(),
                "HEAD:refs/heads/main",
            ],
        );
        let vcs = FaultVcs {
            inner: Arc::new(GitVcs::new(root.join("store"))),
            offline: Arc::default(),
            lose_main_reply: Arc::default(),
            fail_main_push: Arc::default(),
            main_moves: Arc::default(),
        };
        let mut config = QueueConfig::new("repo");
        config.poll_initial_secs = 10;
        config.poll_max_secs = 60;
        Fixture {
            forge: FakeForge {
                remote: remote.clone(),
                state: Arc::default(),
            },
            _tmp: tmp,
            root,
            remote,
            work,
            vcs,
            clock: ManualClock::new(),
            config,
        }
    }

    pub fn remote_url(&self) -> String {
        self.remote.to_string_lossy().into_owned()
    }

    pub fn main(&self) -> String {
        git(&self.remote, &["rev-parse", "refs/heads/main"])
    }

    /// Opens the queue (again, after a "crash": the same journal file).
    pub fn queue(&self) -> Queue {
        Queue::open(QueueParts {
            config: self.config.clone(),
            remote: self.remote_url(),
            journal: self.root.join("queue.db"),
            forge: Arc::new(self.forge.clone()),
            vcs: Arc::new(self.vcs.clone()),
            auth: None,
            clock: self.clock.clone(),
        })
        .unwrap()
    }

    /// A commit on the remote's `main` from outside the queue.
    pub fn push_to_main(&self, file: &str, content: &str) -> String {
        git(
            &self.work,
            &["fetch", "--quiet", self.remote.to_str().unwrap(), "main"],
        );
        git(
            &self.work,
            &["checkout", "--quiet", "--detach", "FETCH_HEAD"],
        );
        write(&self.work.join(file), content);
        git(&self.work, &["add", "-A"]);
        git(
            &self.work,
            &["commit", "--quiet", "-m", &format!("direct {file}")],
        );
        git(
            &self.work,
            &[
                "push",
                "--quiet",
                self.remote.to_str().unwrap(),
                "HEAD:refs/heads/main",
            ],
        );
        git(&self.work, &["rev-parse", "HEAD"])
    }

    /// A pull request: a branch off the remote's `main` with `files` written, pushed, and opened.
    pub fn pr(&self, name: &str, files: &[(&str, &str)]) -> (u64, String, String) {
        git(
            &self.work,
            &["fetch", "--quiet", self.remote.to_str().unwrap(), "main"],
        );
        git(
            &self.work,
            &["checkout", "--quiet", "--detach", "FETCH_HEAD"],
        );
        for (p, c) in files {
            write(&self.work.join(p), c);
        }
        git(&self.work, &["add", "-A"]);
        git(&self.work, &["commit", "--quiet", "-m", name]);
        let head = git(&self.work, &["rev-parse", "HEAD"]);
        let branch = format!("han/{name}");
        git(
            &self.work,
            &[
                "push",
                "--quiet",
                self.remote.to_str().unwrap(),
                &format!("HEAD:refs/heads/{branch}"),
            ],
        );
        let n = self.forge.add_pull(&branch, &head);
        (n, branch, head)
    }

    pub fn request(&self, key: &str, pr: (u64, String, String)) -> Enqueue {
        Enqueue {
            key: key.into(),
            group: key.into(),
            pr: pr.0,
            url: format!("https://github.invalid/o/r/pull/{}", pr.0),
            branch: pr.1,
            head: pr.2,
            title: format!("change {key}"),
        }
    }

    /// Steps until nothing is due (moving the clock to each wake time), at most `max` steps.
    pub async fn drive(&self, q: &Queue, max: usize) -> Vec<String> {
        let mut log = Vec::new();
        for _ in 0..max {
            let pass = q.step().await.unwrap();
            log.extend(pass.log);
            let done = q.entries().unwrap().iter().all(|e| e.state.is_final())
                && q.batches().unwrap().iter().all(|b| b.cleaned)
                && q.entries().unwrap().len() == notified(q);
            if done {
                break;
            }
            match pass.wake_ms {
                Some(t) => self.clock.set(t.max(self.clock.now_ms() + 1)),
                None => self.clock.advance(1000),
            }
        }
        log
    }

    /// The commits on the remote's `main` whose message names `key` (the queue's merge commits).
    pub fn merges_of(&self, key: &str) -> usize {
        let out = git(
            &self.remote,
            &[
                "log",
                "--format=%H",
                "--grep",
                &format!("HAN-Queue-Entry: {key}$"),
                "refs/heads/main",
            ],
        );
        out.lines().filter(|l| !l.is_empty()).count()
    }
}

/// How many entries are final and told.
fn notified(q: &Queue) -> usize {
    q.entries()
        .unwrap()
        .iter()
        .filter(|e| e.state.is_final())
        .filter(|e| {
            q.events_of(e.id)
                .unwrap()
                .iter()
                .any(|ev| ev.event == "pull request")
        })
        .count()
}

pub fn state_of(q: &Queue, key: &str) -> EntryState {
    q.entry(key).unwrap().unwrap().state
}
