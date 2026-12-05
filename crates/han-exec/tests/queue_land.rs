//! `queue.land` end to end in the executor: an approved effect pushes the agent's bundle to its branch, opens
//! the pull request and enqueues it; the attempt waits `accepted` while the merge queue tests and lands the
//! batch; the outcome is reported once, with the queue's record as evidence. A restart in between launches
//! nothing again, and an attempt the queue never got is reported `unknown`.

#![allow(missing_docs)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{EXEC, FakeNode, SPACE, TestClock};
use han_exec::actions::QueueLand;
use han_exec::github::{GithubAccess, GithubMinter};
use han_exec::{
    Action, ExecConfig, Executor, ExecutorConfig, IdempotencyKey, NeedsApproval, Queues,
    RepoTarget, Secret,
};
use han_node::api::{CallResult, Command as NodeCommand};
use han_proc::NoWindow as _;
use han_queue::{
    Check, CheckState, Clock, EntryState, Forge, ForgeError, Pull, Queue, QueueConfig, QueueParts,
};
use han_vcs::{GitVcs, Vcs};
use serde_json::{Value, json};

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .no_window()
        .current_dir(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(["-c", "commit.gpgsign=false"])
        .args(["-c", "protocol.file.allow=always"])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

struct WallClock(AtomicI64);

impl Clock for WallClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// GitHub in memory: CI is green on every commit pushed to a `queue/` branch; a pull request is merged once
/// `main` holds its head.
struct Github {
    remote: PathBuf,
    pulls: Mutex<Vec<Pull>>,
}

#[async_trait::async_trait]
impl Forge for Github {
    async fn ensure_pull(
        &self,
        head: &str,
        base: &str,
        _t: &str,
        _b: &str,
    ) -> Result<Pull, ForgeError> {
        let sha = git(&self.remote, &["rev-parse", &format!("refs/heads/{head}")]);
        let mut pulls = self.pulls.lock().unwrap();
        if let Some(p) = pulls.iter().find(|p| p.head_ref == head) {
            return Ok(p.clone());
        }
        let n = pulls.len() as u64 + 1;
        let p = Pull {
            number: n,
            url: format!("https://github.invalid/o/r/pull/{n}"),
            open: true,
            merged: false,
            head_sha: sha,
            head_ref: head.into(),
            base_ref: base.into(),
        };
        pulls.push(p.clone());
        Ok(p)
    }
    async fn pull(&self, number: u64) -> Result<Pull, ForgeError> {
        let mut p = self.pulls.lock().unwrap()[number as usize - 1].clone();
        let main = git(&self.remote, &["rev-parse", "refs/heads/main"]);
        let merged = Command::new("git")
            .no_window()
            .current_dir(&self.remote)
            .args(["merge-base", "--is-ancestor", &p.head_sha, &main])
            .status()
            .unwrap()
            .success();
        p.merged = merged;
        p.open = !merged;
        Ok(p)
    }
    async fn checks(&self, sha: &str) -> Result<Vec<Check>, ForgeError> {
        let pushed = git(
            &self.remote,
            &["for-each-ref", "--points-at", sha, "refs/heads/queue/"],
        );
        Ok(if pushed.is_empty() {
            Vec::new()
        } else {
            vec![Check {
                name: "full".into(),
                state: CheckState::Success,
                url: "https://github.invalid/run/1".into(),
            }]
        })
    }
    async fn comment(&self, _n: u64, _b: &str) -> Result<(), ForgeError> {
        Ok(())
    }
    async fn close(&self, _n: u64) -> Result<(), ForgeError> {
        Ok(())
    }
}

struct World {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    remote: PathBuf,
    node: FakeNode,
    vcs: Arc<GitVcs>,
    queue: Arc<Queue>,
    queues: Arc<Queues>,
    wall: Arc<WallClock>,
    elapsed: Arc<TestClock>,
    config: ExecConfig,
    base: String,
    to: String,
}

impl World {
    fn new() -> World {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let remote = root.join("remote.git");
        let work = root.join("work");
        std::fs::create_dir_all(&remote).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        git(&remote, &["init", "-q", "--bare", "-b", "main"]);
        git(&work, &["init", "-q", "-b", "main"]);
        std::fs::write(work.join("calc.py"), "def add(a, b):\n    return a + b\n").unwrap();
        git(&work, &["add", "-A"]);
        git(&work, &["commit", "-q", "-m", "base"]);
        let base = git(&work, &["rev-parse", "HEAD"]);
        git(&work, &["push", "-q", remote.to_str().unwrap(), "main"]);
        // The agent's work, in its session: one commit the session cannot push.
        std::fs::write(
            work.join("calc.py"),
            "def add(a, b):\n    return a + b\n\n\ndef sub(a, b):\n    return a - b\n",
        )
        .unwrap();
        git(&work, &["commit", "-q", "-am", "add sub"]);
        let to = git(&work, &["rev-parse", "HEAD"]);
        let vcs = Arc::new(GitVcs::new(root.join("objects")));
        let node = FakeNode::default();
        // The host uploads the bundle; the plan names it.
        let bundle = vcs.bundle(&work, &base, &to).unwrap();
        node.put_blob(&bundle);
        let wall = Arc::new(WallClock(AtomicI64::new(1_792_000_000_000)));
        let mut qc = QueueConfig::new("github:o/r");
        qc.poll_initial_secs = 1;
        qc.poll_max_secs = 2;
        let queue = Arc::new(
            Queue::open(QueueParts {
                config: qc,
                remote: remote.to_string_lossy().into_owned(),
                journal: root.join("queue.db"),
                forge: Arc::new(Github {
                    remote: remote.clone(),
                    pulls: Mutex::default(),
                }),
                vcs: vcs.clone(),
                auth: None,
                clock: wall.clone(),
            })
            .unwrap(),
        );
        let mut queues = Queues::new();
        queues.insert(queue.clone());
        let mut repo = RepoTarget::new("github:o/r", remote.to_string_lossy());
        repo.github = Some("o/r".into());
        let config = ExecConfig {
            repos: vec![repo],
            branch_prefixes: vec!["han/".into()],
            ..ExecConfig::default()
        };
        World {
            _tmp: tmp,
            root,
            remote,
            node,
            vcs,
            queue,
            queues: Arc::new(queues),
            wall,
            elapsed: Arc::new(TestClock::default()),
            config,
            base,
            to,
            // keeps `work` alive inside the temp dir
        }
    }

    fn plan(&self) -> Value {
        let work = self.root.join("work");
        let changeset = self
            .vcs
            .changeset_between(&work, &self.base, &self.to)
            .unwrap()
            .digest;
        let bundle = self.vcs.bundle(&work, &self.base, &self.to).unwrap();
        json!({
            "action": "queue.land",
            "target": "github:o/r",
            "args": {
                "branch": "han/sub",
                "base": self.base,
                "to": self.to,
                "changeset": changeset,
                "title": "Add sub",
                "body": "Lars asked for subtraction."
            },
            "argsBlob": {
                "hash": han_core::ids::sha256_hex(&bundle),
                "size": bundle.len(),
                "type": han_vcs::BUNDLE_MEDIA_TYPE
            }
        })
    }

    fn executor(&self) -> Executor {
        let actions: Vec<Arc<dyn Action>> = vec![Arc::new(QueueLand::new(self.queues.clone()))];
        Executor::open(
            ExecutorConfig {
                actor: EXEC.into(),
                actions,
                gate: Arc::new(NeedsApproval),
                config: Arc::new(self.config.clone()),
                vcs: self.vcs.clone(),
                github: Some(Arc::new(GithubAccess::files(
                    Arc::new(GithubMinter::from_token(Secret::new("test-token"), None).unwrap()),
                    han_core::SigningKey::from_seed([0xe0; 32]).public_key(),
                ))),
                credentials: None,
                state_dir: self.root.join("exec"),
                stall_bound: Duration::from_secs(10),
            },
            Arc::new(self.node.clone()),
            self.elapsed.clone(),
        )
        .unwrap()
    }

    async fn land(&self) {
        for _ in 0..40 {
            let p = self.queue.step().await.unwrap();
            if self
                .queue
                .entries()
                .unwrap()
                .iter()
                .all(|e| e.state.is_final())
            {
                return;
            }
            let next = p.wake_ms.unwrap_or(self.wall.now_ms() + 1000);
            self.wall.0.fetch_max(next, Ordering::SeqCst);
        }
        panic!(
            "the queue did not finish: {:?}",
            self.queue.entries().unwrap()
        );
    }

    fn main(&self) -> String {
        git(&self.remote, &["rev-parse", "refs/heads/main"])
    }

    fn state(&self, exec: &Executor, proposal: &str) -> Vec<String> {
        exec.with_ledger(|l| l.attempts_of(SPACE, proposal).unwrap())
            .into_iter()
            .map(|a| a.state)
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approved_change_is_pushed_queued_landed_and_reported_once_with_evidence() {
    let w = World::new();
    let exec = w.executor();
    let proposal = w.node.propose(&w.plan());
    // Not before an approval.
    exec.step().await.unwrap();
    assert_eq!(w.node.claims(), 0);
    w.node.approve(&proposal);
    let r = exec.step().await.unwrap();
    assert_eq!(r.launched, vec![proposal.clone()]);
    // The branch is on the remote at exactly the agent's commit, the pull request is queued, nothing landed.
    assert_eq!(git(&w.remote, &["rev-parse", "refs/heads/han/sub"]), w.to);
    let entry = w.queue.entries().unwrap().remove(0);
    assert_eq!((entry.pr, entry.head.as_str()), (1, w.to.as_str()));
    assert_eq!(w.state(&exec, &proposal), vec!["accepted"]);
    assert!(w.node.state().outcomes.is_empty());
    assert_eq!(w.main(), w.base);
    // Passes while the queue works report nothing and claim nothing more.
    exec.step().await.unwrap();
    assert_eq!(w.node.claims(), 1);
    assert!(w.node.state().outcomes.is_empty());

    w.land().await;
    let landed = w.main();
    assert_eq!(w.queue.entries().unwrap()[0].state, EntryState::Landed);
    assert_eq!(git(&w.remote, &["rev-parse", "refs/heads/main^2"]), w.to);

    exec.step().await.unwrap();
    assert_eq!(
        w.node.state().outcomes,
        vec![(proposal.clone(), "succeeded".into(), "yes".into())]
    );
    assert_eq!(w.state(&exec, &proposal), vec!["reported"]);
    // The outcome carries the queue's record: the landed commit is there for the requester.
    let evidence = w
        .node
        .state()
        .commands
        .iter()
        .find_map(|c| match c {
            NodeCommand::EffectOutcome { evidence, .. } => evidence.clone(),
            _ => None,
        })
        .expect("the outcome has evidence");
    let blob = w.node.state().blobs[&evidence.hash].clone();
    let record: Value = serde_json::from_slice(&blob).unwrap();
    assert_eq!(record["kind"], "han.queue/1");
    assert_eq!(record["record"]["entry"]["landed"], landed);
    assert_eq!(record["record"]["entry"]["pr"], 1);
    // Nothing more happens on later passes.
    exec.step().await.unwrap();
    assert_eq!(w.node.state().outcomes.len(), 1);
    assert_eq!(w.node.claims(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_while_queued_launches_nothing_and_reports_the_landing() {
    let w = World::new();
    let proposal = w.node.propose(&w.plan());
    w.node.approve(&proposal);
    {
        let exec = w.executor();
        exec.step().await.unwrap();
        assert_eq!(w.state(&exec, &proposal), vec!["accepted"]);
    }
    // The executor restarts; the queue lands the change meanwhile.
    w.land().await;
    let exec = w.executor();
    let r = exec.recover().await.unwrap();
    assert!(r.launched.is_empty());
    exec.step().await.unwrap();
    assert_eq!(w.node.claims(), 1);
    assert_eq!(w.queue.entries().unwrap().len(), 1);
    assert_eq!(
        w.node.state().outcomes,
        vec![(proposal, "succeeded".into(), "yes".into())]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launch_the_queue_never_got_is_unknown_after_a_restart() {
    let w = World::new();
    let proposal = w.node.propose(&w.plan());
    w.node.approve(&proposal);
    // Journal a claim and its launch by hand, as a process that died right after `launching` would leave it.
    let claim = match han_node::api::NodeApi::call(
        &w.node,
        NodeCommand::EffectClaim {
            space: SPACE.into(),
            proposal: proposal.clone(),
            attempt: 1,
            window: 30,
        },
    )
    .await
    .unwrap()
    {
        CallResult::Receipt { id, .. } => id,
        other => panic!("{other:?}"),
    };
    let key = IdempotencyKey {
        space: SPACE.into(),
        proposal: proposal.clone(),
        attempt: 1,
    };
    {
        let exec = w.executor();
        exec.with_ledger(|l| {
            l.claiming(&key, "queue.land", &w.plan().to_string(), "test", 0, 30)
                .unwrap();
            l.claimed(&key, &claim).unwrap();
            l.launching(&key).unwrap();
        });
    }
    let exec = w.executor();
    exec.recover().await.unwrap();
    assert_eq!(
        w.node.state().outcomes,
        vec![(proposal, "unknown".into(), "unknown".into())]
    );
    assert!(w.queue.entries().unwrap().is_empty());
}

#[test]
fn policy_treats_queue_land_like_git_push() {
    use han_core::policy::{ApprovalRule, matching_approval_rule, proposer_suffices};
    let rule = |action: &str| ApprovalRule {
        action: action.into(),
        repo: None,
        approvers: vec!["owner".into()],
        min_tier: None,
        max_tier: None,
        humans: None,
        evidence: None,
        needs: None,
        revert: None,
        proposer: None,
    };
    let rules = vec![rule("*")];
    // No gate (no change summary, no tier), the catch-all rule, and never the proposer alone: as git_push.
    for action in ["queue.land", "git_push"] {
        assert_eq!(
            matching_approval_rule(&rules, action, None),
            Some(&rules[0])
        );
        assert!(!proposer_suffices(&rules, action, None));
    }
    // The executor's gate waits for an approval.
    let gate = han_exec::NeedsApproval;
    let d = han_exec::Gate::decide(
        &gate,
        &han_exec::GateInput {
            action: "queue.land".into(),
            target: "github:o/r".into(),
            changes: None,
            approvals: vec![],
            proposer_suffices: false,
        },
    );
    assert!(matches!(d, han_exec::GateDecision::NeedsApproval { .. }));
}
