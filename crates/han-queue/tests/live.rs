//! The merge queue against the real `lmvdz/han-journey` (or `HAN_QUEUE_LIVE_REPO`): a branch with a trivial
//! change is pushed, its pull request opened and queued; the queue tests it on `queue/<n>` with GitHub
//! Actions (`full`), fast-forwards `main` to the tested commit and GitHub marks the pull request merged.
//!
//! Ignored: it needs `HAN_GITHUB_TOKEN` (contents and pull requests read/write; checks, actions and commit
//! statuses read) and lands a commit on the repository's `main`.
//!
//! ```text
//! HAN_GITHUB_TOKEN=… cargo test -p han-queue --test live -- --ignored --nocapture
//! ```

#![allow(missing_docs)]

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use han_proc::NoWindow as _;
use han_queue::{
    Clock, Enqueue, EntryState, Forge, GithubForge, Queue, QueueConfig, QueueParts, SystemClock,
    TOKEN_ENV,
};
use han_vcs::{GitVcs, LandOutcome, LandSpec, RemoteAuth, Vcs};

/// Plumbing in the queue's own (bare) repository: a commit on `parent` that adds one file.
fn commit_adding(repo: &Path, parent: &str, file: &str, content: &str, message: &str) -> String {
    let index = repo.join("han-live.index");
    let run = |args: &[&str], stdin: Option<&str>| -> String {
        let mut c = Command::new("git");
        c.no_window()
            .arg("--git-dir")
            .arg(repo)
            .args(args)
            .env("GIT_INDEX_FILE", &index)
            .env("GIT_AUTHOR_NAME", "HAN live test")
            .env("GIT_AUTHOR_EMAIL", "live-test@han.invalid")
            .env("GIT_COMMITTER_NAME", "HAN live test")
            .env("GIT_COMMITTER_EMAIL", "live-test@han.invalid")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if stdin.is_some() {
            c.stdin(std::process::Stdio::piped());
        }
        let mut child = c.spawn().unwrap();
        if let Some(s) = stdin {
            use std::io::Write as _;
            child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    let blob = run(&["hash-object", "-w", "--stdin"], Some(content));
    run(&["read-tree", parent], None);
    run(
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("100644,{blob},{file}"),
        ],
        None,
    );
    let tree = run(&["write-tree"], None);
    let _ = std::fs::remove_file(&index);
    run(&["commit-tree", &tree, "-p", parent, "-m", message], None)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "live: needs HAN_GITHUB_TOKEN and lands a commit on the test repository's main"]
async fn a_trivial_change_is_queued_tested_and_landed_on_the_real_repository() {
    let token = std::env::var(TOKEN_ENV).expect("HAN_GITHUB_TOKEN is set");
    let repo = std::env::var("HAN_QUEUE_LIVE_REPO").unwrap_or_else(|_| "lmvdz/han-journey".into());
    let remote = format!("https://github.com/{repo}.git");
    let auth = RemoteAuth::new("x-access-token", token.clone());
    let tmp = tempfile::tempdir().unwrap();
    let vcs = Arc::new(GitVcs::new(tmp.path().join("store")).with_protocols(["https"]));
    let clock = SystemClock;
    let stamp = clock.now_ms();

    // The change: one new file on top of main, on its own branch.
    let (dir, main) = vcs
        .fetch_ref(&remote, Some(&auth), "refs/heads/main")
        .unwrap()
        .expect("main exists");
    let branch = format!("han/queue-live-{stamp}");
    let file = format!("queue-live/{stamp}.txt");
    let head = commit_adding(
        &dir,
        &main,
        &file,
        &format!("landed by the HAN merge queue live test at {stamp}\n"),
        &format!("queue live test {stamp}"),
    );
    let pushed = vcs
        .land(
            &dir,
            &LandSpec {
                remote: remote.clone(),
                refname: format!("refs/heads/{branch}"),
                expected: None,
                new: head.clone(),
            },
            Some(&auth),
        )
        .unwrap();
    assert_eq!(pushed, LandOutcome::Landed);
    let forge = Arc::new(GithubForge::new(None, &repo, token.clone()).unwrap());
    let title = format!("Queue live test {stamp}");
    let pull = forge
        .ensure_pull(
            &branch,
            "main",
            &title,
            "A trivial change landed by HAN's merge queue (live test).",
        )
        .await
        .unwrap();
    println!("pull request #{} {}", pull.number, pull.url);

    let mut config = QueueConfig::new("github:live");
    config.poll_initial_secs = 10;
    config.poll_max_secs = 30;
    config.ci_timeout_secs = 1800;
    let queue = Queue::open(QueueParts {
        config,
        remote: remote.clone(),
        journal: tmp.path().join("queue.db"),
        forge: forge.clone(),
        vcs: vcs.clone(),
        auth: Some(Arc::new(auth.clone())),
        clock: Arc::new(SystemClock),
    })
    .unwrap();
    queue
        .enqueue(&Enqueue {
            key: branch.clone(),
            group: branch.clone(),
            pr: pull.number,
            url: pull.url.clone(),
            branch: branch.clone(),
            head: head.clone(),
            title,
        })
        .unwrap();

    let deadline = clock.now_ms() + 40 * 60 * 1000;
    loop {
        let pass = queue.step().await.unwrap();
        for l in &pass.log {
            println!("{l}");
        }
        let e = queue.entry(&branch).unwrap().unwrap();
        if e.state.is_final() {
            break;
        }
        assert!(
            clock.now_ms() < deadline,
            "the queue did not finish in 40 minutes"
        );
        let wait = pass.wake_ms.map_or(10_000, |w| w - clock.now_ms());
        tokio::time::sleep(Duration::from_millis(wait.clamp(1_000, 30_000) as u64)).await;
    }
    let e = queue.entry(&branch).unwrap().unwrap();
    assert_eq!(e.state, EntryState::Landed, "{}", e.reason);
    let landed = e.landed.clone().unwrap();
    let now_main = vcs
        .remote_ref(&dir, &remote, "refs/heads/main", Some(&auth))
        .unwrap()
        .unwrap();
    println!("landed {landed}; main is {now_main}");
    let (d, tip) = vcs
        .fetch_ref(&remote, Some(&auth), "refs/heads/main")
        .unwrap()
        .unwrap();
    assert!(vcs.is_ancestor(&d, &landed, &tip).unwrap());
    assert!(vcs.is_ancestor(&d, &head, &tip).unwrap());
    // GitHub marks the pull request merged once main holds its head (it may take a moment).
    let mut merged = false;
    for _ in 0..24 {
        if forge.pull(pull.number).await.unwrap().merged {
            merged = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    assert!(merged, "pull request #{} is not marked merged", pull.number);
    // The queue's branch is deleted once the batch is over.
    for _ in 0..3 {
        queue.step().await.unwrap();
    }
    assert!(queue.batches().unwrap().iter().all(|b| b.cleaned));
}
