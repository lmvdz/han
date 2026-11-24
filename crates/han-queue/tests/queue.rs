//! The merge queue against real git (a bare repository as the remote) and a fake forge: batching, bisection,
//! exactly-once across crashes, a base branch that moves under a batch, and honest `unknown`.

#![allow(missing_docs)]

mod common;

use std::sync::atomic::Ordering;

use common::{Fixture, git, is_ancestor, state_of};
use han_queue::{BatchState, Check, CheckState, EntryState, QueueError, Verdict, verdict};

#[tokio::test(flavor = "multi_thread")]
async fn a_batch_lands_every_member_once_on_the_tested_commit() {
    let f = Fixture::new();
    let q = f.queue();
    let a = f.pr("a", &[("a.txt", "a\n")]);
    let b = f.pr("b", &[("b.txt", "b\n")]);
    let c = f.pr("c", &[("c.txt", "c\n")]);
    let heads = [a.2.clone(), b.2.clone(), c.2.clone()];
    for (k, p) in [("a", a), ("b", b), ("c", c)] {
        q.enqueue(&f.request(k, p)).unwrap();
    }
    f.drive(&q, 60).await;

    let batches = q.batches().unwrap();
    assert_eq!(batches.len(), 1, "{batches:?}");
    let batch = &batches[0];
    assert_eq!(batch.state, BatchState::Landed);
    assert_eq!(batch.members.len(), 3);
    // Exactly the commit CI tested is what main holds.
    assert_eq!(f.main(), batch.tip);
    assert_eq!(f.forge.st().ci_runs, vec![batch.tip.clone()]);
    assert_eq!(f.vcs.main_moves.load(Ordering::SeqCst), 1);
    for (k, h) in ["a", "b", "c"].iter().zip(&heads) {
        let e = q.entry(k).unwrap().unwrap();
        assert_eq!(e.state, EntryState::Landed);
        assert_eq!(e.landed.as_deref(), Some(batch.tip.as_str()));
        assert!(is_ancestor(&f.remote, h, &f.main()));
        assert_eq!(f.merges_of(k), 1);
    }
    // GitHub counts each pull request merged; the queue's branch is gone.
    assert!(f.forge.st().pulls.values().all(|p| p.merged));
    assert_eq!(
        git(&f.remote, &["for-each-ref", "refs/heads/queue/"]),
        String::new()
    );
    // The CI read was paced: the first look waits `poll_initial_secs`.
    assert!(batch.created_ms + 10_000 <= f.clock.0.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_red_batch_is_bisected_to_its_culprit_while_the_rest_lands() {
    let f = Fixture::new();
    let q = f.queue();
    let prs = [
        f.pr("p1", &[("p1.txt", "1\n")]),
        f.pr("p2", &[("p2.txt", "2\n")]),
        f.pr("p3", &[("p3.BROKEN", "3\n")]),
        f.pr("p4", &[("p4.txt", "4\n")]),
    ];
    for (i, p) in prs.iter().enumerate() {
        q.enqueue(&f.request(&format!("p{}", i + 1), p.clone()))
            .unwrap();
    }
    f.drive(&q, 200).await;

    let batches = q.batches().unwrap();
    let shape: Vec<(usize, BatchState)> =
        batches.iter().map(|b| (b.members.len(), b.state)).collect();
    assert_eq!(
        shape,
        vec![
            (4, BatchState::Red),
            (2, BatchState::Landed),
            (1, BatchState::Red),
            (1, BatchState::Landed)
        ]
    );
    assert!(batches[1].bisect && batches[2].bisect && !batches[3].bisect);
    for k in ["p1", "p2", "p4"] {
        assert_eq!(state_of(&q, k), EntryState::Landed, "{k}");
        assert_eq!(f.merges_of(k), 1, "{k}");
    }
    let culprit = q.entry("p3").unwrap().unwrap();
    assert_eq!(culprit.state, EntryState::Failed);
    assert!(
        culprit.reason.contains("CI failed: full failure"),
        "{}",
        culprit.reason
    );
    assert!(
        culprit.reason.contains("isolated by bisecting"),
        "{}",
        culprit.reason
    );
    assert_eq!(f.merges_of("p3"), 0);
    assert!(!is_ancestor(&f.remote, &prs[2].2, &f.main()));
    // The culprit's pull request is told why, and stays open.
    let st = f.forge.st();
    assert!(
        st.comments.iter().any(|(n, b)| *n == prs[2].0
            && b.contains("did not land")
            && b.contains("full failure"))
    );
    assert!(st.pulls[&prs[2].0].open);
    // log2(4) rounds after the first red: [1,2] green, [3] red, then [4] on its own.
    assert_eq!(st.ci_runs.len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_reply_after_the_push_lands_once_after_a_restart() {
    let f = Fixture::new();
    let a = f.pr("a", &[("a.txt", "a\n")]);
    let b = f.pr("b", &[("b.txt", "b\n")]);
    let base = f.main();
    {
        let q = f.queue();
        q.enqueue(&f.request("a", a.clone())).unwrap();
        q.enqueue(&f.request("b", b.clone())).unwrap();
        // The base branch moves, and then the process "dies" before it hears so.
        f.vcs.lose_main_reply.store(true, Ordering::SeqCst);
        for _ in 0..20 {
            let p = q.step().await.unwrap();
            if q.batches().unwrap()[0].state == BatchState::Landing && f.main() != base {
                break;
            }
            if let Some(t) = p.wake_ms {
                f.clock.set(t);
            }
        }
        assert_eq!(f.vcs.main_moves.load(Ordering::SeqCst), 1);
        assert_eq!(q.batches().unwrap()[0].state, BatchState::Landing);
        assert_eq!(state_of(&q, "a"), EntryState::Batched);
    }
    f.vcs.lose_main_reply.store(false, Ordering::SeqCst);
    // Restart: a new queue over the same journal resolves the landing from the remote, and pushes nothing.
    let q = f.queue();
    f.drive(&q, 40).await;
    assert_eq!(f.vcs.main_moves.load(Ordering::SeqCst), 1);
    assert_eq!(q.batches().unwrap().len(), 1);
    assert_eq!(q.batches().unwrap()[0].state, BatchState::Landed);
    for k in ["a", "b"] {
        assert_eq!(state_of(&q, k), EntryState::Landed);
        assert_eq!(f.merges_of(k), 1);
    }
    // Enqueueing the same keys again after the restart changes nothing.
    assert_eq!(
        q.enqueue(&f.request("a", a)).unwrap().state,
        EntryState::Landed
    );
    f.drive(&q, 10).await;
    assert_eq!(f.vcs.main_moves.load(Ordering::SeqCst), 1);
    assert_eq!(f.merges_of("a"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_crash_before_the_push_lands_once_after_a_restart() {
    let f = Fixture::new();
    let a = f.pr("a", &[("a.txt", "a\n")]);
    let base = f.main();
    {
        let q = f.queue();
        q.enqueue(&f.request("a", a)).unwrap();
        f.vcs.fail_main_push.store(true, Ordering::SeqCst);
        for _ in 0..20 {
            let p = q.step().await.unwrap();
            if q.batches().unwrap()[0].state == BatchState::Landing {
                break;
            }
            if let Some(t) = p.wake_ms {
                f.clock.set(t);
            }
        }
        // One more step tries the push, which fails before sending anything.
        q.step().await.unwrap();
        assert_eq!(f.main(), base);
    }
    f.vcs.fail_main_push.store(false, Ordering::SeqCst);
    f.clock.advance(120_000);
    let q = f.queue();
    f.drive(&q, 40).await;
    assert_eq!(state_of(&q, "a"), EntryState::Landed);
    assert_eq!(f.vcs.main_moves.load(Ordering::SeqCst), 1);
    assert_eq!(f.merges_of("a"), 1);
    // The tested commit landed, no other: CI ran once.
    assert_eq!(f.forge.st().ci_runs, vec![f.main()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_moved_base_branch_loses_the_lease_and_the_batch_lands_on_the_new_tip() {
    let f = Fixture::new();
    let q = f.queue();
    let a = f.pr("a", &[("a.txt", "a\n")]);
    let b = f.pr("b", &[("b.txt", "b\n")]);
    q.enqueue(&f.request("a", a)).unwrap();
    q.enqueue(&f.request("b", b)).unwrap();
    // Someone pushes to main while the batch is tested, just before it would land.
    let remote = f.remote.clone();
    let work = f.root.join("other");
    std::fs::create_dir_all(&work).unwrap();
    f.forge.st().on_green = Some(Box::new(move || {
        git(&work, &["init", "--quiet"]);
        git(
            &work,
            &["fetch", "--quiet", remote.to_str().unwrap(), "main"],
        );
        git(&work, &["checkout", "--quiet", "--detach", "FETCH_HEAD"]);
        std::fs::write(work.join("direct.txt"), "direct\n").unwrap();
        git(&work, &["add", "-A"]);
        git(&work, &["commit", "--quiet", "-m", "direct"]);
        git(
            &work,
            &[
                "push",
                "--quiet",
                remote.to_str().unwrap(),
                "HEAD:refs/heads/main",
            ],
        );
    }));
    f.drive(&q, 80).await;
    let batches = q.batches().unwrap();
    assert_eq!(batches.len(), 2, "{batches:?}");
    assert_eq!(batches[0].state, BatchState::Lost);
    assert!(
        batches[0].detail.contains("nothing landed"),
        "{}",
        batches[0].detail
    );
    assert_eq!(batches[1].state, BatchState::Landed);
    assert_ne!(batches[1].base, batches[0].base);
    assert_eq!(f.main(), batches[1].tip);
    // The foreign commit is kept, and each change landed once, only through the second batch.
    assert!(git(&f.remote, &["ls-tree", "-r", "--name-only", "main"]).contains("direct.txt"));
    for k in ["a", "b"] {
        assert_eq!(state_of(&q, k), EntryState::Landed);
        assert_eq!(f.merges_of(k), 1);
    }
    assert_eq!(f.vcs.main_moves.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_landing_that_cannot_be_resolved_ends_unknown_and_never_pushes() {
    let mut f = Fixture::new();
    f.config.resolve_secs = 300;
    let q = f.queue();
    let a = f.pr("a", &[("a.txt", "a\n")]);
    let base = f.main();
    q.enqueue(&f.request("a", a)).unwrap();
    // The network goes away the moment CI is green: the batch is approved to land, and the queue can
    // neither read nor move main.
    let offline = f.vcs.offline.clone();
    f.forge.st().on_green = Some(Box::new(move || offline.store(true, Ordering::SeqCst)));
    f.drive(&q, 80).await;
    let e = q.entry("a").unwrap().unwrap();
    assert_eq!(e.state, EntryState::Unknown);
    assert!(e.reason.contains("unknown"), "{}", e.reason);
    assert_eq!(q.batches().unwrap()[0].state, BatchState::Unknown);
    f.vcs.offline.store(false, Ordering::SeqCst);
    assert_eq!(f.main(), base);
    assert_eq!(f.vcs.main_moves.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn ci_that_never_answers_fails_a_lone_entry_after_the_timeout() {
    let mut f = Fixture::new();
    f.config.ci_timeout_secs = 600;
    let q = f.queue();
    f.forge.st().hang = true;
    let a = f.pr("a", &[("a.txt", "a\n")]);
    q.enqueue(&f.request("a", a)).unwrap();
    f.drive(&q, 100).await;
    let e = q.entry("a").unwrap().unwrap();
    assert_eq!(e.state, EntryState::Failed);
    assert!(
        e.reason.contains("did not finish within 600 s"),
        "{}",
        e.reason
    );
    // Polls were paced by the doubling back-off, capped: 10, 20, 40, 60, 60, ... within 600 s.
    let reads = f.forge.st().reads.values().copied().max().unwrap();
    assert!((8..=14).contains(&reads), "{reads} reads");
}

#[tokio::test(flavor = "multi_thread")]
async fn enqueue_is_idempotent_by_key_and_by_group() {
    let f = Fixture::new();
    let q = f.queue();
    let a = f.pr("a", &[("a.txt", "a\n")]);
    let first = q.enqueue(&f.request("a", a.clone())).unwrap();
    assert_eq!(q.enqueue(&f.request("a", a.clone())).unwrap(), first);
    // Another attempt of the same effect while the first is live: the live one.
    let mut again = f.request("a|2", a.clone());
    again.group = "a".into();
    assert_eq!(q.enqueue(&again).unwrap().id, first.id);
    assert_eq!(q.entries().unwrap().len(), 1);
    // Malformed requests are refused before anything is journalled.
    let mut bad = f.request("x", a);
    bad.head = "abc".into();
    assert!(matches!(q.enqueue(&bad), Err(QueueError::Invalid(_))));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_main_already_holds_lands_without_a_batch_and_a_conflict_fails() {
    let f = Fixture::new();
    let q = f.queue();
    let held = f.pr("held", &[("held.txt", "h\n")]);
    // main gets the very commit by a push from outside the queue
    git(&f.remote, &["update-ref", "refs/heads/main", &held.2]);
    let clash = f.pr("clash", &[("lib.txt", "ONE\n")]);
    f.push_to_main("lib.txt", "uno\n");
    q.enqueue(&f.request("held", held.clone())).unwrap();
    q.enqueue(&f.request("clash", clash)).unwrap();
    f.drive(&q, 40).await;
    let h = q.entry("held").unwrap().unwrap();
    assert_eq!(h.state, EntryState::Landed);
    assert!(h.reason.contains("already holds it"), "{}", h.reason);
    let c = q.entry("clash").unwrap().unwrap();
    assert_eq!(c.state, EntryState::Failed);
    assert!(
        c.reason.contains("conflicts with main") && c.reason.contains("lib.txt"),
        "{}",
        c.reason
    );
    assert!(q.batches().unwrap().is_empty());
    assert_eq!(f.merges_of("held"), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_record_carries_the_landing_for_evidence() {
    let f = Fixture::new();
    let q = f.queue();
    let a = f.pr("a", &[("a.txt", "a\n")]);
    q.enqueue(&f.request("a", a)).unwrap();
    f.drive(&q, 40).await;
    let r = q.record("a").unwrap().unwrap();
    assert_eq!(r["entry"]["state"], "landed");
    assert_eq!(r["entry"]["landed"], f.main());
    assert_eq!(r["batch"]["state"], "landed");
    let events: Vec<&str> = r["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event"].as_str().unwrap())
        .collect();
    for want in ["enqueued", "built", "testing", "landing", "landed"] {
        assert!(events.contains(&want), "{want} in {events:?}");
    }
}

#[test]
fn the_verdict_reads_required_checks_and_matrix_jobs() {
    let c = |n: &str, s: CheckState| Check {
        name: n.into(),
        state: s,
        url: String::new(),
    };
    let full = vec!["full".to_owned()];
    assert_eq!(verdict(&full, &[]), Verdict::Pending);
    assert_eq!(
        verdict(
            &full,
            &[
                c("quick", CheckState::Skipped),
                c("full", CheckState::Success)
            ]
        ),
        Verdict::Green
    );
    assert_eq!(
        verdict(
            &full,
            &[
                c("full (3.12)", CheckState::Success),
                c("full (3.13)", CheckState::Pending)
            ]
        ),
        Verdict::Pending
    );
    assert!(matches!(
        verdict(
            &full,
            &[
                c("full (3.12)", CheckState::Failure),
                c("full (3.13)", CheckState::Pending)
            ]
        ),
        Verdict::Red(_)
    ));
    // A required check that was skipped did not pass.
    assert!(matches!(
        verdict(&full, &[c("full", CheckState::Skipped)]),
        Verdict::Red(_)
    ));
    // Nothing named: every check must pass, and at least one must exist.
    assert_eq!(
        verdict(&[], &[c("quick", CheckState::Skipped)]),
        Verdict::Pending
    );
    assert_eq!(
        verdict(
            &[],
            &[c("x", CheckState::Success), c("quick", CheckState::Skipped)]
        ),
        Verdict::Green
    );
}
