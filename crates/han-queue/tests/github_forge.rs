//! [`GithubForge`] against a fake GitHub (an in-process HTTP server): finding or opening a pull request, the
//! latest check run of each name with commit statuses, the Actions fallback when the token may not read check
//! runs, and that the token only travels in the `Authorization` header.

#![allow(missing_docs)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use han_queue::{CheckState, Credential, Forge, ForgeError, GithubForge};
use han_vcs::RemoteAuth;
use serde_json::json;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "github_pat_test_secret";

fn pr(n: u64, state: &str, merged: bool) -> serde_json::Value {
    json!({
        "number": n,
        "html_url": format!("https://github.com/o/r/pull/{n}"),
        "state": state,
        "merged": merged,
        "merged_at": if merged { json!("2026-11-24T10:00:00Z") } else { json!(null) },
        "head": {"sha": "a".repeat(40), "ref": "han/sub"},
        "base": {"ref": "main"}
    })
}

#[tokio::test]
async fn ensure_pull_finds_an_open_one_before_creating() {
    let s = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/o/r/pulls"))
        .and(query_param("head", "o:han/sub"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([pr(7, "open", false)])))
        .expect(1)
        .mount(&s)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/o/r/pulls"))
        .respond_with(ResponseTemplate::new(201).set_body_json(pr(8, "open", false)))
        .expect(0)
        .mount(&s)
        .await;
    let f = GithubForge::new(Some(&s.uri()), "o/r", TOKEN).unwrap();
    let p = f.ensure_pull("han/sub", "main", "t", "b").await.unwrap();
    assert_eq!((p.number, p.open, p.merged), (7, true, false));
    assert_eq!(p.head_ref, "han/sub");
    assert!(!format!("{f:?}").contains(TOKEN));
}

#[tokio::test]
async fn ensure_pull_creates_and_a_lost_create_is_found() {
    let s = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/o/r/pulls"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .up_to_n_times(1)
        .mount(&s)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/o/r/pulls"))
        .respond_with(
            ResponseTemplate::new(422)
                .set_body_json(json!({"message": "A pull request already exists"})),
        )
        .mount(&s)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/o/r/pulls"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([pr(9, "open", false)])))
        .mount(&s)
        .await;
    let f = GithubForge::new(Some(&s.uri()), "o/r", TOKEN).unwrap();
    assert_eq!(
        f.ensure_pull("han/sub", "main", "t", "b")
            .await
            .unwrap()
            .number,
        9
    );
}

#[tokio::test]
async fn checks_take_the_latest_run_of_each_name_and_the_statuses() {
    let s = MockServer::start().await;
    let sha = "b".repeat(40);
    Mock::given(method("GET"))
        .and(path(format!("/repos/o/r/commits/{sha}/check-runs")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 3,
            "check_runs": [
                {"id": 1, "name": "full", "status": "completed", "conclusion": "failure", "html_url": "u1"},
                {"id": 3, "name": "full", "status": "completed", "conclusion": "success", "html_url": "u3"},
                {"id": 2, "name": "quick", "status": "completed", "conclusion": "skipped", "html_url": "u2"}
            ]
        })))
        .mount(&s)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/repos/o/r/commits/{sha}/status")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": "pending",
            "statuses": [{"context": "deploy", "state": "pending", "target_url": "d"}]
        })))
        .mount(&s)
        .await;
    let f = GithubForge::new(Some(&s.uri()), "o/r", TOKEN).unwrap();
    let mut checks = f.checks(&sha).await.unwrap();
    checks.sort_by(|a, b| a.name.cmp(&b.name));
    let got: Vec<(&str, CheckState)> = checks.iter().map(|c| (c.name.as_str(), c.state)).collect();
    assert_eq!(
        got,
        vec![
            ("deploy", CheckState::Pending),
            ("full", CheckState::Success),
            ("quick", CheckState::Skipped)
        ]
    );
}

#[tokio::test]
async fn checks_fall_back_to_actions_jobs_when_check_runs_are_forbidden() {
    let s = MockServer::start().await;
    let sha = "c".repeat(40);
    Mock::given(method("GET"))
        .and(path(format!("/repos/o/r/commits/{sha}/check-runs")))
        .respond_with(
            ResponseTemplate::new(403).set_body_json(
                json!({"message": "Resource not accessible by personal access token"}),
            ),
        )
        .expect(1)
        .mount(&s)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/o/r/actions/runs"))
        .and(query_param("head_sha", sha.as_str()))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"workflow_runs": [{"id": 55}]})),
        )
        .mount(&s)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/o/r/actions/runs/55/jobs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"jobs": [
            {"id": 900, "name": "full", "status": "in_progress", "conclusion": null, "html_url": "j"}
        ]})))
        .mount(&s)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/repos/o/r/commits/{sha}/status")))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({"message": "no"})))
        .mount(&s)
        .await;
    let f = GithubForge::new(Some(&s.uri()), "o/r", TOKEN).unwrap();
    let checks = f.checks(&sha).await.unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(
        (checks[0].name.as_str(), checks[0].state),
        ("full", CheckState::Pending)
    );
    // a token without `checks` (HAN's GitHub App's) is not asked for check runs again
    assert_eq!(f.checks(&sha).await.unwrap().len(), 1);
}

#[tokio::test]
async fn errors_carry_the_status_and_message_never_the_token() {
    let s = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/o/r/pulls/4"))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(json!({"message": "Bad credentials"})),
        )
        .mount(&s)
        .await;
    let f = GithubForge::new(Some(&s.uri()), "o/r", TOKEN).unwrap();
    let e = f.pull(4).await.unwrap_err();
    assert_eq!(
        e,
        ForgeError::Http {
            status: 401,
            message: "Bad credentials".into()
        }
    );
    assert!(!e.to_string().contains(TOKEN));
    assert!(GithubForge::new(None, "not-a-repo", TOKEN).is_err());
}

/// A credential that hands out a new token at each use, or fails once `fail` is set.
struct Minted {
    n: AtomicUsize,
    fail: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl Credential for Minted {
    async fn get(&self) -> Result<RemoteAuth, String> {
        if self.fail.load(Ordering::SeqCst) {
            return Err("HTTP 403: repository not installed".into());
        }
        let n = self.n.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(RemoteAuth::new("x-access-token", format!("ghs_{n}")))
    }
}

#[tokio::test]
async fn each_call_asks_the_credential_and_a_failed_one_sends_nothing() {
    let s = MockServer::start().await;
    for n in 1..=2 {
        Mock::given(method("GET"))
            .and(path("/repos/o/r/pulls/4"))
            .and(header("authorization", format!("Bearer ghs_{n}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(pr(4, "open", false)))
            .expect(1)
            .mount(&s)
            .await;
    }
    let c = Arc::new(Minted {
        n: AtomicUsize::new(0),
        fail: false.into(),
    });
    let f = GithubForge::with_credential(Some(&s.uri()), "o/r", c.clone()).unwrap();
    assert_eq!(f.pull(4).await.unwrap().number, 4);
    assert_eq!(f.pull(4).await.unwrap().number, 4);
    c.fail.store(true, Ordering::SeqCst);
    assert_eq!(
        f.pull(4).await.unwrap_err(),
        ForgeError::Credential("HTTP 403: repository not installed".into())
    );
    assert!(!format!("{f:?}").contains("ghs_"));
}
