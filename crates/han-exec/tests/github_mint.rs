//! The minting-service minter (`GithubMinter::from_remote`) against a local service: each request is exactly the
//! signed body the contract names, a repository's token is used again until five minutes before it expires, and
//! a refusal fails the action that needed the token without a storm of requests.

mod common;

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use han_exec::actions::GitPush;
use han_exec::github::{self, FAILED_FOR_SECS, GithubMinter, SIGNATURE_HEADER};
use han_exec::{RepoTarget, Report};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// One request the service received.
struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Default)]
struct Service {
    requests: Vec<Request>,
    /// The answers, in order; the last one repeats.
    answers: Vec<(u16, Value)>,
}

/// A one-request-per-connection HTTP/1.1 minting service on 127.0.0.1; its URL is `http://…/github/token`.
async fn mint_service(state: Arc<Mutex<Service>>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let state = state.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let (head, mut body) = loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break (
                            String::from_utf8_lossy(&buf[..p]).to_string(),
                            buf[p + 4..].to_vec(),
                        );
                    }
                };
                let mut lines = head.split("\r\n");
                let first = lines.next().unwrap_or("").to_owned();
                let headers: Vec<(String, String)> = lines
                    .filter_map(|l| l.split_once(':'))
                    .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
                    .collect();
                let len: usize = headers
                    .iter()
                    .find(|(k, _)| k == "content-length")
                    .and_then(|(_, v)| v.parse().ok())
                    .unwrap_or(0);
                while body.len() < len {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                let mut parts = first.split(' ');
                let method = parts.next().unwrap_or("").to_owned();
                let path = parts.next().unwrap_or("").to_owned();
                let (status, reply) = {
                    let mut st = state.lock().unwrap();
                    let i = st.requests.len().min(st.answers.len().saturating_sub(1));
                    let answer = st
                        .answers
                        .get(i)
                        .cloned()
                        .unwrap_or((500, json!({"error": "no answer"})));
                    st.requests.push(Request {
                        method,
                        path,
                        headers,
                        body,
                    });
                    answer
                };
                let text = reply.to_string();
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    format!("http://{addr}/github/token")
}

/// A date-time `secs` after the Unix epoch, as RFC 3339.
fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // civil from days (H. Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn key() -> han_core::SigningKey {
    han_core::SigningKey::from_seed([7u8; 32])
}

fn minter(url: &str, wall: &Arc<TestWall>) -> Arc<GithubMinter> {
    Arc::new(
        GithubMinter::from_remote(url, key())
            .unwrap()
            .with_wall(wall.clone()),
    )
}

#[test]
fn rfc3339_reads_utc_fractions_and_offsets() {
    assert_eq!(github::rfc3339_secs("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        github::rfc3339_secs("2026-11-27T21:30:00Z"),
        Some(1_795_815_000)
    );
    assert_eq!(
        github::rfc3339_secs("2026-11-27T22:30:00.123+01:00"),
        Some(1_795_815_000)
    );
    assert_eq!(rfc3339(1_795_815_000), "2026-11-27T21:30:00Z");
    for bad in [
        "",
        "2026-11-27",
        "2026-13-01T00:00:00Z",
        "2026-11-27T21:30:00",
    ] {
        assert_eq!(github::rfc3339_secs(bad), None, "{bad}");
    }
}

#[test]
fn the_mint_url_is_https_or_this_machine() {
    assert!(github::check_mint_url("https://messagemyagent.ai/github/token").is_ok());
    assert!(github::check_mint_url("http://127.0.0.1:9/github/token").is_ok());
    assert!(github::check_mint_url("http://localhost:9/github/token").is_ok());
    for bad in [
        "http://messagemyagent.ai/github/token",
        "ftp://messagemyagent.ai/",
        "https://user:pw@messagemyagent.ai/github/token",
        "messagemyagent.ai",
    ] {
        assert!(github::check_mint_url(bad).is_err(), "{bad}");
        assert!(GithubMinter::from_remote(bad, key()).is_err(), "{bad}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mint_request_is_the_exact_body_signed_by_the_node_key() {
    let wall = Arc::new(TestWall::default());
    let now = 1_792_000_000;
    let state = Arc::new(Mutex::new(Service {
        answers: vec![(
            200,
            json!({"token": "ghs_minted", "expires_at": rfc3339(now + 3600)}),
        )],
        ..Service::default()
    }));
    let url = mint_service(state.clone()).await;
    let m = minter(&url, &wall);
    let token = m.token("o/r", &[("contents", "write")]).await.unwrap();
    assert_eq!(token.expose(), "ghs_minted");
    assert!(!format!("{token:?}").contains("ghs_minted"));

    let st = state.lock().unwrap();
    assert_eq!(st.requests.len(), 1);
    let r = &st.requests[0];
    assert_eq!(
        (r.method.as_str(), r.path.as_str()),
        ("POST", "/github/token")
    );
    assert_eq!(r.header("content-type"), Some("application/json"));
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    let node = v["node"].as_str().unwrap();
    let nonce = v["nonce"].as_str().unwrap();
    assert_eq!(node, key().public_key().to_base64url());
    assert_eq!(node.len(), 43);
    assert_eq!(URL_SAFE_NO_PAD.decode(nonce).unwrap().len(), 16);
    // byte for byte the contract's body: key order, no whitespace
    assert_eq!(
        String::from_utf8(r.body.clone()).unwrap(),
        format!(r#"{{"v":1,"node":"{node}","at":{now},"repo":"o/r","nonce":"{nonce}"}}"#)
    );
    assert_eq!(
        r.body,
        github::mint_body(node, now, "o/r", nonce).into_bytes()
    );
    // the signature is over exactly those bytes, by the key the node id names
    let sig = r.header(SIGNATURE_HEADER).unwrap();
    assert!(!sig.contains('='));
    let public = han_core::PublicKey::from_base64url(node).unwrap();
    public.verify(&r.body, sig).unwrap();
    let mut changed = r.body.clone();
    let last = changed.len() - 3;
    changed[last] ^= 1;
    assert!(public.verify(&changed, sig).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_is_used_again_until_five_minutes_before_it_expires() {
    let wall = Arc::new(TestWall::default());
    let now = 1_792_000_000;
    let expires = now + 3600;
    let state = Arc::new(Mutex::new(Service {
        answers: vec![
            (
                200,
                json!({"token": "ghs_one", "expires_at": rfc3339(expires)}),
            ),
            (
                200,
                json!({"token": "ghs_two", "expires_at": rfc3339(expires + 3600)}),
            ),
        ],
        ..Service::default()
    }));
    let url = mint_service(state.clone()).await;
    let m = minter(&url, &wall);
    let count = || state.lock().unwrap().requests.len();

    assert_eq!(m.token("o/r", &[]).await.unwrap().expose(), "ghs_one");
    assert_eq!(
        github_access(m.clone())
            .cached_token(
                "o/r",
                han_exec::queues::QUEUE_PERMISSIONS,
                "merge queue o/r"
            )
            .await
            .unwrap()
            .expose(),
        "ghs_one"
    );
    assert_eq!(count(), 1, "the second use asks nothing");
    // one second before the refresh point: still the same token
    wall.advance(expires - 301 - now);
    assert_eq!(m.token("o/r", &[]).await.unwrap().expose(), "ghs_one");
    assert_eq!(count(), 1);
    // five minutes before expiry: a new one
    wall.advance(1);
    assert_eq!(m.token("o/r", &[]).await.unwrap().expose(), "ghs_two");
    assert_eq!(m.token("o/r", &[]).await.unwrap().expose(), "ghs_two");
    assert_eq!(count(), 2);
    // a nonce is never used twice
    let st = state.lock().unwrap();
    let nonces: Vec<Value> = st
        .requests
        .iter()
        .map(|r| serde_json::from_slice::<Value>(&r.body).unwrap()["nonce"].clone())
        .collect();
    assert_ne!(nonces[0], nonces[1]);
    // the second request carries the time it was made
    let at = serde_json::from_slice::<Value>(&st.requests[1].body).unwrap()["at"].clone();
    assert_eq!(at, json!(expires - 300));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_repository_fails_the_action_without_a_storm_of_requests() {
    let wall = Arc::new(TestWall::default());
    let state = Arc::new(Mutex::new(Service {
        answers: vec![(403, json!({"error": "repository not installed"}))],
        ..Service::default()
    }));
    let url = mint_service(state.clone()).await;
    let m = minter(&url, &wall);

    let mut rig = Rig::new(vec![Arc::new(GitPush)]);
    rig.config.repos = vec![RepoTarget {
        github: Some("o/r".into()),
        ..RepoTarget::new("github:o/r", "https://github.invalid/o/r.git")
    }];
    rig.vcs.0.lock().unwrap().digest = "d".repeat(64);
    let p = rig.node.propose(
        &json!({"action": "git_push", "target": "github:o/r", "args": {
        "branch": "han/1-agent", "base": "a".repeat(40), "from": null, "to": "b".repeat(40),
        "changeset": "d".repeat(64), "source": "/ws"}}),
    );
    rig.node.approve(&p);
    let exec = rig.executor_with(Some(m.clone()));
    let r = exec.step().await.unwrap();
    assert_eq!(r.reported, vec![(p.clone(), Report::new("failed", "no"))]);
    // the executor and its other users go on asking; the service is asked once
    let _ = exec.step().await.unwrap();
    for _ in 0..5 {
        let e = m.token("o/r", &[]).await.unwrap_err();
        assert!(
            e.contains("HTTP 403") && e.contains("repository not installed"),
            "{e}"
        );
    }
    assert_eq!(state.lock().unwrap().requests.len(), 1);
    assert!(
        rig.vcs.0.lock().unwrap().auth_seen.is_empty(),
        "nothing was pushed"
    );
    // after the pause it asks again
    wall.advance(FAILED_FOR_SECS);
    assert!(m.token("o/r", &[]).await.is_err());
    assert_eq!(state.lock().unwrap().requests.len(), 2);
}
