//! GitHub API calls per hour, polling against the webhook relay (D12, rubric S5).
//!
//! `cargo run -p han-github --example api_calls -- <agents> [repos] [hours] [updates per repo per hour]`
//!
//! A simulated GitHub (an HTTP server, wiremock) counts every request it is sent. Each simulated minute, issues
//! change on a fixed schedule; then
//!
//! * **polling**: the team's han-github polls every repository every 60 s, and so does every agent that wants
//!   to see changes to its repository, each with its own read token and ETags (the real `Reader`);
//! * **relay**: each change is one signed delivery POSTed to the real relay (`relay::serve`), which verifies
//!   it and fans it out to the team syncer and to every agent subscribed to the repository; the syncer applies
//!   it (`Syncer::on_event`) and polls each repository only once an hour to reconcile.
//!
//! It prints one JSON object: requests by kind for both modes, events each agent received, and the time taken.
//! Time is simulated (a minute is a loop step), the HTTP traffic is real.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use han_github::relay::{self, sign};
use han_github::{Config, Fanout, Fetched, Inbox, JwtSource, ReadMinter, Reader, Syncer};
use han_node::api::{
    BoxFuture, CallResult, Command, NodeApi, NodeError, NodeStatusRow, Query, Row, ViewEvent,
    ViewStream,
};
use serde_json::{Value, json};
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const SECRET: &[u8] = b"simulated-team-webhook-secret";
const POLL_MINUTES: u64 = 1;
const RECONCILE_MINUTES: u64 = 60;

struct StaticJwt;

impl JwtSource for StaticJwt {
    fn jwt(&self, _: u64, _: u64) -> Result<String, String> {
        Ok("simulated-app-jwt".to_owned())
    }
}

/// The simulated GitHub's issues: per repository, a version that each change moves on; and how many reads it
/// answered `304` (GitHub does not count those against the rate limit).
#[derive(Clone, Default)]
struct Issues(
    Arc<Mutex<HashMap<String, u64>>>,
    Arc<std::sync::atomic::AtomicU64>,
);

impl Issues {
    fn bump(&self, repo: &str) -> u64 {
        let mut m = self.0.lock().unwrap();
        let v = m.entry(repo.to_owned()).or_insert(0);
        *v += 1;
        *v
    }
    fn issue(repo: &str, v: u64) -> Value {
        json!({
            "number": v % 7 + 1, "title": format!("issue {} of {repo}", v % 7 + 1), "state": "open",
            "html_url": format!("https://github.com/{repo}/issues/{}", v % 7 + 1),
            "labels": [], "assignees": [], "updated_at": format!("2026-11-24T{:02}:{:02}:00Z", (v / 60) % 24, v % 60),
        })
    }
}

impl Respond for Issues {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let repo = req
            .url
            .path()
            .trim_start_matches("/repos/")
            .trim_end_matches("/issues")
            .to_owned();
        let v = self.0.lock().unwrap().get(&repo).copied().unwrap_or(0);
        let etag = format!("\"v{v}\"");
        let matches = req
            .headers
            .get("if-none-match")
            .and_then(|h| h.to_str().ok())
            == Some(etag.as_str());
        if matches {
            self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return ResponseTemplate::new(304);
        }
        ResponseTemplate::new(200)
            .insert_header("etag", etag.as_str())
            .set_body_json(json!([Issues::issue(&repo, v)]))
    }
}

/// A node that answers every command and shows no task.
#[derive(Default)]
struct Node {
    published: Mutex<u64>,
}

impl NodeApi for Node {
    fn call(&self, cmd: Command) -> BoxFuture<'_, Result<CallResult, NodeError>> {
        if matches!(cmd, Command::StreamPublish { .. }) {
            *self.published.lock().unwrap() += 1;
        }
        Box::pin(async {
            Ok(CallResult::Receipt {
                space: "s".into(),
                seq: 1,
                id: "e".into(),
                time: "t".into(),
            })
        })
    }

    fn view(&self, query: Query) -> ViewStream {
        let (sink, stream) = ViewStream::channel();
        let rows = match query {
            Query::NodeStatus { .. } => vec![Row::NodeStatus(NodeStatusRow {
                key: "node".into(),
                actor: "@gh:h".into(),
                node_id: "n".into(),
                version: "0".into(),
                spaces: 1,
                spaces_live: 1,
                outbox_pending: 0,
                roles: vec![],
                now_ms: 0,
                subscriptions: 0,
                resyncs: 0,
                recent_errors: vec![],
                problems: vec![],
                headless: false,
            })],
            _ => vec![],
        };
        sink.send(ViewEvent::Snapshot {
            seq: 1,
            rows,
            total: 0,
            offset: 0,
            next_cursor: None,
            now_ms: 0,
            totals: None,
        });
        stream
    }
}

async fn github() -> (MockServer, Issues) {
    let server = MockServer::start().await;
    let issues = Issues::default();
    Mock::given(method("POST"))
        .and(path("/app/installations/7/access_tokens"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"token": "ghs_sim"})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/repos/[^/]+/[^/]+/issues$"))
        .respond_with(issues.clone())
        .mount(&server)
        .await;
    (server, issues)
}

fn config(server: &MockServer, repos: &[String]) -> Config {
    let list: Vec<String> = repos.iter().map(|r| format!("\"{r}\"")).collect();
    Config::parse(&format!(
        "space = \"!space:h\"\ndata_dir = \"/nowhere\"\nrepos = [{}]\n[app]\napp_id = 1\ninstallation_id = 7\nprivate_key = \"/k.pem\"\napi_base = \"{}\"\n",
        list.join(", "),
        server.uri()
    ))
    .unwrap()
}

fn reader(cfg: &Config) -> Reader {
    Reader::new(ReadMinter::new(&cfg.app, Box::new(StaticJwt)).unwrap())
}

/// What the simulated GitHub was sent: every request, the token mints, and the reads it answered `304`.
async fn count(server: &MockServer, issues: &Issues) -> Value {
    let reqs = server.received_requests().await.unwrap();
    let total = reqs.len() as u64;
    let tokens = reqs.iter().filter(|r| r.method.as_str() == "POST").count() as u64;
    let not_modified = issues.1.load(std::sync::atomic::Ordering::Relaxed);
    json!({
        "api_requests": total,
        "token_mints": tokens,
        "reads": total - tokens,
        "reads_304": not_modified,
        // GitHub's primary rate limit counts every request but a 304 to a conditional one
        "rate_limited_requests": total - not_modified,
    })
}

/// Whether repository `r` (of `repos`) changes at minute `m`: `per_hour` times an hour, staggered by repository.
fn changes(r: usize, m: u64, per_hour: u64) -> bool {
    per_hour > 0 && (m + r as u64).is_multiple_of((60 / per_hour).max(1))
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args: Vec<u64> = std::env::args()
        .skip(1)
        .map(|a| a.parse().expect("numbers"))
        .collect();
    let agents = *args.first().unwrap_or(&100) as usize;
    let nrepos = *args.get(1).unwrap_or(&10) as usize;
    let hours = *args.get(2).unwrap_or(&1);
    let per_hour = *args.get(3).unwrap_or(&6);
    let repos: Vec<String> = (0..nrepos).map(|i| format!("team/repo-{i}")).collect();
    let minutes = hours * 60;

    // ── polling: the team's poller and every agent read every repository they watch every minute ──
    let started = Instant::now();
    let (gh, issues) = github().await;
    let cfg = config(&gh, &repos);
    let node = Arc::new(Node::default());
    let mut team = Syncer::new(&cfg, node.clone(), reader(&cfg));
    let pollers: Vec<(Reader, String)> = (0..agents)
        .map(|a| (reader(&cfg), repos[a % nrepos].clone()))
        .collect();
    let mut etags: Vec<Option<String>> = vec![None; agents];
    let (mut ok, mut not_modified) = (0u64, 0u64);
    for m in 0..minutes {
        for (r, repo) in repos.iter().enumerate() {
            if changes(r, m, per_hour) {
                issues.bump(repo);
            }
        }
        if m.is_multiple_of(POLL_MINUTES) {
            for repo in &repos {
                team.poll(repo).await.expect("team poll");
            }
            for (a, (reader, repo)) in pollers.iter().enumerate() {
                match reader
                    .get(repo, &Reader::first_page(repo), etags[a].as_deref())
                    .await
                    .expect("agent poll")
                {
                    Fetched::NotModified => not_modified += 1,
                    Fetched::Page { etag, .. } => {
                        ok += 1;
                        etags[a] = etag;
                    }
                }
            }
        }
    }
    let polling = count(&gh, &issues).await;
    let polling_secs = started.elapsed().as_secs_f64();
    let team_published_polling = *node.published.lock().unwrap();
    drop(gh);

    // ── relay: one signed delivery per change, fanned out; the team reconciles hourly ──
    let started = Instant::now();
    let (gh, issues) = github().await;
    let cfg = config(&gh, &repos);
    let node = Arc::new(Node::default());
    let mut team = Syncer::new(&cfg, node.clone(), reader(&cfg));
    let inbox = Arc::new(Inbox::new(SECRET.to_vec(), repos.iter().cloned()));
    let fanout = Arc::new(Fanout::default());
    let mut team_events = fanout.subscribe_all(&repos);
    let mut agent_events: Vec<_> = (0..agents)
        .map(|a| fanout.subscribe(&repos[a % nrepos]))
        .collect();
    let (addr, _server) = relay::serve("127.0.0.1:0".parse().unwrap(), inbox, fanout.clone())
        .await
        .unwrap();
    let url = format!("http://{addr}/webhook");
    let client = reqwest::Client::new();
    let (mut deliveries, mut received) = (0u64, 0u64);
    for m in 0..minutes {
        for (r, repo) in repos.iter().enumerate() {
            if changes(r, m, per_hour) {
                let v = issues.bump(repo);
                let body = serde_json::to_vec(&json!({
                    "action": "edited", "repository": {"full_name": repo}, "issue": Issues::issue(repo, v)
                }))
                .unwrap();
                let status = client
                    .post(&url)
                    .header("x-github-event", "issues")
                    .header("x-github-delivery", format!("{repo}-{v}"))
                    .header("x-hub-signature-256", sign(SECRET, &body))
                    .body(body)
                    .send()
                    .await
                    .unwrap()
                    .status();
                assert_eq!(status.as_u16(), 202);
                deliveries += 1;
            }
        }
        while let Ok(ev) = team_events.try_recv() {
            team.on_event(&ev).await.expect("team applies the event");
        }
        for rx in &mut agent_events {
            while rx.try_recv().is_ok() {
                received += 1;
            }
        }
        if m % RECONCILE_MINUTES == 0 {
            for repo in &repos {
                team.poll(repo).await.expect("reconcile");
            }
        }
    }
    let relayed = count(&gh, &issues).await;
    let relay_secs = started.elapsed().as_secs_f64();
    let per_hour_of = |v: &Value| v["api_requests"].as_u64().unwrap_or(0) as f64 / hours as f64;
    let out = json!({
        "agents": agents, "repos": nrepos, "hours": hours, "changes_per_repo_per_hour": per_hour,
        "poll_interval_secs": POLL_MINUTES * 60, "reconcile_interval_secs": RECONCILE_MINUTES * 60,
        "polling": {
            "github": polling, "api_requests_per_hour": per_hour_of(&polling),
            "agent_reads_200": ok, "agent_reads_304": not_modified,
            "team_items_published": team_published_polling,
            "wall_secs": polling_secs,
        },
        "relay": {
            "github": relayed, "api_requests_per_hour": per_hour_of(&relayed),
            "webhook_deliveries": deliveries,
            "events_received_by_agents": received,
            "lagged": fanout.lagged(),
            "team_items_published": *node.published.lock().unwrap(),
            "wall_secs": relay_secs,
        },
    });
    println!("{out}");
}
