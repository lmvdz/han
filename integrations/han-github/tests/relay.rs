//! The webhook relay end to end (D12, rubric S5): GitHub's signed delivery reaches the real HTTP receiver, is
//! verified, fanned out to every subscriber of its repository, and applied by the syncer with no GitHub API call:
//! an `issues` event that adds the trigger label makes the task, and every event is published as a
//! `github.event/1` item for the nodes and agents that follow the space. Unsigned or wrongly signed deliveries
//! are refused, redeliveries are not applied twice.

use std::sync::{Arc, Mutex};

use han_github::relay::{self, sign};
use han_github::{Config, Fanout, Inbox, JwtSource, ReadMinter, Reader, Syncer};
use han_node::api::{
    BoxFuture, CallResult, Command, NodeApi, NodeError, NodeStatusRow, Query, Row, ViewEvent,
    ViewStream,
};
use serde_json::{Value, json};
use wiremock::MockServer;

const SECRET: &[u8] = b"the-team-webhook-secret";

struct StaticJwt;

impl JwtSource for StaticJwt {
    fn jwt(&self, _: u64, _: u64) -> Result<String, String> {
        Ok("test-app-jwt".to_owned())
    }
}

/// A node that records commands; its Tasks view is empty.
#[derive(Default)]
struct Node {
    calls: Mutex<Vec<Command>>,
}

impl Node {
    fn calls(&self) -> Vec<Command> {
        self.calls.lock().unwrap().clone()
    }
    fn published(&self, profile: &str) -> Vec<Value> {
        self.calls()
            .into_iter()
            .filter_map(|c| match c {
                Command::StreamPublish { name, body, .. } if name == profile => {
                    Some(serde_json::from_str(&body).unwrap())
                }
                _ => None,
            })
            .collect()
    }
    fn tasks(&self) -> Vec<String> {
        self.calls()
            .into_iter()
            .filter_map(|c| match c {
                Command::TaskCreate { external, .. } => external,
                _ => None,
            })
            .collect()
    }
}

impl NodeApi for Node {
    fn call(&self, cmd: Command) -> BoxFuture<'_, Result<CallResult, NodeError>> {
        let n = {
            let mut calls = self.calls.lock().unwrap();
            calls.push(cmd);
            calls.len()
        };
        Box::pin(async move {
            Ok(CallResult::Receipt {
                space: "s".into(),
                seq: n as u64,
                id: format!("e{n}"),
                time: "t".into(),
            })
        })
    }

    fn view(&self, query: Query) -> ViewStream {
        let (sink, stream) = ViewStream::channel();
        let rows = match query {
            Query::Tasks { .. } => vec![],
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
            other => panic!("unexpected view {other:?}"),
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

fn issues_event(action: &str, labels: &[&str]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "action": action,
        "repository": {"full_name": "o/r"},
        "issue": {
            "number": 42, "title": "Fix\u{7}the parser", "state": "open", "body": "it breaks",
            "html_url": "https://github.com/o/r/issues/42",
            "labels": labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
            "assignees": [], "updated_at": "2026-11-24T10:00:00Z"
        }
    }))
    .unwrap()
}

async fn deliver(
    client: &reqwest::Client,
    url: &str,
    event: &str,
    delivery: &str,
    body: &[u8],
    signature: Option<String>,
) -> u16 {
    let mut req = client
        .post(url)
        .header("x-github-event", event)
        .header("x-github-delivery", delivery)
        .header("content-type", "application/json")
        .body(body.to_vec());
    if let Some(s) = signature {
        req = req.header("x-hub-signature-256", s);
    }
    req.send().await.unwrap().status().as_u16()
}

#[tokio::test]
async fn a_signed_delivery_is_fanned_out_and_applied_with_no_github_call() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let github = MockServer::start().await; // nothing is mounted: any call would be answered 404 and recorded
    let cfg = Config::parse(&format!(
        r#"
        space = "!space:h"
        data_dir = "/nowhere"
        repos = ["o/r"]
        [app]
        app_id = 1
        installation_id = 7
        private_key = "/secret/key.pem"
        api_base = "{}"
        [tasks]
        pool = ["@runner:h"]
        "#,
        github.uri()
    ))
    .unwrap();
    let node = Arc::new(Node::default());
    let reader = Reader::new(ReadMinter::new(&cfg.app, Box::new(StaticJwt)).unwrap());
    let mut syncer = Syncer::new(&cfg, node.clone(), reader);

    let inbox = Arc::new(Inbox::new(SECRET.to_vec(), cfg.repos.iter().cloned()));
    let fanout = Arc::new(Fanout::default());
    let mut team = fanout.subscribe_all(&cfg.repos);
    // a hundred and twenty agents watch the repository too; none of them asks GitHub anything
    let mut agents: Vec<_> = (0..120).map(|_| fanout.subscribe("o/r")).collect();
    let (addr, _server) = relay::serve("127.0.0.1:0".parse().unwrap(), inbox, fanout.clone())
        .await
        .unwrap();
    let url = format!("http://{addr}/webhook");
    let client = reqwest::Client::new();

    // unsigned, and signed with another secret: refused, nothing fanned out
    let labeled = issues_event("labeled", &["agent-ready"]);
    assert_eq!(
        deliver(&client, &url, "issues", "d1", &labeled, None).await,
        401
    );
    let forged = Some(sign(b"not-the-team-secret", &labeled));
    assert_eq!(
        deliver(&client, &url, "issues", "d1", &labeled, forged).await,
        401
    );
    // a signature over another body does not carry over
    let other = issues_event("opened", &[]);
    let stolen = Some(sign(SECRET, &other));
    assert_eq!(
        deliver(&client, &url, "issues", "d1", &labeled, stolen).await,
        401
    );
    assert!(team.try_recv().is_err());

    // signed: accepted, every subscriber of o/r gets it once, a redelivery is acknowledged and dropped
    let good = Some(sign(SECRET, &labeled));
    assert_eq!(
        deliver(&client, &url, "issues", "d1", &labeled, good.clone()).await,
        202
    );
    assert_eq!(
        deliver(&client, &url, "issues", "d1", &labeled, good).await,
        200
    );
    for a in &mut agents {
        assert_eq!(a.try_recv().unwrap().delivery, "d1");
        assert!(a.try_recv().is_err(), "a redelivery reaches nobody");
    }
    let ev = team.try_recv().unwrap();
    assert!(team.try_recv().is_err());

    let t = syncer.on_event(&ev).await.unwrap();
    assert!(t.relayed);
    assert_eq!(t.applied.published, 1);
    assert_eq!(node.tasks(), vec!["github:o/r#42".to_owned()]);
    let issue = &node.published("github.issue/1")[0]["issues"][0];
    assert_eq!(issue["agent_ready"], true);
    assert_eq!(
        issue["title"], "Fixthe parser",
        "untrusted text is cleaned as when polled"
    );
    let item = &node.published("github.event/1")[0];
    assert_eq!(item["event"], "issues");
    assert_eq!(item["action"], "labeled");
    assert_eq!(item["ref"], "github:o/r#42");
    assert_eq!(item["delivery"], "d1");
    assert!(
        item.get("body").is_none() && item.get("payload").is_none(),
        "no free text beyond the title"
    );

    // the label goes: the task this process made, which nobody accepted, is cancelled, again from the payload
    let unlabeled = {
        let mut v: Value = serde_json::from_slice(&issues_event("unlabeled", &[])).unwrap();
        v["issue"]["updated_at"] = json!("2026-11-24T10:05:00Z");
        serde_json::to_vec(&v).unwrap()
    };
    let sig = Some(sign(SECRET, &unlabeled));
    assert_eq!(
        deliver(&client, &url, "issues", "d2", &unlabeled, sig).await,
        202
    );
    let ev = team.try_recv().unwrap();
    let t = syncer.on_event(&ev).await.unwrap();
    assert_eq!(t.applied.published, 1);

    // a check run of a pull request is relayed as it is (no issue to apply)
    let check = serde_json::to_vec(&json!({
        "action": "completed", "repository": {"full_name": "o/r"},
        "check_run": {"name": "full", "status": "completed", "conclusion": "success", "head_sha": "abc123"}
    }))
    .unwrap();
    let sig = Some(sign(SECRET, &check));
    assert_eq!(
        deliver(&client, &url, "check_run", "d3", &check, sig).await,
        202
    );
    let ev = team.try_recv().unwrap();
    let t = syncer.on_event(&ev).await.unwrap();
    assert_eq!(t.applied, han_github::Tick::default());
    let item = node.published("github.event/1").pop().unwrap();
    assert_eq!(
        (&item["check"], &item["conclusion"], &item["head_sha"]),
        (&json!("full"), &json!("success"), &json!("abc123"))
    );

    // none of it asked GitHub anything
    assert_eq!(github.received_requests().await.unwrap().len(), 0);
}
