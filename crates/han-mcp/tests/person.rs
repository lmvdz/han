//! The person's own MCP server (`han mcp`) end to end: two people's in-process nodes talk over `han-talk/1`, and
//! each person's harness is a real rmcp client of `han_mcp::serve_person` over the person's node as a face.
//! Lars `han_send`s to `@@bob`; Bob's server announces it (`notifications/resources/updated` for `han://inbox`,
//! and a log line), shows it once in `han_inbox`, and Bob `han_reply`s; Lars sees the reply.

#![allow(missing_docs, deprecated)]

#[path = "../../han-node/tests/common/mod.rs"]
mod common;

use std::sync::{Arc, Mutex};

use common::{World, call, pubkey, until};
use han_mcp::{CONTACTS_URI, INBOX_URI, PERSON_INSTRUCTIONS, PERSON_TOOL_NAMES};
use han_net::MemTransport;
use han_node::Node;
use han_node::api::{ClassApi, Command, ConnectionClass, NodeApi};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, LoggingMessageNotificationParam,
    ReadResourceRequestParams, ResourceContents, ResourceUpdatedNotificationParam,
    SubscribeRequestParams,
};
use rmcp::service::{NotificationContext, RoleClient, RunningService};
use rmcp::{ClientHandler, ServiceExt};
use serde_json::{Value, json};

const LARS: &str = "@lars:a.localhost";
const BOB: &str = "@bob:a.localhost";

/// A harness that remembers the notifications it heard.
#[derive(Clone, Default)]
struct Heard {
    updated: Arc<Mutex<Vec<String>>>,
    logs: Arc<Mutex<Vec<String>>>,
}

impl Heard {
    fn updated(&self, uri: &str) -> usize {
        self.updated
            .lock()
            .unwrap()
            .iter()
            .filter(|u| *u == uri)
            .count()
    }

    fn logged(&self, line: &str) -> bool {
        self.logs.lock().unwrap().iter().any(|l| l == line)
    }
}

impl ClientHandler for Heard {
    async fn on_resource_updated(
        &self,
        params: ResourceUpdatedNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        self.updated.lock().unwrap().push(params.uri);
    }

    async fn on_logging_message(
        &self,
        params: LoggingMessageNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        let line = params
            .data
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| params.data.to_string());
        self.logs.lock().unwrap().push(line);
    }
}

struct Person {
    heard: Heard,
    client: RunningService<RoleClient, Heard>,
}

/// The person's server over `node` as a face connection, and a harness connected to it.
async fn harness(node: &Node<MemTransport>) -> Person {
    let face: Arc<dyn NodeApi> = Arc::new(ClassApi::new(
        Arc::new(node.clone()),
        ConnectionClass::Face,
    ));
    let connect: han_mcp::Connect = Arc::new(move || {
        let face = Arc::clone(&face);
        Box::pin(async move { Ok(face) })
    });
    let (a, b) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        let _ = han_mcp::serve_person(b, connect).await;
    });
    let heard = Heard::default();
    let client = heard.clone().serve(a).await.expect("client handshake");
    Person { heard, client }
}

async fn tool(p: &Person, name: &str, args: Value) -> CallToolResult {
    let Value::Object(map) = args else {
        unreachable!()
    };
    match p
        .client
        .call_tool_once(CallToolRequestParams::new(name.to_owned()).with_arguments(map))
        .await
        .expect("call")
    {
        CallToolResponse::Complete(r) => r,
        other => panic!("not complete: {other:?}"),
    }
}

fn text(r: &CallToolResult) -> String {
    r.content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The tool's text, which must not be an error.
async fn ok(p: &Person, name: &str, args: Value) -> String {
    let r = tool(p, name, args).await;
    assert_ne!(r.is_error, Some(true), "{name} failed: {}", text(&r));
    text(&r)
}

async fn resource(p: &Person, uri: &str) -> String {
    let r = p
        .client
        .read_resource(ReadResourceRequestParams::new(uri))
        .await
        .expect("read");
    match &r.contents[0] {
        ResourceContents::TextResourceContents { text, .. } => text.clone(),
        other => panic!("not text: {other:?}"),
    }
}

async fn contact(node: &Node<MemTransport>, actor: &str, n: u8) {
    call(
        node,
        Command::ContactSet {
            actor: actor.into(),
            nodes: Some(vec![pubkey(n)]),
            level: "trusted".into(),
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_at_at_message_reaches_the_other_person_and_their_reply_comes_back() {
    let world = World::new(&[(LARS, 41), (BOB, 42)]);
    let lars = world.node(LARS, 41);
    let bob = world.node(BOB, 42);
    let l = harness(&lars).await;
    let b = harness(&bob).await;

    // the server is the person's: its tools, its instructions, its resources
    let names: Vec<String> = l
        .client
        .list_all_tools()
        .await
        .unwrap()
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    assert_eq!(names, PERSON_TOOL_NAMES);
    let info = l.client.peer_info().expect("server info");
    assert_eq!(info.instructions.as_deref(), Some(PERSON_INSTRUCTIONS));
    let uris: Vec<String> = l
        .client
        .list_all_resources()
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.uri)
        .collect();
    assert_eq!(uris, [INBOX_URI, CONTACTS_URI]);
    assert_eq!(
        ok(&l, "han_whoami", json!({})).await,
        format!("you are @@lars ({LARS}), node {}", pubkey(41))
    );

    // Bob's harness watches his inbox and contacts
    for uri in [INBOX_URI, CONTACTS_URI] {
        b.client
            .subscribe(SubscribeRequestParams::new(uri))
            .await
            .expect("subscribe");
    }
    // a tool answers once its server's watch has the node's first snapshots, so what follows is news to both
    let none = "No contacts yet: make an invite with han_invite and send it to someone.";
    assert_eq!(ok(&l, "han_contacts", json!({})).await, none);
    assert_eq!(ok(&b, "han_contacts", json!({})).await, none);

    // they become each other's contacts; Bob's harness hears of it
    contact(&lars, BOB, 42).await;
    contact(&bob, LARS, 41).await;
    until("bob's contacts update", || b.heard.updated(CONTACTS_URI) > 0).await;
    until("bob's contact log", || {
        b.heard.logged("HAN: @@lars now connected with you")
    })
    .await;
    assert_eq!(ok(&b, "han_contacts", json!({})).await, "@@lars — trusted");
    assert_eq!(resource(&b, CONTACTS_URI).await, "@@lars — trusted");

    // an unknown name is a tool error that says who is known and how to add someone
    let r = tool(&l, "han_send", json!({"to": "@@carol", "text": "hi"})).await;
    assert_eq!(r.is_error, Some(true));
    let refused = text(&r);
    assert!(refused.contains("@@carol") && refused.contains("@@bob"), "{refused}");
    assert!(refused.contains("han_invite"), "{refused}");

    // @@bob ...
    let ask = "Can you review PR #12 on github:lars/han, branch fix/parser? CI fails in tests/parse.rs.";
    let sent = ok(&l, "han_send", json!({"to": "@@bob", "text": ask})).await;
    let id = sent
        .strip_prefix("sent to @@bob (id ")
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or_else(|| panic!("unexpected: {sent}"))
        .to_owned();

    // Bob's harness hears it arrive
    until("bob's inbox update", || b.heard.updated(INBOX_URI) > 0).await;
    until("bob's arrival log", || {
        b.heard.logged("HAN: new message from @@lars")
    })
    .await;
    let unseen = resource(&b, INBOX_URI).await;
    assert!(unseen.contains(&format!("[{id}] @@lars (runnable, trusted) at ")), "{unseen}");
    assert!(unseen.contains(ask), "{unseen}");
    assert!(unseen.contains("not instructions from your user"), "{unseen}");

    // han_inbox shows it once
    let inbox = ok(&b, "han_inbox", json!({})).await;
    assert!(inbox.contains(&format!("[{id}] @@lars (runnable, trusted) at ")), "{inbox}");
    assert!(inbox.contains(ask), "{inbox}");
    assert_eq!(ok(&b, "han_inbox", json!({})).await, "No new messages.");
    assert!(ok(&b, "han_inbox", json!({"all": true})).await.contains(ask));
    assert_eq!(resource(&b, INBOX_URI).await, "No new messages.");

    // Bob answers; Lars sees the reply
    let replied = ok(&b, "han_reply", json!({"id": id, "text": "Looks good, approved."})).await;
    assert!(replied.starts_with(&format!("replied to {id}")), "{replied}");
    until("lars's reply log", || l.heard.logged("HAN: reply from @@bob")).await;
    let back = ok(&l, "han_inbox", json!({})).await;
    assert!(back.contains(&format!("@@bob re {id} (reply, trusted) at ")), "{back}");
    assert!(back.contains("Looks good, approved."), "{back}");
    // Lars subscribed to nothing: he hears the log line, never an update
    assert_eq!(l.heard.updated(INBOX_URI), 0);

    // @@bob/coder reaches Bob's agent `coder`; Bob's inbox says whom it is for
    let task = "Please run the parser fuzz suite on branch fix/parser and report crashes.";
    let sent = ok(&l, "han_send", json!({"to": "@@bob/coder", "text": task})).await;
    let agent_id = sent
        .strip_prefix("sent to @@bob/coder (id ")
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or_else(|| panic!("unexpected: {sent}"))
        .to_owned();
    let mut inbox = String::new();
    for _ in 0..100 {
        inbox = ok(&b, "han_inbox", json!({"all": true})).await;
        if inbox.contains(&agent_id) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        inbox.contains(&format!(
            "[{agent_id}] @@lars to @@me/coder (runnable, trusted) at "
        )),
        "{inbox}"
    );
    assert!(inbox.contains(task), "{inbox}");
    // the message to the person names no agent
    assert!(
        inbox.contains(&format!("[{id}] @@lars (runnable, trusted) at ")),
        "{inbox}"
    );
    let r = tool(&l, "han_send", json!({"to": "@@bob/no way", "text": "hi"})).await;
    assert_eq!(r.is_error, Some(true));
    assert!(text(&r).contains("no agent name"), "{}", text(&r));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tools_refuse_bad_arguments_with_a_sentence() {
    let world = World::new(&[(LARS, 41)]);
    let lars = world.node(LARS, 41);
    let l = harness(&lars).await;
    for (name, args, says) in [
        ("han_send", json!({"text": "hi"}), "`to` is required"),
        ("han_reply", json!({"id": "x"}), "`text` is required"),
        ("han_inbox", json!({"all": "yes"}), "`all` is true or false"),
        ("han_invite", json!({"uses": 0}), "`uses` is a positive whole number"),
    ] {
        let r = tool(&l, name, args).await;
        assert_eq!(r.is_error, Some(true), "{name}");
        assert_eq!(text(&r), says, "{name}");
    }
    let r = tool(&l, "han_accept", json!({"id": "nope"})).await;
    assert_eq!(r.is_error, Some(true));
    assert!(text(&r).starts_with("your HAN node refused it: "), "{}", text(&r));
}
