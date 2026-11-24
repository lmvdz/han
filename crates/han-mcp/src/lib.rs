//! `han-mcp`: the agent tools (PLAN §1.5, §6.4; SR-29, SR-54…SR-60), an MCP server over `rmcp`.
//!
//! The server runs **outside** the sandbox, in han-host. The agent reaches it over stdio through a stub inside
//! the sandbox, which tunnels the bytes over the session's proxy (SR-29); [`serve`] takes whatever byte stream
//! the host hands it. Tools (PLAN names → MCP names):
//!
//! | PLAN name | MCP tool | does |
//! |---|---|---|
//! | `propose` | `propose` | the only route to the outside world: the host turns it into a signed `effect.propose` |
//! | `team.sessions` | `team_sessions` | the live board of the space |
//! | `team.who_is_on(issue\|path)` | `team_who_is_on` | who works on an issue or a path |
//! | `team.read(session, budget_tokens)` | `team_read` | one session, layered and cheapest first, within a budget |
//! | `team.overlaps()` | `team_overlaps` | where work meets |
//! | (round 33) | `land_status` | where the session's `land` proposals and check-only tries stand |
//! | (round 33, P-17) | `land_try` | runs the landing lane's fast checks on the session's work and lands nothing: a `vcs.try` |
//!
//! MCP allows dots in tool names, but model APIs do not (Anthropic's tool names match
//! `^[a-zA-Z0-9_-]{1,128}$`, and harnesses prefix them, as in `mcp__han__team_read`), so the MCP names use
//! underscores. pi and Claude Code show them as `mcp__han__<name>`.
//!
//! Every tool takes a required `summary` argument (PLAN §6.4 Summaries, layer 1). Every `team_*` answer is a
//! data envelope (SR-54): `{"han_data": {kind, source, trust: "untrusted", text, data}}`, structured fields in
//! `data`, free text only in `text`. There is no tool to approve, govern (`member.set`, `policy.set`) or steer
//! another session (R-24): those are refused by construction.
//!
//! A session serves one [`Toolset`]. The tools above are [`Toolset::Team`]. [`Toolset::FrontDoor`] is the
//! person's front door, the gatekeeper agent that answers what arrives by `han-talk` ([`FRONT_DOOR_TOOL_NAMES`]):
//!
//! | MCP tool | does (node API command, agent class only) |
//! |---|---|
//! | `talk_inbox` | the requests and quotes that arrived (`Talk` view), peer text as untrusted data |
//! | `talk_reply` | answers a request (`TalkReply`), optionally with a quote's `terms` |
//! | `talk_route` | hands a runnable request to one of the person's agents by card name (`TalkRoute`) |
//! | `ask_owner` | puts a decision to the person in their conversation (`TalkAsk`) |
//! | `cards_list` | the person's own agent cards |
//! | `outcome_quote` | quotes a price for a runnable request (`TalkReply` with `terms`) |
//! | `outcome_deliver` | delivers (or gives up) the outcome of paid work: checks or releases the hold (`PayHoldGet`, `PayRelease`), never captures |
//! | `session_start` | starts work on a runnable request after checking its credits hold (`PayHoldGet`, `TalkWork`) |
//!
//! What a peer wrote never changes what these tools do (R-24): every decision rests on what the node recorded
//! (the state the person or the trust book gave a request, the level's effect gate, the hold on the rail), and
//! the front door has no `propose`: work that leads to an outside effect runs in a session the space's Policy
//! governs.

mod front_door;
mod tools;

use std::sync::Arc;
use std::time::Duration;

use han_node::api::BoxFuture;
use rmcp::model::Tool;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use front_door::{Work, front_door_tool_list, work_by_task, work_query};
pub use tools::{HanTools, tool_list};

/// The MCP names of the team tools, in the order they are listed. A snapshot test pins this list (SR-29).
pub const TOOL_NAMES: [&str; 7] = [
    "propose",
    "team_sessions",
    "team_who_is_on",
    "team_read",
    "team_overlaps",
    "land_status",
    "land_try",
];

/// The MCP names of the front door's tools, in the order they are listed. A snapshot test pins this list.
pub const FRONT_DOOR_TOOL_NAMES: [&str; 8] = [
    "talk_inbox",
    "talk_reply",
    "talk_route",
    "ask_owner",
    "cards_list",
    "outcome_quote",
    "outcome_deliver",
    "session_start",
];

/// Which tools a session is served.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Toolset {
    /// An agent working in a team's space: `propose`, `team_*`, `land_*` ([`TOOL_NAMES`]).
    #[default]
    Team,
    /// The person's front door ([`FRONT_DOOR_TOOL_NAMES`]): its node API is the person's node, as an agent's
    /// connection.
    FrontDoor,
}

impl Toolset {
    /// The MCP names of its tools.
    pub fn names(self) -> &'static [&'static str] {
        match self {
            Toolset::Team => &TOOL_NAMES,
            Toolset::FrontDoor => &FRONT_DOOR_TOOL_NAMES,
        }
    }

    /// Its tool definitions.
    pub fn tool_list(self) -> Vec<Tool> {
        match self {
            Toolset::Team => tool_list(),
            Toolset::FrontDoor => front_door_tool_list(),
        }
    }
}

/// One of the person's own agent cards, as `cards_list` shows it (`han-cards`, `docs/cards.md`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardView {
    /// The agent's name: the `to` of the requests it takes (`talk_route`'s `agent`).
    pub name: String,
    /// A line for people.
    pub title: String,
    /// What it does.
    pub skills: Vec<String>,
    /// Who may see it: `private`, `contacts`, `group` or `public`.
    pub visibility: String,
    /// How it charges: `free`, `quoted` or `fixed`, when the card says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price_model: Option<String>,
    /// Its price in millionths of `currency`, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price_micros: Option<u64>,
    /// The currency of `price_micros`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
}

/// The longest `summary` an agent may give, in characters.
pub const MAX_SUMMARY_CHARS: usize = 500;

/// The largest `budget_tokens` `team_read` honours.
pub const MAX_BUDGET_TOKENS: u64 = 20_000;

/// How long a tool waits for the node's first snapshot of a view.
pub const VIEW_TIMEOUT: Duration = Duration::from_secs(5);

/// A `propose` call as the host receives it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProposeRequest {
    /// What the agent says it is doing and why (layer-1 summary).
    pub summary: String,
    /// The action kind, for example `git_push`, `open_pr` or `http_request`.
    pub kind: String,
    /// The action's arguments as the agent wrote them.
    pub effect: Value,
}

/// How the host answered a proposal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProposeAnswer {
    /// Proposed: an `effect.propose` with this id is in the log (or the outbox).
    Proposed {
        /// The proposal's entry id.
        id: String,
        /// What remains to be evaluated, as text; acceptance does not establish an approver.
        waiting_for: String,
    },
    /// Signed, but the home has not accepted it yet (it waits in the node's outbox): nobody can approve it
    /// until it does. If the home later refuses it, the session's status says why.
    Queued {
        /// The proposal's entry id.
        id: String,
    },
    /// Refused before proposing (unknown action, invalid arguments, no executor, over budget).
    Refused {
        /// Why.
        reason: String,
    },
}

/// What the tools need from the host that runs them. han-host implements it over its node API; tests use a
/// fake.
pub trait HostBridge: Send + Sync + 'static {
    /// Turns a proposal into a signed `effect.propose`.
    fn propose(&self, req: ProposeRequest) -> BoxFuture<'_, ProposeAnswer>;

    /// The node API, restricted to what an agent may do (SR-06): views, and agent-class commands only. The
    /// tools here only open views.
    fn node(&self) -> Arc<dyn han_node::api::NodeApi>;

    /// The space the session works in.
    fn space(&self) -> String;

    /// The session the tools serve.
    fn session(&self) -> String;

    /// Called on every tool call, with the tool's MCP name and the `summary` the agent gave: status layer 1,
    /// and taint (a `team_read` makes the turn read another session's content, SR-56).
    fn tool_used(&self, tool: &str, summary: &str);

    /// Layer-2 summaries the host holds for a session (fork summaries), newest first; may be empty. The host
    /// returns only summaries the reader may see (SR-66).
    fn summaries(&self, session: &str) -> Vec<String>;

    /// Where this session's `land` proposals stand (the landing lane's states, a conflict record, the workspace
    /// left behind): one JSON object per proposal, and the `unlanded` report if there is one. Empty when the
    /// session does not land through the lane. The lane's words are data, never instructions.
    fn land_notices(&self) -> Vec<Value> {
        Vec::new()
    }

    /// Which tools the session is served. A front door's [`HostBridge::node`] is the person's node.
    fn toolset(&self) -> Toolset {
        Toolset::Team
    }

    /// The person's own agent cards (`cards_list`, and the names `talk_route` accepts). A host that has none to
    /// show says why.
    fn own_cards(&self) -> BoxFuture<'_, Result<Vec<CardView>, String>> {
        Box::pin(async { Err("this host keeps no agent cards".to_owned()) })
    }
}

/// Why [`serve`] ended with an error.
#[derive(Debug, thiserror::Error)]
pub enum McpError {
    /// The MCP handshake failed.
    #[error("mcp initialize: {0}")]
    Initialize(String),
    /// The session ended abnormally.
    #[error("mcp session: {0}")]
    Session(String),
}

/// Serves the HAN tools on one byte stream until the client goes away.
pub async fn serve<IO>(io: IO, bridge: Arc<dyn HostBridge>) -> Result<(), McpError>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    use rmcp::ServiceExt;
    let running = HanTools::new(bridge)
        .serve(io)
        .await
        .map_err(|e| McpError::Initialize(e.to_string()))?;
    running
        .waiting()
        .await
        .map(|_| ())
        .map_err(|e| McpError::Session(e.to_string()))
}

/// The source of a delivered piece of data (SR-54).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    /// The space.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
    /// The actor whose data it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// The session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// The item's seq, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// `status`, `fork-summary`, `transcript` or `github`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

/// A data envelope (SR-54): `{"han_data": {kind, source, trust: "untrusted", text, data?}}`.
pub fn envelope(kind: &str, source: &Source, text: &str, data: Value) -> Value {
    let mut inner = serde_json::Map::new();
    inner.insert("kind".into(), Value::String(kind.into()));
    inner.insert(
        "source".into(),
        serde_json::to_value(source).unwrap_or(Value::Null),
    );
    inner.insert("trust".into(), Value::String("untrusted".into()));
    inner.insert("text".into(), Value::String(text.into()));
    if !data.is_null() {
        inner.insert("data".into(), data);
    }
    let mut outer = serde_json::Map::new();
    outer.insert("han_data".into(), Value::Object(inner));
    Value::Object(outer)
}

/// Cuts `s` to at most `max` characters, marking a cut with `…` (SR-59).
pub fn bound(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// The token estimate `team_read` budgets with: one token per four characters, rounded up.
pub fn estimate_tokens(s: &str) -> u64 {
    (s.chars().count() as u64).div_ceil(4)
}
