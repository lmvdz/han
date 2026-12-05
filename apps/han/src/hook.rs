//! `han hook prompt`: for a harness's prompt hook (Claude Code's `UserPromptSubmit`, which `han up` registers). It
//! prints the messages that arrived since it last ran, so they reach the agent with the person's next prompt in a
//! harness that does not show MCP resource updates. It prints nothing when nothing is new or the node does not
//! answer: a hook must never get in the person's way.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use han_node::api::{CallResult, Command, NodeApi, Query, Row, TalkRow, ViewEvent, Window};
use han_node::rpc::{RpcClient, default_endpoint};

/// The file, in the data directory, of the message ids a hook has shown.
const SEEN_FILE: &str = "hook-seen.json";
/// The most ids kept in it (the node keeps fewer messages than this).
const MAX_SEEN: usize = 4096;
/// How long the hook waits for the node, at most.
const WAIT: Duration = Duration::from_secs(3);

/// `han hook`.
#[derive(clap::Args)]
pub struct HookArgs {
    #[command(subcommand)]
    cmd: HookCmd,
}

#[derive(clap::Subcommand)]
enum HookCmd {
    /// Prints the HAN messages that arrived since the last time, for a prompt hook (nothing if none).
    Prompt {
        /// The person's data directory (default: `HAN_DATA`, else the per-person directory `han up` uses).
        #[arg(long)]
        data: Option<PathBuf>,
    },
}

pub async fn run(args: HookArgs) -> Result<(), Box<dyn std::error::Error>> {
    match args.cmd {
        HookCmd::Prompt { data } => {
            let data = data.unwrap_or_else(crate::home_dir::person_data_dir);
            if let Ok(Some(text)) = tokio::time::timeout(WAIT, arrivals(&data)).await {
                print!("{text}");
            }
            Ok(())
        }
    }
}

/// The text of what is new since the last run (and remembers it as shown), or `None` when there is nothing to say.
async fn arrivals(data: &Path) -> Option<String> {
    let node = RpcClient::connect_locked(&default_endpoint(data)).await.ok()?;
    let rows: Vec<TalkRow> = match node
        .view(Query::Talk {
            window: Window {
                limit: han_node::api::MAX_LIMIT,
                ..Window::default()
            },
        })
        .next()
        .await?
    {
        ViewEvent::Snapshot { rows, .. } => rows
            .into_iter()
            .filter_map(|r| match r {
                Row::Talk(t) => Some(t),
                _ => None,
            })
            .collect(),
        _ => return None,
    };
    let seen_file = data.join(SEEN_FILE);
    let mut seen: Vec<String> = std::fs::read_to_string(&seen_file)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let known: HashSet<&str> = seen.iter().map(String::as_str).collect();
    let new: Vec<TalkRow> = rows
        .into_iter()
        .filter(|r| !known.contains(r.id.as_str()))
        .collect();
    if new.is_empty() {
        return None;
    }
    let contacts = match node.call(Command::TrustBookGet).await.ok()? {
        CallResult::TrustBook { book } => book.contacts,
        _ => Vec::new(),
    };
    seen.extend(new.iter().map(|r| r.id.clone()));
    let drop = seen.len().saturating_sub(MAX_SEEN);
    seen.drain(..drop);
    // shown once: a failed write shows them again next time, which is better than never
    let _ = std::fs::write(&seen_file, serde_json::to_string(&seen).unwrap_or_default());
    Some(han_mcp::render_arrivals(&new, &contacts))
}
