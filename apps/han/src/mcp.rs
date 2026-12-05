//! `han mcp`: the person's own MCP server on stdio, for the coding harness they work in (Claude Code, Codex,
//! omp). It speaks to the person's running node over its local pipe (a face connection that never prompts) and
//! serves `han_send`, `han_inbox` and the rest (`han_mcp::serve_person`). The node need not be up yet: the
//! tools say how to start it, and the server connects as soon as it answers.

use std::path::PathBuf;
use std::sync::Arc;

use han_node::api::NodeApi;
use han_node::rpc::{RpcClient, default_endpoint};

/// `han mcp`.
#[derive(clap::Args)]
pub struct McpArgs {
    /// The person's data directory (default: `HAN_DATA`, else the per-person directory `han up` uses).
    #[arg(long)]
    data: Option<PathBuf>,
}

pub async fn run(args: McpArgs) -> Result<(), Box<dyn std::error::Error>> {
    let data = args.data.unwrap_or_else(crate::home_dir::person_data_dir);
    let endpoint = default_endpoint(&data);
    let connect: han_mcp::Connect = Arc::new(move || {
        let endpoint = endpoint.clone();
        Box::pin(async move {
            RpcClient::connect_locked(&endpoint)
                .await
                .map(|c| Arc::new(c) as Arc<dyn NodeApi>)
                .map_err(|e| {
                    format!(
                        "HAN is not running on this machine (nothing answers at {endpoint}: {e}). Start it with `han up`."
                    )
                })
        })
    });
    han_mcp::serve_person_stdio(connect).await?;
    Ok(())
}
