//! `han contacts`: the people this person's trust book knows and the level each is at, through the running node
//! (a face over its pipe). A level says what a peer's messages may do here: `blocked` ones are refused,
//! `public` and `contact` ones are held until the person accepts them, `trusted` ones may start work.
//!
//! * `han contacts` lists them: actor, level, node ids.
//! * `han contacts set <actor> --level <level> [--node <id>]...` puts someone at a level; a known contact keeps
//!   their node ids unless `--node` gives new ones.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use han_node::NodeApi;
use han_node::api::{Command, Query, Row, ViewEvent, Window};
use han_node::rpc::{RpcClient, default_endpoint};

/// Options of `han contacts`.
#[derive(Args)]
pub struct ContactsArgs {
    #[command(subcommand)]
    cmd: Option<ContactsCmd>,
    /// The data directory of the running `han node` (names its pipe).
    #[arg(long, env = "HAN_DATA", default_value = "han-data", global = true)]
    data: PathBuf,
    /// The node's endpoint, if it is not the default of `--data`.
    #[arg(long, global = true)]
    endpoint: Option<String>,
}

#[derive(Subcommand)]
enum ContactsCmd {
    /// Lists the contacts (the default).
    List,
    /// Puts someone at a level.
    Set {
        /// Their actor, `@name:server`.
        actor: String,
        /// The level: `blocked`, `public`, `contact`, `trusted`, `group`, `own`, or one of the book's own.
        #[arg(long)]
        level: String,
        /// A node id of one of their devices (repeat for each); needed for someone new.
        #[arg(long = "node")]
        nodes: Vec<String>,
    },
}

/// Runs `han contacts` against the running node.
pub async fn run(args: ContactsArgs) -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = args
        .endpoint
        .clone()
        .unwrap_or_else(|| default_endpoint(&args.data));
    let client = RpcClient::connect(&endpoint).await?;
    match args.cmd.unwrap_or(ContactsCmd::List) {
        ContactsCmd::List => {
            let query = Query::Contacts {
                window: Window {
                    limit: han_node::api::MAX_LIMIT,
                    ..Window::default()
                },
            };
            match client.view(query).next().await {
                Some(ViewEvent::Snapshot { rows, .. }) => {
                    if rows.is_empty() {
                        println!("no contacts yet (an invite makes one, or `han contacts set`)");
                    }
                    for row in rows {
                        if let Row::Contact(c) = row {
                            println!("{} {} {}", c.actor, c.level, c.nodes.join(","));
                        }
                    }
                }
                Some(ViewEvent::Failed { error, .. }) => return Err(error.into()),
                _ => return Err("the node sent no rows".into()),
            }
        }
        ContactsCmd::Set {
            actor,
            level,
            nodes,
        } => {
            client
                .call(Command::ContactSet {
                    actor: actor.clone(),
                    nodes: (!nodes.is_empty()).then_some(nodes),
                    level: level.clone(),
                })
                .await?;
            println!("{actor} is {level}");
        }
    }
    Ok(())
}
