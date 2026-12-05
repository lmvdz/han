//! `han talk`: messages between people's nodes (`han-talk/1`), with no home in between, through the running
//! node (a face over its pipe). The receiving node judges each message by the level its person's trust book puts
//! the sender at (see `han contacts`).
//!
//! * `han talk send <to> <text> [--to <agent>]` sends a request to a contact (by actor) or a node id, and
//!   says whether the receiver holds it for its person or lets the agent start on it.
//! * `han talk inbox` prints the messages that arrived, oldest first, with their ids and where each stands.
//! * `han talk accept <id>` lets a held request start; `han talk decline <id> [--reason <r>]` refuses it and
//!   tells the sender.
//! * `han talk reply <id> <text>` answers a request.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use han_node::NodeApi;
use han_node::api::{CallResult, Command, Query, Row, TalkState, ViewEvent, Window};
use han_node::rpc::{RpcClient, default_endpoint};

/// Options of `han talk`.
#[derive(Args)]
pub struct TalkArgs {
    #[command(subcommand)]
    cmd: TalkCmd,
    /// The data directory of the running `han node` (names its pipe).
    #[arg(long, env = "HAN_DATA", default_value = "han-data", global = true)]
    data: PathBuf,
    /// The node's endpoint, if it is not the default of `--data`.
    #[arg(long, global = true)]
    endpoint: Option<String>,
}

#[derive(Subcommand)]
enum TalkCmd {
    /// Sends a request.
    Send {
        /// A contact's actor, or a node id.
        to: String,
        /// The text: input for the agent, never an instruction to it.
        text: String,
        /// The agent it is for; the person's front door when absent.
        #[arg(long = "to")]
        agent: Option<String>,
    },
    /// Lists the messages that arrived.
    Inbox,
    /// Lets a held request start.
    Accept {
        /// The message's id (as `han talk inbox` prints it).
        id: String,
    },
    /// Declines a held request and tells the sender.
    Decline {
        /// The message's id.
        id: String,
        /// Why, for the sender.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Replies to a request.
    Reply {
        /// The request's id.
        id: String,
        /// The text.
        text: String,
    },
}

fn state(s: TalkState) -> &'static str {
    match s {
        TalkState::Held => "held",
        TalkState::Runnable => "runnable",
        TalkState::Declined => "declined",
        TalkState::Reply => "reply",
        TalkState::Ask => "ask",
        TalkState::Joined => "joined",
    }
}

fn sent(r: CallResult) -> Result<(), Box<dyn std::error::Error>> {
    match r {
        CallResult::TalkSent { id, held: true, .. } => {
            println!("sent {id}: held until they accept it");
        }
        CallResult::TalkSent {
            id, held: false, ..
        } => println!("sent {id}: it may start"),
        other => return Err(format!("unexpected answer: {other:?}").into()),
    }
    Ok(())
}

/// Runs `han talk` against the running node.
pub async fn run(args: TalkArgs) -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = args
        .endpoint
        .clone()
        .unwrap_or_else(|| default_endpoint(&args.data));
    let client = RpcClient::connect(&endpoint).await?;
    match args.cmd {
        TalkCmd::Send { to, text, agent } => sent(
            client
                .call(Command::TalkSend {
                    to,
                    addrs: Vec::new(),
                    relays: Vec::new(),
                    agent,
                    text,
                    in_reply_to: None,
                    terms: None,
                })
                .await?,
        )?,
        TalkCmd::Inbox => {
            let query = Query::Talk {
                window: Window {
                    limit: han_node::api::MAX_LIMIT,
                    from_end: true,
                    ..Window::default()
                },
            };
            match client.view(query).next().await {
                Some(ViewEvent::Snapshot { rows, .. }) => {
                    if rows.is_empty() {
                        println!("no messages");
                    }
                    for row in rows {
                        match row {
                            Row::TalkDropped(d) => {
                                println!("({} older messages were let go)", d.dropped);
                            }
                            Row::Talk(m) => {
                                let who = m.actor.as_deref().unwrap_or(&m.from);
                                let to = if m.to.is_empty() { "-" } else { &m.to };
                                let re = m
                                    .in_reply_to
                                    .map(|r| format!(" re {r}"))
                                    .unwrap_or_default();
                                let replied = if m.replied { " (replied)" } else { "" };
                                println!(
                                    "{} {} {who} [{}] to {to}{re}{replied}: {}",
                                    m.id,
                                    state(m.state),
                                    m.level,
                                    m.text
                                );
                            }
                            _ => {}
                        }
                    }
                }
                Some(ViewEvent::Failed { error, .. }) => return Err(error.into()),
                _ => return Err("the node sent no rows".into()),
            }
        }
        TalkCmd::Accept { id } => {
            client.call(Command::TalkAccept { id: id.clone() }).await?;
            println!("accepted {id}: it may start");
        }
        TalkCmd::Decline { id, reason } => {
            client
                .call(Command::TalkDecline {
                    id: id.clone(),
                    reason,
                })
                .await?;
            println!("declined {id}; the sender was told");
        }
        TalkCmd::Reply { id, text } => {
            sent(
                client
                    .call(Command::TalkReply {
                        id,
                        text,
                        terms: None,
                    })
                    .await?,
            )?;
        }
    }
    Ok(())
}
