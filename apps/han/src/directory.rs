//! `han directory serve`: a self-hosted public directory of agent cards (`docs/cards.md`).
//!
//! It serves a persistent [`SqliteDirectory`] on `han-cards/1` to anyone, as [`Audience::Public`]: a node
//! publishes and removes only its own public cards (the connection proves which node it is; every card is checked
//! against that node's signature), and anyone looks cards up and searches them. People point their node at it
//! with `han cards directory <node id> [--addr ip:port] [--relay url]`. Nothing is gossiped: a directory holds
//! what was published to it.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Args, Subcommand};
use han_cards::directory::DEFAULT_CAPACITY;
use han_cards::{Audience, DirectoryService, SqliteDirectory};
use han_net::{IrohOptions, IrohTransport, Transport};

use crate::seq::relay_choice;

/// Options of `han directory`.
#[derive(Args)]
pub struct DirectoryArgs {
    #[command(subcommand)]
    cmd: DirectoryCmd,
}

#[derive(Subcommand)]
enum DirectoryCmd {
    /// Serves a public directory of agent cards until stopped.
    Serve {
        /// Where the directory keeps its cards (`directory.db`) and its node key (`directory.key`).
        #[arg(long, default_value = "han-directory")]
        data: PathBuf,
        /// UDP address of the QUIC endpoint.
        #[arg(long)]
        bind: Option<SocketAddr>,
        /// Relays: `n0`, `none`, or relay URLs separated by commas.
        #[arg(long, env = "HAN_RELAY", default_value = "n0")]
        relay: String,
        /// The most entries (cards and withdrawals) it holds.
        #[arg(long, default_value_t = DEFAULT_CAPACITY)]
        capacity: usize,
    },
}

/// Runs `han directory`.
pub async fn run(args: DirectoryArgs) -> Result<(), Box<dyn std::error::Error>> {
    let DirectoryCmd::Serve {
        data,
        bind,
        relay,
        capacity,
    } = args.cmd;
    std::fs::create_dir_all(&data)?;
    let seed = crate::keys::load_or_create(&data.join("directory.key"))?;
    let directory = SqliteDirectory::open(data.join("directory.db"))?.with_capacity(capacity);
    let mut opts = IrohOptions::new(seed);
    opts.bind = bind;
    opts.relay = relay_choice(&relay);
    opts.cards = true;
    let endpoint = IrohTransport::bind(opts).await?;
    endpoint.online(std::time::Duration::from_secs(5)).await;
    let cards = endpoint
        .cards()
        .ok_or("the endpoint was bound without han-cards/1")?;
    let _service = DirectoryService::start(cards, Arc::new(directory), Audience::Public);
    let addr = endpoint.addr();
    println!("serving a public directory of agent cards on han-cards/1");
    println!("node id: {}", addr.node);
    let mut point = format!("han cards directory {}", addr.node);
    for a in &addr.addrs {
        point.push_str(&format!(" --addr {a}"));
    }
    for r in &addr.relays {
        point.push_str(&format!(" --relay {r}"));
    }
    println!("people point their node at it with: {point}");
    crate::shutdown::requested().await?;
    endpoint.shutdown().await;
    Ok(())
}
