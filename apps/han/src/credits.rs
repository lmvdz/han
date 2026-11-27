//! `han credits`: an issuer's credits ledger (`docs/payments.md`). `serve` runs the ledger on `han-pay/1` for
//! people's nodes (their `han node --credits-issuer <this node id>`); `grant` issues credits to an account and
//! `balance` shows one, on the same ledger file. The issuer is the node id of `<data>/node.key`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Args, Subcommand};
use han_net::{IrohOptions, IrohTransport, Transport};
use han_pay::{CreditsLedger, CreditsService, LedgerConfig, ServiceConfig, SystemClock};

use crate::keys;
use crate::seq::relay_choice;

/// Options of `han credits`.
#[derive(Args)]
pub struct CreditsArgs {
    #[command(subcommand)]
    cmd: CreditsCmd,
}

#[derive(Subcommand)]
enum CreditsCmd {
    /// Serve the ledger to other nodes on `han-pay/1` until stopped. Prints the issuer's node id and address.
    Serve {
        /// The issuer's directory: `node.key` (made on first use) and `credits.db`.
        #[arg(long, default_value = "han-credits")]
        data: PathBuf,
        /// UDP address of the QUIC endpoint.
        #[arg(long)]
        bind: Option<SocketAddr>,
        /// Relays: `n0`, `none`, or relay URLs separated by commas.
        #[arg(long, env = "HAN_RELAY", default_value = "n0")]
        relay: String,
        /// Requests one node may make per minute.
        #[arg(long, default_value_t = 600)]
        requests_per_minute: u32,
    },
    /// Issue credits to an account (a node id). Idempotent by `--key`.
    Grant {
        /// The issuer's directory.
        #[arg(long, default_value = "han-credits")]
        data: PathBuf,
        /// The account: a node id.
        #[arg(long)]
        account: String,
        /// How much, in millionths of a credit (XHC).
        #[arg(long)]
        amount_micros: u64,
        /// The idempotency key: the same key grants once.
        #[arg(long)]
        key: String,
    },
    /// Show an account's funds.
    Balance {
        /// The issuer's directory.
        #[arg(long, default_value = "han-credits")]
        data: PathBuf,
        /// The account: a node id.
        #[arg(long)]
        account: String,
    },
}

/// The issuer's seed and ledger at `data`.
fn open(data: &Path) -> Result<([u8; 32], Arc<CreditsLedger>), Box<dyn std::error::Error>> {
    let seed = keys::load_or_create(&data.join("node.key"))?;
    let issuer = keys::signing_key(seed).public_key().to_base64url();
    let ledger = CreditsLedger::open(
        &data.join("credits.db"),
        LedgerConfig::new(&issuer),
        Arc::new(SystemClock),
    )?;
    Ok((seed, Arc::new(ledger)))
}

/// Runs `han credits`.
pub async fn run(args: CreditsArgs) -> Result<(), Box<dyn std::error::Error>> {
    match args.cmd {
        CreditsCmd::Serve {
            data,
            bind,
            relay,
            requests_per_minute,
        } => {
            let (seed, ledger) = open(&data)?;
            let head = ledger.verify_journal()?;
            let mut opts = IrohOptions::new(seed);
            opts.bind = bind;
            opts.relay = relay_choice(&relay);
            opts.pay = true;
            let transport = IrohTransport::bind(opts).await?;
            transport.online(std::time::Duration::from_secs(5)).await;
            let pay = transport
                .pay()
                .ok_or("the endpoint was bound without han-pay/1")?;
            let service = CreditsService::start(
                pay,
                ledger,
                ServiceConfig {
                    requests_per_minute,
                    ..ServiceConfig::default()
                },
            );
            println!("issuer {}", transport.node_id());
            println!("journal seq {} hash {}", head.seq, head.hash);
            for a in transport.loopback_addr().addrs {
                println!("addr {a}");
            }
            crate::shutdown::requested().await?;
            drop(service);
            transport.shutdown().await;
            Ok(())
        }
        CreditsCmd::Grant {
            data,
            account,
            amount_micros,
            key,
        } => {
            let (seed, ledger) = open(&data)?;
            let issuer = keys::signing_key(seed).public_key().to_base64url();
            let entry = ledger.grant(&issuer, &account, amount_micros, &key)?;
            println!(
                "granted {amount_micros} micros to {account}: journal seq {}",
                entry.seq
            );
            Ok(())
        }
        CreditsCmd::Balance { data, account } => {
            let (seed, ledger) = open(&data)?;
            let issuer = keys::signing_key(seed).public_key().to_base64url();
            let b = ledger.balance(&issuer, &account)?;
            println!(
                "{} {}: balance {} held {} available {}",
                b.account, b.currency, b.balance_micros, b.held_micros, b.available_micros
            );
            Ok(())
        }
    }
}
