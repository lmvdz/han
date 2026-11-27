//! The person's agent cards from the command line (`docs/cards.md`).
//!
//! * `han cards` (a face over the running node's pipe): `list` the person's own cards and their public directory,
//!   `publish` or `remove` one, `search` the directory, see the cards another person's node lets this one see
//!   (`of`), and set the `directory`.
//! * `han node card` (no node running, as `han node presence`): signs a card with the node's device key and
//!   keeps it in the data directory, for a setup script; `--if-absent` keeps a card the person changed since.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use han_node::NodeApi;
use han_node::api::{CallResult, CardPricing, CardRow, CardsPeer, Command, DirectoryNote};
use han_node::keys::{DEVICE_KEY, FileKeyStore, KeyStore, KeyringStore};
use han_node::rpc::{RpcClient, default_endpoint};

/// What a card says, as the person gives it.
#[derive(Args, Clone)]
pub struct CardOpts {
    /// The agent's name: what a request's `agent` names (empty for the person's front door).
    #[arg(long)]
    name: String,
    /// A line for people (1 to 128 bytes).
    #[arg(long)]
    title: String,
    /// A skill, such as `rust` (repeat for each; at most 16).
    #[arg(long = "skill")]
    skills: Vec<String>,
    /// `private`, `contacts`, `group` or `public`.
    #[arg(long, default_value = "contacts")]
    visibility: String,
    /// How it charges: `free`, `quoted` or `fixed`.
    #[arg(long)]
    price_model: Option<String>,
    /// The price in millionths of `--currency`.
    #[arg(long, requires = "currency")]
    price_micros: Option<u64>,
    /// An ISO 4217 code such as `USD` (the credits rail's is `XHC`).
    #[arg(long, requires = "price_micros")]
    currency: Option<String>,
}

impl CardOpts {
    fn pricing(&self) -> Result<Option<CardPricing>, String> {
        match (&self.price_model, self.price_micros) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err("--price-micros needs --price-model".into()),
            (Some(model), price_micros) => Ok(Some(CardPricing {
                model: model.clone(),
                price_micros,
                currency: self.currency.clone(),
            })),
        }
    }

    fn spec(&self) -> Result<han_node::cards::CardSpec, String> {
        Ok(han_node::cards::CardSpec {
            name: self.name.clone(),
            title: self.title.clone(),
            skills: self.skills.clone(),
            visibility: self.visibility.clone(),
            pricing: self.pricing()?,
        })
    }

    fn command(&self) -> Result<Command, String> {
        Ok(Command::CardPublish {
            name: self.name.clone(),
            title: self.title.clone(),
            skills: self.skills.clone(),
            visibility: self.visibility.clone(),
            pricing: self.pricing()?,
        })
    }
}

/// Options of `han node card`.
#[derive(Args)]
pub struct StoreArgs {
    /// The data directory of the node.
    #[arg(long, env = "HAN_DATA", default_value = "han-data")]
    data: PathBuf,
    /// The node keeps its keys in files (`han node --file-keys`).
    #[arg(long)]
    file_keys: bool,
    /// The actor the node acts as: the card's owner.
    #[arg(long)]
    actor: String,
    /// Keep the card the node has under this name, if it has one.
    #[arg(long)]
    if_absent: bool,
    #[command(flatten)]
    card: CardOpts,
}

/// `han node card`: signs the card with the device key and keeps it in the node's data directory.
pub async fn store(args: StoreArgs) -> Result<(), Box<dyn std::error::Error>> {
    let keys: Box<dyn KeyStore> = if args.file_keys {
        Box::new(FileKeyStore::new(args.data.join("keys")))
    } else {
        Box::new(KeyringStore::new("han"))
    };
    let key = han_core::SigningKey::from_seed(keys.load_or_create(DEVICE_KEY)?);
    let card = han_node::cards::publish_stored(
        &args.data,
        &key,
        &args.actor,
        args.card.spec()?,
        args.if_absent,
    )
    .await?;
    match card {
        Some(c) => println!("{}", line(&c)),
        None => println!("kept the card named {:?} the node has", args.card.name),
    }
    Ok(())
}

/// Options of `han cards`.
#[derive(Args)]
pub struct CardsArgs {
    #[command(subcommand)]
    cmd: Option<CardsCmd>,
    /// The data directory of the running `han node` (names its pipe).
    #[arg(long, env = "HAN_DATA", default_value = "han-data", global = true)]
    data: PathBuf,
    /// The node's endpoint, if it is not the default of `--data`.
    #[arg(long, global = true)]
    endpoint: Option<String>,
}

/// A `han-cards/1` node on the command line.
#[derive(Args, Clone)]
struct PeerOpts {
    /// Its node id.
    node: String,
    /// A direct address, `ip:port` (repeat for each).
    #[arg(long = "addr")]
    addrs: Vec<String>,
    /// A relay URL (repeat for each).
    #[arg(long = "relay")]
    relays: Vec<String>,
}

impl PeerOpts {
    fn peer(self) -> CardsPeer {
        CardsPeer {
            node: self.node,
            addrs: self.addrs,
            relays: self.relays,
        }
    }
}

#[derive(Subcommand)]
enum CardsCmd {
    /// The person's own cards and their public directory (the default).
    List,
    /// Publishes a card, or replaces the one of the same name; a public card also goes to the directory.
    Publish(CardOpts),
    /// Withdraws a card, here and at the directory.
    Remove {
        /// The agent's name.
        name: String,
    },
    /// Searches the public directory for cards holding every word.
    Search {
        /// Words.
        #[arg(default_value = "")]
        query: String,
        /// The page size (at most 100).
        #[arg(long)]
        limit: Option<u32>,
        /// The `next` cursor a page printed.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// The cards another person's node lets this one see.
    Of(PeerOpts),
    /// Sets the public directory (`han directory serve` prints its node id and addresses), or none.
    Directory {
        /// The directory's node id.
        #[arg(required_unless_present = "none")]
        node: Option<String>,
        /// A direct address of it, `ip:port` (repeat for each).
        #[arg(long = "addr")]
        addrs: Vec<String>,
        /// A relay URL of it (repeat for each).
        #[arg(long = "relay")]
        relays: Vec<String>,
        /// Use no directory.
        #[arg(long, conflicts_with = "node")]
        none: bool,
    },
}

fn line(c: &CardRow) -> String {
    let price =
        c.pricing
            .as_ref()
            .map_or(String::new(), |p| match (&p.price_micros, &p.currency) {
                (Some(m), Some(cur)) => format!(" {} {m} micro-{cur}", p.model),
                _ => format!(" {}", p.model),
            });
    format!(
        "{} {:?} [{}] {}{} — {} on {}",
        c.visibility,
        c.name,
        c.skills.join(","),
        c.title,
        price,
        c.owner,
        c.node
    )
}

fn print_cards(cards: &[CardRow]) {
    if cards.is_empty() {
        println!("no cards");
    }
    for c in cards {
        println!("{}", line(c));
    }
}

/// Runs `han cards` against the running node.
pub async fn run(args: CardsArgs) -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = args
        .endpoint
        .clone()
        .unwrap_or_else(|| default_endpoint(&args.data));
    let client = RpcClient::connect(&endpoint).await?;
    let cmd = match args.cmd.unwrap_or(CardsCmd::List) {
        CardsCmd::List => Command::CardsList,
        CardsCmd::Publish(card) => card.command()?,
        CardsCmd::Remove { name } => Command::CardRemove { name },
        CardsCmd::Search {
            query,
            limit,
            cursor,
        } => Command::CardsSearch {
            query,
            limit,
            cursor,
        },
        CardsCmd::Of(peer) => Command::CardsOf { peer: peer.peer() },
        CardsCmd::Directory {
            node,
            addrs,
            relays,
            none: _,
        } => Command::DirectorySet {
            directory: node.map(|node| CardsPeer {
                node,
                addrs,
                relays,
            }),
        },
    };
    match client.call(cmd).await? {
        CallResult::OwnCards { cards, directory } => {
            print_cards(&cards);
            match directory {
                Some(d) => println!("public directory: {}", d.node),
                None => println!("no public directory (`han cards directory <node id>`)"),
            }
        }
        CallResult::Card { card, directory } => {
            println!("{}", line(&card));
            match directory {
                Some(DirectoryNote::Listed) => println!("listed at the public directory"),
                Some(DirectoryNote::Unlisted) => {
                    println!("no longer listed at the public directory")
                }
                Some(DirectoryNote::Failed { error }) => {
                    println!("the public directory was not updated: {error}")
                }
                None => {}
            }
        }
        CallResult::Cards { cards, next } => {
            print_cards(&cards);
            if let Some(n) = next {
                println!("more: --cursor {n}");
            }
        }
        CallResult::Done => println!("done"),
        other => return Err(format!("unexpected answer: {other:?}").into()),
    }
    Ok(())
}
