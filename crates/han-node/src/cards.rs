//! The person's agent cards on their node (`docs/cards.md`).
//!
//! The node signs each card with its own key as the person's (`owner` is the node's actor) and keeps it in
//! `cards.db` (a [`SqliteDirectory`], in memory for a node with no data directory). It serves them on
//! `han-cards/1` as an [`Audience::Owner`] directory: each peer sees what the card's visibility and the person's
//! trust book let it see ([`han_cards::may_see`]), with the same group predicate han-talk judges by, so fellow
//! members of a space see `group` cards. Public cards also go to the person's public directory, when one is set
//! (`DirectorySet`), which is where searches go. Every card read from another node is checked against its node's
//! signature by [`DirectoryClient`].

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use han_cards::{
    AgentCard, Audience, DirError, Directory, DirectoryClient, DirectoryService, GroupPredicate,
    Lookup, OwnerGate, PriceModel, Pricing, Removal, SignedCard, SqliteDirectory, Visibility,
};
use han_core::SigningKey;
use han_net::{NodeAddr, Transport};
use han_seq::time::format_time;
use han_trust::TrustBook;

use crate::api::{CallResult, CardPricing, CardRow, CardsPeer, Command, DirectoryNote, NodeError};
use crate::db::NodeDb;
use crate::node::Inner;

/// The file of the person's cards in the node's data directory.
pub const CARDS_DB: &str = "cards.db";
/// The `config` key of the public directory in `node.db`: a [`CardsPeer`] as JSON, or `null`.
const DIRECTORY_KEY: &str = "cards.directory";
/// The `config` key of the last time a card change was stamped with (epoch seconds): changes of a card never
/// share a second, so each is later than the one before, as a directory requires.
const CLOCK_KEY: &str = "cards.clock";
/// A search page when the command names no size.
const DEFAULT_PAGE: u32 = 20;
/// How long the node waits to reach a peer's cards or a directory.
const DIAL_WAIT: Duration = Duration::from_secs(15);

/// A card as the person describes it; the node adds the owner, its node id and the time, and signs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardSpec {
    /// The agent's name.
    pub name: String,
    /// A line for people.
    pub title: String,
    /// What it does.
    pub skills: Vec<String>,
    /// `private`, `contacts`, `group` or `public`.
    pub visibility: String,
    /// What it costs.
    pub pricing: Option<CardPricing>,
}

fn unavailable(e: impl std::fmt::Display) -> NodeError {
    NodeError::unavailable(e.to_string())
}

fn dir_error(e: DirError) -> NodeError {
    match e {
        DirError::Invalid(m) => NodeError::invalid(m),
        DirError::Stale => NodeError::conflict("the directory holds a newer copy of the card"),
        DirError::Denied(m) => NodeError::denied(m),
        e @ (DirError::Limit(_) | DirError::Full | DirError::Unavailable(_)) => unavailable(e),
    }
}

fn visibility(v: &str) -> Result<Visibility, NodeError> {
    match v {
        "private" => Ok(Visibility::Private),
        "contacts" => Ok(Visibility::Contacts),
        "group" => Ok(Visibility::Group),
        "public" => Ok(Visibility::Public),
        _ => Err(NodeError::invalid(
            "visibility: private, contacts, group or public",
        )),
    }
}

fn visibility_name(v: Visibility) -> &'static str {
    match v {
        Visibility::Private => "private",
        Visibility::Contacts => "contacts",
        Visibility::Group => "group",
        Visibility::Public => "public",
    }
}

fn pricing(p: CardPricing) -> Result<Pricing, NodeError> {
    let model = match p.model.as_str() {
        "free" => PriceModel::Free,
        "quoted" => PriceModel::Quoted,
        "fixed" => PriceModel::Fixed,
        _ => return Err(NodeError::invalid("pricing.model: free, quoted or fixed")),
    };
    Ok(Pricing {
        model,
        price_micros: p.price_micros,
        currency: p.currency,
    })
}

fn model_name(m: PriceModel) -> &'static str {
    match m {
        PriceModel::Free => "free",
        PriceModel::Quoted => "quoted",
        PriceModel::Fixed => "fixed",
    }
}

/// A checked card as the node API shows it.
pub(crate) fn row(card: &SignedCard) -> CardRow {
    let c = card.card();
    CardRow {
        owner: c.owner.clone(),
        node: c.node.clone(),
        name: c.name.clone(),
        title: c.title.clone(),
        skills: c.skills.clone(),
        visibility: visibility_name(c.visibility).to_owned(),
        pricing: c.pricing.as_ref().map(|p| CardPricing {
            model: model_name(p.model).to_owned(),
            price_micros: p.price_micros,
            currency: p.currency.clone(),
        }),
        updated: c.updated.clone(),
        signed: card.as_json().to_owned(),
    }
}

fn open_store(data_dir: Option<&Path>) -> Result<SqliteDirectory, NodeError> {
    match data_dir {
        Some(dir) => {
            std::fs::create_dir_all(dir).map_err(unavailable)?;
            SqliteDirectory::open(dir.join(CARDS_DB))
        }
        None => SqliteDirectory::open_in_memory(),
    }
    .map_err(dir_error)
}

/// The time to stamp the next card change with: now, or a second after the last stamp if that is later.
fn next_stamp(db: &NodeDb, now: i64) -> Result<String, NodeError> {
    let last = db
        .config(CLOCK_KEY)
        .map_err(unavailable)?
        .and_then(|t| t.parse::<i64>().ok());
    let at = last.map_or(now, |l| now.max(l + 1));
    db.set_config(CLOCK_KEY, &at.to_string())
        .map_err(unavailable)?;
    Ok(format_time(at))
}

/// The card of `key`'s node named `name`, if it is kept.
async fn own_card(
    store: &SqliteDirectory,
    node: &str,
    name: &str,
) -> Result<Option<SignedCard>, NodeError> {
    Ok(store
        .lookup(&Lookup::Node(node.to_owned()))
        .await
        .map_err(dir_error)?
        .into_iter()
        .find(|c| c.card().name == name))
}

/// Signs `spec` as `actor`'s card on `key`'s node, stamped now (`now`, epoch seconds), and keeps it. Returns the
/// card and the one it replaced.
async fn sign_and_keep(
    db: &NodeDb,
    store: &SqliteDirectory,
    key: &SigningKey,
    actor: &str,
    spec: CardSpec,
    now: i64,
) -> Result<(SignedCard, Option<SignedCard>), NodeError> {
    let node = key.public_key().to_base64url();
    let card = AgentCard {
        v: han_cards::card::VERSION,
        owner: actor.to_owned(),
        node: node.clone(),
        name: spec.name,
        title: spec.title,
        skills: spec.skills,
        visibility: visibility(&spec.visibility)?,
        pricing: spec.pricing.map(pricing).transpose()?,
        updated: String::new(),
    };
    let previous = own_card(store, &node, &card.name).await?;
    let card = AgentCard {
        updated: next_stamp(db, now)?,
        ..card
    };
    let signed = card
        .sign(key)
        .map_err(|e| NodeError::invalid(e.to_string()))?;
    store.publish(&signed).await.map_err(dir_error)?;
    Ok((signed, previous))
}

/// Publishes `spec` as a card of the node whose data directory is `data` and whose device key is `key`, acting as
/// `actor`, with no node running (`han node card`); with `if_absent`, only when it has no card of that name yet.
/// The running node serves it from `cards.db` at once; a public card reaches the person's directory at their
/// next `DirectorySet` or `CardPublish`. Returns the card, or `None` when one was kept already.
pub async fn publish_stored(
    data: &Path,
    key: &SigningKey,
    actor: &str,
    spec: CardSpec,
    if_absent: bool,
) -> Result<Option<CardRow>, NodeError> {
    if !han_core::grammar::is_actor_id(actor) {
        return Err(NodeError::invalid("the actor is not an ActorId"));
    }
    std::fs::create_dir_all(data).map_err(unavailable)?;
    let db = NodeDb::open(&data.join("node.db")).map_err(unavailable)?;
    let store = open_store(Some(data))?;
    let node = key.public_key().to_base64url();
    if if_absent && own_card(&store, &node, &spec.name).await?.is_some() {
        return Ok(None);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    let (card, _) = sign_and_keep(&db, &store, key, actor, spec, now).await?;
    Ok(Some(row(&card)))
}

/// The node's cards: kept in `cards.db`, served on `han-cards/1`.
pub(crate) struct Cards<T: Transport> {
    store: Arc<SqliteDirectory>,
    gate: Arc<OwnerGate>,
    /// The node's `han-cards/1` side: it serves the person's cards and reaches peers and directories.
    transport: Option<T>,
    _service: Option<DirectoryService>,
    /// One change of the cards at a time: the stamps and the directory's copy follow the order of changes.
    writing: tokio::sync::Mutex<()>,
}

impl<T: Transport> Cards<T> {
    /// Opens the cards of the node whose data directory is `data_dir`, and serves them on `transport` judging
    /// by `book` and `groups`.
    pub(crate) fn start(
        transport: Option<T>,
        data_dir: Option<&Path>,
        book: TrustBook,
        groups: GroupPredicate,
    ) -> Result<Self, NodeError> {
        let store = Arc::new(open_store(data_dir)?);
        let gate = Arc::new(OwnerGate::new(book, groups));
        let service = transport.clone().map(|t| {
            DirectoryService::start(t, Arc::clone(&store), Audience::Owner(Arc::clone(&gate)))
        });
        Ok(Cards {
            store,
            gate,
            transport,
            _service: service,
            writing: tokio::sync::Mutex::new(()),
        })
    }

    /// The trust book changed: requests judged after this use the new one.
    pub(crate) fn set_book(&self, book: TrustBook) {
        self.gate.set_book(book);
    }
}

impl<T: Transport> Inner<T> {
    /// The public directory set in `node.db`.
    fn directory(&self) -> Result<Option<CardsPeer>, NodeError> {
        match self.db.config(DIRECTORY_KEY).map_err(unavailable)? {
            Some(text) => serde_json::from_str(&text)
                .map_err(|e| NodeError::invalid(format!("node.db {DIRECTORY_KEY}: {e}"))),
            None => Ok(None),
        }
    }

    /// A client of the `han-cards/1` service of `peer`.
    async fn cards_client(&self, peer: &CardsPeer) -> Result<DirectoryClient<T::Conn>, NodeError> {
        let transport = self.cards.transport.as_ref().ok_or_else(|| {
            NodeError::unavailable("this node's endpoint was bound without han-cards")
        })?;
        if han_core::PublicKey::from_base64url(&peer.node).is_err() {
            return Err(NodeError::invalid(format!(
                "{:?} is not a node id",
                peer.node
            )));
        }
        let to = NodeAddr {
            node: peer.node.clone(),
            addrs: peer.addrs.clone(),
            relays: peer.relays.clone(),
        };
        // a peer known by its id alone is looked for on this node's relays, as for han-talk
        let to = crate::talk::with_own_relays(&to, &self.transport.addr().relays);
        tokio::time::timeout(DIAL_WAIT, DirectoryClient::connect(transport, &to))
            .await
            .map_err(|_| NodeError::unavailable(format!("{}: no answer", peer.node)))?
            .map_err(dir_error)
    }

    /// The person's own cards, as kept.
    async fn own_cards(&self) -> Result<Vec<SignedCard>, NodeError> {
        self.cards
            .store
            .lookup(&Lookup::Node(self.key.public_key().to_base64url()))
            .await
            .map_err(dir_error)
    }

    /// Hands `card` to the directory `dir` when it is public, or withdraws it there (as of `at`) when it was
    /// public before; `None` when the directory has no part in it.
    async fn tell_directory(
        &self,
        dir: &CardsPeer,
        card: &SignedCard,
        was_public: bool,
    ) -> Option<DirectoryNote> {
        let public = card.card().visibility == Visibility::Public;
        if !public && !was_public {
            return None;
        }
        let told = async {
            let client = self.cards_client(dir).await?;
            if public {
                client.publish(card).await.map_err(dir_error)?;
                Ok(DirectoryNote::Listed)
            } else {
                let removal = Removal::sign(&self.key, &card.card().name, &card.card().updated)
                    .map_err(|e| NodeError::invalid(e.to_string()))?;
                client.remove(&removal).await.map_err(dir_error)?;
                Ok(DirectoryNote::Unlisted)
            }
        };
        Some(
            told.await
                .unwrap_or_else(|e: NodeError| DirectoryNote::Failed {
                    error: e.to_string(),
                }),
        )
    }

    /// The agent card commands.
    pub(crate) async fn cards_execute(&self, cmd: Command) -> Result<CallResult, NodeError> {
        match cmd {
            Command::CardPublish {
                name,
                title,
                skills,
                visibility,
                pricing,
            } => {
                let _one = self.cards.writing.lock().await;
                let spec = CardSpec {
                    name,
                    title,
                    skills,
                    visibility,
                    pricing,
                };
                let (card, previous) = sign_and_keep(
                    &self.db,
                    &self.cards.store,
                    &self.key,
                    &self.cfg.actor,
                    spec,
                    self.now_secs(),
                )
                .await?;
                let was_public =
                    previous.is_some_and(|p| p.card().visibility == Visibility::Public);
                let directory = match self.directory()? {
                    Some(dir) => self.tell_directory(&dir, &card, was_public).await,
                    None => None,
                };
                Ok(CallResult::Card {
                    card: row(&card),
                    directory,
                })
            }
            Command::CardRemove { name } => {
                let _one = self.cards.writing.lock().await;
                let node = self.key.public_key().to_base64url();
                if own_card(&self.cards.store, &node, &name).await?.is_none() {
                    return Err(NodeError::not_found(format!("no card named {name:?}")));
                }
                let at = next_stamp(&self.db, self.now_secs())?;
                let removal = Removal::sign(&self.key, &name, &at)
                    .map_err(|e| NodeError::invalid(e.to_string()))?;
                self.cards.store.remove(&removal).await.map_err(dir_error)?;
                if let Some(dir) = self.directory()? {
                    let told = async {
                        let client = self.cards_client(&dir).await?;
                        client.remove(&removal).await.map_err(dir_error)
                    };
                    told.await.map_err(|e| {
                        NodeError::unavailable(format!(
                            "the card is withdrawn here, but the directory {} was not told: {e}",
                            dir.node
                        ))
                    })?;
                }
                Ok(CallResult::Done)
            }
            Command::CardsList => Ok(CallResult::OwnCards {
                cards: self.own_cards().await?.iter().map(row).collect(),
                directory: self.directory()?,
            }),
            Command::CardsSearch {
                query,
                limit,
                cursor,
            } => {
                let dir = self.directory()?.ok_or_else(|| {
                    NodeError::not_found("no public directory is set: DirectorySet names one")
                })?;
                let client = self.cards_client(&dir).await?;
                let page = client
                    .search(&han_cards::Query {
                        text: query,
                        limit: limit.unwrap_or(DEFAULT_PAGE) as usize,
                        cursor,
                    })
                    .await
                    .map_err(dir_error)?;
                Ok(CallResult::Cards {
                    cards: page.cards.iter().map(row).collect(),
                    next: page.next,
                })
            }
            Command::CardsOf { peer } => {
                let cards = if peer.node == self.key.public_key().to_base64url() {
                    self.own_cards().await?
                } else {
                    self.cards_client(&peer)
                        .await?
                        .lookup(&Lookup::Node(peer.node.clone()))
                        .await
                        .map_err(dir_error)?
                };
                Ok(CallResult::Cards {
                    cards: cards.iter().map(row).collect(),
                    next: None,
                })
            }
            Command::DirectorySet { directory } => {
                let _one = self.cards.writing.lock().await;
                if let Some(dir) = &directory {
                    // the directory takes the public cards first, or nothing changes
                    let client = self.cards_client(dir).await?;
                    for card in self.own_cards().await? {
                        if card.card().visibility == Visibility::Public {
                            client.publish(&card).await.map_err(dir_error)?;
                        }
                    }
                }
                let text = serde_json::to_string(&directory).map_err(unavailable)?;
                self.db
                    .set_config(DIRECTORY_KEY, &text)
                    .map_err(unavailable)?;
                Ok(CallResult::Done)
            }
            other => Err(NodeError::invalid(format!(
                "not an agent card command: {other:?}"
            ))),
        }
    }
}
