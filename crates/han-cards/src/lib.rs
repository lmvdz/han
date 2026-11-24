//! `han-cards`: agent cards and the directories that hold them.
//!
//! A person's node describes each of its agents with an [`AgentCard`]: the name `han-talk` messages address, a
//! title, skills, a [`Visibility`] and optional [`Pricing`], signed by the node ([`SignedCard`]). Whether a peer may
//! see a card is the owner's [`han_trust::TrustBook`] decision plus the card's visibility ([`visible_cards`]).
//!
//! Public cards are found in a [`Directory`]: the plug-in point, with a documented contract
//! ([`directory`]), a [`conformance`] suite, and two implementations that pass it, [`MemoryDirectory`] (for
//! embedding) and [`SqliteDirectory`] (persistent, for a self-hosted directory). [`DirectoryService`] serves any
//! directory over a [`han_net::Transport`] and [`DirectoryClient`] reaches one; who may publish and what each
//! reader sees is the service's [`Audience`], so a public directory and a person's own node share one wire.
//!
//! Lookups go by key (a node, an owner) to a directory someone chose; nothing is gossiped across the network.
//! See `docs/cards.md`.

pub mod card;
pub mod conformance;
pub mod directory;
pub mod memory;
pub mod service;
pub mod sqlite;
pub mod visible;

pub use card::{AgentCard, CardError, PriceModel, Pricing, Removal, SignedCard, Visibility};
pub use directory::{DirError, Directory, Lookup, Page, Query};
pub use memory::MemoryDirectory;
pub use service::{Audience, DirectoryClient, DirectoryService, GroupPredicate, OwnerGate};
pub use sqlite::SqliteDirectory;
pub use visible::{may_see, no_groups, visible_cards};

#[cfg(test)]
mod tests;
