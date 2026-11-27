//! Who may see a card: the owner's trust book decides, card by card.
//!
//! The owner's node applies this to its own cards, with its own book and its own groups, for the node a connection
//! proved:
//!
//! | visibility | who sees it                                                                  |
//! |------------|------------------------------------------------------------------------------|
//! | `private`  | the owner's own devices (level `own`)                                        |
//! | `contacts` | own devices, and contacts whose level allows [`Action::Find`]                |
//! | `group`    | own devices, and fellow members of a group whose level allows `Find`         |
//! | `public`   | own devices, and anyone whose level allows `Find` (strangers are `public`)  |
//!
//! A blocked peer sees nothing, whatever the card says: `blocked` allows nothing. A fellow member of a group is at
//! the book's `group` level at least ([`TrustBook::level_of`]).

use han_trust::{Action, OWN, TrustBook, Verdict};
pub use han_trust::{InGroup, no_groups};

use crate::card::{AgentCard, SignedCard, Visibility};

/// Whether the peer whose connection proved `peer` may see `card`, by the owner's `book`; `in_group` tells
/// whether a node is a device of a fellow member of one of the owner's groups.
pub fn may_see(book: &TrustBook, peer: &str, card: &AgentCard, in_group: InGroup<'_>) -> bool {
    let decision = book.decide(peer, Action::Find, in_group);
    if decision.level == OWN {
        return true;
    }
    if decision.verdict != Verdict::Allow {
        return false;
    }
    match card.visibility {
        Visibility::Private => false,
        Visibility::Contacts => decision.actor.is_some(),
        Visibility::Group => in_group(peer),
        Visibility::Public => true,
    }
}

/// The cards of `cards` that `peer` may see, in their order.
pub fn visible_cards<'c>(
    book: &TrustBook,
    peer: &str,
    cards: impl IntoIterator<Item = &'c SignedCard>,
    in_group: InGroup<'_>,
) -> Vec<&'c SignedCard> {
    cards
        .into_iter()
        .filter(|c| may_see(book, peer, c.card(), in_group))
        .collect()
}
