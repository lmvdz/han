//! Who may see a card: the owner's trust book decides, card by card.
//!
//! The owner's node applies this to its own cards, with its own book, for the node a connection proved:
//!
//! | visibility | who sees it                                                                  |
//! |------------|------------------------------------------------------------------------------|
//! | `private`  | the owner's own devices (level `own`)                                        |
//! | `contacts` | own devices, and contacts whose level allows [`Action::Find`]                |
//! | `group`    | own devices, and peers the group predicate admits whose level allows `Find`  |
//! | `public`   | own devices, and anyone whose level allows `Find` (strangers are `public`)  |
//!
//! A blocked peer sees nothing, whatever the card says: `blocked` allows nothing.

use han_trust::{Action, OWN, TrustBook, Verdict};

use crate::card::{AgentCard, SignedCard, Visibility};

/// Whether `peer` shares a group with the owner for `card`'s purposes: the owner's node knows its spaces and their
/// members, this crate does not.
pub type InGroup<'a> = &'a dyn Fn(&str, &AgentCard) -> bool;

/// A group predicate for an owner with no groups.
pub fn no_groups(_peer: &str, _card: &AgentCard) -> bool {
    false
}

/// Whether the peer whose connection proved `peer` may see `card`, by the owner's `book`.
pub fn may_see(book: &TrustBook, peer: &str, card: &AgentCard, in_group: InGroup<'_>) -> bool {
    let decision = book.decide(peer, Action::Find);
    if decision.level == OWN {
        return true;
    }
    if decision.verdict != Verdict::Allow {
        return false;
    }
    match card.visibility {
        Visibility::Private => false,
        Visibility::Contacts => decision.actor.is_some(),
        Visibility::Group => in_group(peer, card),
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
