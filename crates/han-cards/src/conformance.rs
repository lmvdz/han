//! The conformance suite of the [`Directory`] contract. Every implementation in this crate passes it; another
//! implementation runs it from its own tests:
//!
//! ```ignore
//! han_cards::conformance::run(|capacity| MyDirectory::new(capacity)).await.unwrap();
//! ```
//!
//! `make(capacity)` returns an empty directory holding at most `capacity` entries. Keys are fixed seeds and times
//! are fixed, so a run is deterministic.

use han_core::SigningKey;

use crate::card::{AgentCard, PriceModel, Pricing, Removal, SignedCard, VERSION, Visibility};
use crate::directory::{
    DEFAULT_CAPACITY, DirError, Directory, Lookup, MAX_ENTRIES_PER_NODE, MAX_LOOKUP, MAX_PAGE,
    Query,
};

macro_rules! ensure {
    ($cond:expr, $($msg:tt)+) => {
        if !$cond {
            return Err(format!($($msg)+));
        }
    };
}

/// The key of test node `i`.
pub fn node_key(i: u8) -> SigningKey {
    SigningKey::from_seed([i; 32])
}

/// The node id of test node `i`.
pub fn node_id(i: u8) -> String {
    node_key(i).public_key().to_base64url()
}

/// A HAN Time `t` minutes after 2026-01-01T00:00:00Z, `t` under 28 days.
pub fn minute(t: u32) -> String {
    let (d, h, m) = (t / 1440, (t / 60) % 24, t % 60);
    format!("2026-01-{:02}T{h:02}:{m:02}:00Z", d + 1)
}

/// An unsigned public card of test node `i`.
pub fn test_card(i: u8, name: &str, title: &str, skills: &[&str], t: u32) -> AgentCard {
    AgentCard {
        v: VERSION,
        owner: format!("@owner{i}:example.org"),
        node: node_id(i),
        name: name.to_owned(),
        title: title.to_owned(),
        skills: skills.iter().map(|s| (*s).to_owned()).collect(),
        visibility: Visibility::Public,
        pricing: Some(Pricing {
            model: PriceModel::Free,
            price_micros: None,
            currency: None,
        }),
        updated: minute(t),
    }
}

/// [`test_card`], signed.
pub fn signed(i: u8, name: &str, title: &str, skills: &[&str], t: u32) -> SignedCard {
    // Test inputs are in grammar and node `i`'s key signs node `i`'s card.
    test_card(i, name, title, skills, t)
        .sign(&node_key(i))
        .unwrap_or_else(|e| panic!("test card: {e}"))
}

fn removal(i: u8, name: &str, t: u32) -> Removal {
    Removal::sign(&node_key(i), name, &minute(t)).unwrap_or_else(|e| panic!("test removal: {e}"))
}

fn ok<T>(r: Result<T, DirError>, what: &str) -> Result<T, String> {
    r.map_err(|e| format!("{what}: {e}"))
}

fn names(cards: &[SignedCard]) -> Vec<String> {
    cards.iter().map(|c| c.card().name.clone()).collect()
}

/// Runs every case against fresh directories from `make`. The first failure is the error.
pub async fn run<D: Directory, F: Fn(usize) -> D>(make: F) -> Result<(), String> {
    publish_and_lookup(&make(DEFAULT_CAPACITY)).await?;
    newer_replaces(&make(DEFAULT_CAPACITY)).await?;
    removal_leaves_a_tombstone(&make(DEFAULT_CAPACITY)).await?;
    search_matches_every_token(&make(DEFAULT_CAPACITY)).await?;
    pages_cover_the_matches_once(&make(DEFAULT_CAPACITY)).await?;
    owner_lookup_is_bounded(&make(DEFAULT_CAPACITY)).await?;
    per_node_bound(&make(DEFAULT_CAPACITY)).await?;
    capacity(&make(3)).await?;
    invalid_requests(&make(DEFAULT_CAPACITY)).await?;
    Ok(())
}

async fn publish_and_lookup<D: Directory>(d: &D) -> Result<(), String> {
    // A card with a member this version does not know: kept, byte for byte.
    let mut v = test_card(1, "reviewer", "Code reviewer", &["rust", "review"], 1);
    v.owner = "@sam:example.org".into();
    let mut value = han_core::json::to_value(&v).map_err(|e| e.to_string())?;
    if let han_core::Value::Object(m) = &mut value {
        m.insert("languages".into(), han_core::Value::Str("en".into()));
        let body = han_core::json::canonicalize(&value).map_err(|e| e.to_string())?;
        let sig = node_key(1).sign(&[crate::card::CARD_SIG_DOMAIN.as_bytes(), &body].concat());
        if let han_core::Value::Object(m) = &mut value {
            m.insert("sig".into(), han_core::Value::Str(sig));
        }
    }
    let extended = SignedCard::from_value(&value).map_err(|e| format!("extended card: {e}"))?;
    ensure!(
        ok(d.publish(&extended).await, "publish")?,
        "a new card changes the directory"
    );
    ensure!(
        !ok(d.publish(&extended).await, "republish")?,
        "the identical card again is a no-op"
    );
    let other = signed(1, "writer", "Writer", &["docs"], 1);
    ok(d.publish(&other).await, "publish")?;
    ok(
        d.publish(&signed(2, "reviewer", "Other", &[], 1)).await,
        "publish",
    )?;

    let by_node = ok(d.lookup(&Lookup::Node(node_id(1))).await, "lookup node")?;
    ensure!(
        names(&by_node) == ["reviewer", "writer"],
        "lookup by node: the node's cards in name order, got {:?}",
        names(&by_node)
    );
    ensure!(
        by_node[0].as_json() == extended.as_json(),
        "a card comes back byte for byte, unknown members included"
    );
    let by_owner = ok(
        d.lookup(&Lookup::Owner("@sam:example.org".into())).await,
        "lookup owner",
    )?;
    ensure!(
        by_owner.len() == 1 && by_owner[0].as_json() == extended.as_json(),
        "lookup by owner finds the cards claiming it"
    );
    let none = ok(d.lookup(&Lookup::Node(node_id(9))).await, "lookup unknown")?;
    ensure!(none.is_empty(), "an unknown node has no cards");
    Ok(())
}

async fn newer_replaces<D: Directory>(d: &D) -> Result<(), String> {
    ok(
        d.publish(&signed(1, "a", "Old title", &["alpha"], 10))
            .await,
        "publish",
    )?;
    let same_time = signed(1, "a", "Other title", &["beta"], 10);
    ensure!(
        d.publish(&same_time).await == Err(DirError::Stale),
        "a different card at the same time is stale"
    );
    ensure!(
        d.publish(&signed(1, "a", "Older", &[], 9)).await == Err(DirError::Stale),
        "an older card is stale"
    );
    let newer = signed(1, "a", "New title", &["beta"], 11);
    ensure!(
        ok(d.publish(&newer).await, "newer")?,
        "a newer card replaces"
    );
    let held = ok(d.lookup(&Lookup::Node(node_id(1))).await, "lookup")?;
    ensure!(held == vec![newer], "only the newer card is held");
    let old = ok(d.search(&Query::new("alpha", 10)).await, "search")?;
    ensure!(
        old.cards.is_empty(),
        "the replaced card's tokens no longer match"
    );
    let new = ok(d.search(&Query::new("beta", 10)).await, "search")?;
    ensure!(new.cards.len() == 1, "the new card's tokens match");
    Ok(())
}

async fn removal_leaves_a_tombstone<D: Directory>(d: &D) -> Result<(), String> {
    let card = signed(1, "a", "Agent", &["gamma"], 20);
    ok(d.publish(&card).await, "publish")?;
    ensure!(
        d.remove(&removal(1, "a", 19)).await == Err(DirError::Stale),
        "a removal before the card's time is stale"
    );
    ensure!(
        ok(d.remove(&removal(1, "a", 20)).await, "remove")?,
        "a removal at the card's time removes it"
    );
    ensure!(
        ok(d.lookup(&Lookup::Node(node_id(1))).await, "lookup")?.is_empty(),
        "a removed card is not looked up"
    );
    ensure!(
        ok(d.search(&Query::new("gamma", 10)).await, "search")?
            .cards
            .is_empty(),
        "a removed card is not found"
    );
    ensure!(
        d.publish(&card).await == Err(DirError::Stale),
        "the removed card can't be published again"
    );
    ensure!(
        !ok(d.remove(&removal(1, "a", 20)).await, "remove again")?,
        "removing a tombstone again is a no-op"
    );
    ensure!(
        !ok(d.remove(&removal(1, "never", 5)).await, "remove unknown")?,
        "removing an unknown card removes nothing"
    );
    ensure!(
        d.publish(&signed(1, "never", "Late", &[], 4)).await == Err(DirError::Stale),
        "a removal of an unknown key bars older cards"
    );
    ensure!(
        ok(d.publish(&signed(1, "a", "Back", &[], 21)).await, "newer")?,
        "a newer card after a removal is published"
    );
    Ok(())
}

async fn search_matches_every_token<D: Directory>(d: &D) -> Result<(), String> {
    ok(
        d.publish(&signed(
            1,
            "a",
            "Rust code reviewer",
            &["rust", "code-review"],
            1,
        ))
        .await,
        "p",
    )?;
    ok(
        d.publish(&signed(2, "b", "Go reviewer", &["go"], 1)).await,
        "p",
    )?;
    ok(
        d.publish(&signed(3, "c", "Translator", &["c++", "fr-en"], 1))
            .await,
        "p",
    )?;
    let hits = |q: &'static str| async move {
        ok(d.search(&Query::new(q, 10)).await, q).map(|p| {
            p.cards
                .iter()
                .map(|c| c.card().name.clone())
                .collect::<Vec<_>>()
        })
    };
    let mut ab = vec!["a".to_owned(), "b".to_owned()];
    ab.sort_by_key(|n| if n == "a" { node_id(1) } else { node_id(2) });
    ensure!(
        hits("reviewer").await? == ab,
        "a title token matches, in key order"
    );
    ensure!(
        hits("REVIEWER rust").await? == ["a"],
        "every token must match, case-insensitively"
    );
    ensure!(hits("review").await? == ["a"], "skill parts are tokens");
    ensure!(hits("c++").await? == ["c"], "+ and # belong to tokens");
    ensure!(
        hits("reviewer python").await?.is_empty(),
        "a missing token matches nothing"
    );
    ensure!(
        hits("").await?.len() == 3,
        "a query with no tokens matches every card"
    );
    Ok(())
}

async fn pages_cover_the_matches_once<D: Directory>(d: &D) -> Result<(), String> {
    let mut want = Vec::new();
    for i in 1..=5u8 {
        for n in 0..9 {
            let skills: &[&str] = if n % 3 == 0 { &["even"] } else { &["odd"] };
            let c = signed(i, &format!("agent-{n}"), "Paged agent", skills, 1);
            ok(d.publish(&c).await, "publish")?;
            if n % 3 == 0 {
                want.push(c.key().0.to_owned() + c.key().1);
            }
        }
    }
    want.sort();
    for limit in [1, 2, 4, 15, 16] {
        let mut got = Vec::new();
        let mut q = Some(Query::new("agent even", limit));
        while let Some(query) = q {
            let page = ok(d.search(&query).await, "page")?;
            ensure!(
                page.cards.len() <= limit,
                "a page holds at most limit cards"
            );
            ensure!(
                page.next.is_none() || page.cards.len() == limit,
                "only a full page has a next"
            );
            got.extend(page.cards.iter().map(|c| c.key().0.to_owned() + c.key().1));
            q = query.after(&page);
        }
        ensure!(
            got == want,
            "pages of {limit} cover every match once, in key order"
        );
    }
    Ok(())
}

async fn owner_lookup_is_bounded<D: Directory>(d: &D) -> Result<(), String> {
    for i in 1..=4u8 {
        for n in 0..60 {
            let mut c = test_card(i, &format!("n{n:02}"), "Claimed", &[], 1);
            c.owner = "@popular:example.org".into();
            let c = c.sign(&node_key(i)).map_err(|e| e.to_string())?;
            ok(d.publish(&c).await, "publish")?;
        }
    }
    let got = ok(
        d.lookup(&Lookup::Owner("@popular:example.org".into()))
            .await,
        "lookup",
    )?;
    ensure!(
        got.len() == MAX_LOOKUP,
        "a lookup by owner returns at most MAX_LOOKUP cards"
    );
    ensure!(
        got.windows(2).all(|w| w[0].key() < w[1].key()),
        "in key order"
    );
    let page = ok(d.search(&Query::new("claimed", 10_000)).await, "big page")?;
    ensure!(
        page.cards.len() == MAX_PAGE && page.next.is_some(),
        "a limit over MAX_PAGE is MAX_PAGE"
    );
    Ok(())
}

async fn per_node_bound<D: Directory>(d: &D) -> Result<(), String> {
    for n in 0..MAX_ENTRIES_PER_NODE {
        ok(
            d.publish(&signed(1, &format!("n{n:03}"), "Full", &[], 1))
                .await,
            "fill",
        )?;
    }
    ensure!(
        matches!(
            d.publish(&signed(1, "extra", "One more", &[], 1)).await,
            Err(DirError::Limit(_))
        ),
        "a node at its bound can't add a card"
    );
    ensure!(
        ok(
            d.publish(&signed(1, "n000", "Updated", &[], 2)).await,
            "update"
        )?,
        "a node at its bound can update a card"
    );
    ok(d.remove(&removal(1, "n005", 3)).await, "remove")?;
    ok(d.remove(&removal(1, "n007", 2)).await, "remove")?;
    ensure!(
        ok(
            d.publish(&signed(1, "extra", "One more", &[], 4)).await,
            "after removal"
        )?,
        "a new card evicts the node's oldest tombstone"
    );
    // n005's tombstone (time 3) stays: its old card is stale. n007's (time 2) went: its old card is a new key,
    // which evicts n005's tombstone in turn.
    ensure!(
        d.publish(&signed(1, "n005", "Full", &[], 1)).await == Err(DirError::Stale),
        "the newer tombstone was kept"
    );
    ensure!(
        ok(
            d.publish(&signed(1, "n007", "Full", &[], 1)).await,
            "evicted"
        )?,
        "the oldest tombstone was the one evicted"
    );
    ensure!(
        ok(
            d.publish(&signed(2, "other", "Other node", &[], 1)).await,
            "other node"
        )?,
        "the bound is per node"
    );
    Ok(())
}

async fn capacity<D: Directory>(d: &D) -> Result<(), String> {
    for i in 1..=3u8 {
        ok(d.publish(&signed(i, "a", "Fits", &[], 1)).await, "fill")?;
    }
    ensure!(
        d.publish(&signed(4, "a", "Too many", &[], 1)).await == Err(DirError::Full),
        "a full directory takes no new key"
    );
    ensure!(
        ok(
            d.publish(&signed(1, "a", "Still fits", &[], 2)).await,
            "update"
        )?,
        "a full directory takes updates"
    );
    ensure!(
        !ok(d.remove(&removal(4, "a", 1)).await, "remove unknown")?,
        "a full directory refuses no removal"
    );
    Ok(())
}

async fn invalid_requests<D: Directory>(d: &D) -> Result<(), String> {
    fn invalid<T>(r: Result<T, DirError>) -> bool {
        matches!(r, Err(DirError::Invalid(_)))
    }
    ensure!(
        invalid(d.search(&Query::new("a", 0)).await),
        "limit 0 is invalid"
    );
    ensure!(
        invalid(d.search(&Query::new("a b c d e f g h i", 5)).await),
        "nine tokens are too many"
    );
    ensure!(
        invalid(d.search(&Query::new(&"x".repeat(33), 5)).await),
        "a 33-byte token is too long"
    );
    let mut q = Query::new("a", 5);
    q.cursor = Some("nonsense".into());
    ensure!(invalid(d.search(&q).await), "a malformed cursor is invalid");
    ensure!(
        invalid(d.lookup(&Lookup::Node("sam".into())).await),
        "a lookup of a non-node is invalid"
    );
    ensure!(
        invalid(d.lookup(&Lookup::Owner("sam".into())).await),
        "a lookup of a non-actor is invalid"
    );
    Ok(())
}
