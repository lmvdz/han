//! [`MemoryDirectory`]: the directory in memory, indexed by key, owner and token, for embedding in a node.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Bound;
use std::sync::{Arc, PoisonError, RwLock};

use crate::card::{Removal, SignedCard};
use crate::directory::{
    DEFAULT_CAPACITY, DirError, Directory, Held, Lookup, MAX_LOOKUP, Page, Query, Step,
    publish_step, remove_step, room,
};

type Key = (String, String);

struct Slot {
    time: i64,
    card: Option<Arc<SignedCard>>,
}

#[derive(Default)]
struct State {
    entries: BTreeMap<Key, Slot>,
    by_owner: BTreeSet<(String, String, String)>,
    by_token: HashMap<String, BTreeSet<Key>>,
}

/// A [`Directory`] held in memory: lookups by node walk a key range, lookups by owner an owner index, and a
/// search walks the smallest posting list of its tokens from the cursor.
pub struct MemoryDirectory {
    state: RwLock<State>,
    capacity: usize,
}

impl Default for MemoryDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryDirectory {
    /// An empty directory of [`DEFAULT_CAPACITY`] entries.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }

    /// An empty directory of at most `capacity` entries (cards and tombstones).
    pub fn with_capacity(capacity: usize) -> Self {
        MemoryDirectory {
            state: RwLock::new(State::default()),
            capacity,
        }
    }

    /// The entries held, cards and tombstones.
    pub fn len(&self) -> usize {
        self.read().entries.len()
    }

    /// Whether it holds nothing.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }
}

fn node_range<'a>(
    entries: &'a BTreeMap<Key, Slot>,
    node: &str,
) -> impl Iterator<Item = (&'a Key, &'a Slot)> {
    entries
        .range((node.to_owned(), String::new())..)
        .take_while(move |(k, _)| k.0 == node)
}

impl State {
    fn held(&self, key: &Key) -> Option<Held<'_>> {
        self.entries.get(key).map(|s| Held {
            time: s.time,
            raw: s.card.as_deref().map(SignedCard::as_json),
        })
    }

    /// Makes room for a new key of `node`: evicts the node's oldest tombstone when the node is at its bound.
    fn make_room(&mut self, node: &str, capacity: usize) -> Result<(), DirError> {
        let mut count = 0;
        let mut oldest: Option<(i64, &str)> = None;
        for ((_, name), slot) in node_range(&self.entries, node) {
            count += 1;
            if slot.card.is_none() && oldest.is_none_or(|(t, _)| slot.time < t) {
                oldest = Some((slot.time, name));
            }
        }
        if room(count, oldest.is_some(), self.entries.len(), capacity)? {
            let name = oldest.map(|(_, n)| n.to_owned()).unwrap_or_default();
            self.entries.remove(&(node.to_owned(), name));
        }
        Ok(())
    }

    /// Takes `key`'s card out of the indexes.
    fn unindex(&mut self, key: &Key) {
        let Some(card) = self.entries.get(key).and_then(|s| s.card.clone()) else {
            return;
        };
        let c = card.card();
        self.by_owner
            .remove(&(c.owner.clone(), key.0.clone(), key.1.clone()));
        for t in c.search_tokens() {
            if let Some(set) = self.by_token.get_mut(&t) {
                set.remove(key);
                if set.is_empty() {
                    self.by_token.remove(&t);
                }
            }
        }
    }

    fn put(&mut self, key: Key, time: i64, card: Option<SignedCard>) {
        self.unindex(&key);
        if let Some(card) = &card {
            let c = card.card();
            self.by_owner
                .insert((c.owner.clone(), key.0.clone(), key.1.clone()));
            for t in c.search_tokens() {
                self.by_token.entry(t).or_default().insert(key.clone());
            }
        }
        self.entries.insert(
            key,
            Slot {
                time,
                card: card.map(Arc::new),
            },
        );
    }

    fn live(&self, key: &Key) -> Option<SignedCard> {
        self.entries
            .get(key)
            .and_then(|s| s.card.as_deref().cloned())
    }
}

impl Directory for MemoryDirectory {
    async fn publish(&self, card: &SignedCard) -> Result<bool, DirError> {
        let key: Key = (card.card().node.clone(), card.card().name.clone());
        let mut st = self.write();
        let held = st.held(&key);
        let is_new = held.is_none();
        if publish_step(held, card)? == Step::Keep {
            return Ok(false);
        }
        if is_new {
            st.make_room(&key.0, self.capacity)?;
        }
        st.put(key, card.card().updated_epoch(), Some(card.clone()));
        Ok(true)
    }

    async fn remove(&self, removal: &Removal) -> Result<bool, DirError> {
        let key: Key = (removal.node().to_owned(), removal.name().to_owned());
        let mut st = self.write();
        let held = st.held(&key);
        let is_new = held.is_none();
        let (step, removed) = remove_step(held, removal)?;
        if step == Step::Keep || (is_new && st.make_room(&key.0, self.capacity).is_err()) {
            return Ok(removed);
        }
        st.put(key, removal.at_epoch(), None);
        Ok(removed)
    }

    async fn lookup(&self, key: &Lookup) -> Result<Vec<SignedCard>, DirError> {
        key.check()?;
        let st = self.read();
        Ok(match key {
            Lookup::Node(node) => node_range(&st.entries, node)
                .filter_map(|(_, s)| s.card.as_deref().cloned())
                .collect(),
            Lookup::Owner(owner) => st
                .by_owner
                .range((owner.clone(), String::new(), String::new())..)
                .take_while(|(o, _, _)| o == owner)
                .take(MAX_LOOKUP)
                .filter_map(|(_, node, name)| st.live(&(node.clone(), name.clone())))
                .collect(),
        })
    }

    async fn search(&self, query: &Query) -> Result<Page, DirError> {
        let plan = query.plan()?;
        let st = self.read();
        let from = match &plan.after {
            Some(k) => Bound::Excluded(k.clone()),
            None => Bound::Unbounded,
        };
        let want = plan.limit + 1;
        let cards: Vec<SignedCard> = if plan.tokens.is_empty() {
            st.entries
                .range((from, Bound::Unbounded))
                .filter_map(|(_, s)| s.card.as_deref().cloned())
                .take(want)
                .collect()
        } else {
            let mut lists = Vec::with_capacity(plan.tokens.len());
            for t in &plan.tokens {
                match st.by_token.get(t) {
                    Some(set) => lists.push(set),
                    None => return Ok(Page::from_matches(Vec::new(), plan.limit)),
                }
            }
            lists.sort_by_key(|s| s.len());
            let (driver, rest) = lists
                .split_first()
                .map_or((None, &[][..]), |(d, r)| (Some(*d), r));
            driver
                .into_iter()
                .flat_map(|d| d.range((from.clone(), Bound::Unbounded)))
                .filter(|k| rest.iter().all(|s| s.contains(*k)))
                .filter_map(|k| st.live(k))
                .take(want)
                .collect()
        };
        Ok(Page::from_matches(cards, plan.limit))
    }
}
