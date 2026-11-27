//! Groups: who shares a space with this node's person, by the keys their connections prove.
//!
//! A group is a HAN space (profiles aside) in which the person holds an owner or member role; its fellow members
//! are the other owners and members, people and agents alike. Their devices are the valid keys of their profiles,
//! read from the space's home as the rest of a profile is (taken as the home says). The trust book puts those
//! nodes at the `group` level at least ([`han_trust::TrustBook::level_of`]), so fellow members' agents work
//! together freely: their requests start on their own, and the space's Policy gates their effects.
//!
//! The judging side (han-talk, the cards service) reads a snapshot here and never waits for the views engine; a
//! background task keeps the snapshot up to date as the spaces' records change, and reads every fellow's profile
//! again after [`PROFILE_TTL`], so a revoked key stops counting.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use han_net::Transport;
use tokio::task::JoinHandle;

use crate::node::Inner;

/// How long a fellow's profile, as read, stands before it is read again.
pub const PROFILE_TTL: Duration = Duration::from_secs(600);

/// A fellow's devices as their profile said, and when it was read (the clock's steady milliseconds).
struct Profile {
    nodes: Vec<String>,
    read_at: u64,
}

#[derive(Default)]
struct State {
    /// The fellow members and the homes their profiles are read at, as the spaces' records say now.
    fellows: BTreeSet<(String, String)>,
    /// What each fellow's profile said, by actor.
    profiles: BTreeMap<String, Profile>,
    /// Actors whose profile is being read.
    reading: HashSet<String>,
}

/// The node ids at the `group` level, and what they come from.
#[derive(Default)]
pub(crate) struct Groups {
    nodes: RwLock<HashSet<String>>,
    state: Mutex<State>,
}

impl Groups {
    /// Whether `node` is a device of a fellow member.
    pub(crate) fn contains(&self, node: &str) -> bool {
        self.nodes
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(node)
    }

    /// The devices of fellow members, sorted.
    pub(crate) fn nodes(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .nodes
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        out.sort();
        out
    }

    /// The membership predicate han-talk and the cards service judge by.
    pub(crate) fn predicate(self: &Arc<Self>) -> Arc<dyn Fn(&str) -> bool + Send + Sync> {
        let groups = Arc::clone(self);
        Arc::new(move |node: &str| groups.contains(node))
    }

    /// Takes the fellows as the records say now; returns those whose profile should be read (never read, or
    /// read more than [`PROFILE_TTL`] ago, and not being read).
    fn set_fellows(&self, fellows: BTreeSet<(String, String)>, now: u64) -> Vec<(String, String)> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ttl = u64::try_from(PROFILE_TTL.as_millis()).unwrap_or(u64::MAX);
        let mut due = Vec::new();
        let mut asked = HashSet::new();
        for (actor, home) in &fellows {
            let fresh = st
                .profiles
                .get(actor)
                .is_some_and(|p| now.saturating_sub(p.read_at) < ttl);
            if !fresh && !st.reading.contains(actor) && asked.insert(actor.clone()) {
                due.push((actor.clone(), home.clone()));
            }
        }
        for (actor, _) in &due {
            st.reading.insert(actor.clone());
        }
        let actors: HashSet<&String> = fellows.iter().map(|(a, _)| a).collect();
        st.profiles.retain(|a, _| actors.contains(a));
        st.fellows = fellows;
        self.publish(&st);
        due
    }

    /// Takes what `actor`'s profile said (`None`: it could not be read; it is asked for again later).
    fn set_profile(&self, actor: &str, nodes: Option<Vec<String>>, now: u64) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.reading.remove(actor);
        let Some(nodes) = nodes else { return };
        if st.fellows.iter().any(|(a, _)| a == actor) {
            st.profiles.insert(
                actor.to_owned(),
                Profile {
                    nodes,
                    read_at: now,
                },
            );
            self.publish(&st);
        }
    }

    fn publish(&self, st: &State) {
        let nodes: HashSet<String> = st
            .fellows
            .iter()
            .filter_map(|(a, _)| st.profiles.get(a))
            .flat_map(|p| p.nodes.iter().cloned())
            .collect();
        *self.nodes.write().unwrap_or_else(PoisonError::into_inner) = nodes;
    }
}

/// Keeps `inner.groups` up to date, until the node is gone: on every change of the spaces' records, and every
/// [`PROFILE_TTL`].
pub(crate) fn spawn_groups<T: Transport>(inner: Weak<Inner<T>>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Some(mut changes) = inner.upgrade().map(|i| i.engine().watch()) else {
            return;
        };
        loop {
            {
                let Some(node) = inner.upgrade() else { return };
                let fellows = node.engine().fellows();
                let now = node.clock.steady_ms();
                for (actor, home) in node.groups.set_fellows(fellows, now) {
                    read_profile(Arc::downgrade(&node), actor, home);
                }
            }
            tokio::select! {
                changed = changes.changed() => if changed.is_err() { return },
                () = tokio::time::sleep(PROFILE_TTL) => {}
            }
        }
    })
}

/// Reads `actor`'s profile from `home` in the background, and takes its devices.
fn read_profile<T: Transport>(inner: Weak<Inner<T>>, actor: String, home: String) {
    tokio::spawn(async move {
        let Some(node) = inner.upgrade() else { return };
        let read = async {
            let client = node.client_for(&home, node.cfg.connect_wait).await.ok()?;
            let items = client.read(&format!("profile:{actor}"), 0).await.ok()?;
            Some(crate::talk::profile_nodes(&items))
        };
        let nodes = read.await;
        if nodes.is_none() {
            tracing::warn!(
                "groups: the profile of {actor} at {home} could not be read; asked again later"
            );
        }
        node.groups
            .set_profile(&actor, nodes, node.clock.steady_ms());
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fellows(pairs: &[(&str, &str)]) -> BTreeSet<(String, String)> {
        pairs
            .iter()
            .map(|(a, h)| ((*a).to_owned(), (*h).to_owned()))
            .collect()
    }

    #[test]
    fn a_fellows_devices_count_while_they_are_a_fellow() {
        let g = Groups::default();
        let due = g.set_fellows(fellows(&[("@b:h", "h"), ("@c:h", "h")]), 0);
        assert_eq!(due.len(), 2, "both profiles are read");
        assert!(
            g.set_fellows(fellows(&[("@b:h", "h")]), 1).is_empty(),
            "not twice at once"
        );
        g.set_profile("@b:h", Some(vec!["nb".into()]), 2);
        // a profile of someone who stopped being a fellow while it was read is dropped
        g.set_profile("@c:h", Some(vec!["nc".into()]), 2);
        assert!(g.contains("nb") && !g.contains("nc"));
        assert_eq!(g.nodes(), ["nb"]);
        // leaving every shared space ends it
        assert!(g.set_fellows(BTreeSet::new(), 3).is_empty());
        assert!(!g.contains("nb"));
    }

    #[test]
    fn a_profile_is_read_again_after_its_ttl_and_a_failed_read_is_retried() {
        let g = Groups::default();
        let one = fellows(&[("@b:h", "h")]);
        g.set_fellows(one.clone(), 0);
        g.set_profile("@b:h", None, 1);
        assert_eq!(
            g.set_fellows(one.clone(), 2).len(),
            1,
            "a failed read is asked again"
        );
        g.set_profile("@b:h", Some(vec!["nb".into()]), 3);
        assert!(g.set_fellows(one.clone(), 4).is_empty(), "fresh");
        let later = 3 + u64::try_from(PROFILE_TTL.as_millis()).unwrap();
        assert_eq!(g.set_fellows(one.clone(), later).len(), 1, "stale");
        assert!(
            g.contains("nb"),
            "the old reading stands until the new one comes"
        );
        g.set_profile("@b:h", Some(vec!["nb2".into()]), later);
        assert!(
            !g.contains("nb") && g.contains("nb2"),
            "a revoked key stops counting"
        );
    }
}
