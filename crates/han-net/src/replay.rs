//! Replaying a space's log (R-14, the verifier's job): a member's copy of the records of one space is checked
//! against the home's receipt keys and run through Policy again, record by record, with the very profile views
//! each receipt pinned, rebuilt from the profile spaces' own records. Every record the home ordered must be one
//! Policy allows; the fold of them all is the state the space is in.
//!
//! What is checked, for each record in order:
//!
//! 1. the chain: ids, `prev` links, seqs without gaps, receipt times that never go back, every receipt signed by
//!    a home key whose window holds its time ([`check_chain`]);
//! 2. the pinned profiles: for each `actor → seq` of the receipt, the view of `profile:<actor>` at exactly that
//!    seq, from that profile space's verified chain ([`verify_profile_chain`]); a server actor `@:S` is the
//!    home's keys valid at the receipt's time;
//! 3. the entry's signature, under the author's key `keyId` of its pinned view (or a server key);
//! 4. Policy's verdict on the entry against the state so far, with those views and the receipt time: it must
//!    be `allow`, as the home decided;
//! 5. the fold of the record into the state.
//!
//! A profile space the caller cannot supply far enough is reported as missing, not guessed.
//!
//! A replay starts at seq 1 ([`replay_space`]) or after a [`Checkpoint`] the caller trusts
//! ([`replay_space_from`], decision G4.6): its own earlier replay ([`Replay::into_checkpoint`]) or a home's
//! snapshot it verified ([`han_seq::snapshot::Snapshot::verify`]). The records after it must link to it.

use std::collections::BTreeMap;

use han_core::policy::{ActorKind, Ctx, KeyStatus, PolicyEntry, ProfileView, Record, SpaceState};
use han_core::policy::{KeyView, decide, fold, fold_into};
use han_core::types::Seq;
use han_core::{LogRecord, PublicKey};
use han_seq::ServerKey;
use han_seq::snapshot::Checkpoint;
use han_seq::verify::check_chain;

use crate::profile::verify_profile_chain;

/// What went wrong in a replay, with the record it happened at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayError {
    /// The chain itself does not verify.
    Chain(String),
    /// A pinned profile could not be rebuilt: its space is not held far enough (or does not verify).
    Profile {
        /// The record.
        seq: Seq,
        /// The actor.
        actor: String,
        /// The seq the receipt pinned.
        pinned: Seq,
        /// Why.
        why: String,
    },
    /// The entry's signature does not verify under the author's pinned key.
    Signature {
        /// The record.
        seq: Seq,
        /// Why.
        why: String,
    },
    /// Policy does not allow a record the home ordered.
    Decision {
        /// The record.
        seq: Seq,
        /// The entry's kind.
        kind: String,
        /// Its author.
        author: String,
        /// `denied` or `invalid`.
        verdict: String,
        /// Policy's reason.
        reason: String,
    },
    /// The record does not fold.
    Fold {
        /// The record.
        seq: Seq,
        /// Why.
        why: String,
    },
}

impl std::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReplayError::Chain(why) => write!(f, "the chain does not verify: {why}"),
            ReplayError::Profile {
                seq,
                actor,
                pinned,
                why,
            } => write!(
                f,
                "seq {seq}: the profile of {actor} at seq {pinned}: {why}"
            ),
            ReplayError::Signature { seq, why } => write!(f, "seq {seq}: signature: {why}"),
            ReplayError::Decision {
                seq,
                kind,
                author,
                verdict,
                reason,
            } => write!(
                f,
                "seq {seq}: Policy says {verdict} ({reason}) to the {kind} of {author}, which the home ordered"
            ),
            ReplayError::Fold { seq, why } => write!(f, "seq {seq}: fold: {why}"),
        }
    }
}

impl std::error::Error for ReplayError {}

/// A replay that held.
#[derive(Clone, Debug)]
pub struct Replay {
    /// The seq it started after: 0 from seq 1, or the checkpoint's.
    pub from: Seq,
    /// The records replayed.
    pub records: u64,
    /// How many records of each kind.
    pub kinds: BTreeMap<String, u64>,
    /// Each profile view rebuilt, by actor: the seqs pinned.
    pub profiles: BTreeMap<String, Vec<Seq>>,
    /// The state after the last record.
    pub state: SpaceState,
    /// The hash of the last record's receipt.
    pub head: String,
    /// The last record's receipt time.
    pub time: String,
}

impl Replay {
    /// The checkpoint a later replay of the same space can start from.
    pub fn into_checkpoint(self) -> Checkpoint {
        Checkpoint {
            head: self.head,
            time: self.time,
            state: self.state,
        }
    }
}

/// The view of the server actor `@:S`: its keys valid at `time` (seq 0), as a home pins it.
fn server_view(keys: &[ServerKey], time: &str) -> ProfileView {
    ProfileView {
        actor_kind: ActorKind::Service,
        operator: None,
        operator_confirmed: false,
        keys: keys
            .iter()
            .filter(|k| k.covers(time) && k.compromised != Some(true))
            .map(|k| {
                (
                    k.key_id.clone(),
                    KeyView {
                        status: KeyStatus::Valid,
                        public_key: k.public_key.clone(),
                        alg: None,
                        rp_id: None,
                    },
                )
            })
            .collect(),
    }
}

/// Replays `records` (all of one space, from seq 1) under the home's receipt `keys`. `profile_records(actor)`
/// gives the records of `profile:<actor>` the caller holds, from seq 1.
pub fn replay_space(
    records: &[LogRecord],
    keys: &[ServerKey],
    profile_records: impl FnMut(&str) -> Vec<LogRecord>,
) -> Result<Replay, ReplayError> {
    let first = records
        .first()
        .ok_or_else(|| ReplayError::Chain("no records".into()))?;
    if first.receipt.seq != 1 {
        return Err(ReplayError::Chain(
            "the records do not start at seq 1".into(),
        ));
    }
    replay(None, records, keys, profile_records)
}

/// Replays the records of a space after `from`, as [`replay_space`] does after seq `from.seq()`: `records`
/// start at the next seq, the first one's `prev` is `from.head` and its receipt time is not before
/// `from.time`. With no records, the replay is the checkpoint itself.
pub fn replay_space_from(
    from: Checkpoint,
    records: &[LogRecord],
    keys: &[ServerKey],
    profile_records: impl FnMut(&str) -> Vec<LogRecord>,
) -> Result<Replay, ReplayError> {
    if let Some(first) = records.first() {
        if first.receipt.seq != from.seq() + 1 {
            return Err(ReplayError::Chain(format!(
                "the records do not start after the checkpoint at seq {}",
                from.seq()
            )));
        }
        if first.receipt.time < from.time {
            return Err(ReplayError::Chain(format!(
                "seq {}: receipt time before the checkpoint's",
                first.receipt.seq
            )));
        }
        if first.receipt.space != from.state.space {
            return Err(ReplayError::Chain(
                "the records are not of the checkpoint's space".into(),
            ));
        }
    }
    replay(Some(from), records, keys, profile_records)
}

fn replay(
    from: Option<Checkpoint>,
    records: &[LogRecord],
    keys: &[ServerKey],
    mut profile_records: impl FnMut(&str) -> Vec<LogRecord>,
) -> Result<Replay, ReplayError> {
    let first_prev = from.as_ref().map_or("", |cp| cp.head.as_str());
    check_chain(records, keys, first_prev).map_err(ReplayError::Chain)?;
    let start = from.as_ref().map_or(0, Checkpoint::seq);
    let (mut head, mut last_time) = from
        .as_ref()
        .map(|cp| (cp.head.clone(), cp.time.clone()))
        .unwrap_or_default();
    let mut held: BTreeMap<String, Vec<LogRecord>> = BTreeMap::new();
    let mut views: BTreeMap<(String, Seq), ProfileView> = BTreeMap::new();
    let mut kinds: BTreeMap<String, u64> = BTreeMap::new();
    let mut profiles: BTreeMap<String, Vec<Seq>> = BTreeMap::new();
    let mut state: Option<SpaceState> = from.map(|cp| cp.state);
    for rec in records {
        let seq = rec.receipt.seq;
        let time = rec.receipt.time.as_str();
        let mut pinned = BTreeMap::new();
        for (actor, &at) in &rec.receipt.profiles {
            let view = if actor.starts_with("@:") {
                server_view(keys, time)
            } else if let Some(v) = views.get(&(actor.clone(), at)) {
                v.clone()
            } else {
                let all = held
                    .entry(actor.clone())
                    .or_insert_with(|| profile_records(actor));
                let n = usize::try_from(at).unwrap_or(usize::MAX);
                if all.len() < n || n == 0 {
                    return Err(ReplayError::Profile {
                        seq,
                        actor: actor.clone(),
                        pinned: at,
                        why: format!("{} records of its profile space are held", all.len()),
                    });
                }
                let view = verify_profile_chain(actor, keys, &all[..n]).map_err(|why| {
                    ReplayError::Profile {
                        seq,
                        actor: actor.clone(),
                        pinned: at,
                        why,
                    }
                })?;
                profiles.entry(actor.clone()).or_default().push(at);
                let v = view.for_policy();
                views.insert((actor.clone(), at), v.clone());
                v
            };
            pinned.insert(actor.clone(), view);
        }
        let e = &rec.entry;
        let signer = if e.author.starts_with("@:") {
            Some(server_view(keys, time))
        } else {
            pinned.get(&e.author).cloned()
        };
        let public = signer
            .as_ref()
            .and_then(|v| v.keys.get(&e.key_id))
            .filter(|k| k.alg.is_none())
            .and_then(|k| PublicKey::from_base64url(&k.public_key).ok())
            .ok_or_else(|| ReplayError::Signature {
                seq,
                why: format!("no pinned key {} of {}", e.key_id, e.author),
            })?;
        e.verify(&public).map_err(|_| ReplayError::Signature {
            seq,
            why: "the entry's signature does not verify".into(),
        })?;
        let ctx = Ctx::new(time, pinned).map_err(|err| ReplayError::Fold {
            seq,
            why: err.to_string(),
        })?;
        let pe = PolicyEntry::from_entry(e).map_err(|err| ReplayError::Fold {
            seq,
            why: err.to_string(),
        })?;
        let verdict = decide(state.as_ref(), &pe, &ctx);
        if !verdict.is_allow() {
            return Err(ReplayError::Decision {
                seq,
                kind: e.kind.clone(),
                author: e.author.clone(),
                verdict: verdict.code().to_owned(),
                reason: verdict.reason().to_owned(),
            });
        }
        let record = Record::from_log_record(rec).map_err(|err| ReplayError::Fold {
            seq,
            why: err.to_string(),
        })?;
        let folded = match state.as_mut() {
            Some(s) => fold_into(s, &record, &ctx),
            None => fold(None, &record, &ctx).map(|s| {
                state = Some(s);
            }),
        };
        folded.map_err(|err| ReplayError::Fold {
            seq,
            why: err.to_string(),
        })?;
        *kinds.entry(e.kind.clone()).or_default() += 1;
    }
    if let Some(last) = records.last() {
        head = last
            .receipt
            .hash()
            .map_err(|err| ReplayError::Chain(err.to_string()))?;
        last_time.clone_from(&last.receipt.time);
    }
    Ok(Replay {
        from: start,
        records: records.len() as u64,
        kinds,
        profiles,
        state: state.ok_or_else(|| ReplayError::Chain("no records".into()))?,
        head,
        time: last_time,
    })
}
