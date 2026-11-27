//! Snapshots (decision G4.1–G4.6): the folded state of a space at a seq, bound to the hash chain, so that a
//! home reopens and a verifier replays from there instead of from seq 1.
//!
//! * A [`Checkpoint`] is a state its holder trusts: the state after record `state.head`, the hash of that
//!   record's receipt (the `prev` of the next record) and that receipt's time. A verifier gets one from its
//!   own earlier replay, or from a [`Snapshot`] it verified.
//! * A [`Snapshot`] is a home's signed statement of a checkpoint: "the fold of the chain whose record `seq`
//!   has receipt hash `head` is the state whose JCS hashes to `stateHash`". It is signed with a receipt key of
//!   the home ([`SNAPSHOT_SIG_DOMAIN`]), so whoever trusts the home's receipts can check it; a snapshot that
//!   does not equal the fold of its chain is, with the chain, a portable proof against the home.
//!
//! The log stays the authority (R-04: no compaction): a snapshot never replaces a record, and a full replay
//! from seq 1 is always possible.

use han_core::json;
use han_core::policy::SpaceState;
use han_core::types::Seq;
use han_core::{PublicKey, SigningKey, ids};
use serde::{Deserialize, Serialize};

use crate::identity::ServerKey;

/// Domain prefix of a snapshot signature.
pub const SNAPSHOT_SIG_DOMAIN: &str = "han-snapshot-v1\n";

/// A state its holder trusts as the fold of a chain through `state.head`. As JSON it is what a member keeps
/// between replays (`han replay --checkpoint`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// The hash of the receipt of record `state.head`: the `prev` the next record must carry.
    pub head: String,
    /// The receipt time of record `state.head`: the next receipt's time is not earlier (R-03a).
    pub time: String,
    /// The state after record `state.head`.
    pub state: SpaceState,
}

impl Checkpoint {
    /// The seq it is the state after.
    pub fn seq(&self) -> Seq {
        self.state.head
    }
}

/// What a snapshot signature covers, besides the state itself (which it covers through `stateHash`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SnapshotHeader {
    /// The space.
    pub space: String,
    /// The seq the state is after.
    pub seq: Seq,
    /// The hash of the receipt at `seq`.
    pub head: String,
    /// The receipt time at `seq`.
    pub time: String,
    /// Lowercase hex SHA-256 of the JCS of the state.
    pub state_hash: String,
    /// The server that signed it.
    pub home: String,
    /// The id of its receipt key that signed it.
    pub home_key: String,
    /// The signature, base64url: over [`SNAPSHOT_SIG_DOMAIN`] and the fields above, one per line.
    pub sig: String,
}

impl SnapshotHeader {
    fn message(&self) -> Vec<u8> {
        format!(
            "{SNAPSHOT_SIG_DOMAIN}{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.space, self.seq, self.head, self.time, self.state_hash, self.home, self.home_key
        )
        .into_bytes()
    }

    /// Checks the signature under `keys` (the home's published receipt keys) and that the key's window
    /// holds the snapshot's time and the key is not known compromised.
    fn verify(&self, keys: &[ServerKey]) -> Result<(), String> {
        let key = keys
            .iter()
            .find(|k| {
                k.key_id == self.home_key && k.covers(&self.time) && k.compromised != Some(true)
            })
            .and_then(|k| PublicKey::from_base64url(&k.public_key).ok())
            .ok_or("no published key of the home covers the snapshot")?;
        key.verify(&self.message(), &self.sig)
            .map_err(|_| "the snapshot signature does not verify".to_owned())
    }

    fn check_state(&self, state: &SpaceState) -> Result<(), String> {
        if state.space != self.space || state.head != self.seq || self.seq == 0 {
            return Err("the state is not the space's state at the snapshot's seq".into());
        }
        Ok(())
    }
}

/// A home's signed snapshot of a space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// The signed header.
    pub header: SnapshotHeader,
    /// The state.
    pub state: SpaceState,
}

/// The JCS bytes of a state.
fn state_jcs(state: &SpaceState) -> Result<Vec<u8>, String> {
    let v = json::to_value(state).map_err(|e| e.to_string())?;
    json::canonicalize(&v).map_err(|e| e.to_string())
}

/// The signed header of the state whose JCS is `jcs`, after the record whose receipt hashes to `head`.
fn signed_header(
    state: &SpaceState,
    head: &str,
    time: &str,
    jcs: &[u8],
    home: &str,
    key_id: &str,
    key: &SigningKey,
) -> SnapshotHeader {
    let mut header = SnapshotHeader {
        space: state.space.clone(),
        seq: state.head,
        head: head.to_owned(),
        time: time.to_owned(),
        state_hash: ids::sha256_hex(jcs),
        home: home.to_owned(),
        home_key: key_id.to_owned(),
        sig: String::new(),
    };
    header.sig = key.sign(&header.message());
    header
}

impl Snapshot {
    /// Signs `cp` as server `home` with its receipt key `key_id`.
    pub fn sign(
        cp: &Checkpoint,
        home: &str,
        key_id: &str,
        key: &SigningKey,
    ) -> Result<Snapshot, String> {
        let jcs = state_jcs(&cp.state)?;
        Ok(Snapshot {
            header: signed_header(&cp.state, &cp.head, &cp.time, &jcs, home, key_id, key),
            state: cp.state.clone(),
        })
    }

    /// The checks of decision G4.3: the signature under the home's `keys`, the state hash, and that the state
    /// is the space's at the snapshot's seq. What it yields is a checkpoint to replay from.
    pub fn verify(self, keys: &[ServerKey]) -> Result<Checkpoint, String> {
        self.header.verify(keys)?;
        self.header.check_state(&self.state)?;
        if ids::sha256_hex(&state_jcs(&self.state)?) != self.header.state_hash {
            return Err("the state does not hash to stateHash".into());
        }
        Ok(Checkpoint {
            head: self.header.head,
            time: self.header.time,
            state: self.state,
        })
    }

    /// Signs `state` (after the record whose receipt hashes to `head`, at `time`) and encodes the snapshot:
    /// its header as JSON, a newline, and the JCS of the state (which is what `stateHash` hashes, so a reader
    /// checks it on the bytes as received).
    pub fn sign_encoded(
        state: &SpaceState,
        head: &str,
        time: &str,
        home: &str,
        key_id: &str,
        key: &SigningKey,
    ) -> Result<Vec<u8>, String> {
        let jcs = state_jcs(state)?;
        let header = signed_header(state, head, time, &jcs, home, key_id, key);
        let mut out = serde_json::to_vec(&header).map_err(|e| e.to_string())?;
        out.push(b'\n');
        out.extend(jcs);
        Ok(out)
    }

    /// Decodes [`Snapshot::sign_encoded`]'s bytes and verifies them as [`Snapshot::verify`] does, hashing the
    /// state bytes as received.
    pub fn decode_verified(bytes: &[u8], keys: &[ServerKey]) -> Result<Checkpoint, String> {
        let cut = bytes
            .iter()
            .position(|b| *b == b'\n')
            .ok_or("no snapshot header")?;
        let header: SnapshotHeader =
            serde_json::from_slice(&bytes[..cut]).map_err(|e| format!("snapshot header: {e}"))?;
        let jcs = &bytes[cut + 1..];
        header.verify(keys)?;
        if ids::sha256_hex(jcs) != header.state_hash {
            return Err("the state does not hash to stateHash".into());
        }
        let state: SpaceState =
            serde_json::from_slice(jcs).map_err(|e| format!("snapshot state: {e}"))?;
        header.check_state(&state)?;
        Ok(Checkpoint {
            head: header.head,
            time: header.time,
            state,
        })
    }
}
