//! Passkey presence (DECISIONS-g2, P-18): the backend of a node nobody sits at, such as a cloud node.
//!
//! There is no prompt on the device. The person holds a WebAuthn passkey on a phone or laptop; the node
//! builds the entry an approval or governance act needs, computes its challenge (the hash of the whole
//! entry, P-18), and hands a face what `navigator.credentials.get` needs. The face returns the assertion;
//! the node checks it against its own actor's profile with the same pure function Policy runs, rewrites a
//! high-S signature to low-S, embeds it and signs the entry with its device key. The node can compute a
//! challenge but cannot answer one: the passkey's private key never leaves the authenticator.
//!
//! The same assertion unlocks a face connection (SR-108) over [`unlock_challenge`].

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use han_core::base64url;
use han_core::json::Value;
use han_core::policy::presence::{self as rules, normalize_der};
use han_core::policy::{ActorKind, KeyStatus, KeyView, ProfileView};
use sha2::{Digest, Sha256};

pub use han_core::policy::presence::Presence;

use crate::PresenceError;

/// The domain prefix of a face unlock's challenge.
pub const UNLOCK_DOMAIN: &str = "han-unlock-v1\n";

/// A passkey of the person's profile, as a face needs it for `navigator.credentials.get`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Passkey {
    /// Its key id in the profile.
    pub key_id: String,
    /// The WebAuthn credential id (base64url), for `allowCredentials`.
    pub credential_id: String,
    /// The relying party id.
    pub rp_id: String,
}

/// What a face returns from `navigator.credentials.get`, every field base64url as the browser gives it
/// (the signature may be high-S: the node normalizes it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assertion {
    /// The profile key id of the passkey that answered.
    pub key_id: String,
    /// `response.authenticatorData`.
    pub authenticator_data: String,
    /// `response.clientDataJSON`.
    pub client_data_json: String,
    /// `response.signature` (DER).
    pub signature: String,
}

/// A profile as a `state` reply of a profile space shows it (`state.profile`): its kind and keys, for
/// Policy's check, and its valid passkeys, for the face.
#[derive(Clone, Debug)]
pub struct Profile {
    /// What Policy reads of it.
    pub view: ProfileView,
    /// Its valid passkeys, in key id order.
    pub passkeys: Vec<Passkey>,
}

impl Profile {
    /// Reads `state.profile` of a `state` reply. `None` when it is not a profile.
    pub fn from_state(profile: &Value) -> Option<Profile> {
        let kind = match profile.get("actorKind")?.as_str()? {
            "human" => ActorKind::Human,
            "agent" => ActorKind::Agent,
            "service" => ActorKind::Service,
            _ => return None,
        };
        let mut keys = std::collections::BTreeMap::new();
        let mut passkeys = Vec::new();
        for (id, k) in profile.get("keys")?.as_object()? {
            let text = |f: &str| k.get(f).and_then(Value::as_str).map(str::to_owned);
            let status = match text("status")?.as_str() {
                "valid" => KeyStatus::Valid,
                "revoked" => KeyStatus::Revoked,
                _ => return None,
            };
            let view = KeyView {
                status,
                public_key: text("publicKey")?,
                alg: text("alg"),
                rp_id: text("rpId"),
            };
            if status == KeyStatus::Valid
                && rules::is_passkey(&view)
                && let (Some(credential_id), Some(rp_id)) = (text("credentialId"), text("rpId"))
            {
                passkeys.push(Passkey {
                    key_id: id.clone(),
                    credential_id,
                    rp_id,
                });
            }
            keys.insert(id.clone(), view);
        }
        Some(Profile {
            view: ProfileView {
                actor_kind: kind,
                operator: None,
                operator_confirmed: false,
                keys,
            },
            passkeys,
        })
    }
}

/// The challenge of `template` (an entry as the node built it, without `sig`) once its body carries a
/// presence by `key_id` (P-18). `template` must be an object whose `body` is an object.
pub fn challenge_for(template: &Value, key_id: &str) -> Result<[u8; 32], PresenceError> {
    let bad = || PresenceError::Denied("the entry cannot carry a presence".into());
    let mut e = template.clone();
    let Value::Object(m) = &mut e else {
        return Err(bad());
    };
    let Some(Value::Object(body)) = m.get_mut("body") else {
        return Err(bad());
    };
    body.insert(
        "presence".into(),
        Value::Object([("keyId".to_owned(), Value::Str(key_id.to_owned()))].into()),
    );
    rules::challenge_of(&e).ok().flatten().ok_or_else(bad)
}

/// The challenge of a face unlock on the node `node` (its node id), for a connection's random `nonce`.
pub fn unlock_challenge(node: &str, nonce: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(UNLOCK_DOMAIN.as_bytes());
    h.update(node.as_bytes());
    h.update(b"\n");
    h.update(nonce.as_bytes());
    h.finalize().into()
}

/// The presence to embed: `assertion` with its signature made low-S, checked over `challenge` against the
/// valid passkeys of `profile`, as Policy will check it. `new_key` stands in for the profile when the
/// assertion is a new passkey's own proof (`(public_key, rp_id)` of the key being added).
pub fn embed(
    assertion: &Assertion,
    challenge: &[u8; 32],
    profile: &ProfileView,
    new_key: Option<(&str, &str)>,
) -> Result<Presence, PresenceError> {
    let der = base64url::decode(&assertion.signature)
        .ok()
        .and_then(|d| normalize_der(&d))
        .ok_or_else(|| PresenceError::Denied("the passkey's signature is not DER".into()))?;
    let presence = Presence {
        key_id: assertion.key_id.clone(),
        authenticator_data: assertion.authenticator_data.clone(),
        client_data_json: assertion.client_data_json.clone(),
        signature: base64url::encode(&der),
        batch: None,
    };
    let checked = match new_key {
        Some((public_key, rp_id)) => presence
            .check()
            .map_err(|_| "the assertion is malformed")
            .and_then(|()| {
                rules::verify(public_key, rp_id, challenge, &presence).map_or(Ok(()), Err)
            }),
        None => rules::verify_with_profile(profile, challenge, &presence),
    };
    checked.map_err(|why| PresenceError::Denied(why.into()))?;
    Ok(presence)
}

/// Requests that wait for a person's assertion, each used at most once and only until it expires.
pub struct PendingStore<T> {
    items: Mutex<HashMap<String, (T, Instant)>>,
}

impl<T> Default for PendingStore<T> {
    fn default() -> Self {
        PendingStore {
            items: Mutex::new(HashMap::new()),
        }
    }
}

impl<T> PendingStore<T> {
    /// Keeps `item` under `id` for `ttl`; expired items go.
    pub fn insert(&self, id: String, item: T, ttl: Duration) {
        let mut items = self.items.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        items.retain(|_, (_, until)| *until > now);
        items.insert(id, (item, now + ttl));
    }

    /// Takes the item under `id` if it has not expired; it is gone afterwards either way.
    pub fn take(&self, id: &str) -> Option<T> {
        let mut items = self.items.lock().unwrap_or_else(|e| e.into_inner());
        let (item, until) = items.remove(id)?;
        (until > Instant::now()).then_some(item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use han_core::policy::presence::{FLAG_UP, FLAG_UV, client_data_prefix, encode_der};
    use p256::ecdsa::signature::Signer as _;

    const RP: &str = "han.example";

    fn passkey() -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_slice(&[5; 32]).unwrap()
    }

    fn profile(status: &str) -> Profile {
        let pk = base64url::encode(passkey().verifying_key().to_sec1_point(false).as_bytes());
        let v = han_core::json::parse(
            format!(
                r#"{{"actorKind":"human","keys":{{"d1":{{"publicKey":"pk","status":"valid"}},
                "pk1":{{"publicKey":"{pk}","status":"{status}","alg":"webauthn-es256","credentialId":"Y3JlZA","rpId":"{RP}"}}}}}}"#
            )
            .as_bytes(),
        )
        .unwrap();
        Profile::from_state(&v).unwrap()
    }

    /// An authenticator's answer, with a high-S signature as browsers give half the time.
    fn answer(challenge: &[u8; 32], high: bool) -> Assertion {
        let mut ad = Sha256::digest(RP.as_bytes()).to_vec();
        ad.extend_from_slice(&[FLAG_UP | FLAG_UV, 0, 0, 0, 0]);
        let cd = format!(
            "{},\"origin\":\"https://{RP}\"}}",
            client_data_prefix(challenge)
        );
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(cd.as_bytes()));
        let sig: p256::ecdsa::Signature = passkey().sign(&msg);
        let (r, s) = sig.normalize_s().split_bytes();
        let mut s: [u8; 32] = s.into();
        if high {
            // n − s: the other valid signature, which Policy refuses
            const N: [u8; 32] = [
                0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
                0x25, 0x51,
            ];
            let mut borrow = 0i16;
            for i in (0..32).rev() {
                let d = i16::from(N[i]) - i16::from(s[i]) - borrow;
                borrow = i16::from(d < 0);
                s[i] = u8::try_from(d.rem_euclid(256)).unwrap_or(0);
            }
        }
        Assertion {
            key_id: "pk1".into(),
            authenticator_data: base64url::encode(&ad),
            client_data_json: base64url::encode(cd.as_bytes()),
            signature: base64url::encode(&encode_der(&r.into(), &s)),
        }
    }

    fn template() -> Value {
        han_core::json::parse(
            br#"{"v":1,"space":"s1:a.example","kind":"effect.approve","author":"@ada:a.example","keyId":"d1",
            "body":{"proposal":"aa","planDigest":"bb"},"contentHash":"","refs":[],"seen":3,
            "nonce":"abcdefghijklmnopqrstuvwxyz","time":"2026-11-24T10:00:00Z"}"#,
        )
        .unwrap()
    }

    #[test]
    fn a_high_s_answer_is_normalized_and_checked_like_policy() {
        let p = profile("valid");
        assert_eq!(p.passkeys.len(), 1);
        let c = challenge_for(&template(), "pk1").unwrap();
        let low = embed(&answer(&c, false), &c, &p.view, None).unwrap();
        let high = embed(&answer(&c, true), &c, &p.view, None).unwrap();
        assert_eq!(low, high, "one encoding whatever the authenticator chose");
    }

    #[test]
    fn another_challenge_or_a_revoked_passkey_is_refused() {
        let c = challenge_for(&template(), "pk1").unwrap();
        let other = unlock_challenge("node", "nonce");
        assert!(embed(&answer(&other, false), &c, &profile("valid").view, None).is_err());
        assert!(embed(&answer(&c, false), &c, &profile("revoked").view, None).is_err());
        assert!(profile("revoked").passkeys.is_empty());
    }

    #[test]
    fn a_pending_request_is_used_once() {
        let store = PendingStore::default();
        store.insert("a".into(), 1, Duration::from_secs(60));
        assert_eq!(store.take("a"), Some(1));
        assert_eq!(store.take("a"), None);
        store.insert("b".into(), 2, Duration::ZERO);
        assert_eq!(store.take("b"), None, "expired");
    }
}
