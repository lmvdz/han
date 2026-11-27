//! P-18 passkey presence (DECISIONS-g2): a person's approval or governance entry carries a WebAuthn
//! assertion by a passkey of the author's own profile, over a challenge that hashes the whole entry.
//! Pure: the assertion and the pinned profile are all it reads.

use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::body::{Body, PolicyEntry};
use super::doc::{ActorKind, NewRole};
use super::state::Approval;
use super::{Ctx, KeyStatus, KeyView, ProfileView, Verdict};
use crate::base64url;
use crate::error::Error;
use crate::json::{self, Value};
use crate::types::KeyId;

/// The `alg` of a passkey key.
pub const PASSKEY_ALG: &str = "webauthn-es256";
/// The domain prefix of a presence challenge.
pub const PRESENCE_DOMAIN: &str = "han-presence-v1\n";
/// The most bytes `authenticatorData` and `clientDataJSON` may hold.
pub const MAX_ASSERTION_BYTES: usize = 1024;
/// The most bytes a DER signature may hold.
pub const MAX_SIGNATURE_BYTES: usize = 72;
/// The fewest bytes `authenticatorData` holds: the rpId hash, the flags and the counter.
pub const MIN_AUTHENTICATOR_DATA: usize = 37;
/// WebAuthn's user-present flag.
pub const FLAG_UP: u8 = 0x01;
/// WebAuthn's user-verified flag.
pub const FLAG_UV: u8 = 0x04;
/// The domain prefix of a batch challenge: one assertion over several entries' own challenges (G4).
pub const PRESENCE_BATCH_DOMAIN: &str = "han-presence-batch-v1\n";
/// The most entries one batch assertion signs (G4).
pub const MAX_BATCH: usize = 32;

/// (n − 1) / 2 for P-256: the largest low-S `s`, big-endian.
const HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// A WebAuthn assertion by the passkey `key_id` of the author's profile (`han.ts` `Presence`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Presence {
    /// The passkey's key id in the author's profile.
    pub key_id: KeyId,
    /// The authenticator data, base64url.
    pub authenticator_data: String,
    /// The client data the authenticator signed, base64url.
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    /// The DER ECDSA signature, base64url.
    pub signature: String,
    /// G4, a grouped approval: the own challenges (base64url, 32 bytes) of the 2 to [`MAX_BATCH`] entries
    /// this one assertion signs, in strictly ascending order. The assertion is then over
    /// [`batch_challenge`] of this list, and the list must hold this entry's own challenge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<Vec<String>>,
}

impl Presence {
    /// The shape (R-09): a KeyId and canonical base64url of 37–1,024, 1–1,024 and 1–72 bytes.
    pub fn check(&self) -> Result<(), Error> {
        let sized = |s: &str, lo: usize, hi: usize| {
            base64url::decode(s)
                .ok()
                .is_some_and(|b| (lo..=hi).contains(&b.len()))
        };
        let ok = crate::grammar::is_key_id(&self.key_id)
            && sized(
                &self.authenticator_data,
                MIN_AUTHENTICATOR_DATA,
                MAX_ASSERTION_BYTES,
            )
            && sized(&self.client_data_json, 1, MAX_ASSERTION_BYTES)
            && sized(&self.signature, 1, MAX_SIGNATURE_BYTES)
            && self.batch.as_ref().is_none_or(|b| {
                (2..=MAX_BATCH).contains(&b.len())
                    && b.iter().all(|d| sized(d, 32, 32))
                    && b.windows(2).all(|w| w[0] < w[1])
            });
        if ok {
            Ok(())
        } else {
            Err(Error::invalid("body: bad field presence"))
        }
    }

    /// The challenge this assertion signs for an entry whose own challenge is `own`: `own` itself, or for a
    /// batch (G4), [`batch_challenge`] of the list, which must hold `own`.
    pub fn signed_challenge(&self, own: &[u8; 32]) -> Result<[u8; 32], &'static str> {
        match &self.batch {
            None => Ok(*own),
            Some(b) if b.contains(&base64url::encode(own)) => Ok(batch_challenge(b)),
            Some(_) => Err("the batch does not hold this entry"),
        }
    }
}

/// G4: `sha256("han-presence-batch-v1\n" ‖ JCS(batch))`, the challenge one assertion signs for every entry
/// of a grouped approval; `batch` is the entries' own challenges, base64url, ascending.
pub fn batch_challenge(batch: &[String]) -> [u8; 32] {
    let list = Value::Array(batch.iter().map(|d| Value::Str(d.clone())).collect());
    let mut h = Sha256::new();
    h.update(PRESENCE_BATCH_DOMAIN.as_bytes());
    // base64url strings hold no character JCS escapes: the array's JCS is its plain text
    h.update(json::canonicalize(&list).unwrap_or_default());
    h.finalize().into()
}

/// The challenge of the assertion an entry (given as Json) carries:
/// `sha256("han-presence-v1\n" ‖ JCS(entry minus sig, body.presence replaced by {keyId}))`. A
/// vector's `id` is left out. `None` when the entry carries no presence.
pub fn challenge_of(entry: &Value) -> Result<Option<[u8; 32]>, Error> {
    let Some(m) = entry.as_object() else {
        return Ok(None);
    };
    let Some(Value::Object(body)) = m.get("body") else {
        return Ok(None);
    };
    let Some(key_id) = body.get("presence").and_then(|p| p.get("keyId")).cloned() else {
        return Ok(None);
    };
    let mut e = m.clone();
    e.remove("sig");
    e.remove("id");
    let mut b = body.clone();
    b.insert(
        "presence".into(),
        Value::Object([("keyId".to_owned(), key_id)].into_iter().collect()),
    );
    e.insert("body".into(), Value::Object(b));
    Ok(Some(challenge_bytes(&json::canonicalize(&Value::Object(
        e,
    ))?)))
}

/// SHA-256 of the domain prefix and `jcs`, the JCS of the entry as [`challenge_of`] prepares it.
pub fn challenge_bytes(jcs: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PRESENCE_DOMAIN.as_bytes());
    h.update(jcs);
    h.finalize().into()
}

/// The bytes `clientDataJSON` must begin with for `challenge`.
pub fn client_data_prefix(challenge: &[u8; 32]) -> String {
    format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\"",
        base64url::encode(challenge)
    )
}

/// `(r, s)` of a strict DER ECDSA signature: a SEQUENCE of two minimal positive INTEGERs with
/// short-form lengths and nothing after, each at most 32 bytes once its sign byte is dropped.
pub fn parse_der(sig: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    if sig.len() < 8 || sig[0] != 0x30 || usize::from(sig[1]) != sig.len() - 2 || sig[1] >= 0x80 {
        return None;
    }
    let mut out = [[0u8; 32]; 2];
    let mut i = 2;
    for slot in &mut out {
        if i + 2 > sig.len() || sig[i] != 0x02 {
            return None;
        }
        let n = usize::from(sig[i + 1]);
        if n == 0 || n >= 0x80 || i + 2 + n > sig.len() {
            return None;
        }
        let v = &sig[i + 2..i + 2 + n];
        if v[0] & 0x80 != 0 || (n > 1 && v[0] == 0 && v[1] & 0x80 == 0) {
            return None; // negative, or not minimal
        }
        let v = if v[0] == 0 { &v[1..] } else { v };
        if v.len() > 32 {
            return None;
        }
        slot[32 - v.len()..].copy_from_slice(v);
        i += 2 + n;
    }
    (i == sig.len()).then_some((out[0], out[1]))
}

/// The DER encoding of `(r, s)` (big-endian, 32 bytes each): minimal positive INTEGERs.
pub fn encode_der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let int = |v: &[u8; 32]| {
        let start = v.iter().position(|b| *b != 0).unwrap_or(31);
        let mut out = vec![0x02];
        let body = &v[start..];
        let pad = body[0] & 0x80 != 0;
        out.push(u8::try_from(body.len() + usize::from(pad)).unwrap_or(0));
        if pad {
            out.push(0);
        }
        out.extend_from_slice(body);
        out
    };
    let (r, s) = (int(r), int(s));
    let mut out = vec![0x30, u8::try_from(r.len() + s.len()).unwrap_or(0)];
    out.extend(r);
    out.extend(s);
    out
}

/// A strict-DER signature with `s` replaced by `n − s` when it is high: what a node does to an
/// authenticator's signature before it embeds it (both verify; only low-S is accepted). `None` if
/// `sig` is not strict DER of an in-range signature.
pub fn normalize_der(sig: &[u8]) -> Option<Vec<u8>> {
    let (r, s) = parse_der(sig)?;
    let low = Signature::from_scalars(r, s).ok()?.normalize_s();
    let (r, s) = low.split_bytes();
    let (mut r32, mut s32) = ([0u8; 32], [0u8; 32]);
    r32.copy_from_slice(&r);
    s32.copy_from_slice(&s);
    Some(encode_der(&r32, &s32))
}

/// Checks `presence` against the valid passkeys of `profile` over `challenge`, as step 3a does: for a
/// node that verifies an assertion before it signs, and for a face unlock (SR-108).
pub fn verify_with_profile(
    profile: &ProfileView,
    challenge: &[u8; 32],
    presence: &Presence,
) -> Result<(), &'static str> {
    presence.check().map_err(|_| "the assertion is malformed")?;
    let key = profile
        .keys
        .get(&presence.key_id)
        .filter(|k| k.status == KeyStatus::Valid)
        .and_then(passkey_of)
        .ok_or("presence names no valid passkey of the author")?;
    verify(key.0, key.1, challenge, presence).map_or(Ok(()), Err)
}

/// The passkey a key view describes, if it is one: `(publicKey, rpId)`.
fn passkey_of(k: &KeyView) -> Option<(&str, &str)> {
    (k.alg.as_deref() == Some(PASSKEY_ALG)).then(|| {
        (
            k.public_key.as_str(),
            k.rp_id.as_deref().unwrap_or_default(),
        )
    })
}

/// Whether a key view is a passkey.
pub fn is_passkey(k: &KeyView) -> bool {
    passkey_of(k).is_some()
}

/// P-18: a human whose profile holds a passkey, valid or revoked.
pub fn passkey_bound(p: &ProfileView) -> bool {
    p.actor_kind == ActorKind::Human && p.keys.values().any(is_passkey)
}

/// `None` if `presence` is an assertion by the passkey (`public_key`, `rp_id`) over `challenge`;
/// otherwise why not. The shape was checked with the body.
pub fn verify(
    public_key: &str,
    rp_id: &str,
    challenge: &[u8; 32],
    presence: &Presence,
) -> Option<&'static str> {
    let decode = |s: &str| base64url::decode(s).unwrap_or_default();
    let (pk, ad, cd, sig) = (
        decode(public_key),
        decode(&presence.authenticator_data),
        decode(&presence.client_data_json),
        decode(&presence.signature),
    );
    if pk.len() != 65 || pk[0] != 4 {
        return Some("the passkey's public key is not a P-256 point");
    }
    let Ok(key) = VerifyingKey::from_sec1_bytes(&pk) else {
        return Some("the passkey's public key is not a P-256 point");
    };
    if ad.len() < MIN_AUTHENTICATOR_DATA {
        return Some("authenticatorData is too short");
    }
    if ad[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return Some("authenticatorData is for another rpId");
    }
    if ad[32] & FLAG_UP == 0 {
        return Some("the user was not present (UP)");
    }
    if ad[32] & FLAG_UV == 0 {
        return Some("the user was not verified (UV)");
    }
    if !cd.starts_with(client_data_prefix(challenge).as_bytes()) {
        return Some("clientDataJSON is not a webauthn.get over this entry");
    }
    let Some((r, s)) = parse_der(&sig) else {
        return Some("signature is not strict DER");
    };
    let Ok(signature) = Signature::from_scalars(r, s) else {
        return Some("signature out of range");
    };
    if s > HALF_N {
        return Some("signature is not low-S");
    }
    let mut msg = ad;
    msg.extend_from_slice(&Sha256::digest(&cd));
    key.verify(&msg, &signature)
        .err()
        .map(|_| "signature does not verify")
}

/// The body's presence, if the kind takes one.
pub fn presence_of(body: &Body) -> Option<&Presence> {
    match body {
        Body::MemberSet(b) => b.presence.as_ref(),
        Body::PolicySet(b) => b.presence.as_ref(),
        Body::KeyAdd(b) => b.presence.as_ref(),
        Body::KeyRevoke(b) => b.presence.as_ref(),
        Body::Approve(b) => b.presence.as_ref(),
        Body::SpaceMove(b) => b.presence.as_ref(),
        Body::AgentUnguard(b) => b.presence.as_ref(),
        _ => None,
    }
}

/// P-18: whether a passkey-bound author's entry needs presence: approvals and governance, but not
/// leaving.
pub fn needs_presence(entry: &PolicyEntry, author: &ProfileView) -> bool {
    let governs = match &entry.body {
        Body::MemberSet(b) => !(b.actor == entry.author && b.role == NewRole::None),
        Body::Approve(_)
        | Body::PolicySet(_)
        | Body::SpaceMove(_)
        | Body::AgentUnguard(_)
        | Body::KeyAdd(_)
        | Body::KeyRevoke(_) => true,
        _ => false,
    };
    governs && passkey_bound(author)
}

/// P-18, common step 3a: a passkey signs no entry; a passkey-bound author's approval or governance
/// carries a valid assertion; a passkey is added with the assertion of a valid one, or of itself
/// while the profile has none. `None` when the entry passes.
pub(super) fn check(entry: &PolicyEntry, ctx: &Ctx) -> Option<Verdict> {
    let deny = |why: String| Some(Verdict::Denied(why));
    let p = ctx.profile(&entry.author)?;
    if p.keys.get(&entry.key_id).is_some_and(is_passkey) {
        return deny("a passkey signs no entry (R-12)".into());
    }
    let new_passkey = match &entry.body {
        Body::KeyAdd(b) if b.alg.is_some() && !entry.author.starts_with("@:") => Some(b),
        _ => None,
    };
    let Some(presence) = presence_of(&entry.body) else {
        return (needs_presence(entry, p) || new_passkey.is_some())
            .then(|| Verdict::Denied("a passkey assertion is required (P-18)".into()));
    };
    let mut valid = p
        .keys
        .iter()
        .filter(|(_, k)| k.status == KeyStatus::Valid)
        .filter_map(|(id, k)| passkey_of(k).map(|pk| (id, pk)));
    let (public_key, rp_id) = match new_passkey {
        Some(b) if b.key_id == presence.key_id => {
            if valid.next().is_some() {
                return deny("a new passkey needs the assertion of a valid one (P-18)".into());
            }
            (
                b.public_key.as_str(),
                b.rp_id.as_deref().unwrap_or_default(),
            )
        }
        _ => match valid.find(|(id, _)| **id == presence.key_id) {
            Some((_, pk)) => pk,
            None => return deny("presence names no valid passkey of the author (P-18)".into()),
        },
    };
    let Some(own) = entry.presence_challenge else {
        return deny("presence: the entry's challenge is unknown (P-18)".into());
    };
    let challenge = match presence.signed_challenge(&own) {
        Ok(c) => c,
        Err(why) => return deny(format!("presence: {why} (G4)")),
    };
    verify(public_key, rp_id, &challenge, presence)
        .map(|why| Verdict::Denied(format!("presence: {why} (P-18)")))
}

/// P-18, E3: an approval counts at a claim only while the passkey it was made with is valid in its
/// author's profile pinned for the claim, or, made without one, while its author is not
/// passkey-bound.
pub(super) fn holds(ctx: &Ctx, a: &Approval) -> bool {
    let Some(p) = ctx.profile(&a.author) else {
        return false;
    };
    match &a.presence {
        Some(k) => p
            .keys
            .get(k)
            .is_some_and(|k| is_passkey(k) && k.status == KeyStatus::Valid),
        None => !passkey_bound(p),
    }
}
