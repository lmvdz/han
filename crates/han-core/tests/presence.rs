//! P-18 passkey presence (DECISIONS-g2) on real keys: entries signed by an Ed25519 device key as a
//! node signs them, assertions made by a P-256 passkey as an authenticator makes them.
//!
//! * A node holding only its device key cannot produce an approval Policy accepts: neither with no
//!   assertion, nor with one by a P-256 key of its own making.
//! * The passkey's assertion over the exact entry is accepted; the same assertion on a different
//!   plan, or on a fresh entry for the same plan, is denied.

use std::collections::BTreeMap;

use han_core::base64url;
use han_core::ids::{content_hash, json_digest};
use han_core::json::{self, Value};
use han_core::policy::presence::{
    self, FLAG_UP, FLAG_UV, Presence, client_data_prefix, encode_der, normalize_der, parse_der,
};
use han_core::policy::{
    ActorKind, Ctx, KeyStatus, KeyView, PolicyEntry, ProfileView, Record, SpaceState, Verdict,
    decide, fold,
};
use han_core::{Entry, SigningKey};
use p256::ecdsa::signature::Signer as _;
use sha2::{Digest, Sha256};

const SPACE: &str = "s1:a.localhost";
const OWNER: &str = "@ada:a.localhost";
const BOB: &str = "@bob:a.localhost";
const EXEC: &str = "@git:a.localhost";
const RP: &str = "han.example";
const TIME: &str = "2026-11-24T10:00:00Z";

fn obj(members: &[(&str, Value)]) -> Value {
    Value::Object(
        members
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
    )
}

fn s(x: &str) -> Value {
    Value::Str(x.to_owned())
}

fn device(n: u8) -> SigningKey {
    SigningKey::from_seed([n; 32])
}

/// A person's passkey: its P-256 key and its view in the profile.
struct Passkey {
    key: p256::ecdsa::SigningKey,
}

impl Passkey {
    fn new(n: u8) -> Self {
        Passkey {
            key: p256::ecdsa::SigningKey::from_slice(&[n; 32]).expect("a scalar"),
        }
    }

    fn public_key(&self) -> String {
        base64url::encode(self.key.verifying_key().to_sec1_point(false).as_bytes())
    }

    fn view(&self, status: KeyStatus) -> KeyView {
        KeyView {
            status,
            public_key: self.public_key(),
            alg: Some(presence::PASSKEY_ALG.into()),
            rp_id: Some(RP.into()),
        }
    }

    /// What `navigator.credentials.get` returns for `challenge`, as the node embeds it (low-S).
    fn assert(&self, key_id: &str, challenge: &[u8; 32]) -> Presence {
        let mut ad = Sha256::digest(RP.as_bytes()).to_vec();
        ad.push(FLAG_UP | FLAG_UV);
        ad.extend_from_slice(&[0, 0, 0, 0]);
        let cd = format!(
            "{},\"origin\":\"https://{RP}\",\"crossOrigin\":false}}",
            client_data_prefix(challenge)
        );
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(cd.as_bytes()));
        let sig: p256::ecdsa::Signature = self.key.sign(&msg);
        let (r, s) = sig.split_bytes();
        let der = encode_der(&r.into(), &s.into());
        Presence {
            key_id: key_id.into(),
            authenticator_data: base64url::encode(&ad),
            client_data_json: base64url::encode(cd.as_bytes()),
            signature: base64url::encode(&normalize_der(&der).expect("strict DER")),
            batch: None,
        }
    }
}

fn human(keys: BTreeMap<String, KeyView>) -> ProfileView {
    ProfileView {
        actor_kind: ActorKind::Human,
        operator: None,
        operator_confirmed: false,
        keys,
    }
}

fn ed25519(k: &SigningKey) -> KeyView {
    KeyView {
        status: KeyStatus::Valid,
        public_key: k.public_key().to_base64url(),
        alg: None,
        rp_id: None,
    }
}

/// The world: Ada (owner, device key `d1`, passkey `pk1`), Bob and the executor (members).
struct World {
    passkey: Passkey,
    state: Option<SpaceState>,
    seq: u64,
    profiles: BTreeMap<String, ProfileView>,
}

impl World {
    fn new() -> World {
        let passkey = Passkey::new(7);
        let keys = |id: &str, k: &SigningKey| BTreeMap::from([(id.to_owned(), ed25519(k))]);
        let mut ada_keys = keys("d1", &device(1));
        ada_keys.insert("pk1".into(), passkey.view(KeyStatus::Valid));
        let profiles = BTreeMap::from([
            (OWNER.to_owned(), human(ada_keys)),
            (BOB.to_owned(), human(keys("d1", &device(2)))),
            (EXEC.to_owned(), human(keys("d1", &device(3)))),
        ]);
        let mut w = World {
            passkey,
            state: None,
            seq: 0,
            profiles,
        };
        // space.create needs no presence (P-18); Ada's grants that follow do.
        let policy = obj(&[
            ("visibility", s("members")),
            ("join", s("invite")),
            ("membersMayInvite", Value::Bool(false)),
            ("allowAgents", s("any")),
            (
                "approvals",
                Value::Array(vec![obj(&[
                    ("action", s("*")),
                    ("approvers", Value::Array(vec![s("owner")])),
                ])]),
            ),
            ("separateApprover", Value::Bool(false)),
            ("budget", Value::Null),
            ("maxDelegationDepth", Value::Int(4)),
            ("minDurability", s("local")),
            ("launchWindow", Value::Int(30)),
            ("extensionsMinRole", s("member")),
            (
                "sessions",
                obj(&[
                    ("watch", s("member")),
                    ("read", s("member")),
                    ("steer", s("owner")),
                    ("modes", Value::Array(vec![s("auto"), s("guarded")])),
                ]),
            ),
            ("servers", obj(&[("deny", Value::Array(vec![]))])),
        ]);
        let create = w.entry(
            OWNER,
            "d1",
            "space.create",
            obj(&[("policy", policy)]),
            Some(obj(&[("name", s("s1"))])),
        );
        w.append(&create, &device(1));
        for actor in [BOB, EXEC] {
            let mut ms = w.entry(
                OWNER,
                "d1",
                "member.set",
                obj(&[("actor", s(actor)), ("role", s("member"))]),
                None,
            );
            let challenge = challenge(&mut ms, "pk1");
            set_presence(&mut ms, w.passkey.assert("pk1", &challenge));
            w.append(&ms, &device(1));
        }
        w
    }

    fn ctx(&self) -> Ctx {
        Ctx::new(TIME, self.profiles.clone()).expect("a time")
    }

    /// An unsigned entry as a node builds it, with a nonce of its own.
    fn entry(
        &self,
        author: &str,
        key_id: &str,
        kind: &str,
        body: Value,
        content: Option<Value>,
    ) -> Entry {
        let nonce: String = format!("{:a>26}", format!("n{}", self.seq + 1))
            .chars()
            .map(|c| {
                if c.is_ascii_digit() {
                    (b'b' + c as u8 - b'0') as char
                } else {
                    c
                }
            })
            .collect();
        Entry {
            v: 1,
            space: SPACE.into(),
            kind: kind.into(),
            author: author.into(),
            key_id: key_id.into(),
            body: han_core::Body::parse(kind, &body).expect("a body"),
            content_hash: content_hash(content.as_ref()).expect("a hash"),
            refs: vec![],
            seen: self.seq,
            nonce,
            time: TIME.into(),
            sig: String::new(),
        }
    }

    /// Signs `e` with the device key, checks it as the Log would, and asks Policy.
    fn decide(&self, e: &mut Entry, device: &SigningKey) -> Verdict {
        e.sign(device).expect("signed");
        e.validate().expect("a well-formed entry");
        e.verify(&device.public_key())
            .expect("the device's signature");
        let pe = PolicyEntry::from_entry(e).expect("Policy reads it");
        decide(self.state.as_ref(), &pe, &self.ctx())
    }

    fn append(&mut self, e: &Entry, device: &SigningKey) {
        let mut e = e.clone();
        assert_eq!(self.decide(&mut e, device), Verdict::Allow, "{}", e.kind);
        self.seq += 1;
        let record = Record {
            entry: PolicyEntry::from_entry(&e).expect("Policy reads it"),
            id: e.id().expect("an id"),
            seq: self.seq,
            time: TIME.into(),
        };
        self.state = Some(fold(self.state.as_ref(), &record, &self.ctx()).expect("fold"));
    }

    fn propose(&mut self, plan: &str) -> (String, String) {
        let digest =
            json_digest(&obj(&[("action", s("git.push")), ("target", s(plan))])).expect("a digest");
        let body = obj(&[
            ("executor", s(EXEC)),
            ("action", s("git.push")),
            ("planDigest", s(&digest)),
            ("repeatable", Value::Bool(false)),
        ]);
        let plan = obj(&[(
            "plan",
            obj(&[("action", s("git.push")), ("target", s(plan))]),
        )]);
        let mut e = self.entry(BOB, "d1", "effect.propose", body, Some(plan));
        e.sign(&device(2)).expect("signed");
        let id = e.id().expect("an id");
        self.append(&e, &device(2));
        (id, digest)
    }

    fn approve(&self, proposal: &str, digest: &str) -> Entry {
        self.entry(
            OWNER,
            "d1",
            "effect.approve",
            obj(&[("proposal", s(proposal)), ("planDigest", s(digest))]),
            None,
        )
    }
}

/// The challenge of `e` with a presence by `key_id`, as the node computes it (P-18).
fn challenge(e: &mut Entry, key_id: &str) -> [u8; 32] {
    set_presence(
        e,
        Presence {
            key_id: key_id.into(),
            authenticator_data: String::new(),
            client_data_json: String::new(),
            signature: String::new(),
            batch: None,
        },
    );
    presence::challenge_of(&json::to_value(&*e).expect("Json"))
        .expect("JCS")
        .expect("a presence")
}

fn set_presence(e: &mut Entry, p: Presence) {
    match &mut e.body {
        han_core::Body::Approve(b) => b.presence = Some(p),
        han_core::Body::MemberSet(b) => b.presence = Some(p),
        other => panic!("no presence on {other:?}"),
    }
}

#[test]
fn a_node_with_only_its_device_key_cannot_approve() {
    let mut w = World::new();
    let (proposal, digest) = w.propose("refs/heads/main");
    let ada = device(1);

    // The node signs with Ada's device key and asks for nothing more.
    let mut alone = w.approve(&proposal, &digest);
    let v = w.decide(&mut alone, &ada);
    assert!(
        matches!(&v, Verdict::Denied(r) if r.contains("assertion is required")),
        "{v:?}"
    );

    // It makes a P-256 key of its own and asserts with it under the passkey's key id.
    let forged = Passkey::new(9);
    let mut e = w.approve(&proposal, &digest);
    let c = challenge(&mut e, "pk1");
    set_presence(&mut e, forged.assert("pk1", &c));
    let v = w.decide(&mut e, &ada);
    assert!(
        matches!(&v, Verdict::Denied(r) if r.contains("does not verify")),
        "{v:?}"
    );

    // Or under a key id of its own, which the profile does not hold.
    let mut e = w.approve(&proposal, &digest);
    let c = challenge(&mut e, "pk9");
    set_presence(&mut e, forged.assert("pk9", &c));
    let v = w.decide(&mut e, &ada);
    assert!(
        matches!(&v, Verdict::Denied(r) if r.contains("no valid passkey")),
        "{v:?}"
    );
    // A passkey never signs the entry itself.
    let mut e = w.approve(&proposal, &digest);
    e.key_id = "pk1".into();
    let pe = PolicyEntry::from_value(&json::to_value(&e).expect("Json")).expect("Policy reads it");
    let v = decide(w.state.as_ref(), &pe, &w.ctx());
    assert!(
        matches!(&v, Verdict::Denied(r) if r.contains("signs no entry")),
        "{v:?}"
    );
}

#[test]
fn the_passkey_approves_the_exact_plan_and_nothing_else() {
    let mut w = World::new();
    let (p1, d1) = w.propose("refs/heads/main");
    let (p2, d2) = w.propose("refs/heads/release");
    let ada = device(1);

    let mut a1 = w.approve(&p1, &d1);
    let c = challenge(&mut a1, "pk1");
    let assertion = w.passkey.assert("pk1", &c);
    set_presence(&mut a1, assertion.clone());
    assert_eq!(w.decide(&mut a1.clone(), &ada), Verdict::Allow);

    // The same assertion on a different plan.
    let mut other = w.approve(&p2, &d2);
    set_presence(&mut other, assertion.clone());
    let v = w.decide(&mut other, &ada);
    assert!(
        matches!(&v, Verdict::Denied(r) if r.contains("not a webauthn.get over this entry")),
        "{v:?}"
    );

    // The same assertion on a fresh entry for the same plan (another nonce): replay is refused too.
    let mut again = w.approve(&p1, &d1);
    again.nonce = "zzzzzzzzzzzzzzzzzzzzzzzzzz".into();
    set_presence(&mut again, assertion.clone());
    let v = w.decide(&mut again, &ada);
    assert!(
        matches!(&v, Verdict::Denied(r) if r.contains("not a webauthn.get over this entry")),
        "{v:?}"
    );

    // A high-S encoding of the same signature (still valid ECDSA) is refused: one encoding only.
    let (r, s) = parse_der(&base64url::decode(&assertion.signature).expect("b64")).expect("DER");
    let n_minus_s = n_minus(&s);
    let mut flipped = a1.clone();
    set_presence(
        &mut flipped,
        Presence {
            signature: base64url::encode(&encode_der(&r, &n_minus_s)),
            ..assertion.clone()
        },
    );
    let v = w.decide(&mut flipped, &ada);
    assert!(
        matches!(&v, Verdict::Denied(r) if r.contains("low-S")),
        "{v:?}"
    );

    // The real one appends, and the state records the passkey E3 re-checks at the claim.
    w.append(&a1, &ada);
    let st = w.state.as_ref().expect("a state");
    assert_eq!(
        st.effects[&p1].approvals[0].presence.as_deref(),
        Some("pk1")
    );
}

/// `n − s` for the P-256 group order `n`, big-endian.
fn n_minus(s: &[u8; 32]) -> [u8; 32] {
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(N[i]) - i16::from(s[i]) - borrow;
        borrow = i16::from(d < 0);
        out[i] = u8::try_from(d.rem_euclid(256)).unwrap_or(0);
    }
    out
}
