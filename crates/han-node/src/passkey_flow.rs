//! Passkey presence on the node (P-18, DECISIONS-g2): the two steps of an entry a person's passkey must
//! sign, and the passkey unlock of a face connection (SR-108).
//!
//! 1. A command that needs the person (an approval, a governance entry, a key change, a new passkey) builds
//!    its entry with this device's key, nonce and time, keeps it unsigned for the presence timeout, and
//!    answers `presence_required` with a [`PasskeyRequest`]: one option per valid passkey of the actor's
//!    profile, each with the challenge of the entry carrying that passkey's key id.
//! 2. The face runs `navigator.credentials.get` and sends `PresenceAnswer`. The node checks the assertion
//!    against the profile as Policy will (`han_presence::passkey::embed`, which also makes it low-S), embeds
//!    it, signs with the device key and sends it. Each request is answered once.
//!
//! The node never holds anything that answers a challenge: without the person's passkey, nothing is signed.

use han_core::sign::ENTRY_SIG_DOMAIN;
use han_presence::BackendChoice;
use han_presence::passkey::{
    Assertion, PendingStore, Profile, challenge_for, embed, unlock_challenge,
};

use super::{Node, obj, random_id, s, unavailable};
use crate::api::{
    APPROVAL_NOT_SIGNED, CallResult, NodeError, PasskeyAssertion, PasskeyOption, PasskeyRequest,
    PasskeyUnlock,
};
use crate::presence::NOT_UNLOCKED;
use han_core::json::Value;
use han_core::{base64url, grammar};
use han_net::Transport;
use han_seq::build::{EntrySpec, sign_entry};

/// What waits for a person's passkey.
pub(super) enum Waiting {
    /// An entry, built and unsigned.
    Entry(Box<WaitingEntry>),
    /// Several entries one assertion signs (G4), built and unsigned.
    Batch(Box<WaitingBatch>),
    /// A face unlock, with its challenge.
    Unlock([u8; 32]),
}

/// An entry that waits for its presence.
pub(super) struct WaitingEntry {
    space: String,
    /// The entry minus `sig`, its body without `presence`.
    template: Value,
    content: Option<Value>,
    /// An approval's proposal and plan digest, checked again before it is signed.
    subject: Option<(String, String)>,
    /// A new passkey's own `(publicKey, rpId)`, when it proves itself (the profile has no valid passkey).
    new_key: Option<(String, String)>,
}

/// Entries of one space that wait for one assertion over all of them (G4, `presence.batch`).
pub(super) struct WaitingBatch {
    space: String,
    /// Each entry minus `sig`, its body without `presence`, and its content, in sending order.
    entries: Vec<(Value, Option<Value>)>,
    /// The approvals' proposals and plan digests, checked again before anything is signed.
    subjects: Vec<(String, String)>,
    /// The policy a `policy.set` among them was built on, checked again before anything is signed.
    policy: Option<han_core::policy::PolicyDoc>,
}

/// What a batch of entries asks besides the entries (see [`Node::passkey_begin_batch`]).
pub(super) struct BatchAsk {
    /// What the person confirms, in words.
    pub summary: String,
    /// The approvals' proposals and plan digests.
    pub subjects: Vec<(String, String)>,
    /// The policy a `policy.set` among the entries replaces.
    pub policy: Option<han_core::policy::PolicyDoc>,
}

/// The batch (G4) of `templates` signed by the passkey `key_id`: their own challenges, base64url and ascending,
/// and the challenge of the list, which the one assertion signs.
fn batch_of(
    templates: &[(Value, Option<Value>)],
    key_id: &str,
) -> Result<(Vec<String>, [u8; 32]), NodeError> {
    let mut batch = Vec::with_capacity(templates.len());
    for (t, _) in templates {
        let c = challenge_for(t, key_id).map_err(|e| NodeError::invalid(e.to_string()))?;
        batch.push(base64url::encode(&c));
    }
    batch.sort();
    batch.dedup();
    if batch.len() != templates.len() {
        return Err(NodeError::invalid(
            "two entries of the batch are the same entry",
        ));
    }
    let challenge = han_core::policy::presence::batch_challenge(&batch);
    Ok((batch, challenge))
}

/// The store of what waits, one per node.
pub(super) type Store = PendingStore<Waiting>;

/// The kinds a passkey-bound person's entry needs presence for (P-18), leaving excepted.
pub(super) fn needs_presence(actor: &str, kind: &str, body: &Value) -> bool {
    let leaving = kind == "member.set"
        && body.get("actor").and_then(Value::as_str) == Some(actor)
        && body.get("role").and_then(Value::as_str) == Some("none");
    !leaving
        && matches!(
            kind,
            "effect.approve"
                | "policy.set"
                | "space.move"
                | "agent.unguard"
                | "member.set"
                | "key.add"
                | "key.revoke"
        )
}

impl<T: Transport> Node<T> {
    /// Whether this node takes passkey presence (`presence.backend = passkey`).
    pub(super) fn passkey_backend(&self) -> bool {
        self.presence_now()
            .is_ok_and(|s| s.backend == BackendChoice::Passkey)
    }

    /// The actor's own profile as its home holds it now (its keys, its passkeys). A link that closed under the
    /// read (an idle connection the relay dropped) is tried again on the link's next connection, twice at most;
    /// the home's own refusal is not.
    pub(super) async fn own_profile(&self) -> Result<Profile, NodeError> {
        let inner = &self.inner;
        let actor = &inner.cfg.actor;
        let server = grammar::server_of(actor).unwrap_or_default();
        let mut tries = 0;
        let reply = loop {
            tries += 1;
            let client = inner.client_for(server, inner.cfg.connect_wait).await?;
            match client
                .call("state", obj([("space", s(&format!("profile:{actor}")))]))
                .await
            {
                Ok(r) => break r,
                Err(e) if tries < 3 && retry_read(&e) => {
                    tokio::time::sleep(std::time::Duration::from_millis(500 * tries)).await;
                }
                Err(e) => return Err(unavailable(format!("your profile cannot be read now: {e}"))),
            }
        };
        reply
            .get("state")
            .and_then(|st| st.get("profile"))
            .and_then(Profile::from_state)
            .ok_or_else(|| unavailable("your home answered no profile"))
    }
}

/// Whether a failed read is worth another try: the connection failed, not the home's answer.
fn retry_read(e: &han_net::NetError) -> bool {
    !matches!(e, han_net::NetError::Remote(_))
}

/// What a passkey request asks, besides the entry.
pub(super) struct Ask {
    /// What the person confirms, in words.
    pub summary: String,
    /// An approval's proposal and plan digest, checked again before the entry is signed.
    pub subject: Option<(String, String)>,
    /// A new passkey that proves itself; used only while the profile has no valid passkey.
    pub new_key: Option<Passkey>,
}

impl<T: Transport> Node<T> {
    /// Builds the entry, keeps it, and answers what the passkey must sign.
    pub(super) async fn passkey_begin(
        &self,
        space: &str,
        kind: &str,
        body: Value,
        content: Option<Value>,
        ask: Ask,
    ) -> Result<CallResult, NodeError> {
        let Ask {
            summary,
            subject,
            new_key,
        } = ask;
        let inner = &self.inner;
        let profile = self.own_profile().await?;
        let mut options: Vec<(String, String, String)> = profile
            .passkeys
            .iter()
            .map(|p| (p.key_id.clone(), p.credential_id.clone(), p.rp_id.clone()))
            .collect();
        let new_key = match new_key {
            Some(k) if options.is_empty() => {
                options.push((k.key_id.clone(), k.credential_id.clone(), k.rp_id.clone()));
                Some((k.public_key, k.rp_id))
            }
            _ => None,
        };
        let Some(rp_id) = options.first().map(|o| o.2.clone()) else {
            return Err(NodeError::denied(format!(
                "{APPROVAL_NOT_SIGNED}your profile holds no passkey: add one from a face (PasskeyAdd)"
            )));
        };
        let seen = inner
            .ledger
            .head(space)
            .ok_or_else(|| NodeError::not_found(format!("space {space} is not followed")))?;
        let (mut template, content) = sign_entry(
            EntrySpec {
                space: space.to_owned(),
                kind: kind.to_owned(),
                author: inner.cfg.actor.clone(),
                key_id: inner.cfg.key_id.clone(),
                body,
                content,
                refs: vec![],
                seen,
                time_secs: inner.now_secs(),
            },
            &inner.key,
        )
        .map_err(|e| NodeError::invalid(e.to_string()))?;
        if let Value::Object(m) = &mut template {
            m.remove("sig");
        }
        let mut out = Vec::new();
        for (key_id, credential_id, _) in options.into_iter().filter(|o| o.2 == rp_id) {
            let c =
                challenge_for(&template, &key_id).map_err(|e| NodeError::invalid(e.to_string()))?;
            out.push(PasskeyOption {
                key_id,
                credential_id,
                challenge: base64url::encode(&c),
            });
        }
        let pending = random_id(26);
        inner.passkeys.insert(
            pending.clone(),
            Waiting::Entry(Box::new(WaitingEntry {
                space: space.to_owned(),
                template,
                content,
                subject,
                new_key,
            })),
            inner.cfg.presence_timeout,
        );
        Err(NodeError::passkey_required(
            format!("confirm with your passkey: {summary}"),
            PasskeyRequest {
                pending,
                rp_id,
                options: out,
                summary,
            },
        ))
    }

    /// Builds several entries of `space` (`(kind, body, content)`, in sending order), keeps them, and answers what
    /// the one passkey assertion over all of them must sign (G4): per passkey, the challenge of the batch of the
    /// entries' own challenges with that passkey's key id.
    pub(super) async fn passkey_begin_batch(
        &self,
        space: &str,
        entries: Vec<(&str, Value, Option<Value>)>,
        ask: BatchAsk,
    ) -> Result<CallResult, NodeError> {
        let inner = &self.inner;
        let profile = self.own_profile().await?;
        let Some(rp_id) = profile.passkeys.first().map(|p| p.rp_id.clone()) else {
            return Err(NodeError::denied(format!(
                "{APPROVAL_NOT_SIGNED}your profile holds no passkey: add one from a face (PasskeyAdd)"
            )));
        };
        let seen = inner
            .ledger
            .head(space)
            .ok_or_else(|| NodeError::not_found(format!("space {space} is not followed")))?;
        let mut templates = Vec::with_capacity(entries.len());
        for (kind, body, content) in entries {
            let (mut template, content) = sign_entry(
                EntrySpec {
                    space: space.to_owned(),
                    kind: kind.to_owned(),
                    author: inner.cfg.actor.clone(),
                    key_id: inner.cfg.key_id.clone(),
                    body,
                    content,
                    refs: vec![],
                    seen,
                    time_secs: inner.now_secs(),
                },
                &inner.key,
            )
            .map_err(|e| NodeError::invalid(e.to_string()))?;
            if let Value::Object(m) = &mut template {
                m.remove("sig");
            }
            templates.push((template, content));
        }
        let mut out = Vec::new();
        for p in profile.passkeys.iter().filter(|p| p.rp_id == rp_id) {
            let (_, c) = batch_of(&templates, &p.key_id)?;
            out.push(PasskeyOption {
                key_id: p.key_id.clone(),
                credential_id: p.credential_id.clone(),
                challenge: base64url::encode(&c),
            });
        }
        let pending = random_id(26);
        let BatchAsk {
            summary,
            subjects,
            policy,
        } = ask;
        inner.passkeys.insert(
            pending.clone(),
            Waiting::Batch(Box::new(WaitingBatch {
                space: space.to_owned(),
                entries: templates,
                subjects,
                policy,
            })),
            inner.cfg.presence_timeout,
        );
        Err(NodeError::passkey_required(
            format!("confirm with your passkey: {summary}"),
            PasskeyRequest {
                pending,
                rp_id,
                options: out,
                summary,
            },
        ))
    }

    /// The `PresenceAnswer` of a batch (G4): checks the one assertion against the batch's challenge, embeds it
    /// with the batch in every entry, signs them and sends them in order. Nothing is signed if a proposal or the
    /// policy changed while the person confirmed; sending stops at the first entry refused.
    async fn passkey_answer_batch(
        &self,
        a: PasskeyAssertion,
        w: WaitingBatch,
    ) -> Result<CallResult, NodeError> {
        let inner = &self.inner;
        let WaitingBatch {
            space,
            entries,
            subjects,
            policy,
        } = w;
        let profile = self.own_profile().await?;
        let (batch, challenge) = batch_of(&entries, &a.key_id)?;
        let mut presence = embed(&assertion(&a), &challenge, &profile.view, None)
            .map_err(|e| NodeError::denied(format!("{APPROVAL_NOT_SIGNED}{e}")))?;
        presence.batch = Some(batch);
        for (proposal, digest) in &subjects {
            let still = inner.engine().approval_subject(&space, proposal);
            if !still.is_some_and(|n| n.open && &n.digest == digest) {
                return Err(NodeError::conflict(format!(
                    "the proposal {proposal} changed while you were confirming; nothing was signed"
                )));
            }
        }
        if policy.is_some() && inner.engine().policy_of(&space) != policy {
            return Err(NodeError::conflict(
                "the space's policy changed while you were confirming; nothing was signed",
            ));
        }
        let presence =
            han_core::json::to_value(&presence).map_err(|e| NodeError::invalid(e.to_string()))?;
        let mut signed = Vec::with_capacity(entries.len());
        for (mut template, content) in entries {
            if let Value::Object(m) = &mut template
                && let Some(Value::Object(body)) = m.get_mut("body")
            {
                body.insert("presence".into(), presence.clone());
            }
            let id = han_seq::build::entry_id(&template)
                .map_err(|e| NodeError::invalid(e.to_string()))?;
            let sig = inner.key.sign(format!("{ENTRY_SIG_DOMAIN}{id}").as_bytes());
            if let Value::Object(m) = &mut template {
                m.insert("sig".into(), s(&sig));
            }
            signed.push((template, content));
        }
        let mut out = Vec::with_capacity(signed.len());
        for (entry, content) in signed {
            out.push(self.send_signed(&space, entry, content).await?);
        }
        Ok(CallResult::Entries { entries: out })
    }

    /// `PresenceAnswer`: checks the assertion, embeds it, signs and sends the entry it answers.
    pub(super) async fn passkey_answer(
        &self,
        a: PasskeyAssertion,
    ) -> Result<CallResult, NodeError> {
        let inner = &self.inner;
        let w = match inner.passkeys.take(&a.pending) {
            Some(Waiting::Entry(w)) => w,
            Some(Waiting::Batch(b)) => return self.passkey_answer_batch(a, *b).await,
            _ => {
                return Err(NodeError::not_found(
                    "no such passkey request: it was answered, or it ran out; ask again",
                ));
            }
        };
        let WaitingEntry {
            space,
            mut template,
            content,
            subject,
            new_key,
        } = *w;
        let profile = self.own_profile().await?;
        let challenge =
            challenge_for(&template, &a.key_id).map_err(|e| NodeError::invalid(e.to_string()))?;
        let new_key = new_key.as_ref().filter(|_| profile.passkeys.is_empty());
        let presence = embed(
            &assertion(&a),
            &challenge,
            &profile.view,
            new_key.map(|(k, r)| (k.as_str(), r.as_str())),
        )
        .map_err(|e| NodeError::denied(format!("{APPROVAL_NOT_SIGNED}{e}")))?;
        if let Some((proposal, digest)) = &subject {
            let still = inner.engine().approval_subject(&space, proposal);
            if !still.is_some_and(|n| n.open && &n.digest == digest) {
                return Err(NodeError::conflict(
                    "the proposal changed while you were confirming; nothing was signed",
                ));
            }
        }
        let presence =
            han_core::json::to_value(&presence).map_err(|e| NodeError::invalid(e.to_string()))?;
        if let Value::Object(m) = &mut template
            && let Some(Value::Object(body)) = m.get_mut("body")
        {
            body.insert("presence".into(), presence);
        }
        let id =
            han_seq::build::entry_id(&template).map_err(|e| NodeError::invalid(e.to_string()))?;
        let sig = inner.key.sign(format!("{ENTRY_SIG_DOMAIN}{id}").as_bytes());
        if let Value::Object(m) = &mut template {
            m.insert("sig".into(), s(&sig));
        }
        self.send_signed(&space, template, content).await
    }

    /// A face unlock by passkey (SR-108): the request, or the window once the assertion checks.
    pub(super) async fn passkey_unlock_step(
        &self,
        answer: Option<PasskeyAssertion>,
    ) -> Result<PasskeyUnlock, NodeError> {
        let inner = &self.inner;
        let profile = self.own_profile().await?;
        let Some(a) = answer else {
            let nonce = random_id(26);
            let challenge = unlock_challenge(&self.node_id(), &nonce);
            let rp_id = profile
                .passkeys
                .first()
                .map(|p| p.rp_id.clone())
                .ok_or_else(|| {
                    NodeError::denied(format!(
                        "{NOT_UNLOCKED}your profile holds no passkey: add one from a face (PasskeyAdd)"
                    ))
                })?;
            let pending = random_id(26);
            inner.passkeys.insert(
                pending.clone(),
                Waiting::Unlock(challenge),
                inner.cfg.presence_timeout,
            );
            return Ok(PasskeyUnlock::Request(PasskeyRequest {
                pending,
                options: profile
                    .passkeys
                    .iter()
                    .filter(|p| p.rp_id == rp_id)
                    .map(|p| PasskeyOption {
                        key_id: p.key_id.clone(),
                        credential_id: p.credential_id.clone(),
                        challenge: base64url::encode(&challenge),
                    })
                    .collect(),
                rp_id,
                summary: "unlock this connection to govern and steer".into(),
            }));
        };
        let Some(Waiting::Unlock(challenge)) = inner.passkeys.take(&a.pending) else {
            return Err(NodeError::denied(format!(
                "{NOT_UNLOCKED}no such unlock request: it was answered, or it ran out"
            )));
        };
        embed(&assertion(&a), &challenge, &profile.view, None)
            .map_err(|e| NodeError::denied(format!("{NOT_UNLOCKED}{e}")))?;
        let settings = self.presence_now()?;
        Ok(PasskeyUnlock::Unlocked(
            inner.cfg.unlock_window.unwrap_or(settings.unlock),
        ))
    }
}

/// A new passkey, as `PasskeyAdd` names it.
pub(super) struct Passkey {
    pub key_id: String,
    pub public_key: String,
    pub credential_id: String,
    pub rp_id: String,
}

fn assertion(a: &PasskeyAssertion) -> Assertion {
    Assertion {
        key_id: a.key_id.clone(),
        authenticator_data: a.authenticator_data.clone(),
        client_data_json: a.client_data_json.clone(),
        signature: a.signature.clone(),
    }
}

#[cfg(test)]
mod retry_tests {
    use super::retry_read;
    use han_net::NetError;

    #[test]
    fn a_closed_link_is_read_again_and_the_homes_refusal_is_not() {
        assert!(retry_read(&NetError::Closed("no reply".into())));
        assert!(!retry_read(&NetError::Remote(han_seq::WireError::denied(
            "no"
        ))));
    }
}
