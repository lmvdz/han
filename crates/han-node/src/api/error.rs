//! The closed set of errors, mirroring the protocol's verdicts (PLAN section 5).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The start of the message of a `denied` error when a person did not confirm an approval on the device (the
/// presence check was cancelled, timed out, failed or does not exist). Faces show what follows it as is.
pub const APPROVAL_NOT_SIGNED: &str = "approval not signed: ";

/// Why a call or a view failed. The set is closed: new failures map onto one of these.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, thiserror::Error)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum NodeError {
    /// Policy, authentication or the peer filter refused it; retrying the same thing is pointless.
    #[error("denied: {message}")]
    Denied {
        /// Free text, never normative.
        message: String,
    },
    /// The request is malformed, or names something that is not valid.
    #[error("invalid: {message}")]
    Invalid {
        /// Free text.
        message: String,
    },
    /// There is no such space, session, task or proposal, or this device may not know of it.
    #[error("not_found: {message}")]
    NotFound {
        /// Free text.
        message: String,
    },
    /// The device cannot do it now (no route to the home, a rate limit, a role that is not running); the
    /// same request later may work.
    #[error("unavailable: {message}")]
    Unavailable {
        /// Free text.
        message: String,
        /// When waiting helps, how long.
        #[ts(type = "number | null")]
        retry_after_ms: Option<u64>,
        /// What the request waits for, when it is state that is on its way (a space still syncing).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pending: Option<Pending>,
    },
    /// The command governs or steers, and nobody has confirmed their presence on this connection (or the
    /// confirmation ran out). Unlock the connection (`RpcClient::unlock`: the device asks the person) and send
    /// it again. A face does this on its own; a process that cannot be at the device never gets past it.
    ///
    /// With `passkey` (P-18, a node on the passkey backend): the entry is built and waits for the person's
    /// passkey. The face runs `navigator.credentials.get` with one of the options and sends the assertion
    /// with `PresenceAnswer` (or, for an unlock, `unlock` with it); nothing is signed until then.
    #[error("presence_required: {message}")]
    PresenceRequired {
        /// Free text.
        message: String,
        /// What the passkey must sign, when the node takes passkey presence.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        passkey: Option<PasskeyRequest>,
    },
    /// The thing is in a state that rules the request out (a task already closed, a space already followed).
    #[error("conflict: {message}")]
    Conflict {
        /// Free text.
        message: String,
    },
}

/// State a request needs that has not arrived yet: waiting, not retrying the request unchanged, is what helps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "what", rename_all = "snake_case")]
pub enum Pending {
    /// The first records of a followed space have not arrived from its home.
    Space {
        /// The space.
        space: String,
    },
    /// A session of a followed space is not known yet, or this node's watch of its stream is not up.
    Session {
        /// The space.
        space: String,
        /// The session.
        session: String,
    },
    /// The profile of an actor (its operator, its keys) has not arrived from the actor's home.
    Profile {
        /// The actor.
        actor: String,
    },
}

/// What a face needs for `navigator.credentials.get` (P-18): one option per valid passkey of the person's
/// profile, each with its own challenge (the challenge binds which passkey signs). Use `rp_id` and
/// `userVerification: "required"`, with `allowCredentials` holding the chosen option's credential id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PasskeyRequest {
    /// The request to answer, used once, until the presence timeout.
    pub pending: String,
    /// The relying party id of the passkeys.
    pub rp_id: String,
    /// The passkeys that may answer.
    pub options: Vec<PasskeyOption>,
    /// What the person confirms, in words (the action, the target, the short plan digest).
    pub summary: String,
}

/// One passkey that may answer a [`PasskeyRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PasskeyOption {
    /// Its key id in the profile.
    pub key_id: String,
    /// The WebAuthn credential id, base64url.
    pub credential_id: String,
    /// The challenge for this passkey, base64url (32 bytes).
    pub challenge: String,
}

/// A face's answer to a [`PasskeyRequest`]: what `navigator.credentials.get` returned for one option, every
/// byte string base64url (the signature as the authenticator gave it; the node makes it low-S). It is the
/// `PresenceAnswer` command's content, and the `passkey` member of an `unlock` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PasskeyAssertion {
    /// The request's `pending`.
    pub pending: String,
    /// The chosen option's key id: the passkey that answered.
    pub key_id: String,
    /// `response.authenticatorData`.
    pub authenticator_data: String,
    /// `response.clientDataJSON`.
    pub client_data_json: String,
    /// `response.signature` (DER).
    pub signature: String,
}

impl NodeError {
    /// `denied`.
    pub fn denied(message: impl Into<String>) -> Self {
        NodeError::Denied {
            message: message.into(),
        }
    }

    /// `invalid`.
    pub fn invalid(message: impl Into<String>) -> Self {
        NodeError::Invalid {
            message: message.into(),
        }
    }

    /// `not_found`.
    pub fn not_found(message: impl Into<String>) -> Self {
        NodeError::NotFound {
            message: message.into(),
        }
    }

    /// `unavailable`, with no retry hint.
    pub fn unavailable(message: impl Into<String>) -> Self {
        NodeError::Unavailable {
            message: message.into(),
            retry_after_ms: None,
            pending: None,
        }
    }

    /// `unavailable` because `what` has not arrived yet.
    pub fn pending(message: impl Into<String>, what: Pending) -> Self {
        NodeError::Unavailable {
            message: message.into(),
            retry_after_ms: None,
            pending: Some(what),
        }
    }

    /// What the request waits for, if this is `unavailable` for that reason.
    pub fn waiting_for(&self) -> Option<&Pending> {
        match self {
            NodeError::Unavailable { pending, .. } => pending.as_ref(),
            _ => None,
        }
    }

    /// `conflict`.
    pub fn conflict(message: impl Into<String>) -> Self {
        NodeError::Conflict {
            message: message.into(),
        }
    }

    /// `presence_required`.
    pub fn presence_required(message: impl Into<String>) -> Self {
        NodeError::PresenceRequired {
            message: message.into(),
            passkey: None,
        }
    }

    /// `presence_required` with what the person's passkey must sign (P-18).
    pub fn passkey_required(message: impl Into<String>, request: PasskeyRequest) -> Self {
        NodeError::PresenceRequired {
            message: message.into(),
            passkey: Some(request),
        }
    }

    /// The code as written in JSON.
    pub fn code(&self) -> &'static str {
        match self {
            NodeError::Denied { .. } => "denied",
            NodeError::Invalid { .. } => "invalid",
            NodeError::NotFound { .. } => "not_found",
            NodeError::Unavailable { .. } => "unavailable",
            NodeError::PresenceRequired { .. } => "presence_required",
            NodeError::Conflict { .. } => "conflict",
        }
    }
}
