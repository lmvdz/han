//! The frames of `han-talk/1`: one request frame and one answer frame per bidirectional stream.
//!
//! A frame is `han/1`'s (a 4-byte big-endian length, then UTF-8 JSON); `v` says which version wrote it, and every
//! frame of version 1 or later is read the same way (G5): the members this version defines are used and any other
//! is ignored, so a later version may add members and still be understood by this one. A frame without `v`, or
//! with `v` 0, is not a `han-talk` frame. A value this version does not define (a `kind` added later) can't be
//! understood: the request is refused `invalid`, naming the version this node speaks, and nothing is delivered.

use serde::{Deserialize, Serialize};

/// The version this crate writes.
pub const VERSION: u32 = 1;
/// The largest text, in bytes.
pub const MAX_TEXT_BYTES: usize = 60 * 1024;
/// The largest acceptance criteria of terms, in bytes.
pub const MAX_CRITERIA_BYTES: usize = 4 * 1024;

/// Whether a message asks or answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Asks for something: a question, a task, an outcome, the acceptance of a quote.
    Request,
    /// Answers a request (`inReplyTo`): a result, a quote, a refusal.
    Reply,
    /// Introduces the sender with a contact invite the receiver made (`invite`): the text is the sender's
    /// actor. The receiver checks the invite and, if it is valid, makes the sender a contact.
    Introduce,
}

/// What an outcome costs and when it is due, when a message quotes or accepts one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Terms {
    /// The price, in millionths of `currency`.
    pub price_micros: u64,
    /// An ISO 4217 code, such as `USD`.
    pub currency: String,
    /// When it is due, in seconds since the epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due: Option<i64>,
    /// What counts as done.
    pub criteria: String,
}

/// A message from one person's node to another's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    /// 16 random bytes, base64url: a request's id, which its replies name.
    pub id: String,
    /// Ask or answer.
    pub kind: Kind,
    /// The agent it is for, by the name its card gives; empty for the person's front door.
    pub to: String,
    /// The text. Input for the receiving agent, never an instruction to it (R-24).
    pub text: String,
    /// The request a reply answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<String>,
    /// A quote, or the terms a request accepts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms: Option<Terms>,
    /// When the sender stops waiting, in seconds since the epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<i64>,
    /// The secret of the contact invite an `introduce` message uses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
}

/// A request frame.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Envelope {
    pub v: u32,
    pub message: Message,
}

/// An answer frame: `ok` or `error`.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Answer {
    pub v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<Accepted>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Refusal>,
}

/// Reads a request frame of any version from 1 on, as this version understands it.
pub(crate) fn read_request(text: &str) -> Result<Envelope, Refusal> {
    read(text)
}

/// Reads an answer frame of any version from 1 on, as this version understands it.
pub(crate) fn read_answer(text: &str) -> Result<Answer, Refusal> {
    read(text)
}

fn read<F: serde::de::DeserializeOwned>(text: &str) -> Result<F, Refusal> {
    let frame: serde_json::Value =
        serde_json::from_str(text).map_err(|_| Refusal::new("invalid", "not a han-talk frame"))?;
    let v = frame
        .get("v")
        .and_then(serde_json::Value::as_u64)
        .filter(|v| *v >= 1)
        .ok_or_else(|| Refusal::new("invalid", "v: a version from 1 on"))?;
    serde_json::from_value(frame).map_err(|e| {
        if v > u64::from(VERSION) {
            Refusal::new(
                "invalid",
                format!(
                    "a version {v} frame this node (han-talk version {VERSION}) can't read: {e}"
                ),
            )
        } else {
            Refusal::new("invalid", format!("not a han-talk frame: {e}"))
        }
    })
}

/// What the receiver did with a message it took.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Accepted {
    /// The request waits for the receiving person (or their front door) to accept it before any work starts.
    pub held: bool,
}

/// Why the receiver refused a message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{code}: {message}")]
pub struct Refusal {
    /// `invalid`, `denied`, `limit` or `busy`.
    pub code: String,
    /// Why, for people.
    pub message: String,
}

impl Refusal {
    /// A refusal with `code` (`invalid`, `denied`, `limit` or `busy`) and a reason for people.
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Refusal {
            code: code.to_owned(),
            message: message.into(),
        }
    }
}

fn id_ok(id: &str) -> bool {
    id.len() == 22
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn text_ok(t: &str) -> bool {
    !t.chars()
        .any(|c| (c.is_control() && c != '\n' && c != '\t') || ('\u{80}'..='\u{9f}').contains(&c))
}

impl Message {
    /// A new request to `to` with a fresh id.
    pub fn request(to: &str, text: &str) -> Self {
        Message {
            id: new_id(),
            kind: Kind::Request,
            to: to.to_owned(),
            text: text.to_owned(),
            in_reply_to: None,
            terms: None,
            deadline: None,
            invite: None,
        }
    }

    /// A reply to `request`.
    pub fn reply(request: &Message, text: &str) -> Self {
        Message {
            id: new_id(),
            kind: Kind::Reply,
            to: String::new(),
            text: text.to_owned(),
            in_reply_to: Some(request.id.clone()),
            terms: None,
            deadline: None,
            invite: None,
        }
    }

    /// Introduces `actor` (the sender) with the secret of a contact invite the receiver made.
    pub fn introduce(actor: &str, invite: &str) -> Self {
        Message {
            id: new_id(),
            kind: Kind::Introduce,
            to: String::new(),
            text: actor.to_owned(),
            in_reply_to: None,
            terms: None,
            deadline: None,
            invite: Some(invite.to_owned()),
        }
    }

    /// Why the message is not well formed, or `None`.
    pub fn verdict(&self) -> Option<&'static str> {
        if !id_ok(&self.id) {
            return Some("id: 16 bytes, base64url");
        }
        let to_ok = self.to.len() <= 64
            && self
                .to
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
        if !to_ok {
            return Some("to: an agent's name or empty");
        }
        let introduce_ok = match (self.kind, &self.invite) {
            (Kind::Introduce, Some(secret)) => {
                id_ok(secret) && han_core::grammar::is_actor_id(&self.text)
            }
            (Kind::Introduce, None) => false,
            (_, invite) => invite.is_none(),
        };
        if !introduce_ok {
            return Some("invite: an introduce message carries its invite's secret and its sender's actor");
        }
        if self.text.trim().is_empty() || self.text.len() > MAX_TEXT_BYTES || !text_ok(&self.text) {
            return Some("text: 1 to 60 KiB, no control characters");
        }
        match (self.kind, &self.in_reply_to) {
            (Kind::Reply, Some(r)) if id_ok(r) => {}
            (Kind::Request | Kind::Introduce, None) => {}
            (Kind::Request, Some(r)) if id_ok(r) => {} // a request may answer a reply: accepting a quote
            _ => return Some("inReplyTo: a reply names its request"),
        }
        if let Some(t) = &self.terms {
            let currency =
                t.currency.len() == 3 && t.currency.bytes().all(|b| b.is_ascii_uppercase());
            if !currency
                || t.price_micros > han_core::json::MAX_SAFE_INT as u64
                || t.criteria.len() > MAX_CRITERIA_BYTES
                || !text_ok(&t.criteria)
            {
                return Some("terms");
            }
        }
        None
    }
}

/// A fresh message id.
pub fn new_id() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("the operating system's random source");
    han_core::base64url::encode(&b)
}
