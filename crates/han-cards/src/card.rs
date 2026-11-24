//! The agent card: what one of a person's agents is called, what it does, who may see it, and what it costs,
//! signed by the node that serves it.
//!
//! A card travels as one JSON object. Its signature `sig` is Ed25519 by the key of `node`, over
//! [`CARD_SIG_DOMAIN`] followed by the JCS (RFC 8785) bytes of the object without `sig`. Members a reader does not
//! know are kept, covered by the signature and passed on unchanged, so a later writer may add members without a new
//! `v` (forward compatible); a reader still refuses a `v` other than [`VERSION`] and enum values it does not know.

use std::collections::{BTreeMap, BTreeSet};

use han_core::grammar::{epoch_seconds, is_actor_id};
use han_core::json::{self, MAX_SAFE_INT, Value};
use han_core::sign::is_node_id;
use han_core::{PublicKey, SigningKey};
use serde::{Deserialize, Serialize};

/// The card format this crate reads and writes.
pub const VERSION: u32 = 1;
/// Domain prefix of a card signature.
pub const CARD_SIG_DOMAIN: &str = "han-card-v1\n";
/// Domain prefix of a removal signature.
pub const REMOVAL_SIG_DOMAIN: &str = "han-card-remove-v1\n";
/// The largest signed card or removal, in bytes of its canonical JSON (unknown members included).
pub const MAX_CARD_BYTES: usize = 4096;
/// The longest agent name, in bytes.
pub const MAX_NAME_BYTES: usize = 64;
/// The longest title, in bytes.
pub const MAX_TITLE_BYTES: usize = 128;
/// The most skills a card lists.
pub const MAX_SKILLS: usize = 16;
/// The longest skill, in bytes.
pub const MAX_SKILL_BYTES: usize = 32;
/// The longest search token, in bytes; longer words of a title are not indexed.
pub const MAX_TOKEN_BYTES: usize = 32;

/// Why a card or a removal is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CardError {
    /// Not a JSON object of the right shape, or a member outside its grammar.
    #[error("invalid card: {0}")]
    Invalid(String),
    /// Over [`MAX_CARD_BYTES`].
    #[error("card over {MAX_CARD_BYTES} bytes")]
    TooLarge,
    /// The signature is not `node`'s over this card.
    #[error("bad signature")]
    BadSignature,
    /// The signing key is not the key of the card's `node`.
    #[error("the signing key is not the card's node")]
    WrongKey,
}

fn invalid(why: impl Into<String>) -> CardError {
    CardError::Invalid(why.into())
}

/// Who may see a card.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    /// Only the owner's own devices.
    Private,
    /// The owner's contacts at a level that allows finding cards.
    Contacts,
    /// Members of a group the owner shares with the peer.
    Group,
    /// Anyone the owner has not blocked; the only visibility a public directory takes.
    Public,
}

/// How an agent charges.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PriceModel {
    /// Nothing; no price and no currency.
    Free,
    /// Per request, by quote (a `han-talk` reply with terms); a price, if given, is a starting point.
    Quoted,
    /// A fixed price per request; price and currency required.
    Fixed,
}

/// What an agent costs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pricing {
    /// The model.
    pub model: PriceModel,
    /// The price, in millionths of `currency`, at most `2^53 - 1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price_micros: Option<u64>,
    /// An ISO 4217 code such as `USD`; present exactly when `price_micros` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
}

/// One of a person's agents, as its card describes it. Build one, then [`AgentCard::sign`] it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCard {
    /// The format, [`VERSION`].
    pub v: u32,
    /// The person, `@name:server`. A claim: a directory indexes it but does not check that the owner vouches for
    /// `node`; a reader who relies on it checks the owner's profile chain.
    pub owner: String,
    /// The node id (Ed25519 public key, base64url) that serves the agent and signs the card.
    pub node: String,
    /// The agent's address on `node`: the `to` of the `han-talk` messages it takes. `[A-Za-z0-9_.-]{0,64}`; the
    /// empty name is the person's front door.
    pub name: String,
    /// A line for people: 1 to 128 bytes, no control characters.
    pub title: String,
    /// What it does: at most 16 distinct `[a-z0-9][a-z0-9._+#-]{0,31}`.
    pub skills: Vec<String>,
    /// Who may see it.
    pub visibility: Visibility,
    /// What it costs; absent says nothing about price.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pricing: Option<Pricing>,
    /// When the owner last changed it, a HAN Time `YYYY-MM-DDTHH:MM:SSZ`. A directory keeps the latest.
    pub updated: String,
}

fn name_ok(n: &str) -> bool {
    n.len() <= MAX_NAME_BYTES
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn skill_ok(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=MAX_SKILL_BYTES).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._+#-".contains(c))
}

fn text_ok(t: &str) -> bool {
    !t.chars().any(char::is_control)
}

fn currency_ok(c: &str) -> bool {
    c.len() == 3 && c.bytes().all(|b| b.is_ascii_uppercase())
}

/// Checks the members every card and removal shares.
fn check_key(node: &str, name: &str) -> Result<(), CardError> {
    if !is_node_id(node) {
        return Err(invalid("node: a node id"));
    }
    if !name_ok(name) {
        return Err(invalid("name: [A-Za-z0-9_.-]{0,64}"));
    }
    Ok(())
}

impl AgentCard {
    /// Why the card is not well formed, if it is not.
    pub fn check(&self) -> Result<(), CardError> {
        if self.v != VERSION {
            return Err(invalid("v: 1"));
        }
        if !is_actor_id(&self.owner) {
            return Err(invalid("owner: an actor id"));
        }
        check_key(&self.node, &self.name)?;
        if self.title.trim().is_empty()
            || self.title.len() > MAX_TITLE_BYTES
            || !text_ok(&self.title)
        {
            return Err(invalid("title: 1 to 128 bytes, no control characters"));
        }
        if self.skills.len() > MAX_SKILLS || !self.skills.iter().all(|s| skill_ok(s)) {
            return Err(invalid("skills: at most 16 of [a-z0-9][a-z0-9._+#-]{0,31}"));
        }
        if self.skills.iter().collect::<BTreeSet<_>>().len() != self.skills.len() {
            return Err(invalid("skills: distinct"));
        }
        if let Some(p) = &self.pricing {
            p.check()?;
        }
        if epoch_seconds(&self.updated).is_none() {
            return Err(invalid("updated: a HAN Time"));
        }
        Ok(())
    }

    /// `updated` in seconds since the epoch (0 when it is not a HAN Time, which [`AgentCard::check`] refuses).
    pub fn updated_epoch(&self) -> i64 {
        epoch_seconds(&self.updated).unwrap_or(0)
    }

    /// Signs the card with `key`, which must be the key of `node`.
    pub fn sign(&self, key: &SigningKey) -> Result<SignedCard, CardError> {
        self.check()?;
        if key.public_key().to_base64url() != self.node {
            return Err(CardError::WrongKey);
        }
        let value = json::to_value(self).map_err(|e| invalid(e.to_string()))?;
        let mut members = object(value)?;
        let sig = key.sign(&signed_message(CARD_SIG_DOMAIN, &members)?);
        members.insert("sig".into(), Value::Str(sig.clone()));
        let raw = canonical_text(&Value::Object(members))?;
        if raw.len() > MAX_CARD_BYTES {
            return Err(CardError::TooLarge);
        }
        Ok(SignedCard {
            card: self.clone(),
            sig,
            raw,
        })
    }

    /// The words a search matches: the tokens of the title and of every skill.
    pub fn search_tokens(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for text in std::iter::once(&self.title).chain(&self.skills) {
            out.extend(tokens(text).filter(|t| t.len() <= MAX_TOKEN_BYTES));
        }
        out
    }
}

impl Pricing {
    fn check(&self) -> Result<(), CardError> {
        let price_ok = self.price_micros.is_none_or(|p| p <= MAX_SAFE_INT as u64);
        let currency_ok = self.currency.as_deref().is_none_or(currency_ok);
        let paired = self.price_micros.is_some() == self.currency.is_some();
        let by_model = match self.model {
            PriceModel::Free => self.price_micros.is_none(),
            PriceModel::Quoted => true,
            PriceModel::Fixed => self.price_micros.is_some(),
        };
        if price_ok && currency_ok && paired && by_model {
            Ok(())
        } else {
            Err(invalid(
                "pricing: free has no price, fixed has one, a price comes with an ISO 4217 currency",
            ))
        }
    }
}

/// Splits `text` into search tokens: maximal runs of letters, digits, `+` and `#`, lowercased.
pub fn tokens(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !(c.is_alphanumeric() || c == '+' || c == '#'))
        .filter(|t| !t.is_empty())
        .map(str::to_lowercase)
}

fn object(v: Value) -> Result<BTreeMap<String, Value>, CardError> {
    match v {
        Value::Object(m) => Ok(m),
        _ => Err(invalid("not a JSON object")),
    }
}

fn canonical_text(v: &Value) -> Result<String, CardError> {
    let bytes = json::canonicalize(v).map_err(|e| invalid(e.to_string()))?;
    String::from_utf8(bytes).map_err(|_| invalid("not UTF-8"))
}

/// The signed message: the domain, then the JCS bytes of the members without `sig`.
fn signed_message(domain: &str, members: &BTreeMap<String, Value>) -> Result<Vec<u8>, CardError> {
    let body =
        json::canonicalize(&Value::Object(members.clone())).map_err(|e| invalid(e.to_string()))?;
    Ok([domain.as_bytes(), &body].concat())
}

/// Parses a signed object: size, strict I-JSON, a `sig` string, and the canonical text of the whole object.
/// Returns the members without `sig`, the signature and the canonical text.
fn open_signed(text: &str) -> Result<(BTreeMap<String, Value>, String, String), CardError> {
    if text.len() > MAX_CARD_BYTES {
        return Err(CardError::TooLarge);
    }
    let value = json::parse(text.as_bytes()).map_err(|e| invalid(e.to_string()))?;
    open_value(&value)
}

fn open_value(value: &Value) -> Result<(BTreeMap<String, Value>, String, String), CardError> {
    let raw = canonical_text(value)?;
    if raw.len() > MAX_CARD_BYTES {
        return Err(CardError::TooLarge);
    }
    let mut members = object(value.clone())?;
    let Some(Value::Str(sig)) = members.remove("sig") else {
        return Err(invalid("sig: a signature"));
    };
    Ok((members, sig, raw))
}

fn verify(
    node: &str,
    domain: &str,
    members: &BTreeMap<String, Value>,
    sig: &str,
) -> Result<(), CardError> {
    let key = PublicKey::from_base64url(node).map_err(|_| invalid("node: a node id"))?;
    key.verify(&signed_message(domain, members)?, sig)
        .map_err(|_| CardError::BadSignature)
}

/// A card with a valid signature by its node, and the exact canonical JSON that was signed (unknown members
/// included). The only ways to get one are [`AgentCard::sign`] and the verifying parsers, so holding one means
/// it was checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCard {
    card: AgentCard,
    sig: String,
    raw: String,
}

impl SignedCard {
    /// Parses and verifies a card: at most [`MAX_CARD_BYTES`], strict I-JSON, every known member in its grammar,
    /// the signature by `node`. Unknown members are ignored and kept.
    pub fn from_json(text: &str) -> Result<Self, CardError> {
        let (members, sig, raw) = open_signed(text)?;
        Self::open(members, sig, raw)
    }

    /// As [`SignedCard::from_json`], from a parsed value.
    pub fn from_value(value: &Value) -> Result<Self, CardError> {
        let (members, sig, raw) = open_value(value)?;
        Self::open(members, sig, raw)
    }

    fn open(members: BTreeMap<String, Value>, sig: String, raw: String) -> Result<Self, CardError> {
        let card = Self::decode(&members)?;
        verify(&card.node, CARD_SIG_DOMAIN, &members, &sig)?;
        Ok(SignedCard { card, sig, raw })
    }

    fn decode(members: &BTreeMap<String, Value>) -> Result<AgentCard, CardError> {
        let card: AgentCard = json::from_value(&Value::Object(members.clone()))
            .map_err(|e| invalid(e.to_string()))?;
        card.check()?;
        Ok(card)
    }

    /// Reads a card this process stored after verifying it, without checking the signature again. For a
    /// directory's own storage only.
    pub(crate) fn from_trusted_json(text: &str) -> Result<Self, CardError> {
        let (members, sig, raw) = open_signed(text)?;
        let card = Self::decode(&members)?;
        Ok(SignedCard { card, sig, raw })
    }

    /// The card.
    pub fn card(&self) -> &AgentCard {
        &self.card
    }

    /// The signature.
    pub fn sig(&self) -> &str {
        &self.sig
    }

    /// The canonical JSON of the whole signed object, as it travels and is stored.
    pub fn as_json(&self) -> &str {
        &self.raw
    }

    /// The parsed JSON of the whole signed object.
    pub fn to_value(&self) -> Value {
        // `raw` is canonical JSON this crate produced, so it parses.
        json::parse(self.raw.as_bytes()).unwrap_or(Value::Null)
    }

    /// The directory key: the node and the agent's name.
    pub fn key(&self) -> (&str, &str) {
        (&self.card.node, &self.card.name)
    }
}

/// A node's signed word that an agent's card is withdrawn as of `at`. A directory keeps it (a tombstone), so an
/// older copy of the card can't be published again. As with [`SignedCard`], holding one means it was verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    body: RemovalBody,
    sig: String,
}

/// The signed members of a removal: `v`, `node`, `name`, `at`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemovalBody {
    v: u32,
    node: String,
    name: String,
    at: String,
}

impl Removal {
    /// The removal of `key`'s node's agent `name` at `at` (a HAN Time, at or after the card's `updated`).
    pub fn sign(key: &SigningKey, name: &str, at: &str) -> Result<Self, CardError> {
        let body = RemovalBody {
            v: VERSION,
            node: key.public_key().to_base64url(),
            name: name.to_owned(),
            at: at.to_owned(),
        };
        check_removal(&body)?;
        let members = object(json::to_value(&body).map_err(|e| invalid(e.to_string()))?)?;
        let sig = key.sign(&signed_message(REMOVAL_SIG_DOMAIN, &members)?);
        Ok(Removal { body, sig })
    }

    /// Parses and verifies a removal. Unknown members are refused: a removal is never passed on.
    pub fn from_value(value: &Value) -> Result<Self, CardError> {
        let (members, sig, _) = open_value(value)?;
        let body: RemovalBody = json::from_value(&Value::Object(members.clone()))
            .map_err(|e| invalid(e.to_string()))?;
        check_removal(&body)?;
        verify(&body.node, REMOVAL_SIG_DOMAIN, &members, &sig)?;
        Ok(Removal { body, sig })
    }

    /// The removal as JSON: `{v, node, name, at, sig}`.
    pub fn to_value(&self) -> Value {
        let mut m = BTreeMap::new();
        m.insert("v".into(), Value::Int(i64::from(self.body.v)));
        m.insert("node".into(), Value::Str(self.body.node.clone()));
        m.insert("name".into(), Value::Str(self.body.name.clone()));
        m.insert("at".into(), Value::Str(self.body.at.clone()));
        m.insert("sig".into(), Value::Str(self.sig.clone()));
        Value::Object(m)
    }

    /// The node that served the card and signed the removal.
    pub fn node(&self) -> &str {
        &self.body.node
    }

    /// The agent's name.
    pub fn name(&self) -> &str {
        &self.body.name
    }

    /// When, a HAN Time.
    pub fn at(&self) -> &str {
        &self.body.at
    }

    /// `at` in seconds since the epoch.
    pub fn at_epoch(&self) -> i64 {
        epoch_seconds(&self.body.at).unwrap_or(0)
    }
}

fn check_removal(b: &RemovalBody) -> Result<(), CardError> {
    if b.v != VERSION {
        return Err(invalid("v: 1"));
    }
    check_key(&b.node, &b.name)?;
    if epoch_seconds(&b.at).is_none() {
        return Err(invalid("at: a HAN Time"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
