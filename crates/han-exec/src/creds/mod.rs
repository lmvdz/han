//! The credential source (the eighth plug-in point, `docs/plugin-points.md`): where the executor gets the
//! credential an effect needs, instead of holding it itself.
//!
//! * [`CredentialSource`] is the contract: [`CredentialSource::grant`] answers a [`GrantRequest`] (the actor, the
//!   provider, the [`Scope`], the purpose and the longest lifetime wanted) with a [`Grant`] (a token, or a
//!   brokered handle for a source that makes the call itself) or a [`Refusal`].
//! * [`Credentials`] is what effects use: it asks the source and holds every source to the rules: a grant is
//!   never wider than the request, never outlives the request's `ttl`, and is refused once it has expired.
//! * Implementations: the `files` source, [`crate::github::GithubMinter`] (a GitHub App's key file, a minting
//!   service, or `HAN_GITHUB_TOKEN`), and the `cred` source, [`cred::CredSource`] (a Cred server's delegation API,
//!   with the HAN actor's own key as the Cred agent's `did:key`).
//! * [`conformance::run`] is the suite every implementation passes.
//!
//! Secrets are [`Secret`]s: no type here prints one, and a [`Refusal`] carries a reason, never a credential.

pub mod conformance;
pub mod cred;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use han_core::PublicKey;

use crate::Secret;
use crate::clock::Wall;

/// What a grant may be used for: one resource (a GitHub repository `owner/name`, an HTTP host) and the actions on
/// it (`contents:write`, a provider's own scope names). Actions are compared as exact strings.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Scope {
    /// The resource.
    pub resource: String,
    /// The actions on it.
    pub actions: BTreeSet<String>,
}

impl Scope {
    /// `actions` on `resource`.
    pub fn new<I, S>(resource: impl Into<String>, actions: I) -> Scope
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Scope {
            resource: resource.into(),
            actions: actions.into_iter().map(Into::into).collect(),
        }
    }

    /// The scope of a GitHub token for `repo` (`owner/name`) with `permissions` (`("contents", "write")` is the
    /// action `contents:write`).
    pub fn github(repo: &str, permissions: &[(&str, &str)]) -> Scope {
        Scope::new(repo, permissions.iter().map(|(k, v)| format!("{k}:{v}")))
    }

    /// Whether everything `other` allows, this allows: the same resource, and no action this lacks.
    pub fn covers(&self, other: &Scope) -> bool {
        self.resource == other.resource && other.actions.is_subset(&self.actions)
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [", self.resource)?;
        for (i, a) in self.actions.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            f.write_str(a)?;
        }
        f.write_str("]")
    }
}

/// One request for a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRequest {
    /// The HAN actor the credential is for (the executor's own key): a source that authenticates with the actor's
    /// identity (Cred's `did:key`) acts only for this key.
    pub actor_key: PublicKey,
    /// The provider: `github`, or a provider name of the source's own (a Cred service such as `google`).
    pub provider: String,
    /// What the credential must allow, and no more.
    pub scope: Scope,
    /// Why, for the source's audit (the effect kind and target, never a secret).
    pub purpose: String,
    /// The longest the effect needs the credential: a grant is not used past `now + ttl`.
    pub ttl: Duration,
    /// Whether the effect can use a [`Grant::Brokered`] handle (it makes its call through
    /// [`CredentialSource::broker`]). A `git push` cannot; an HTTP request can. A source that brokers prefers a
    /// handle when this is set, and gives a token otherwise.
    pub brokered: bool,
}

/// A credential a source granted.
#[derive(Clone)]
pub enum Grant {
    /// A token the effect presents itself (a GitHub installation token, a provider access token).
    Token {
        /// The token.
        secret: Secret,
        /// When it stops being usable, Unix seconds.
        expires: i64,
        /// What it allows.
        scope: Scope,
    },
    /// A handle the source exercises for the effect ([`CredentialSource::broker`]); the provider's own token
    /// stays with the source.
    Brokered {
        /// The handle (still a secret: with the source's key it reaches the provider).
        handle: Secret,
        /// When it stops being usable, Unix seconds.
        expires: i64,
        /// What it allows.
        scope: Scope,
    },
}

impl Grant {
    /// When it stops being usable, Unix seconds.
    pub fn expires(&self) -> i64 {
        match self {
            Grant::Token { expires, .. } | Grant::Brokered { expires, .. } => *expires,
        }
    }

    /// What it allows.
    pub fn scope(&self) -> &Scope {
        match self {
            Grant::Token { scope, .. } | Grant::Brokered { scope, .. } => scope,
        }
    }

    /// The token or handle.
    pub fn secret(&self) -> &Secret {
        match self {
            Grant::Token { secret, .. } => secret,
            Grant::Brokered { handle, .. } => handle,
        }
    }

    /// `token` or `brokered`.
    pub fn kind(&self) -> &'static str {
        match self {
            Grant::Token { .. } => "token",
            Grant::Brokered { .. } => "brokered",
        }
    }

    fn expires_mut(&mut self) -> &mut i64 {
        match self {
            Grant::Token { expires, .. } | Grant::Brokered { expires, .. } => expires,
        }
    }
}

impl fmt::Debug for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(if matches!(self, Grant::Token { .. }) {
            "Grant::Token"
        } else {
            "Grant::Brokered"
        })
        .field("secret", self.secret())
        .field("expires", &self.expires())
        .field("scope", self.scope())
        .finish()
    }
}

impl fmt::Display for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} for {} until {}",
            self.kind(),
            self.scope(),
            self.expires()
        )
    }
}

/// Why a source gave no credential (or why [`Credentials`] would not use what it gave). The reason is printable:
/// a source never puts a secret in it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Refusal(String);

impl Refusal {
    /// A refusal for `reason`.
    pub fn new(reason: impl Into<String>) -> Refusal {
        Refusal(reason.into())
    }

    /// The reason.
    pub fn reason(&self) -> &str {
        &self.0
    }
}

/// One HTTP call a source makes for an effect with a [`Grant::Brokered`] handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokeredCall {
    /// The method.
    pub method: String,
    /// The provider URL.
    pub url: String,
    /// Extra request headers (never a credential: the plan check refuses those).
    pub headers: BTreeMap<String, String>,
    /// The body.
    pub body: Option<String>,
}

/// What came back from a brokered call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokeredReply {
    /// The provider's HTTP status.
    pub status: u16,
    /// The size of the provider's answer as the source relayed it, in bytes.
    pub size: usize,
}

/// Where the executor's credentials come from (the contract of the plug-in point).
///
/// Rules every implementation keeps ([`conformance::run`] checks them): a grant allows no more than the request's
/// scope; its `expires` is in the future when it is given; a refusal says why without a secret; `Debug` shows no
/// secret, of the source or of a grant.
#[async_trait::async_trait]
pub trait CredentialSource: Send + Sync + fmt::Debug + 'static {
    /// The source's name as `han exec --credentials` names it: `files`, `cred`.
    fn name(&self) -> &'static str;

    /// A credential for `req`, or why not.
    async fn grant(&self, req: &GrantRequest) -> Result<Grant, Refusal>;

    /// Makes `call` with the brokered `handle` this source granted. Default: this source brokers nothing.
    async fn broker(&self, handle: &Secret, call: &BrokeredCall) -> Result<BrokeredReply, Refusal> {
        let _ = (handle, call);
        Err(Refusal::new(format!(
            "the {} credential source brokers no calls",
            self.name()
        )))
    }
}

/// How long a reusable grant is used before a new one is asked for, before it expires (as GitHub tokens were).
pub const REFRESH_BEFORE_SECS: i64 = crate::github::REFRESH_BEFORE_SECS;

/// How long a refused reusable grant is answered with the same refusal without asking again.
pub const FAILED_FOR_SECS: i64 = crate::github::FAILED_FOR_SECS;

/// The executor's credentials: a [`CredentialSource`] asked for the executor's actor, with the contract's rules
/// enforced whatever the source does.
pub struct Credentials {
    source: Arc<dyn CredentialSource>,
    actor: PublicKey,
    wall: Arc<dyn Wall>,
    cache: tokio::sync::Mutex<HashMap<(String, Scope), Reused>>,
}

enum Reused {
    Grant(Grant),
    Refused { why: Refusal, until: i64 },
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("source", &self.source)
            .field("actor", &self.actor.to_base64url())
            .finish_non_exhaustive()
    }
}

impl Credentials {
    /// `source`'s credentials for `actor` (the executor's key), with time from `wall`.
    pub fn new(
        source: Arc<dyn CredentialSource>,
        actor: PublicKey,
        wall: Arc<dyn Wall>,
    ) -> Credentials {
        Credentials {
            source,
            actor,
            wall,
            cache: tokio::sync::Mutex::default(),
        }
    }

    /// The source.
    pub fn source(&self) -> &Arc<dyn CredentialSource> {
        &self.source
    }

    /// The actor grants are for.
    pub fn actor(&self) -> &PublicKey {
        &self.actor
    }

    /// The request [`Credentials::grant`] sends for these arguments.
    pub fn request(
        &self,
        provider: &str,
        scope: Scope,
        purpose: &str,
        ttl: Duration,
        brokered: bool,
    ) -> GrantRequest {
        GrantRequest {
            actor_key: self.actor.clone(),
            provider: provider.to_owned(),
            scope,
            purpose: purpose.to_owned(),
            ttl,
            brokered,
        }
    }

    /// A new grant for `req`, checked: never wider than `req.scope`, never usable past `now + req.ttl`, and live
    /// now.
    pub async fn grant(&self, req: &GrantRequest) -> Result<Grant, Refusal> {
        let now = self.wall.now_secs();
        let source = self.source.name();
        let result = self.source.grant(req).await;
        tracing::debug!(
            source,
            provider = %req.provider,
            scope = %req.scope,
            purpose = %req.purpose,
            granted = result.as_ref().map_or("refused", Grant::kind),
            "credential grant"
        );
        let mut grant =
            result.map_err(|r| Refusal::new(format!("refused by the {source} source: {r}")))?;
        if !req.scope.covers(grant.scope()) {
            return Err(Refusal::new(format!(
                "the {source} source granted {} for a request of {}: wider than asked, not used",
                grant.scope(),
                req.scope
            )));
        }
        if !req.brokered && matches!(grant, Grant::Brokered { .. }) {
            return Err(Refusal::new(format!(
                "the {source} source gave a brokered handle, and {} needs a token",
                req.purpose
            )));
        }
        let ceiling = now.saturating_add(i64::try_from(req.ttl.as_secs()).unwrap_or(i64::MAX));
        let expires = grant.expires_mut();
        *expires = (*expires).min(ceiling);
        self.live(&grant)?;
        Ok(grant)
    }

    /// Like [`Credentials::grant`], but a grant for the same provider and scope is used again until
    /// [`REFRESH_BEFORE_SECS`] before it expires, and a refusal is answered again for [`FAILED_FOR_SECS`] (for a
    /// long-lived user such as a merge queue, which asks at every step).
    pub async fn reusable(&self, req: &GrantRequest) -> Result<Grant, Refusal> {
        let key = (req.provider.clone(), req.scope.clone());
        let mut cache = self.cache.lock().await;
        let now = self.wall.now_secs();
        match cache.get(&key) {
            Some(Reused::Grant(g)) if now < g.expires() - REFRESH_BEFORE_SECS => {
                return Ok(g.clone());
            }
            Some(Reused::Refused { why, until }) if now < *until => return Err(why.clone()),
            _ => {}
        }
        match self.grant(req).await {
            Ok(g) => {
                if now < g.expires() - REFRESH_BEFORE_SECS {
                    cache.insert(key, Reused::Grant(g.clone()));
                } else {
                    cache.remove(&key);
                }
                Ok(g)
            }
            Err(why) => {
                cache.insert(
                    key,
                    Reused::Refused {
                        why: why.clone(),
                        until: now + FAILED_FOR_SECS,
                    },
                );
                Err(why)
            }
        }
    }

    /// `Ok` while `grant` is usable; a refusal once it has expired.
    pub fn live(&self, grant: &Grant) -> Result<(), Refusal> {
        if self.wall.now_secs() < grant.expires() {
            Ok(())
        } else {
            Err(Refusal::new(format!(
                "the {} for {} expired at {}",
                grant.kind(),
                grant.scope(),
                grant.expires()
            )))
        }
    }

    /// Makes `call` through the source with `grant` (a brokered handle); refused once the grant has expired.
    pub async fn broker(
        &self,
        grant: &Grant,
        call: &BrokeredCall,
    ) -> Result<BrokeredReply, Refusal> {
        self.live(grant)?;
        let Grant::Brokered { handle, .. } = grant else {
            return Err(Refusal::new("a token is not a brokered handle"));
        };
        self.source.broker(handle, call).await
    }
}

/// The `did:key` of an Ed25519 public key (`did:key:z` + base58btc of the multicodec `0xed 0x01` and the key's
/// 32 bytes): how a HAN actor's own key names it to a system that knows agents by `did:key`, with no second
/// identity.
pub fn did_key(key: &PublicKey) -> String {
    let raw = han_core::base64url::decode(&key.to_base64url()).unwrap_or_default();
    let mut bytes = Vec::with_capacity(34);
    bytes.extend_from_slice(&[0xed, 0x01]);
    bytes.extend_from_slice(&raw);
    format!("did:key:z{}", base58btc(&bytes))
}

/// Base58 (the Bitcoin alphabet) of `bytes`.
fn base58btc(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    // little-endian base-58 digits
    let mut digits: Vec<u8> = Vec::with_capacity(bytes.len() * 138 / 100 + 1);
    for &b in &bytes[zeros..] {
        let mut carry = u32::from(b);
        for d in &mut digits {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(std::iter::repeat_n('1', zeros));
    out.extend(
        digits
            .iter()
            .rev()
            .map(|d| ALPHABET[usize::from(*d)] as char),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_key_matches_the_did_key_method_vector() {
        // did:key test vector (w3c-ccg/did-method-key, Ed25519): the RFC 8032 test 1 public key
        let public = han_core::base64url::encode(&[
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ]);
        let key = PublicKey::from_base64url(&public).unwrap();
        assert_eq!(
            did_key(&key),
            "did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw"
        );
    }

    #[test]
    fn a_scope_covers_only_its_resource_and_fewer_actions() {
        let wide = Scope::github("o/r", &[("contents", "write"), ("pull_requests", "write")]);
        let narrow = Scope::github("o/r", &[("contents", "write")]);
        assert!(wide.covers(&narrow));
        assert!(!narrow.covers(&wide));
        assert!(!wide.covers(&Scope::github("o/other", &[("contents", "write")])));
        assert_eq!(narrow.to_string(), "o/r [contents:write]");
    }
}
