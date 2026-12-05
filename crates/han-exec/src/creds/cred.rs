//! The `cred` credential source: a client of a Cred server (github.com/cred-ninja/sdk, `packages/server`), the
//! credential-delegation broker that keeps users' provider tokens and hands agents short-lived, scoped ones.
//!
//! The executor is the Cred agent. Its identity is its own HAN key: the agent's `did:key` is
//! [`super::did_key`] of the actor's Ed25519 public key, and every request proves it with a DPoP proof (RFC 9449)
//! signed by that key, so there is no second identity to provision or leak. On the Cred side an admin gives that
//! `did:key` a Permission on the provider's connection; without one Cred refuses (`permission_required`).
//!
//! * A grant is `POST /api/v1/delegate` with the deployment's agent token (`Authorization: Bearer`, from
//!   [`AGENT_TOKEN_ENV`]), `agent_did`, a `DPoP` proof for that URL, and an RFC 7523 `client_assertion` signed by
//!   the same key. An effect that can use a brokered handle ([`super::GrantRequest::brokered`]) asks for
//!   `token_format: "handle"` (a Delegation Token bound to the key: [`super::Grant::Brokered`]); one that cannot (a
//!   `git push`) asks for `"raw"`, which the server gives only with `CRED_ALLOW_RAW_TOKENS=true`
//!   ([`super::Grant::Token`]).
//! * A brokered call is `POST /api/v1/use` with `Authorization: DPoP <token>` and a proof that also carries `ath`
//!   (the token's hash) and `cred_req` (the hash of the JCS form of the request), answering one `DPoP-Nonce`
//!   challenge when the server asks for it.
//! * Scopes: a request's actions are mapped to Cred scope names ([`CredConfig::scopes`]; for `github`, a
//!   repository permission such as `contents:write` is the OAuth scope `repo` unless configured otherwise; any
//!   other provider's actions are Cred scope names already). Cred's answer must name no scope beyond those asked,
//!   and only the actions whose scopes it granted are in the grant.
//!
//! A GitHub token from Cred is a user's OAuth token: its reach is what the user consented to and the agent's
//! Permission allows, not one repository (as with `HAN_GITHUB_TOKEN`); the executor's plan checks still keep each
//! effect to its configured repository.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{BrokeredCall, BrokeredReply, CredentialSource, Grant, GrantRequest, Refusal, Scope};
use crate::Secret;
use crate::clock::{SystemWall, Wall};

/// The environment variable the deployment's agent token (`cred_at_…`, the server's `AGENT_TOKEN`) is read from.
pub const AGENT_TOKEN_ENV: &str = "HAN_CRED_AGENT_TOKEN";

/// The Cred protocol version this client speaks (`Cred-Protocol-Version`).
pub const PROTOCOL_VERSION: &str = "0.1.0";

/// The delegation endpoint.
pub const DELEGATE_PATH: &str = "/api/v1/delegate";

/// The brokered-use endpoint.
pub const USE_PATH: &str = "/api/v1/use";

/// The lifetime Cred's SDK assumes when an answer names none.
const DEFAULT_EXPIRES_IN: i64 = 900;

/// How the `cred` source reaches its server.
#[derive(Clone)]
pub struct CredConfig {
    /// The server's base URL, exactly its `REDIRECT_BASE_URI` (DPoP proofs name it): `https://…`, or `http://`
    /// to this machine.
    pub url: String,
    /// The deployment's agent token (`cred_at_…`).
    pub agent_token: Secret,
    /// The Cred user whose connections the executor uses.
    pub user_id: String,
    /// The Cred app client id (the server's default is `local`).
    pub app_client_id: String,
    /// Cred scope names for a provider's action, by `<provider>/<action>` (`github/contents:write` → `["repo"]`).
    pub scopes: BTreeMap<String, Vec<String>>,
}

impl fmt::Debug for CredConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredConfig")
            .field("url", &self.url)
            .field("agent_token", &self.agent_token)
            .field("user_id", &self.user_id)
            .field("app_client_id", &self.app_client_id)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl CredConfig {
    /// A configuration for the server at `url`, user `user_id`, app client `local`, default scope names.
    pub fn new(url: &str, agent_token: Secret, user_id: &str) -> CredConfig {
        CredConfig {
            url: url.to_owned(),
            agent_token,
            user_id: user_id.to_owned(),
            app_client_id: "local".into(),
            scopes: BTreeMap::new(),
        }
    }

    /// Adds `<provider>/<action>=<scope>[,<scope>…]` to [`CredConfig::scopes`].
    pub fn scope_rule(&mut self, rule: &str) -> Result<(), String> {
        let bad = || {
            format!("--cred-scope {rule:?}: give <provider>/<action>=<cred scope>[,<cred scope>…]")
        };
        let (key, scopes) = rule.split_once('=').ok_or_else(bad)?;
        let (provider, action) = key.split_once('/').ok_or_else(bad)?;
        let scopes: Vec<String> = scopes
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if provider.trim().is_empty() || action.trim().is_empty() || scopes.is_empty() {
            return Err(bad());
        }
        self.scopes
            .insert(format!("{}/{}", provider.trim(), action.trim()), scopes);
        Ok(())
    }
}

/// The `cred` source (see the module).
pub struct CredSource {
    base: String,
    agent_token: Secret,
    user_id: String,
    app_client_id: String,
    scopes: BTreeMap<String, Vec<String>>,
    key: han_core::SigningKey,
    did: String,
    http: reqwest::Client,
    wall: Arc<dyn Wall>,
}

impl fmt::Debug for CredSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredSource")
            .field("url", &self.base)
            .field("agent_token", &self.agent_token)
            .field("user_id", &self.user_id)
            .field("app_client_id", &self.app_client_id)
            .field("did", &self.did)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl CredSource {
    /// A client of the server in `config`, acting as the Cred agent whose `did:key` is `key`'s public half (the
    /// executor's own key).
    pub fn new(config: CredConfig, key: han_core::SigningKey) -> Result<CredSource, String> {
        let base = crate::github::check_mint_url(&config.url)
            .map_err(|e| e.replace("mint URL", "Cred URL"))?
            .trim_end_matches('/')
            .to_owned();
        if config.agent_token.expose().trim().is_empty() {
            return Err(format!(
                "the Cred agent token is empty (set {AGENT_TOKEN_ENV})"
            ));
        }
        if config.user_id.trim().is_empty() {
            return Err("the Cred user id is empty".into());
        }
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("han-exec")
            .build()
            .map_err(|e| e.to_string())?;
        let did = super::did_key(&key.public_key());
        Ok(CredSource {
            base,
            agent_token: config.agent_token,
            user_id: config.user_id,
            app_client_id: config.app_client_id,
            scopes: config.scopes,
            key,
            did,
            http,
            wall: Arc::new(SystemWall),
        })
    }

    /// The same source reading the time from `wall` (tests move it). Proofs always carry the real time: the
    /// server checks them against its own clock.
    #[must_use]
    pub fn with_wall(mut self, wall: Arc<dyn Wall>) -> CredSource {
        self.wall = wall;
        self
    }

    /// The agent's `did:key`, which a Cred admin gives a Permission to.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The Cred scope names for `action` of `provider`.
    pub fn cred_scopes(&self, provider: &str, action: &str) -> Vec<String> {
        if let Some(s) = self.scopes.get(&format!("{provider}/{action}")) {
            return s.clone();
        }
        if provider == "github"
            && action
                .rsplit_once(':')
                .is_some_and(|(_, level)| matches!(level, "read" | "write"))
        {
            return vec!["repo".into()];
        }
        vec![action.to_owned()]
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// A DPoP proof for a `POST` to `htu`, with `ath` and `cred_req` for a brokered call, and the server's
    /// `nonce` when it asked for one.
    fn proof(&self, htu: &str, extra: Option<(&str, &str)>, nonce: Option<&str>) -> String {
        let x = self.key.public_key().to_base64url();
        let header = json!({"alg": "EdDSA", "typ": "dpop+jwt", "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x}});
        let mut claims = json!({"htm": "POST", "htu": htu, "iat": unix_now(), "jti": jti()});
        if let Some((ath, req)) = extra {
            claims["ath"] = ath.into();
            claims["cred_req"] = req.into();
        }
        if let Some(n) = nonce {
            claims["nonce"] = n.into();
        }
        self.jws(&header, &claims)
    }

    /// An RFC 7523 assertion signed with the agent's key for `aud` (the root routes' `client_assertion`).
    fn assertion(&self, aud: &str) -> String {
        let now = unix_now();
        let header = json!({"alg": "EdDSA", "typ": "JWT"});
        let claims = json!({"iss": self.did, "sub": self.did, "aud": aud, "iat": now, "exp": now + 120, "jti": jti()});
        self.jws(&header, &claims)
    }

    fn jws(&self, header: &Value, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig = self.key.sign(input.as_bytes());
        format!("{input}.{sig}")
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .post(self.url(path))
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .header("cred-protocol-version", PROTOCOL_VERSION)
    }
}

/// Unix seconds now, from the system clock.
fn unix_now() -> i64 {
    SystemWall.now_secs()
}

/// A fresh proof id: base64url of 16 random bytes.
fn jti() -> String {
    let mut b = [0u8; 16];
    // the system RNG does not fail on supported platforms; a zero id would only be refused as a replay
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b);
    URL_SAFE_NO_PAD.encode(b)
}

/// `error: message` of a Cred error answer, short and printable; the HTTP status when it has none.
fn cred_error(status: u16, text: &str) -> Refusal {
    let v: Value = serde_json::from_str(text).unwrap_or(Value::Null);
    let clean = |s: &str| -> String { s.chars().filter(|c| !c.is_control()).take(200).collect() };
    let code = v.get("error").and_then(Value::as_str).map(clean);
    let message = v.get("message").and_then(Value::as_str).map(clean);
    Refusal::new(match (code, message) {
        (Some(c), Some(m)) => format!("Cred: HTTP {status} {c}: {m}"),
        (Some(c), None) => format!("Cred: HTTP {status} {c}"),
        _ => format!("Cred: HTTP {status}"),
    })
}

#[async_trait::async_trait]
impl CredentialSource for CredSource {
    fn name(&self) -> &'static str {
        "cred"
    }

    async fn grant(&self, req: &GrantRequest) -> Result<Grant, Refusal> {
        if req.actor_key != self.key.public_key() {
            return Err(Refusal::new(format!(
                "this Cred source acts for {}, not for the requested actor",
                self.did
            )));
        }
        // the Cred scopes each action needs, and all of them together
        let per_action: Vec<(&String, Vec<String>)> = req
            .scope
            .actions
            .iter()
            .map(|a| (a, self.cred_scopes(&req.provider, a)))
            .collect();
        let asked: BTreeSet<String> = per_action
            .iter()
            .flat_map(|(_, s)| s.iter().cloned())
            .collect();
        if asked.is_empty() {
            return Err(Refusal::new("a Cred grant needs at least one scope"));
        }
        let format = if req.brokered { "handle" } else { "raw" };
        let endpoint = self.url(DELEGATE_PATH);
        let body = json!({
            "service": req.provider,
            "user_id": self.user_id,
            "appClientId": self.app_client_id,
            "scopes": asked,
            "agent_did": self.did,
            "token_format": format,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": self.assertion(&endpoint),
        });
        let resp = self
            .post(DELEGATE_PATH)
            .bearer_auth(self.agent_token.expose())
            .header("dpop", self.proof(&endpoint, None, None))
            .body(body.to_string())
            .send()
            .await
            .map_err(|e| {
                Refusal::new(format!(
                    "Cred delegation request: {}",
                    crate::github::without_url(&e)
                ))
            })?;
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(|e| {
            Refusal::new(format!(
                "Cred delegation answer: {}",
                crate::github::without_url(&e)
            ))
        })?;
        if !(200..300).contains(&status) {
            return Err(cred_error(status, &text));
        }
        let v: Value = serde_json::from_str(&text)
            .map_err(|_| Refusal::new("Cred delegation answer is not JSON"))?;
        let token = v
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| Refusal::new("Cred delegation answer has no access_token"))?;
        let token_type = v.get("token_type").and_then(Value::as_str).unwrap_or("");
        let brokered = token_type.eq_ignore_ascii_case("DPoP");
        if brokered != req.brokered {
            return Err(Refusal::new(format!(
                "Cred answered a {token_type:?} token to a {format} request"
            )));
        }
        let granted: BTreeSet<String> = v
            .get("scopes")
            .and_then(Value::as_array)
            .ok_or_else(|| Refusal::new("Cred delegation answer has no scopes"))?
            .iter()
            .map(|s| s.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| {
                Refusal::new("Cred delegation answer has a scope that is not a string")
            })?;
        if !granted.is_subset(&asked) {
            let extra: Vec<&String> = granted.difference(&asked).collect();
            return Err(Refusal::new(format!(
                "Cred granted scopes beyond the request: {extra:?}"
            )));
        }
        let actions: BTreeSet<String> = per_action
            .into_iter()
            .filter(|(_, s)| s.iter().all(|x| granted.contains(x)))
            .map(|(a, _)| a.clone())
            .collect();
        if actions.is_empty() {
            return Err(Refusal::new(format!(
                "Cred granted none of the scopes asked for {}",
                req.scope
            )));
        }
        let expires_in = match v.get("expires_in") {
            None => DEFAULT_EXPIRES_IN,
            Some(n) => n
                .as_i64()
                .filter(|n| *n > 0)
                .ok_or_else(|| Refusal::new("Cred delegation answer has a bad expires_in"))?,
        };
        let expires = self.wall.now_secs().saturating_add(expires_in);
        let scope = Scope {
            resource: req.scope.resource.clone(),
            actions,
        };
        let secret = Secret::new(token);
        Ok(if brokered {
            Grant::Brokered {
                handle: secret,
                expires,
                scope,
            }
        } else {
            Grant::Token {
                secret,
                expires,
                scope,
            }
        })
    }

    async fn broker(&self, handle: &Secret, call: &BrokeredCall) -> Result<BrokeredReply, Refusal> {
        let mut body = json!({"url": call.url, "method": call.method});
        if let Some(b) = &call.body {
            body["body"] = b.clone().into();
        }
        if !call.headers.is_empty() {
            body["extra_headers"] = json!(call.headers);
        }
        let text = body.to_string();
        let canonical = han_core::json::parse(text.as_bytes())
            .and_then(|v| han_core::json::canonicalize(&v))
            .map_err(|_| Refusal::new("the brokered request has no canonical JSON form"))?;
        let cred_req = URL_SAFE_NO_PAD.encode(Sha256::digest(&canonical));
        let ath = URL_SAFE_NO_PAD.encode(Sha256::digest(handle.expose().as_bytes()));
        let endpoint = self.url(USE_PATH);
        let mut nonce: Option<String> = None;
        for _ in 0..2 {
            let resp = self
                .post(USE_PATH)
                .header("authorization", format!("DPoP {}", handle.expose()))
                .header(
                    "dpop",
                    self.proof(&endpoint, Some((&ath, &cred_req)), nonce.as_deref()),
                )
                .body(text.clone())
                .send()
                .await
                .map_err(|e| {
                    Refusal::new(format!(
                        "Cred brokered call: {}",
                        crate::github::without_url(&e)
                    ))
                })?;
            let status = resp.status().as_u16();
            let challenge = resp
                .headers()
                .get("dpop-nonce")
                .and_then(|h| h.to_str().ok())
                .map(str::to_owned);
            let answer = resp.text().await.map_err(|e| {
                Refusal::new(format!(
                    "Cred brokered answer: {}",
                    crate::github::without_url(&e)
                ))
            })?;
            if status == 401 && nonce.is_none() && challenge.is_some() {
                nonce = challenge;
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(cred_error(status, &answer));
            }
            let v: Value = serde_json::from_str(&answer)
                .map_err(|_| Refusal::new("Cred brokered answer is not JSON"))?;
            let upstream = v
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|s| u16::try_from(s).ok())
                .ok_or_else(|| Refusal::new("Cred brokered answer has no status"))?;
            let size = match v.get("body") {
                None | Some(Value::Null) => 0,
                Some(Value::String(s)) => s.len(),
                Some(other) => other.to_string().len(),
            };
            return Ok(BrokeredReply {
                status: upstream,
                size,
            });
        }
        Err(Refusal::new("Cred asked for a second DPoP nonce"))
    }
}
