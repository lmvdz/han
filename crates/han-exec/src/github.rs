//! The GitHub token minter (SR-49). With a GitHub App, han-exec alone holds the App's private key, signs the App
//! JWT (RS256, with `ring`) and asks GitHub for an installation token scoped to **one repository** and **the
//! permissions of one action** (SR-67). With a minting service ([`GithubMinter::from_remote`]) the App's key
//! never reaches the executor: the executor asks the service for a token for one repository, signing the request
//! with its own node key, and uses it until shortly before it expires. Tokens live in memory only ([`Secret`],
//! SR-50).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use crate::clock::{SystemWall, Wall};
use crate::{GithubApp, Secret};

/// Makes the App's JWT.
pub trait JwtSource: Send + Sync + 'static {
    /// A JWT for `app_id`, valid around `now_secs`.
    fn jwt(&self, app_id: u64, now_secs: u64) -> Result<Secret, String>;
}

/// A JWT signed with the App's RSA private key.
pub struct RsaJwt {
    key: ring::signature::RsaKeyPair,
}

impl RsaJwt {
    /// From a PEM file's text: PKCS#1 (`RSA PRIVATE KEY`, what GitHub issues) or PKCS#8 (`PRIVATE KEY`).
    pub fn from_pem(pem: &str) -> Result<RsaJwt, String> {
        let body: String = pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .map(str::trim)
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|_| "the App key is not PEM".to_string())?;
        let key = if pem.contains("BEGIN RSA PRIVATE KEY") {
            ring::signature::RsaKeyPair::from_der(&der)
        } else {
            ring::signature::RsaKeyPair::from_pkcs8(&der)
        }
        .map_err(|_| "the App key is not an RSA private key".to_string())?;
        Ok(RsaJwt { key })
    }
}

impl JwtSource for RsaJwt {
    fn jwt(&self, app_id: u64, now_secs: u64) -> Result<Secret, String> {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = json!({"iat": now_secs.saturating_sub(60), "exp": now_secs + 540, "iss": app_id.to_string()});
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let input = format!("{header}.{payload}");
        let mut sig = vec![0u8; self.key.public().modulus_len()];
        self.key
            .sign(
                &ring::signature::RSA_PKCS1_SHA256,
                &ring::rand::SystemRandom::new(),
                input.as_bytes(),
                &mut sig,
            )
            .map_err(|_| "signing the App JWT failed".to_string())?;
        Ok(Secret::new(format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(sig)
        )))
    }
}

/// The minter. It mints installation tokens with a GitHub App's key ([`GithubMinter::from_app`]), asks a minting
/// service that holds the App's key for them ([`GithubMinter::from_remote`]), or holds one fixed token (a
/// fine-grained personal access token read from [`TOKEN_ENV`] at start: [`GithubMinter::from_token`]). A fixed
/// token is scoped to its repositories and permissions when it is created on GitHub, and a minting service decides
/// the permissions of its tokens, so SR-67's per-action narrowing is then theirs; the executor still never writes
/// a token anywhere.
pub struct GithubMinter {
    source: Source,
    api_base: String,
    http: reqwest::Client,
    wall: Arc<dyn Wall>,
    /// Tokens that may be used again, and recent failures, by repository (and permissions, for an App).
    cache: tokio::sync::Mutex<HashMap<String, Minted>>,
}

enum Source {
    App {
        app_id: u64,
        installation_id: u64,
        jwt: Box<dyn JwtSource>,
    },
    Fixed(Secret),
    Remote {
        url: String,
        key: Box<han_core::SigningKey>,
    },
}

enum Minted {
    /// A token, used again until `refresh_at` (Unix seconds).
    Token { token: Secret, refresh_at: i64 },
    /// A failure, answered again without asking until `until` (Unix seconds).
    Failed { why: String, until: i64 },
}

/// The environment variable a fixed GitHub token is read from when no GitHub App is configured.
pub const TOKEN_ENV: &str = "HAN_GITHUB_TOKEN";

/// The header that carries a mint request's signature: base64url (no padding) of the Ed25519 signature, by the
/// executor's node key, over the exact body bytes.
pub const SIGNATURE_HEADER: &str = "Han-Signature";

/// How long before its `expires_at` a token is replaced by a new one.
pub const REFRESH_BEFORE_SECS: i64 = 300;

/// How long a failed mint (a refusal such as a repository the App is not installed on, or an unreachable
/// service) is answered with the same failure without asking again, so callers that retry make no storm of
/// requests.
pub const FAILED_FOR_SECS: i64 = 60;

/// The default API base.
pub const GITHUB_API: &str = "https://api.github.com";

impl GithubMinter {
    fn with_source(source: Source, api_base: Option<&str>) -> Result<GithubMinter, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("han-exec")
            .build()
            .map_err(|e| e.to_string())?;
        Ok(GithubMinter {
            source,
            api_base: api_base
                .unwrap_or(GITHUB_API)
                .trim_end_matches('/')
                .to_owned(),
            http,
            wall: Arc::new(SystemWall),
            cache: tokio::sync::Mutex::default(),
        })
    }

    /// A minter for `app` whose JWT comes from `jwt`.
    pub fn new(app: &GithubApp, jwt: Box<dyn JwtSource>) -> Result<GithubMinter, String> {
        GithubMinter::with_source(
            Source::App {
                app_id: app.app_id,
                installation_id: app.installation_id,
                jwt,
            },
            app.api_base.as_deref(),
        )
    }

    /// A minter that hands out one fixed token (see [`GithubMinter`]) for the API at `api_base` (default
    /// [`GITHUB_API`]).
    pub fn from_token(token: Secret, api_base: Option<&str>) -> Result<GithubMinter, String> {
        if token.expose().trim().is_empty() {
            return Err("the GitHub token is empty".into());
        }
        GithubMinter::with_source(Source::Fixed(token), api_base)
    }

    /// [`GithubMinter::from_token`] with the token of [`TOKEN_ENV`], or `None` when it is unset or empty.
    pub fn from_env(api_base: Option<&str>) -> Result<Option<GithubMinter>, String> {
        match std::env::var(TOKEN_ENV) {
            Ok(t) if !t.trim().is_empty() => {
                GithubMinter::from_token(Secret::new(t.trim()), api_base).map(Some)
            }
            _ => Ok(None),
        }
    }

    /// A minter that asks the minting service at `url` (see [`check_mint_url`]) for installation tokens, one
    /// repository each, signing every request with `signer`, the executor's own node key (its node id is the
    /// key's public half). The request is a `POST` of exactly
    /// `{"v":1,"node":"<node id>","at":<unix seconds>,"repo":"<owner>/<name>","nonce":"<base64url of 16 random bytes>"}`
    /// with the [`SIGNATURE_HEADER`] over those bytes; the answer is `{"token": …, "expires_at": "<RFC 3339>"}`.
    /// A repository's token is used again until [`REFRESH_BEFORE_SECS`] before it expires; a failure is answered
    /// again for [`FAILED_FOR_SECS`] without asking.
    pub fn from_remote(url: &str, signer: han_core::SigningKey) -> Result<GithubMinter, String> {
        let url = check_mint_url(url)?;
        GithubMinter::with_source(
            Source::Remote {
                url,
                key: Box::new(signer),
            },
            None,
        )
    }

    /// The same minter reading the time from `wall` (tests move it).
    pub fn with_wall(mut self, wall: Arc<dyn Wall>) -> GithubMinter {
        self.wall = wall;
        self
    }

    /// Whether it holds a fixed token rather than an App's key.
    pub fn is_fixed(&self) -> bool {
        matches!(self.source, Source::Fixed(_))
    }

    /// A minter that reads the App's private key from `app.private_key` (a PEM file).
    pub fn from_app(app: &GithubApp) -> Result<GithubMinter, String> {
        let pem = std::fs::read_to_string(&app.private_key)
            .map_err(|e| format!("reading the App key: {}", e.kind()))?;
        GithubMinter::new(app, Box::new(RsaJwt::from_pem(&pem)?))
    }

    /// The API base.
    pub fn api_base(&self) -> &str {
        &self.api_base
    }

    /// A GitHub client whose installation token is scoped to `repo` (`owner/name`) and exactly `permissions`.
    pub async fn client(
        &self,
        repo: &str,
        permissions: &[(&str, &str)],
    ) -> Result<octocrab::Octocrab, String> {
        let token = self.token(repo, permissions).await?;
        let _ = rustls::crypto::ring::default_provider().install_default();
        octocrab::Octocrab::builder()
            .base_uri(self.api_base())
            .map_err(|_| "bad API base".to_string())?
            .personal_token(token.expose().to_owned())
            .build()
            .map_err(|_| "building the GitHub client failed".to_string())
    }

    /// The permissions the App's installation was granted, by name (`contents` → `write`), as GitHub lists them
    /// for the installation. Asks with the App's JWT; no installation token is made.
    pub async fn installation_permissions(
        &self,
    ) -> Result<std::collections::BTreeMap<String, String>, String> {
        let Source::App {
            app_id,
            installation_id,
            jwt,
        } = &self.source
        else {
            return Err("only a GitHub App has an installation to read".into());
        };
        let jwt = jwt.jwt(*app_id, self.now_u64())?;
        let url = format!("{}/app/installations/{installation_id}", self.api_base);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(jwt.expose())
            .header("accept", "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| format!("installation request: {}", without_url(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("installation request: HTTP {}", status.as_u16()));
        }
        let v: Value = resp
            .json()
            .await
            .map_err(|_| "installation response is not JSON".to_string())?;
        let perms = v
            .get("permissions")
            .and_then(Value::as_object)
            .ok_or_else(|| "installation response has no permissions".to_string())?;
        Ok(perms
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
            .collect())
    }

    /// A token for `repo` (`owner/name`) for one action: with an App, a new installation token with exactly
    /// `permissions` (for example `[("contents", "write")]`); from a minting service, the repository's token
    /// (used again until shortly before it expires); with a fixed token, that token.
    pub async fn token(&self, repo: &str, permissions: &[(&str, &str)]) -> Result<Secret, String> {
        let name = repo_name(repo)?;
        match &self.source {
            Source::Fixed(t) => Ok(t.clone()),
            Source::App {
                app_id,
                installation_id,
                jwt,
            } => self
                .mint_app(*app_id, *installation_id, jwt.as_ref(), name, permissions)
                .await
                .map(|(t, _)| t),
            Source::Remote { url, key } => {
                self.cached(repo.to_owned(), || self.mint_remote(url, key, repo))
                    .await
            }
        }
    }

    /// A token for `repo` (`owner/name`) with `permissions` that may be used again until shortly before it
    /// expires (what a long-lived user such as a merge queue asks for at every step): an App's installation
    /// token is kept like a minting service's; a fixed token is that token.
    pub async fn cached_token(
        &self,
        repo: &str,
        permissions: &[(&str, &str)],
    ) -> Result<Secret, String> {
        let name = repo_name(repo)?;
        match &self.source {
            Source::Fixed(t) => Ok(t.clone()),
            Source::App {
                app_id,
                installation_id,
                jwt,
            } => {
                let mut key = repo.to_owned();
                for (k, v) in permissions {
                    key.push_str(&format!(" {k}:{v}"));
                }
                self.cached(key, || {
                    self.mint_app(*app_id, *installation_id, jwt.as_ref(), name, permissions)
                })
                .await
            }
            Source::Remote { url, key } => {
                self.cached(repo.to_owned(), || self.mint_remote(url, key, repo))
                    .await
            }
        }
    }

    fn now_u64(&self) -> u64 {
        u64::try_from(self.wall.now_secs()).unwrap_or(0)
    }

    /// The token cached under `key`, or a new one from `mint`. Mints are one at a time, so concurrent callers
    /// share one request.
    async fn cached<F, Fut>(&self, key: String, mint: F) -> Result<Secret, String>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(Secret, Option<i64>), String>>,
    {
        let mut cache = self.cache.lock().await;
        let now = self.wall.now_secs();
        match cache.get(&key) {
            Some(Minted::Token { token, refresh_at }) if now < *refresh_at => {
                return Ok(token.clone());
            }
            Some(Minted::Failed { why, until }) if now < *until => return Err(why.clone()),
            _ => {}
        }
        match mint().await {
            Ok((token, expires_at)) => {
                match expires_at
                    .map(|e| e - REFRESH_BEFORE_SECS)
                    .filter(|r| *r > now)
                {
                    Some(refresh_at) => {
                        cache.insert(
                            key,
                            Minted::Token {
                                token: token.clone(),
                                refresh_at,
                            },
                        );
                    }
                    None => {
                        cache.remove(&key);
                    }
                }
                Ok(token)
            }
            Err(why) => {
                cache.insert(
                    key,
                    Minted::Failed {
                        why: why.clone(),
                        until: now + FAILED_FOR_SECS,
                    },
                );
                Err(why)
            }
        }
    }

    /// A new installation token from GitHub, with its expiry when GitHub gave one.
    async fn mint_app(
        &self,
        app_id: u64,
        installation_id: u64,
        jwt: &dyn JwtSource,
        name: &str,
        permissions: &[(&str, &str)],
    ) -> Result<(Secret, Option<i64>), String> {
        let jwt = jwt.jwt(app_id, self.now_u64())?;
        let perms: serde_json::Map<String, Value> = permissions
            .iter()
            .map(|(k, v)| ((*k).to_owned(), Value::String((*v).to_owned())))
            .collect();
        let body = json!({"repositories": [name], "permissions": perms});
        let url = format!(
            "{}/app/installations/{installation_id}/access_tokens",
            self.api_base
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(jwt.expose())
            .header("accept", "application/vnd.github+json")
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("token request: {}", without_url(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("token request: HTTP {}", status.as_u16()));
        }
        let v: Value = resp
            .json()
            .await
            .map_err(|_| "token response is not JSON".to_string())?;
        let token = v
            .get("token")
            .and_then(Value::as_str)
            .map(Secret::new)
            .ok_or_else(|| "token response has no token".to_string())?;
        let expires_at = v
            .get("expires_at")
            .and_then(Value::as_str)
            .and_then(rfc3339_secs);
        Ok((token, expires_at))
    }

    /// A new token for `repo` from the minting service at `url`, signed with `key`.
    async fn mint_remote(
        &self,
        url: &str,
        key: &han_core::SigningKey,
        repo: &str,
    ) -> Result<(Secret, Option<i64>), String> {
        let mut nonce = [0u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
            .map_err(|_| "no randomness for the nonce".to_string())?;
        let body = mint_body(
            &key.public_key().to_base64url(),
            self.wall.now_secs(),
            repo,
            &URL_SAFE_NO_PAD.encode(nonce),
        );
        let signature = key.sign(body.as_bytes());
        let resp = self
            .http
            .post(url)
            .header("content-type", "application/json")
            .header(SIGNATURE_HEADER, signature)
            .body(body)
            .send()
            .await
            .map_err(|e| format!("token request: {}", without_url(&e)))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| format!("token request: {}", without_url(&e)))?;
        if !status.is_success() {
            let why = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v.get("error").and_then(Value::as_str).map(short))
                .unwrap_or_default();
            return Err(if why.is_empty() {
                format!("token request: HTTP {}", status.as_u16())
            } else {
                format!("token request: HTTP {}: {why}", status.as_u16())
            });
        }
        let v: Value =
            serde_json::from_str(&text).map_err(|_| "token response is not JSON".to_string())?;
        let token = v
            .get("token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .map(Secret::new)
            .ok_or_else(|| "token response has no token".to_string())?;
        let expires_at = v
            .get("expires_at")
            .and_then(Value::as_str)
            .and_then(rfc3339_secs)
            .ok_or_else(|| "token response has no RFC 3339 expires_at".to_string())?;
        Ok((token, Some(expires_at)))
    }
}

/// The `name` of `owner/name`.
fn repo_name(repo: &str) -> Result<&str, String> {
    repo.split_once('/')
        .map(|(_, n)| n)
        .filter(|n| !n.is_empty())
        .ok_or_else(|| format!("not owner/repo: {repo}"))
}

/// The body of a mint request, byte for byte as the minting service reads it (the signature covers exactly
/// these bytes).
pub fn mint_body(node: &str, at: i64, repo: &str, nonce: &str) -> String {
    format!(
        "{{\"v\":1,\"node\":{},\"at\":{at},\"repo\":{},\"nonce\":{}}}",
        Value::from(node),
        Value::from(repo),
        Value::from(nonce)
    )
}

/// A minting service's URL, checked: `https://`, or `http://` only to this machine (`127.0.0.1`, `localhost`,
/// `[::1]`: tests), with no user or password in it.
pub fn check_mint_url(url: &str) -> Result<String, String> {
    let bad = |why: &str| format!("mint URL {url:?}: {why}");
    let u = reqwest::Url::parse(url.trim()).map_err(|_| bad("not a URL"))?;
    let host = u.host_str().unwrap_or_default();
    let local = matches!(host, "127.0.0.1" | "localhost" | "[::1]");
    match u.scheme() {
        "https" if !host.is_empty() => {}
        "http" if local => {}
        _ => {
            return Err(bad(
                "give an https:// URL (http:// only to 127.0.0.1 or localhost)",
            ));
        }
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(bad("no user name or password in it"));
    }
    Ok(u.to_string())
}

/// A service's error text, short and printable.
fn short(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// Unix seconds of an RFC 3339 date-time (`2026-11-27T21:00:00Z`, fractions and offsets allowed).
pub fn rfc3339_secs(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let d = b.get(r)?;
        if d.is_empty() || !d.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(d).ok()?.parse().ok()
    };
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let mut i = 19;
    if b[i] == b'.' {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return None;
        }
    }
    let offset = match b.get(i)? {
        b'Z' | b'z' if i + 1 == b.len() => 0,
        sign @ (b'+' | b'-') if i + 6 == b.len() && b[i + 3] == b':' => {
            let o = num(i + 1..i + 3)? * 3600 + num(i + 4..i + 6)? * 60;
            if *sign == b'+' { o } else { -o }
        }
        _ => return None,
    };
    // days from the civil date (H. Hinnant's algorithm)
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + sec - offset)
}

/// A reqwest error's text without its URL (query strings could carry data).
pub(crate) fn without_url(e: &reqwest::Error) -> String {
    let kind = if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else if e.is_request() {
        "request"
    } else {
        "transport"
    };
    kind.to_owned()
}
