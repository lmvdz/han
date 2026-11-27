//! The forge: where pull requests live and CI reports. [`GithubForge`] talks to GitHub's REST API with a
//! [`Credential`] (one fixed token, or the executor's minted installation tokens, renewed before they expire);
//! tests use a double.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use han_vcs::RemoteAuth;
use serde_json::{Value, json};

/// A pull request as the queue needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pull {
    /// Its number.
    pub number: u64,
    /// Its web address.
    pub url: String,
    /// Whether it is open.
    pub open: bool,
    /// Whether GitHub counts it merged.
    pub merged: bool,
    /// The commit its head branch points at.
    pub head_sha: String,
    /// Its head branch.
    pub head_ref: String,
    /// Its base branch.
    pub base_ref: String,
}

/// Where one check stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    /// Queued or running.
    Pending,
    /// Passed.
    Success,
    /// Failed, cancelled, timed out, or needs an action.
    Failure,
    /// Did not run (skipped or neutral).
    Skipped,
}

/// One check run, Actions job or commit status on a commit.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Check {
    /// Its name (a check run's or job's name, a status's context).
    pub name: String,
    /// Where it stands.
    pub state: CheckState,
    /// Where to read it.
    pub url: String,
}

/// What the checks of a commit say, against the required names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Everything required passed.
    Green,
    /// Something required failed (or, with no names required, anything failed); the failing checks.
    Red(Vec<Check>),
    /// Not decided yet.
    Pending,
}

/// The verdict of `checks` for `required` (see [`crate::QueueConfig::required`]).
pub fn verdict(required: &[String], checks: &[Check]) -> Verdict {
    if required.is_empty() {
        let failed: Vec<Check> = checks
            .iter()
            .filter(|c| c.state == CheckState::Failure)
            .cloned()
            .collect();
        if !failed.is_empty() {
            return Verdict::Red(failed);
        }
        if checks.iter().any(|c| c.state == CheckState::Pending)
            || !checks.iter().any(|c| c.state == CheckState::Success)
        {
            return Verdict::Pending;
        }
        return Verdict::Green;
    }
    let mut red = Vec::new();
    let mut pending = false;
    for r in required {
        let prefix = format!("{r} (");
        let of: Vec<&Check> = checks
            .iter()
            .filter(|c| c.name == *r || c.name.starts_with(&prefix))
            .collect();
        if of.is_empty() || of.iter().any(|c| c.state == CheckState::Pending) {
            pending = true;
        }
        // A required check that was skipped is not a pass: the gate did not run.
        red.extend(
            of.iter()
                .filter(|c| matches!(c.state, CheckState::Failure | CheckState::Skipped))
                .map(|c| (*c).clone()),
        );
    }
    if !red.is_empty() {
        Verdict::Red(red)
    } else if pending {
        Verdict::Pending
    } else {
        Verdict::Green
    }
}

/// Why a forge call failed. Never carries a credential.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ForgeError {
    /// The forge answered with an HTTP error.
    #[error("HTTP {status}: {message}")]
    Http {
        /// The status code.
        status: u16,
        /// GitHub's `message`, when it sent one.
        message: String,
    },
    /// The request did not complete (connect, timeout, transport).
    #[error("transport: {0}")]
    Transport(String),
    /// No credential could be had (the token could not be minted).
    #[error("credential: {0}")]
    Credential(String),
    /// The answer was not what the API documents.
    #[error("unexpected answer: {0}")]
    Shape(String),
}

/// The pull-request and CI side of a repository.
#[async_trait::async_trait]
pub trait Forge: Send + Sync + 'static {
    /// The open pull request from `head` into `base`, or a new one (desired state: an existing one is found
    /// first, and a create whose answer was lost is found by a second look).
    async fn ensure_pull(
        &self,
        head: &str,
        base: &str,
        title: &str,
        body: &str,
    ) -> Result<Pull, ForgeError>;

    /// One pull request.
    async fn pull(&self, number: u64) -> Result<Pull, ForgeError>;

    /// The check runs (or Actions jobs) and commit statuses of a commit, the latest of each name.
    async fn checks(&self, sha: &str) -> Result<Vec<Check>, ForgeError>;

    /// Comments on a pull request.
    async fn comment(&self, number: u64, body: &str) -> Result<(), ForgeError>;

    /// Closes a pull request (one already closed stays closed).
    async fn close(&self, number: u64) -> Result<(), ForgeError>;
}

/// Where the queue's GitHub credential comes from at each use: one fixed token, or a token minted for the
/// repository (a GitHub App's installation token, or one a minting service hands out), so that a credential
/// that expires is renewed. The same credential is the `Authorization` bearer of [`GithubForge`] and git's
/// HTTPS credential for the queue's pushes.
#[async_trait::async_trait]
pub trait Credential: Send + Sync + 'static {
    /// The credential to use now.
    async fn get(&self) -> Result<RemoteAuth, String>;
}

/// One fixed credential.
#[async_trait::async_trait]
impl Credential for RemoteAuth {
    async fn get(&self) -> Result<RemoteAuth, String> {
        Ok(self.clone())
    }
}

/// GitHub's REST API, with a [`Credential`] (a fine-grained personal access token scoped to the one
/// repository, or installation tokens).
pub struct GithubForge {
    api: String,
    repo: String,
    credential: Arc<dyn Credential>,
    http: reqwest::Client,
    /// The check-runs API answered 403 or 404 (a token without the `checks` permission, such as HAN's GitHub
    /// App's): CI is read from the Actions jobs from then on, without asking it again.
    checks_forbidden: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for GithubForge {
    // The credential is never shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GithubForge")
            .field("api", &self.api)
            .field("repo", &self.repo)
            .finish_non_exhaustive()
    }
}

/// GitHub's API base.
pub const GITHUB_API: &str = "https://api.github.com";

impl GithubForge {
    /// A forge for `repo` (`owner/name`) at `api_base` (default [`GITHUB_API`]; a test server in tests) with one
    /// fixed token.
    pub fn new(
        api_base: Option<&str>,
        repo: &str,
        token: impl Into<String>,
    ) -> Result<GithubForge, ForgeError> {
        GithubForge::with_credential(
            api_base,
            repo,
            Arc::new(RemoteAuth::new("x-access-token", token)),
        )
    }

    /// A forge for `repo` (`owner/name`) at `api_base` whose token comes from `credential` at each call.
    pub fn with_credential(
        api_base: Option<&str>,
        repo: &str,
        credential: Arc<dyn Credential>,
    ) -> Result<GithubForge, ForgeError> {
        let (owner, name) = repo
            .split_once('/')
            .filter(|(o, n)| !o.is_empty() && !n.is_empty() && !n.contains('/'))
            .ok_or_else(|| ForgeError::Shape(format!("not owner/name: {repo}")))?;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("han-queue")
            .build()
            .map_err(|e| ForgeError::Transport(kind(&e)))?;
        Ok(GithubForge {
            api: api_base
                .unwrap_or(GITHUB_API)
                .trim_end_matches('/')
                .to_owned(),
            repo: format!("{owner}/{name}"),
            credential,
            http,
            checks_forbidden: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// The repository, `owner/name`.
    pub fn repo(&self) -> &str {
        &self.repo
    }

    fn owner(&self) -> &str {
        self.repo.split('/').next().unwrap_or_default()
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, ForgeError> {
        let url = format!("{}/repos/{}{path}", self.api, self.repo);
        let auth = self
            .credential
            .get()
            .await
            .map_err(ForgeError::Credential)?;
        let mut req = self
            .http
            .request(method, &url)
            .bearer_auth(auth.secret())
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28");
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ForgeError::Transport(kind(&e)))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| ForgeError::Transport(kind(&e)))?;
        if !status.is_success() {
            let message = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v.get("message").and_then(Value::as_str).map(short))
                .unwrap_or_default();
            return Err(ForgeError::Http {
                status: status.as_u16(),
                message,
            });
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|_| ForgeError::Shape(format!("{path}: not JSON")))
    }

    async fn get(&self, path: &str) -> Result<Value, ForgeError> {
        self.call(reqwest::Method::GET, path, None).await
    }

    async fn find_open(&self, head: &str, base: &str) -> Result<Option<Pull>, ForgeError> {
        let list = self
            .get(&format!(
                "/pulls?state=open&head={}:{}&base={}&per_page=10",
                self.owner(),
                query(head),
                query(base)
            ))
            .await?;
        let arr = list
            .as_array()
            .ok_or_else(|| ForgeError::Shape("pull list is not a list".into()))?;
        arr.first().map(pull_of).transpose()
    }

    /// Check runs of `sha`, or, when the token may not read them (no `checks` permission), the jobs of the
    /// Actions runs of `sha`.
    async fn runs(&self, sha: &str) -> Result<Vec<(u64, Check)>, ForgeError> {
        use std::sync::atomic::Ordering;
        if !self.checks_forbidden.load(Ordering::Relaxed) {
            match self
                .get(&format!("/commits/{sha}/check-runs?per_page=100"))
                .await
            {
                Ok(v) => {
                    let runs = v
                        .get("check_runs")
                        .and_then(Value::as_array)
                        .ok_or_else(|| ForgeError::Shape("check-runs has no check_runs".into()))?;
                    return Ok(runs.iter().filter_map(run_of).collect());
                }
                Err(ForgeError::Http {
                    status: 403 | 404, ..
                }) => self.checks_forbidden.store(true, Ordering::Relaxed),
                Err(e) => return Err(e),
            }
        }
        let v = self
            .get(&format!("/actions/runs?head_sha={sha}&per_page=20"))
            .await?;
        let runs = v
            .get("workflow_runs")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        let mut out = Vec::new();
        for r in runs.iter().take(20) {
            let Some(id) = r.get("id").and_then(Value::as_u64) else {
                continue;
            };
            let jobs = self
                .get(&format!("/actions/runs/{id}/jobs?per_page=100"))
                .await?;
            if let Some(js) = jobs.get("jobs").and_then(Value::as_array) {
                out.extend(js.iter().filter_map(run_of));
            }
        }
        Ok(out)
    }
}

/// A check run or an Actions job (the same members), with its id.
fn run_of(v: &Value) -> Option<(u64, Check)> {
    let id = v.get("id")?.as_u64()?;
    let name = v.get("name")?.as_str()?.to_owned();
    let status = v.get("status").and_then(Value::as_str).unwrap_or("");
    let conclusion = v.get("conclusion").and_then(Value::as_str).unwrap_or("");
    let state = if status != "completed" {
        CheckState::Pending
    } else {
        match conclusion {
            "success" => CheckState::Success,
            "skipped" | "neutral" => CheckState::Skipped,
            _ => CheckState::Failure,
        }
    };
    let url = v
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Some((id, Check { name, state, url }))
}

fn pull_of(v: &Value) -> Result<Pull, ForgeError> {
    let s = |p: &str| v.pointer(p).and_then(Value::as_str).map(str::to_owned);
    Ok(Pull {
        number: v
            .get("number")
            .and_then(Value::as_u64)
            .ok_or_else(|| ForgeError::Shape("a pull request without a number".into()))?,
        url: s("/html_url").unwrap_or_default(),
        open: s("/state").as_deref() == Some("open"),
        merged: v.get("merged").and_then(Value::as_bool).unwrap_or(false)
            || v.get("merged_at").is_some_and(|m| !m.is_null()),
        head_sha: s("/head/sha").unwrap_or_default(),
        head_ref: s("/head/ref").unwrap_or_default(),
        base_ref: s("/base/ref").unwrap_or_default(),
    })
}

fn kind(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else if e.is_decode() {
        "decode"
    } else {
        "request"
    }
    .to_owned()
}

fn short(s: &str) -> String {
    s.chars().take(200).collect()
}

/// A query value: branch names are restricted ([`crate::branch_ok`]), only `/` and a few others need escaping.
fn query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[async_trait::async_trait]
impl Forge for GithubForge {
    async fn ensure_pull(
        &self,
        head: &str,
        base: &str,
        title: &str,
        body: &str,
    ) -> Result<Pull, ForgeError> {
        if let Some(p) = self.find_open(head, base).await? {
            return Ok(p);
        }
        let req = json!({"title": title, "head": head, "base": base, "body": body});
        match self.call(reqwest::Method::POST, "/pulls", Some(&req)).await {
            Ok(v) => pull_of(&v),
            // The request may have gone through (a lost answer, or "a pull request already exists").
            Err(e) => match self.find_open(head, base).await? {
                Some(p) => Ok(p),
                None => Err(e),
            },
        }
    }

    async fn pull(&self, number: u64) -> Result<Pull, ForgeError> {
        pull_of(&self.get(&format!("/pulls/{number}")).await?)
    }

    async fn checks(&self, sha: &str) -> Result<Vec<Check>, ForgeError> {
        // The latest run of each name wins (a re-run has a larger id).
        let mut latest: BTreeMap<String, (u64, Check)> = BTreeMap::new();
        for (id, c) in self.runs(sha).await? {
            if latest.get(&c.name).is_none_or(|(old, _)| *old < id) {
                latest.insert(c.name.clone(), (id, c));
            }
        }
        let mut out: Vec<Check> = latest.into_values().map(|(_, c)| c).collect();
        match self.get(&format!("/commits/{sha}/status")).await {
            Ok(v) => {
                for s in v
                    .get("statuses")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let Some(name) = s.get("context").and_then(Value::as_str) else {
                        continue;
                    };
                    let state = match s.get("state").and_then(Value::as_str) {
                        Some("success") => CheckState::Success,
                        Some("pending") => CheckState::Pending,
                        _ => CheckState::Failure,
                    };
                    // `statuses` lists the latest status of each context first.
                    if !out.iter().any(|c| c.name == name) {
                        out.push(Check {
                            name: name.to_owned(),
                            state,
                            url: s
                                .get("target_url")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                        });
                    }
                }
            }
            // A token without commit-status access reads check runs only.
            Err(ForgeError::Http {
                status: 403 | 404, ..
            }) => {}
            Err(e) => return Err(e),
        }
        Ok(out)
    }

    async fn comment(&self, number: u64, body: &str) -> Result<(), ForgeError> {
        self.call(
            reqwest::Method::POST,
            &format!("/issues/{number}/comments"),
            Some(&json!({"body": body})),
        )
        .await
        .map(|_| ())
    }

    async fn close(&self, number: u64) -> Result<(), ForgeError> {
        self.call(
            reqwest::Method::PATCH,
            &format!("/pulls/{number}"),
            Some(&json!({"state": "closed"})),
        )
        .await
        .map(|_| ())
    }
}
