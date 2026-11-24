//! What each of a person's cloud instances is: its template, its egress, its environment and the script it
//! runs at every start. All of it is plain data, built here and nowhere else, so what an instance may reach and
//! which credential it holds can be read (and tested) in one place.
//!
//! | Role | Runs | Egress (allow-list) | Credentials in the instance |
//! |---|---|---|---|
//! | person | the person's home (`han seq`), node (`han node`, passkey presence, file keys) and face (`han web`) | the relay, the model router, `github.com` | the person's device key (made in the instance, never leaves it) |
//! | session | one `han host`: the agent's own node and harness | the relay, the model router, `github.com`, what the session adds | the agent's key and the instance's own budget-capped router token; no GitHub or provider key |
//! | executor | `han exec` (the merge queue) | the relay, `github.com`, `api.github.com` | its key, and the GitHub token, given at creation |
//!
//! Every instance comes from the one template [`TEMPLATE`] (`deploy/agent37`), whose entry point runs
//! [`START_FILE`] from the persistent volume at each start, so a restart or a wake runs the role again.
//!
//! The model: a session's harness reaches the provider's managed model router through the host's proxy. The
//! instance's own token (the provider injects it into every instance and rotates it at each start) is written
//! to the proxy's key file at each start, and its spending is capped by the instance's budget. No model key of
//! the person's exists in any instance, and a session's token dies with its instance.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use base64::Engine as _;
use serde_json::json;

use crate::{CloudError, InstanceSpec, Network, PublicPort};

/// The workspace template every HAN instance is made from.
pub const TEMPLATE: &str = "han";
/// The HAN directory on the instance's persistent volume.
pub const HAN_DIR: &str = "/home/node/.han";
/// The script the template's entry point runs at every start.
pub const START_FILE: &str = "/home/node/.han/start";
/// Where the start script's output goes.
pub const START_LOG: &str = "/home/node/.han/start.log";
/// The person's home (`han seq --data`).
pub const PERSON_HOME: &str = "/home/node/.han/home";
/// The person's node (`han node --data`).
pub const PERSON_NODE: &str = "/home/node/.han/person";
/// The one-time code that lets the person enroll the first passkey at the face.
pub const WEB_SETUP_CODE: &str = "/home/node/.han/web-setup-code";
/// The person's instance's router token, rewritten at every start: the model key file of its front door.
pub const PERSON_MODEL_KEY: &str = "/home/node/.han/model-key";
/// The front door's empty repository (its sessions work no code).
pub const FRONT_DOOR_REPO: &str = "/home/node/.han/frontdoor-repo";
/// The port the face listens on.
pub const WEB_PORT: u16 = 8080;
/// The prefix of the face's public host name (`web-<instance>`).
pub const WEB_PREFIX: &str = "web";
/// The session's directory.
pub const SESSION_DIR: &str = "/home/node/.han/session";
/// The session's host spec.
pub const SESSION_SPEC: &str = "/home/node/.han/session/spec.json";
/// The session's key store (`<keys>/keys/<name>.key`).
pub const SESSION_KEYS: &str = "/home/node/.han/session/keys";
/// The session's state directory.
pub const SESSION_STATE: &str = "/home/node/.han/session/state";
/// The agent's login directory in the session (empty: the harness logs in nowhere).
pub const SESSION_LOGIN: &str = "/home/node/.han/session/login";
/// The proxy's model key file, rewritten from the instance's router token at every start.
pub const SESSION_MODEL_KEY: &str = "/home/node/.han/session/model-key";
/// The harness driver that points the agent at the model router.
pub const SESSION_DRIVER: &str = "/home/node/.han/session/driver.json";
/// The host's exit code, once it has ended.
pub const SESSION_EXIT: &str = "/home/node/.han/session/host.exit";
/// The executor's directory: `exec.json`, `queue.json`, `home.ticket`, `keys/`, `state/`.
pub const EXEC_DIR: &str = "/home/node/.han/exec";
/// The provider's model router host (Agent37's managed LLM router).
pub const MODEL_HOST: &str = "api.agent37.com";
/// The model router's OpenAI-compatible base URL.
pub const MODEL_ROUTER: &str = "https://api.agent37.com/llm/v1";
/// The environment variable the provider puts the instance's own router token in.
pub const MODEL_TOKEN_ENV: &str = "AGENT37_MANAGED_TOKEN";
/// GitHub's git host.
pub const GITHUB: &str = "github.com";
/// GitHub's REST API host.
pub const GITHUB_API: &str = "api.github.com";
/// The environment variable that tells `han host` the instance is its sandbox (han-host's `instance` backend).
pub const ISOLATION_ENV: &str = "HAN_INSTANCE_ISOLATION";
/// What a session instance's isolation is, as its status shows it.
pub const SESSION_ISOLATION: &str = "agent37 gVisor sandbox holding one session";
/// The environment variable the executor reads its GitHub token from.
pub const GITHUB_TOKEN_ENV: &str = "HAN_GITHUB_TOKEN";
/// The environment variable the orchestrator reads the provider key from (never given to an instance).
pub const PROVIDER_KEY_ENV: &str = "AGENT37_API_KEY";
/// Environment variables that hold a credential. Only the executor's instance gets one of them, and only
/// [`GITHUB_TOKEN_ENV`].
pub const CREDENTIAL_ENV: &[&str] = &[
    PROVIDER_KEY_ENV,
    GITHUB_TOKEN_ENV,
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
];

/// Which of a person's instances.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The person's home, node and face.
    Person,
    /// One agent session.
    Session,
    /// The executor: the only instance with GitHub write credentials.
    Executor,
}

impl Role {
    /// Where an instance of this role may connect: the relay (iroh over HTTPS 443; instances never reach
    /// each other directly) and what the role itself needs, then `extra`, without repeats.
    pub fn allowlist(self, relay_host: &str, extra: &[String]) -> Vec<String> {
        let own: &[&str] = match self {
            Role::Person | Role::Session => &[MODEL_HOST, GITHUB],
            Role::Executor => &[GITHUB, GITHUB_API],
        };
        let mut out: Vec<String> = Vec::new();
        for h in std::iter::once(relay_host)
            .chain(own.iter().copied())
            .chain(extra.iter().map(String::as_str))
        {
            let h = h.trim().to_ascii_lowercase();
            if !h.is_empty() && !out.contains(&h) {
                out.push(h);
            }
        }
        out
    }
}

/// The host of a relay URL, for the allow-list. The relay must be one `https://` URL on port 443: an
/// instance's domain entries reach HTTPS on 443 only, and n0's public relays are not on any list.
pub fn relay_host(relay: &str) -> Result<String, CloudError> {
    let bad = |why: &str| CloudError::Io(format!("relay {relay:?}: {why}"));
    let rest = relay
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| bad("give the team relay as one https:// URL"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if port.is_some_and(|p| p != "443") {
        return Err(bad("an instance reaches HTTPS on port 443 only"));
    }
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(bad("no host name"));
    }
    Ok(host.to_ascii_lowercase())
}

/// A string as one single-quoted shell word.
pub fn sh(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// A file to put in an instance.
#[derive(Clone, PartialEq, Eq)]
pub struct FileSpec {
    /// Its absolute path.
    pub path: String,
    /// Its contents.
    pub contents: Vec<u8>,
    /// Its mode (`0o600`).
    pub mode: u32,
}

impl std::fmt::Debug for FileSpec {
    // Files may hold keys: their contents are never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FileSpec {{ path: {:?}, {} bytes, mode: {:o} }}",
            self.path,
            self.contents.len(),
            self.mode
        )
    }
}

impl FileSpec {
    /// A file at `path` holding `contents` with `mode`.
    pub fn new(path: &str, contents: impl Into<Vec<u8>>, mode: u32) -> Self {
        FileSpec {
            path: path.to_owned(),
            contents: contents.into(),
            mode,
        }
    }

    /// The shell command that writes it: whole or not at all (a temporary file, then a rename), never
    /// readable by others while it is written when its mode says so. The contents travel base64-encoded, so
    /// no byte of them is a shell token.
    pub fn command(&self) -> String {
        let dir = self.path.rsplit_once('/').map_or(".", |(d, _)| d);
        let tmp = format!("{}.tmp", self.path);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&self.contents);
        format!(
            "mkdir -p {dir} && (umask 077 && printf '%s' {b64} | base64 -d > {tmp}) && chmod {mode:o} {tmp} && mv {tmp} {path}",
            dir = sh(dir),
            b64 = sh(&b64),
            tmp = sh(&tmp),
            mode = self.mode,
            path = sh(&self.path),
        )
    }
}

/// The name of a role actor's key in its key store (`agent-<name>-<server>`), as `han` names it.
pub fn role_key_name(actor: &str) -> String {
    let a = actor.trim_start_matches('@');
    let (name, server) = a.split_once(':').unwrap_or((a, ""));
    format!("agent-{name}-{server}")
}

/// The face's public URL when the provider did not report it (Agent37 names a prefixed public port
/// `https://<prefix>-<instance>.agent37.app`).
pub fn face_url_of(instance: &str) -> String {
    format!("https://{WEB_PREFIX}-{instance}.agent37.app")
}

/// The host name of an `https://` URL.
pub fn url_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let host = rest.split(['/', ':', '?', '#']).next()?;
    (!host.is_empty()).then_some(host)
}

fn script(lines: &[String]) -> String {
    let mut s = String::from("#!/bin/sh\n");
    for l in lines {
        s.push_str(l);
        s.push('\n');
    }
    s
}

/// A person's cloud HAN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonPlan {
    /// The person's short name (`lars`): the actor is `@<name>:<server>`.
    pub name: String,
    /// The home's ServerName.
    pub server: String,
    /// The team relay URL.
    pub relay: String,
    /// The provider region.
    pub region: String,
    /// Router headroom for the person's own instance (its front-door agent), in micros.
    pub budget_micros: Option<u64>,
    /// The node id of the credits issuer the person's node pays through (`han node --credits-issuer`).
    pub credits_issuer: Option<String>,
}

impl PersonPlan {
    /// The person's actor.
    pub fn actor(&self) -> String {
        format!("@{}:{}", self.name, self.server)
    }

    /// The instance's name.
    pub fn instance_name(&self) -> String {
        format!("han-person-{}", self.name)
    }

    fn check(&self) -> Result<(), CloudError> {
        let ok = |s: &str| {
            !s.is_empty()
                && s.bytes().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || b == b'-'
                        || b == b'.'
                        || b == b'_'
                })
        };
        let issuer_ok = self.credits_issuer.as_deref().is_none_or(|i| {
            !i.is_empty()
                && i.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
        if !issuer_ok {
            return Err(CloudError::Io(
                "the credits issuer is a node id (letters, digits, - and _)".into(),
            ));
        }
        if ok(&self.name) && ok(&self.server) && !self.name.contains('.') {
            Ok(())
        } else {
            Err(CloudError::Io(format!(
                "{}: a person needs a lowercase short name and a lowercase ServerName",
                self.actor()
            )))
        }
    }
}

/// The person's instance: the template, the person's egress, the face on a public port. No credential.
pub fn person_spec(plan: &PersonPlan) -> Result<InstanceSpec, CloudError> {
    plan.check()?;
    let relay = relay_host(&plan.relay)?;
    let mut spec = InstanceSpec::from_template(
        &plan.instance_name(),
        TEMPLATE,
        Network::Allow(Role::Person.allowlist(&relay, &[])),
    );
    spec.region.clone_from(&plan.region);
    spec.budget_micros = plan.budget_micros;
    spec.public_ports = vec![PublicPort {
        port: WEB_PORT,
        prefix: Some(WEB_PREFIX.to_owned()),
    }];
    Ok(spec)
}

/// The person's start script: the home (made on the first start), the person's profile on it, the node with
/// passkey presence (set before its first start, the one change that needs nobody), its sessions sent to the
/// cloud broker, and the face when the binary has one. `face_host` is the face's public host name, the
/// passkeys' relying party. At every start it also rewrites [`PERSON_MODEL_KEY`] from the instance's router
/// token (the front door's model key file; the provider rotates the token at each start) and keeps the front
/// door's empty repository ([`FRONT_DOOR_REPO`]).
pub fn person_start(plan: &PersonPlan, face_host: &str) -> Result<String, CloudError> {
    plan.check()?;
    relay_host(&plan.relay)?;
    let issuer = plan
        .credits_issuer
        .as_deref()
        .map(|i| format!(" --credits-issuer {}", sh(i)))
        .unwrap_or_default();
    let lines = vec![
        "# A person's HAN instance, written by `han cloud person up`; the template runs it at every start."
            .to_owned(),
        "set -u".to_owned(),
        format!("H={}", sh(HAN_DIR)),
        format!("RELAY={}", sh(&plan.relay)),
        format!("ACTOR={}", sh(&plan.actor())),
        "mkdir -p \"$H/home\" \"$H/person\"".to_owned(),
        format!("(umask 077 && printf '%s' \"${{{MODEL_TOKEN_ENV}:-}}\" > \"$H/model-key\")"),
        "if [ ! -d \"$H/frontdoor-repo/.git\" ]; then".to_owned(),
        "  git init -q \"$H/frontdoor-repo\" && git -C \"$H/frontdoor-repo\" -c user.name=han -c user.email=han@localhost commit -q --allow-empty -m 'front door' || exit 1"
            .to_owned(),
        "fi".to_owned(),
        "if [ ! -f \"$H/home/home.json\" ]; then".to_owned(),
        format!(
            "  han home init --data \"$H/home\" --server {} --bind 0.0.0.0:0 --http 127.0.0.1:0 --relay \"$RELAY\" --hosting known || exit 1",
            sh(&plan.server)
        ),
        "fi".to_owned(),
        "han seq --data \"$H/home\" >> \"$H/seq.log\" 2>&1 &".to_owned(),
        "PK=$(han key \"$H/person/keys/device.key\") || exit 1".to_owned(),
        "n=0".to_owned(),
        "until han home register \"$ACTOR\" --data \"$H/home\" --kind human --key-id d1 --public-key \"$PK\"; do"
            .to_owned(),
        "  n=$((n + 1)); if [ \"$n\" -ge 120 ]; then echo 'the home did not register the person'; exit 1; fi"
            .to_owned(),
        "  sleep 1".to_owned(),
        "done".to_owned(),
        "if [ ! -f \"$H/person/node.db\" ]; then".to_owned(),
        "  han node presence --backend passkey --file-keys --data \"$H/person\" || exit 1".to_owned(),
        "fi".to_owned(),
        format!("han node --actor \"$ACTOR\" --data \"$H/person\" --file-keys --relay \"$RELAY\" --home \"$(cat \"$H/home/home.ticket\")\" --sessions cloud{issuer} >> \"$H/node.log\" 2>&1 &"),
        "if han web --help > /dev/null 2>&1; then".to_owned(),
        format!(
            "  HAN_WEB_SETUP_CODE=$(cat \"$H/web-setup-code\" 2>/dev/null) han web --data \"$H/person\" --bind 0.0.0.0:{WEB_PORT} --rp-id {} >> \"$H/web.log\" 2>&1 &",
            sh(face_host)
        ),
        "fi".to_owned(),
        "wait".to_owned(),
    ];
    Ok(script(&lines))
}

/// One agent session's instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionPlan {
    /// The instance's name.
    pub name: String,
    /// The team relay URL.
    pub relay: String,
    /// The provider region.
    pub region: String,
    /// Hosts the session may reach on top of the relay, the model router and `github.com`.
    pub extra_hosts: Vec<String>,
    /// The router headroom of the session's own token, in micros: its whole model budget.
    pub budget_micros: u64,
    /// The host spec, the agent's key and the driver, as the broker made them.
    pub files: Vec<FileSpec>,
}

/// The session's instance: the template, its egress, its isolation named for `han host`, its model budget. Its
/// environment holds no credential.
pub fn session_spec(plan: &SessionPlan) -> Result<InstanceSpec, CloudError> {
    let relay = relay_host(&plan.relay)?;
    let mut spec = InstanceSpec::from_template(
        &plan.name,
        TEMPLATE,
        Network::Allow(Role::Session.allowlist(&relay, &plan.extra_hosts)),
    );
    spec.region.clone_from(&plan.region);
    spec.env = BTreeMap::from([(ISOLATION_ENV.to_owned(), SESSION_ISOLATION.to_owned())]);
    spec.budget_micros = Some(plan.budget_micros);
    Ok(spec)
}

/// The session's start script: once the host has ended it does nothing again; before each run it rewrites
/// the proxy's key file from the instance's router token (the provider rotates it at every start).
pub fn session_start() -> String {
    script(&[
        "# One agent session, written by `han cloud sessions serve`; the template runs it at every start."
            .to_owned(),
        "set -u".to_owned(),
        format!("S={}", sh(SESSION_DIR)),
        "if [ -e \"$S/host.exit\" ]; then exit 0; fi".to_owned(),
        "umask 077".to_owned(),
        "mkdir -p \"$S/state\" \"$S/login\"".to_owned(),
        format!("printf '%s' \"${{{MODEL_TOKEN_ENV}:-}}\" > \"$S/model-key\""),
        "cd \"$S\" || exit 1".to_owned(),
        "han host --spec \"$S/spec.json\" >> \"$S/host.log\" 2>&1".to_owned(),
        "echo \"$?\" > \"$S/host.exit\"".to_owned(),
    ])
}

/// A repository the executor serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecRepo {
    /// The name plans use, `github:owner/repo`.
    pub name: String,
    /// The branch the merge queue lands on.
    pub base: String,
    /// The checks a queue batch must pass.
    pub required: Vec<String>,
}

impl ExecRepo {
    fn github(&self) -> Result<&str, CloudError> {
        self.name
            .strip_prefix("github:")
            .filter(|r| r.split('/').count() == 2 && !r.contains(['\'', ' ']))
            .ok_or_else(|| {
                CloudError::Io(format!(
                    "{}: the executor serves github:owner/repo repositories",
                    self.name
                ))
            })
    }
}

/// The executor's instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutorPlan {
    /// The instance's name.
    pub name: String,
    /// The executor actor (`@exec:<server>`).
    pub actor: String,
    /// The space it serves.
    pub space: String,
    /// The space's home ticket.
    pub home_ticket: String,
    /// The team relay URL.
    pub relay: String,
    /// The provider region.
    pub region: String,
    /// The repositories.
    pub repos: Vec<ExecRepo>,
}

/// The executor's instance: the only one created with a credential in its environment, the GitHub token.
pub fn executor_spec(plan: &ExecutorPlan, github_token: &str) -> Result<InstanceSpec, CloudError> {
    if github_token.trim().is_empty() {
        return Err(CloudError::Io(format!("{GITHUB_TOKEN_ENV} is empty")));
    }
    let relay = relay_host(&plan.relay)?;
    let mut spec = InstanceSpec::from_template(
        &plan.name,
        TEMPLATE,
        Network::Allow(Role::Executor.allowlist(&relay, &[])),
    );
    spec.region.clone_from(&plan.region);
    spec.env = BTreeMap::from([(GITHUB_TOKEN_ENV.to_owned(), github_token.to_owned())]);
    Ok(spec)
}

/// The executor's files: `exec.json` (token mode: no GitHub App), `queue.json` and the home ticket.
pub fn executor_files(plan: &ExecutorPlan) -> Result<Vec<FileSpec>, CloudError> {
    let mut repos = Vec::new();
    let mut queues = Vec::new();
    for r in &plan.repos {
        let gh = r.github()?;
        repos.push(json!({
            "name": r.name,
            "remote": format!("https://github.com/{gh}.git"),
            "github": gh,
        }));
        queues.push(json!({
            "repo": r.name,
            "base": r.base,
            "batchMax": 4,
            "required": r.required,
        }));
    }
    let exec = json!({ "repos": repos, "branch_prefixes": ["han/"] });
    let queue = json!({ "queues": queues });
    let text = |v: &serde_json::Value| serde_json::to_vec_pretty(v).unwrap_or_default();
    Ok(vec![
        FileSpec::new(&format!("{EXEC_DIR}/exec.json"), text(&exec), 0o600),
        FileSpec::new(&format!("{EXEC_DIR}/queue.json"), text(&queue), 0o600),
        FileSpec::new(
            &format!("{EXEC_DIR}/home.ticket"),
            plan.home_ticket.trim(),
            0o600,
        ),
    ])
}

/// The command that makes the executor's key in its instance (if it is not there) and prints its public key.
pub fn executor_key_command(plan: &ExecutorPlan) -> String {
    format!(
        "han key {}",
        sh(&format!(
            "{EXEC_DIR}/keys/{}.key",
            role_key_name(&plan.actor)
        ))
    )
}

/// The executor's start script.
pub fn executor_start(plan: &ExecutorPlan) -> Result<String, CloudError> {
    relay_host(&plan.relay)?;
    let mut run = String::new();
    let _ = write!(
        run,
        "exec han exec --actor {} --key-id k1 --space {} --home \"$(cat \"$E/home.ticket\")\" --data \"$E/state\" --keys \"$E\" --config \"$E/exec.json\" --queue \"$E/queue.json\" --relay {} >> \"$E/exec.log\" 2>&1",
        sh(&plan.actor),
        sh(&plan.space),
        sh(&plan.relay)
    );
    Ok(script(&[
        "# The executor, written by `han cloud executor up`; the template runs it at every start."
            .to_owned(),
        "set -u".to_owned(),
        format!("E={}", sh(EXEC_DIR)),
        format!(
            "if [ -z \"${{{GITHUB_TOKEN_ENV}:-}}\" ]; then echo '{GITHUB_TOKEN_ENV} is not set'; exit 1; fi"
        ),
        run,
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person() -> PersonPlan {
        PersonPlan {
            name: "lars".into(),
            server: "lars-1.han.home.arpa".into(),
            relay: "https://relay.3-16-206-80.sslip.io/".into(),
            region: "us".into(),
            budget_micros: None,
            credits_issuer: Some("issuerNodeId_1".into()),
        }
    }

    #[test]
    fn a_relay_is_one_https_host_on_443() {
        assert_eq!(
            relay_host("https://relay.3-16-206-80.sslip.io/").unwrap(),
            "relay.3-16-206-80.sslip.io"
        );
        assert_eq!(relay_host("https://R.example:443").unwrap(), "r.example");
        for bad in [
            "n0",
            "none",
            "http://r.example/",
            "https://r.example:7842/",
            "https:///",
        ] {
            assert!(relay_host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn each_role_reaches_only_its_hosts() {
        let r = "relay.example";
        assert_eq!(
            Role::Person.allowlist(r, &[]),
            ["relay.example", MODEL_HOST, GITHUB]
        );
        assert_eq!(
            Role::Session.allowlist(r, &["Crates.io".into(), "github.com".into()]),
            ["relay.example", MODEL_HOST, GITHUB, "crates.io"]
        );
        assert_eq!(
            Role::Executor.allowlist(r, &[]),
            ["relay.example", GITHUB, GITHUB_API]
        );
    }

    #[test]
    fn the_person_instance_holds_no_credential_and_serves_its_face() {
        let spec = person_spec(&person()).unwrap();
        assert_eq!(spec.image.as_deref(), Some(TEMPLATE));
        assert!(spec.env.is_empty());
        assert_eq!(spec.public_ports[0].port, WEB_PORT);
        // the person's instance is no agent sandbox: `han host` there gets no `instance` backend
        assert!(!spec.env.contains_key(ISOLATION_ENV));
        let start = person_start(&person(), "web-ab12.agent37.app").unwrap();
        for part in [
            "han home init --data \"$H/home\" --server 'lars-1.han.home.arpa'",
            "ACTOR='@lars:lars-1.han.home.arpa'",
            "han node presence --backend passkey --file-keys",
            "--sessions cloud",
            "--rp-id 'web-ab12.agent37.app'",
            "--file-keys --relay \"$RELAY\"",
            "--credits-issuer 'issuerNodeId_1'",
            "> \"$H/model-key\"",
            "git init -q \"$H/frontdoor-repo\"",
        ] {
            assert!(start.contains(part), "{part} in\n{start}");
        }
        // the passkey backend is set before the node's first start, and only then
        let presence = start.find("node presence").unwrap();
        assert!(presence < start.find("han node --actor").unwrap());
        assert!(start[..presence].contains("if [ ! -f \"$H/person/node.db\" ]"));
        for name in CREDENTIAL_ENV {
            assert!(!start.contains(name), "{name}");
        }
        let mut bad = person();
        bad.name = "Lars".into();
        assert!(person_spec(&bad).is_err());
        let mut bad = person();
        bad.credits_issuer = Some("x; rm".into());
        assert!(person_start(&bad, "h").is_err());
    }

    #[test]
    fn a_session_instance_names_its_isolation_and_holds_no_credential() {
        let plan = SessionPlan {
            name: "han-session-x".into(),
            relay: "https://relay.example/".into(),
            region: "us".into(),
            extra_hosts: vec![],
            budget_micros: 3_000_000,
            files: vec![],
        };
        let spec = session_spec(&plan).unwrap();
        assert_eq!(
            spec.env,
            BTreeMap::from([(ISOLATION_ENV.into(), SESSION_ISOLATION.into())])
        );
        assert_eq!(spec.budget_micros, Some(3_000_000));
        assert!(spec.public_ports.is_empty());
        assert_eq!(
            spec.network,
            Network::Allow(vec![
                "relay.example".into(),
                MODEL_HOST.into(),
                GITHUB.into()
            ])
        );
        let start = session_start();
        // the token is read from the environment at each start, never baked in
        assert!(start.contains("\"${AGENT37_MANAGED_TOKEN:-}\" > \"$S/model-key\""));
        assert!(start.contains("han host --spec \"$S/spec.json\""));
        assert!(
            start.find("host.exit\" ]; then exit 0").unwrap() < start.find("han host").unwrap()
        );
    }

    #[test]
    fn only_the_executor_gets_the_github_token() {
        let plan = ExecutorPlan {
            name: "han-exec".into(),
            actor: "@exec:lars-1.han.home.arpa".into(),
            space: "s1".into(),
            home_ticket: "han1home.x\n".into(),
            relay: "https://relay.example/".into(),
            region: "us".into(),
            repos: vec![ExecRepo {
                name: "github:lmvdz/han-journey".into(),
                base: "main".into(),
                required: vec!["full".into()],
            }],
        };
        assert!(executor_spec(&plan, " ").is_err());
        let spec = executor_spec(&plan, "ghp_secret").unwrap();
        assert_eq!(spec.env[GITHUB_TOKEN_ENV], "ghp_secret");
        assert_eq!(spec.env.len(), 1);
        assert_eq!(
            spec.network,
            Network::Allow(vec![
                "relay.example".into(),
                GITHUB.into(),
                GITHUB_API.into()
            ])
        );
        let files = executor_files(&plan).unwrap();
        let exec: serde_json::Value = serde_json::from_slice(&files[0].contents).unwrap();
        assert_eq!(exec["repos"][0]["github"], "lmvdz/han-journey");
        assert!(exec.get("github").is_none(), "token mode: no App");
        let queue: serde_json::Value = serde_json::from_slice(&files[1].contents).unwrap();
        assert_eq!(queue["queues"][0]["required"][0], "full");
        assert_eq!(files[2].contents, b"han1home.x");
        let start = executor_start(&plan).unwrap();
        assert!(start.contains("--queue \"$E/queue.json\""));
        assert!(!start.contains("ghp_secret"));
        for f in &files {
            assert!(!String::from_utf8_lossy(&f.contents).contains("ghp_secret"));
        }
        assert_eq!(
            executor_key_command(&plan),
            "han key '/home/node/.han/exec/keys/agent-exec-lars-1.han.home.arpa.key'"
        );
        let mut bad = plan.clone();
        bad.repos[0].name = "gitlab:o/r".into();
        assert!(executor_files(&bad).is_err());
    }

    #[test]
    fn a_file_command_quotes_everything_and_never_shows_the_contents() {
        let f = FileSpec::new("/home/node/.han/it's", "a'b $(x)", 0o600);
        let c = f.command();
        assert!(c.contains("'/home/node/.han/it'\\''s'"));
        assert!(!c.contains("$(x)"));
        assert!(c.contains("chmod 600"));
        assert!(!format!("{f:?}").contains("a'b"));
        assert_eq!(sh("x'y"), "'x'\\''y'");
    }

    #[test]
    fn urls_and_key_names() {
        assert_eq!(
            url_host("https://web-ab.agent37.app/#setup=1"),
            Some("web-ab.agent37.app")
        );
        assert_eq!(url_host("http://x"), None);
        assert_eq!(face_url_of("ab12"), "https://web-ab12.agent37.app");
        assert_eq!(role_key_name("@gate:s.example"), "agent-gate-s.example");
    }
}
