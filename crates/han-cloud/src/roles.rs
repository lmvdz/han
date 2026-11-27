//! What each of a person's cloud instances is: its template, its egress, its environment and the script it
//! runs at every start. All of it is plain data, built here and nowhere else, so what an instance may reach and
//! which credential it holds can be read (and tested) in one place. Nothing here names a provider: what differs
//! between providers (the template's name, the model router, the isolation's words, where the provider's own
//! key lives) comes from its [`Platform`].
//!
//! | Role | Runs | Egress (allow-list) | Credentials in the instance |
//! |---|---|---|---|
//! | person | the person's home (`han seq`), node (`han node`, passkey presence, file keys) and face (`han web`) | the relay, the model router, `github.com` | the person's device key (made in the instance, never leaves it) |
//! | session | one `han host`: the agent's own node and harness | the relay, the model router, `github.com`, what the session adds | the agent's key and the instance's own budget-capped router token; no GitHub or provider key |
//! | executor | `han exec` (the merge queue) | the relay, `github.com`, `api.github.com`, and the GitHub token minting service's host when it uses one | its key; the GitHub token, given at creation, only when it uses no minting service |
//!
//! Every instance comes from the one template [`Platform::template`] (`deploy/agent37/Dockerfile`), whose entry
//! point runs [`START_FILE`] from the persistent volume at each start, so a restart or a wake runs the role again.
//!
//! The model: a session's harness reaches the provider's managed model router ([`Platform::model_router`])
//! through the host's proxy. The instance's own token (the provider injects it into every instance and rotates
//! it at each start) is written to the proxy's key file at each start, and its spending is capped by the
//! instance's budget. No model key of the person's exists in any instance, and a session's token dies with its
//! instance. A provider without a router runs persons, executors and issuers, but no session.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use base64::Engine as _;
use serde_json::json;

use crate::{CloudError, InstanceSpec, ModelRouter, Network, Platform, PublicPort};

/// The HAN directory on the instance's persistent volume.
pub const HAN_DIR: &str = "/home/node/.han";
/// The script the template's entry point runs at every start.
pub const START_FILE: &str = "/home/node/.han/start";
/// Where the start script's output goes.
pub const START_LOG: &str = "/home/node/.han/start.log";
/// The person's home (`han seq --data`).
pub const PERSON_HOME: &str = "/home/node/.han/home";
/// A team member's copy of the team home's ticket, when the home is another person's instance.
pub const TEAM_TICKET: &str = "/home/node/.han/team.ticket";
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
/// The template's Node 22 (`deploy/agent37/Dockerfile`).
pub const TEMPLATE_NODE: &str = "/usr/local/bin/node";
/// Where the template installed the pi ACP adapter at the pinned version: every pi-based driver uses it.
pub const TEMPLATE_HARNESS_DIR: &str = "/opt/han/pi";
/// The template's launcher the front door's pi-acp starts instead of pi (`deploy/agent37/han-gate-pi`): it hands pi
/// to the OS user `han-gate`, which cannot enter [`HAN_DIR`] (0700), through the one sudo rule the template has,
/// and pi runs there with HAN's front-door MCP tools only (`--tools mcp__han__*`; `deploy/agent37/gate-pi`).
pub const GATE_PI_LAUNCHER: &str = "/usr/local/bin/han-gate-pi";
/// The agents every person's node has, by name and harness: the front door (the person's gatekeeper, run beside
/// the node) and one worker whose sessions each get an instance of their own. The front door's cards name the
/// worker.
pub const PERSON_AGENTS: &[(&str, &str)] = &[("gatekeeper", "gatekeeper"), ("coder", "pi")];
/// The credits issuer's directory (`han credits serve --data`): its key and its ledger.
pub const CREDITS_DIR: &str = "/home/node/.han/credits";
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
/// GitHub's git host.
pub const GITHUB: &str = "github.com";
/// GitHub's REST API host.
pub const GITHUB_API: &str = "api.github.com";
/// The environment variable that tells `han host` the instance is its sandbox (han-host's `instance` backend).
pub const ISOLATION_ENV: &str = "HAN_INSTANCE_ISOLATION";
/// The environment variable the executor reads its GitHub token from.
pub const GITHUB_TOKEN_ENV: &str = "HAN_GITHUB_TOKEN";
/// Environment variables that hold a credential, beyond the provider's own ([`Platform::credential_env`]). Only
/// the executor's instance gets one of them, and only [`GITHUB_TOKEN_ENV`], and only when it uses no minting
/// service.
pub const CREDENTIAL_ENV: &[&str] = &[
    GITHUB_TOKEN_ENV,
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
];

/// What a session instance's isolation is, as its status shows it.
pub fn session_isolation(platform: &Platform) -> String {
    format!("{} holding one session", platform.isolation)
}

/// The provider's model router, or why a session cannot run without one.
pub fn model_router(platform: &Platform) -> Result<&ModelRouter, CloudError> {
    platform.model_router.as_ref().ok_or_else(|| {
        CloudError::Io(format!(
            "the provider ({}) has no model router: a session reaches its model only through one",
            platform.isolation
        ))
    })
}

/// The shell line that rewrites `file` from the instance's router token (empty without a router).
fn model_key_line(platform: &Platform, file: &str) -> String {
    match &platform.model_router {
        Some(r) => format!(
            "(umask 077 && printf '%s' \"${{{}:-}}\" > {file})",
            r.token_env
        ),
        None => format!("(umask 077 && : > {file})"),
    }
}

/// Which of a person's instances.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The person's home, node and face.
    Person,
    /// One agent session.
    Session,
    /// The executor: the only instance that writes to GitHub (with a fixed token, or tokens a minting service
    /// gives it).
    Executor,
    /// The credits issuer: the ledger people's nodes pay on (`han credits serve`).
    Issuer,
}

impl Role {
    /// Where an instance of this role may connect: the relay (iroh over HTTPS 443; instances never reach
    /// each other directly) and what the role itself needs (the provider's model router, when it has one), then
    /// `extra`, without repeats.
    pub fn allowlist(self, platform: &Platform, relay_host: &str, extra: &[String]) -> Vec<String> {
        let router = platform.model_router.as_ref().map(|r| r.host.as_str());
        let own: Vec<&str> = match self {
            Role::Person | Role::Session => router.into_iter().chain([GITHUB]).collect(),
            Role::Executor => vec![GITHUB, GITHUB_API],
            Role::Issuer => vec![],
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
    https_host(relay, "relay", "give the team relay as one https:// URL")
}

/// The host of the GitHub token minting service the executor asks for its tokens (`han exec --mint-url`), for
/// the executor's allow-list: one `https://` URL on port 443, like the relay.
pub fn mint_host(url: &str) -> Result<String, CloudError> {
    https_host(
        url,
        "mint URL",
        "give the minting service as one https:// URL",
    )
}

/// The host of an `https://` URL on port 443, lowercase.
fn https_host(url: &str, what: &str, hint: &str) -> Result<String, CloudError> {
    let bad = |why: &str| CloudError::Io(format!("{what} {url:?}: {why}"));
    let rest = url
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| bad(hint))?;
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
    /// The person belongs to a team home that another person's instance runs (its ticket is [`TEAM_TICKET`]):
    /// this instance runs no home, and the orchestrator registers the person's and their agents' profiles at
    /// the team home. `server` is then the team home's.
    pub team: bool,
}

impl PersonPlan {
    /// The person's actor.
    pub fn actor(&self) -> String {
        format!("@{}:{}", self.name, self.server)
    }

    /// The actor of the person's agent `agent` ([`PERSON_AGENTS`]): `@<person>-<agent>:<server>`, so that the
    /// agents of two people on one team home are never the same actor.
    pub fn agent_actor(&self, agent: &str) -> String {
        format!("@{}-{agent}:{}", self.name, self.server)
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

/// The person's instance: the template, the person's egress, the face on a public port. No credential. A model
/// budget needs the provider's model router.
pub fn person_spec(plan: &PersonPlan, platform: &Platform) -> Result<InstanceSpec, CloudError> {
    plan.check()?;
    let relay = relay_host(&plan.relay)?;
    if plan.budget_micros.is_some_and(|b| b > 0) {
        model_router(platform)?;
    }
    let mut spec = InstanceSpec::from_template(
        &plan.instance_name(),
        &platform.template,
        Network::Allow(Role::Person.allowlist(platform, &relay, &[])),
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
/// token (the front door's model key file; the provider rotates the token at each start; empty when the provider
/// has no router) and keeps the front door's empty repository ([`FRONT_DOOR_REPO`]).
pub fn person_start(
    plan: &PersonPlan,
    platform: &Platform,
    face_host: &str,
) -> Result<String, CloudError> {
    plan.check()?;
    relay_host(&plan.relay)?;
    let issuer = plan
        .credits_issuer
        .as_deref()
        .map(|i| format!(" --credits-issuer {}", sh(i)))
        .unwrap_or_default();
    let mut lines = vec![
        "# A person's HAN instance, written by `han cloud person up`; the template runs it at every start."
            .to_owned(),
        "set -u".to_owned(),
        format!("H={}", sh(HAN_DIR)),
        format!("RELAY={}", sh(&plan.relay)),
        // what the node launches (the front door beside it) dials the team relay too, never n0's
        "export HAN_RELAY=\"$RELAY\"".to_owned(),
        format!("ACTOR={}", sh(&plan.actor())),
        "mkdir -p \"$H/home\" \"$H/person\"".to_owned(),
        // only the node's user enters ~/.han: the front door's pi runs as another OS user (GATE_PI_LAUNCHER)
        "chmod 700 \"$H\" || exit 1".to_owned(),
        model_key_line(platform, "\"$H/model-key\""),
        "if [ ! -d \"$H/frontdoor-repo/.git\" ]; then".to_owned(),
        "  git init -q \"$H/frontdoor-repo\" && git -C \"$H/frontdoor-repo\" -c user.name=han -c user.email=han@localhost commit -q --allow-empty -m 'front door' || exit 1"
            .to_owned(),
        "fi".to_owned(),
    ];
    if plan.team {
        // the team's home is another instance's: the orchestrator registered the profiles there
        lines.push("PK=$(han key \"$H/person/keys/device.key\") || exit 1".to_owned());
    } else {
        lines.extend([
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
        ]);
    }
    let ticket = if plan.team {
        TEAM_TICKET
    } else {
        "/home/node/.han/home/home.ticket"
    };
    lines.extend(person_agent_lines(plan));
    lines.extend([
        "if [ ! -f \"$H/person/node.db\" ]; then".to_owned(),
        "  han node presence --backend passkey --file-keys --data \"$H/person\" || exit 1".to_owned(),
        "fi".to_owned(),
        person_card_line(plan),
        format!("han node --actor \"$ACTOR\" --data \"$H/person\" --file-keys --relay \"$RELAY\" --home \"$(cat \"{ticket}\")\" --sessions cloud{issuer} >> \"$H/node.log\" 2>&1 &"),
        "if han web --help > /dev/null 2>&1; then".to_owned(),
        format!(
            "  HAN_WEB_SETUP_CODE=$(cat \"$H/web-setup-code\" 2>/dev/null) han web --data \"$H/person\" --bind 0.0.0.0:{WEB_PORT} --rp-id {} >> \"$H/web.log\" 2>&1 &",
            sh(face_host)
        ),
        "fi".to_owned(),
        "wait".to_owned(),
    ]);
    Ok(script(&lines))
}

/// An agent's state directory under the node's data, as `han-registry` names it (`agents/<safe actor>`).
pub fn agent_state_dir(actor: &str) -> String {
    let safe: String = actor
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("{PERSON_NODE}/agents/{safe}")
}

/// The price the person's worker is offered at on its card, in micros of the credits unit (2 XHC). The card is
/// published once; the person may change it afterwards (`han cards publish`).
pub const CODER_PRICE_MICROS: u64 = 2_000_000;

/// The person's agents ([`PERSON_AGENTS`]), made at every start and changing nothing the second time: the
/// harnesses recorded from the template's pinned adapter (no network), each agent's key in the node's file
/// store (made in the instance), its profile at the person's home with the person as its operator, and its
/// launch settings. The front door runs beside the node, which holds no other agent's code, with the instance's
/// router token as its model key; a worker's settings matter only to the node (the broker gives each session
/// an instance of its own as its sandbox). The person's node signs the worker's agent card (its name, skills and
/// price) with its device key and keeps it, so the front door reads it from the node (`CardsList`).
/// What only the person can do stays for their face: confirming each agent as its operator, making it a
/// member of a space and starting the front door.
fn person_agent_lines(plan: &PersonPlan) -> Vec<String> {
    let mut lines = Vec::new();
    let mut harnesses: Vec<&str> = PERSON_AGENTS.iter().map(|(_, h)| *h).collect();
    harnesses.dedup();
    for h in harnesses {
        // the front door's pi runs as the OS user han-gate, with HAN's tools only (deploy/agent37/gate-pi)
        let launcher = if h == "gatekeeper" {
            format!(" --pi-command {}", sh(GATE_PI_LAUNCHER))
        } else {
            String::new()
        };
        lines.push(format!(
            "[ -f \"$H/person/harness/{h}.json\" ] || han agent setup-harness {h} --data \"$H/person\" --dir {} --node {}{launcher} >> \"$H/agents.log\" 2>&1 || exit 1",
            sh(TEMPLATE_HARNESS_DIR),
            sh(TEMPLATE_NODE),
        ));
    }
    for (name, harness) in PERSON_AGENTS {
        let actor = plan.agent_actor(name);
        let key = format!("{PERSON_NODE}/keys/{}.key", role_key_name(&actor));
        lines.push(format!("APK=$(han key {}) || exit 1", sh(&key)));
        if !plan.team {
            lines.push(format!(
                "han home register {} --data \"$H/home\" --kind agent --key-id k1 --public-key \"$APK\" --operator \"$ACTOR\" >> \"$H/agents.log\" 2>&1 || exit 1",
                sh(&actor)
            ));
        }
        let model_key = if *harness == "gatekeeper" {
            " --model-key-file \"$H/model-key\"".to_owned()
        } else {
            String::new()
        };
        lines.push(format!(
            "han agent set {} --data \"$H/person\" --harness {harness} --sandbox none --allow-advisory{model_key} >> \"$H/agents.log\" 2>&1 || exit 1",
            sh(&actor)
        ));
    }
    lines
}

/// The worker's agent card, signed by the person's node with its device key before the node starts (it serves it
/// then), after `node.db` is set up; a card the person changed since is kept.
fn person_card_line(plan: &PersonPlan) -> String {
    let title = format!(
        "Code changes with tests on GitHub repositories, by the agent {}",
        plan.agent_actor("coder")
    );
    format!(
        "han node card --data \"$H/person\" --file-keys --actor \"$ACTOR\" --name coder --title {} --skill python --skill rust --skill javascript --skill git --skill tests --visibility contacts --price-model fixed --price-micros {CODER_PRICE_MICROS} --currency XHC --if-absent >> \"$H/agents.log\" 2>&1 || exit 1",
        sh(&title)
    )
}

/// A profile a team member's instance needs at the team home.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamProfile {
    /// The actor.
    pub actor: String,
    /// `human` or `agent`.
    pub kind: &'static str,
    /// The key's id in the profile.
    pub key_id: &'static str,
    /// The key file in the member's instance (made there; only the public key leaves it).
    pub key_file: String,
    /// The operator of an agent: the person.
    pub operator: Option<String>,
}

/// The profiles of a team member's person and agents.
pub fn team_profiles(plan: &PersonPlan) -> Vec<TeamProfile> {
    let person = plan.actor();
    let mut out = vec![TeamProfile {
        actor: person.clone(),
        kind: "human",
        key_id: "d1",
        key_file: format!("{PERSON_NODE}/keys/device.key"),
        operator: None,
    }];
    for (name, _) in PERSON_AGENTS {
        let actor = plan.agent_actor(name);
        let key_file = format!("{PERSON_NODE}/keys/{}.key", role_key_name(&actor));
        out.push(TeamProfile {
            actor,
            kind: "agent",
            key_id: "k1",
            key_file,
            operator: Some(person.clone()),
        });
    }
    out
}

impl TeamProfile {
    /// The command, run where the home is, that registers the profile with `public_key` (again: nothing changes).
    pub fn register_command(&self, public_key: &str) -> String {
        let op = self
            .operator
            .as_deref()
            .map(|o| format!(" --operator {}", sh(o)))
            .unwrap_or_default();
        format!(
            "han home register {} --data {} --kind {} --key-id {} --public-key {}{op}",
            sh(&self.actor),
            sh(PERSON_HOME),
            self.kind,
            self.key_id,
            sh(public_key)
        )
    }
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
/// environment holds no credential. A session needs the provider's model router.
pub fn session_spec(plan: &SessionPlan, platform: &Platform) -> Result<InstanceSpec, CloudError> {
    let relay = relay_host(&plan.relay)?;
    model_router(platform)?;
    let mut spec = InstanceSpec::from_template(
        &plan.name,
        &platform.template,
        Network::Allow(Role::Session.allowlist(platform, &relay, &plan.extra_hosts)),
    );
    spec.region.clone_from(&plan.region);
    spec.env = BTreeMap::from([(ISOLATION_ENV.to_owned(), session_isolation(platform))]);
    spec.budget_micros = Some(plan.budget_micros);
    Ok(spec)
}

/// The session's start script: once the host has ended it does nothing again; before each run it rewrites
/// the proxy's key file from the instance's router token (the provider rotates it at every start).
pub fn session_start(platform: &Platform) -> Result<String, CloudError> {
    model_router(platform)?;
    Ok(script(&[
        "# One agent session, written by `han cloud sessions serve`; the template runs it at every start."
            .to_owned(),
        "set -u".to_owned(),
        format!("S={}", sh(SESSION_DIR)),
        "if [ -e \"$S/host.exit\" ]; then exit 0; fi".to_owned(),
        "umask 077".to_owned(),
        "mkdir -p \"$S/state\" \"$S/login\"".to_owned(),
        model_key_line(platform, "\"$S/model-key\""),
        "cd \"$S\" || exit 1".to_owned(),
        "han host --spec \"$S/spec.json\" >> \"$S/host.log\" 2>&1".to_owned(),
        "echo \"$?\" > \"$S/host.exit\"".to_owned(),
    ]))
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
    /// The GitHub token minting service (`han exec --mint-url`, an `https://` URL on 443) that holds the GitHub
    /// App's key and gives the executor short-lived tokens for one repository each, asked with the executor's
    /// own key. With it the instance holds no GitHub credential; without it, the fixed token
    /// ([`GITHUB_TOKEN_ENV`]) is given at creation.
    pub mint_url: Option<String>,
}

/// The executor's instance. With a minting service ([`ExecutorPlan::mint_url`]) its environment holds no
/// credential and its allow-list adds the service's host; otherwise it is the only instance created with a
/// credential in its environment, `github_token` (refused when given beside a minting service).
pub fn executor_spec(
    plan: &ExecutorPlan,
    platform: &Platform,
    github_token: Option<&str>,
) -> Result<InstanceSpec, CloudError> {
    let relay = relay_host(&plan.relay)?;
    let (extra, env) = match (&plan.mint_url, github_token) {
        (Some(url), None) => (vec![mint_host(url)?], BTreeMap::new()),
        (Some(_), Some(_)) => {
            return Err(CloudError::Io(format!(
                "an executor with a minting service gets no {GITHUB_TOKEN_ENV}"
            )));
        }
        (None, Some(t)) if !t.trim().is_empty() => (
            vec![],
            BTreeMap::from([(GITHUB_TOKEN_ENV.to_owned(), t.to_owned())]),
        ),
        (None, _) => {
            return Err(CloudError::Io(format!(
                "{GITHUB_TOKEN_ENV} is empty and no minting service is given"
            )));
        }
    };
    let mut spec = InstanceSpec::from_template(
        &plan.name,
        &platform.template,
        Network::Allow(Role::Executor.allowlist(platform, &relay, &extra)),
    );
    spec.region.clone_from(&plan.region);
    spec.env = env;
    Ok(spec)
}

/// The executor's files: `exec.json` (no GitHub App: the fixed token or the minting service), `queue.json` and
/// the home ticket.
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

/// The executor's start script: `han exec` with the merge queue, asking the minting service for its tokens when
/// the plan names one, else reading [`GITHUB_TOKEN_ENV`] (and refusing to start without it).
pub fn executor_start(plan: &ExecutorPlan) -> Result<String, CloudError> {
    relay_host(&plan.relay)?;
    let mint = match &plan.mint_url {
        Some(url) => {
            mint_host(url)?;
            format!(" --mint-url {}", sh(url.trim()))
        }
        None => String::new(),
    };
    let mut run = String::new();
    let _ = write!(
        run,
        "exec han exec --actor {} --key-id k1 --space {} --home \"$(cat \"$E/home.ticket\")\" --data \"$E/state\" --keys \"$E\" --config \"$E/exec.json\" --queue \"$E/queue.json\"{mint} --relay {} >> \"$E/exec.log\" 2>&1",
        sh(&plan.actor),
        sh(&plan.space),
        sh(&plan.relay)
    );
    let mut lines = vec![
        "# The executor, written by `han cloud executor up`; the template runs it at every start."
            .to_owned(),
        "set -u".to_owned(),
        format!("E={}", sh(EXEC_DIR)),
    ];
    if plan.mint_url.is_none() {
        lines.push(format!(
            "if [ -z \"${{{GITHUB_TOKEN_ENV}:-}}\" ]; then echo '{GITHUB_TOKEN_ENV} is not set'; exit 1; fi"
        ));
    }
    lines.push(run);
    Ok(script(&lines))
}

/// The credits issuer's instance (`docs/payments.md`): a ledger on `han-pay/1`, reached through the relay only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerPlan {
    /// The instance's name.
    pub name: String,
    /// The team relay URL.
    pub relay: String,
    /// The provider region.
    pub region: String,
}

/// The issuer's instance: the template, the relay as its only egress, no credential.
pub fn issuer_spec(plan: &IssuerPlan, platform: &Platform) -> Result<InstanceSpec, CloudError> {
    let relay = relay_host(&plan.relay)?;
    let mut spec = InstanceSpec::from_template(
        &plan.name,
        &platform.template,
        Network::Allow(Role::Issuer.allowlist(platform, &relay, &[])),
    );
    spec.region.clone_from(&plan.region);
    Ok(spec)
}

/// The issuer's log, whose first lines name it (`issuer <node id>`).
pub const CREDITS_LOG: &str = "/home/node/.han/credits/serve.log";

/// The issuer's start script: the ledger served on the team relay. Its key (`node.key`, the issuer's node id) is
/// made in the instance at the first start and never leaves it.
pub fn issuer_start(plan: &IssuerPlan) -> Result<String, CloudError> {
    relay_host(&plan.relay)?;
    Ok(script(&[
        "# The credits issuer, written by `han cloud credits up`; the template runs it at every start.".to_owned(),
        "set -u".to_owned(),
        format!("C={}", sh(CREDITS_DIR)),
        "mkdir -p \"$C\"".to_owned(),
        format!(
            "exec han credits serve --data \"$C\" --relay {} > \"$C/serve.log\" 2>&1",
            sh(&plan.relay)
        ),
    ]))
}

/// A ledger account or an idempotency key as one shell-safe word.
fn ledger_word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// The command that issues `amount_micros` credits to `account` (a node id) on the issuer's ledger, once per
/// `key`.
pub fn grant_command(account: &str, amount_micros: u64, key: &str) -> Result<String, CloudError> {
    if !ledger_word(account) || !ledger_word(key) || amount_micros == 0 {
        return Err(CloudError::Io(
            "a grant names a node id, a positive amount and a key (letters, digits, - _ .)".into(),
        ));
    }
    Ok(format!(
        "han credits grant --data {} --account {} --amount-micros {amount_micros} --key {}",
        sh(CREDITS_DIR),
        sh(account),
        sh(key)
    ))
}

/// The command that shows `account`'s funds on the issuer's ledger.
pub fn balance_command(account: &str) -> Result<String, CloudError> {
    if !ledger_word(account) {
        return Err(CloudError::Io(
            "an account is a node id (letters, digits, - _ .)".into(),
        ));
    }
    Ok(format!(
        "han credits balance --data {} --account {}",
        sh(CREDITS_DIR),
        sh(account)
    ))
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
            team: false,
        }
    }

    /// A provider with a model router.
    fn hosted() -> Platform {
        Platform {
            template: "tmpl".into(),
            default_region: "us".into(),
            isolation: "test sandbox".into(),
            model_router: Some(ModelRouter {
                id: "test".into(),
                host: "router.example".into(),
                base_url: "https://router.example/v1".into(),
                token_env: "ROUTER_TOKEN".into(),
            }),
            credential_env: vec!["TEST_PROVIDER_KEY".into()],
        }
    }

    /// A provider without one.
    fn own_host() -> Platform {
        Platform {
            model_router: None,
            credential_env: vec![],
            ..hosted()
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

    /// The template's pi must read HAN's tools from its `mcp.json` (built in from pi 0.99.0); the 0.87.1 pin
    /// started sessions whose agents had no HAN tools (round-1 journey log, attempt 5).
    #[test]
    fn the_templates_pi_reads_the_mcp_json_the_driver_writes() {
        let dockerfile = include_str!("../../../deploy/agent37/Dockerfile");
        let version = dockerfile
            .lines()
            .find_map(|l| l.strip_prefix("ARG PI_VERSION="))
            .expect("the Dockerfile pins the pi CLI");
        let mut parts = version.trim().split('.').map(|p| p.parse::<u32>().unwrap());
        let (major, minor) = (parts.next().unwrap(), parts.next().unwrap());
        assert!(
            (major, minor) >= (0, 99),
            "pi {version} has no built-in MCP"
        );
        assert!(dockerfile.contains("@earendil-works/pi-coding-agent@$PI_VERSION"));
    }

    #[test]
    fn each_role_reaches_only_its_hosts() {
        let r = "relay.example";
        let p = hosted();
        assert_eq!(
            Role::Person.allowlist(&p, r, &[]),
            ["relay.example", "router.example", GITHUB]
        );
        assert_eq!(
            Role::Session.allowlist(&p, r, &["Crates.io".into(), "github.com".into()]),
            ["relay.example", "router.example", GITHUB, "crates.io"]
        );
        assert_eq!(
            Role::Executor.allowlist(&p, r, &[]),
            ["relay.example", GITHUB, GITHUB_API]
        );
        // no router, no router host on any list
        assert_eq!(
            Role::Person.allowlist(&own_host(), r, &[]),
            ["relay.example", GITHUB]
        );
    }

    #[test]
    fn the_person_instance_holds_no_credential_and_serves_its_face() {
        let p = hosted();
        let spec = person_spec(&person(), &p).unwrap();
        assert_eq!(spec.image.as_deref(), Some("tmpl"));
        assert!(spec.env.is_empty());
        assert_eq!(spec.public_ports[0].port, WEB_PORT);
        // the person's instance is no agent sandbox: `han host` there gets no `instance` backend
        assert!(!spec.env.contains_key(ISOLATION_ENV));
        let start = person_start(&person(), &p, "web-ab12.example.app").unwrap();
        for part in [
            "han home init --data \"$H/home\" --server 'lars-1.han.home.arpa'",
            "ACTOR='@lars:lars-1.han.home.arpa'",
            "han node presence --backend passkey --file-keys",
            "--sessions cloud",
            "--rp-id 'web-ab12.example.app'",
            "--file-keys --relay \"$RELAY\"",
            "--credits-issuer 'issuerNodeId_1'",
            "printf '%s' \"${ROUTER_TOKEN:-}\" > \"$H/model-key\"",
            "git init -q \"$H/frontdoor-repo\"",
        ] {
            assert!(start.contains(part), "{part} in\n{start}");
        }
        // the passkey backend is set before the node's first start, and only then
        let presence = start.find("node presence").unwrap();
        assert!(presence < start.find("han node --actor").unwrap());
        assert!(start[..presence].contains("if [ ! -f \"$H/person/node.db\" ]"));
        for name in CREDENTIAL_ENV
            .iter()
            .copied()
            .chain(p.credential_env.iter().map(String::as_str))
        {
            assert!(!start.contains(name), "{name}");
            assert!(!spec.env.contains_key(name), "{name}");
        }
        let mut bad = person();
        bad.name = "Lars".into();
        assert!(person_spec(&bad, &p).is_err());
        let mut bad = person();
        bad.credits_issuer = Some("x; rm".into());
        assert!(person_start(&bad, &p, "h").is_err());
    }

    #[test]
    fn without_a_router_a_person_has_an_empty_model_key_and_no_budget() {
        let p = own_host();
        let start = person_start(&person(), &p, "web.example.app").unwrap();
        assert!(start.contains("(umask 077 && : > \"$H/model-key\")"));
        assert!(person_spec(&person(), &p).is_ok());
        let mut budgeted = person();
        budgeted.budget_micros = Some(1_000_000);
        assert!(person_spec(&budgeted, &p).is_err());
        assert!(person_spec(&budgeted, &hosted()).is_ok());
    }

    #[test]
    fn a_person_gets_a_front_door_and_a_worker_before_the_node_starts() {
        let start = person_start(&person(), &hosted(), "web-ab12.example.app").unwrap();
        for part in [
            "export HAN_RELAY=\"$RELAY\"",
            "han agent setup-harness gatekeeper --data \"$H/person\" --dir '/opt/han/pi' --node '/usr/local/bin/node' --pi-command '/usr/local/bin/han-gate-pi' >>",
            "han agent setup-harness pi --data \"$H/person\"",
            "han key '/home/node/.han/person/keys/agent-lars-gatekeeper-lars-1.han.home.arpa.key'",
            "han home register '@lars-coder:lars-1.han.home.arpa' --data \"$H/home\" --kind agent --key-id k1 --public-key \"$APK\" --operator \"$ACTOR\"",
            "han agent set '@lars-gatekeeper:lars-1.han.home.arpa' --data \"$H/person\" --harness gatekeeper --sandbox none --allow-advisory --model-key-file \"$H/model-key\"",
            "han agent set '@lars-coder:lars-1.han.home.arpa' --data \"$H/person\" --harness pi --sandbox none --allow-advisory >>",
            "han node card --data \"$H/person\" --file-keys --actor \"$ACTOR\" --name coder --title 'Code changes with tests on GitHub repositories, by the agent @lars-coder:lars-1.han.home.arpa' --skill python --skill rust --skill javascript --skill git --skill tests --visibility contacts --price-model fixed --price-micros 2000000 --currency XHC --if-absent >>",
        ] {
            assert!(start.contains(part), "{part} in\n{start}");
        }
        // the agents and the worker's card exist before the node may be asked to start one
        let node = start.find("han node --actor").unwrap();
        assert!(start.find("han agent set").unwrap() < node);
        assert!(start.find("han node card").unwrap() < node);
        // and after the presence settings, which a new node.db is set up with
        assert!(start.find("han node presence").unwrap() < start.find("han node card").unwrap());
        // ~/.han is the node's alone before anything is made in it, and the coder's pi is the plain one
        assert!(start.find("chmod 700 \"$H\"").unwrap() < start.find("han key").unwrap());
        assert!(!start.contains("setup-harness pi --data \"$H/person\" --dir '/opt/han/pi' --node '/usr/local/bin/node' --pi-command"));
    }

    #[test]
    fn the_issuer_reaches_only_the_relay_and_grants_by_node_id() {
        let plan = IssuerPlan {
            name: "han-credits".into(),
            relay: "https://relay.example/".into(),
            region: "us".into(),
        };
        let spec = issuer_spec(&plan, &hosted()).unwrap();
        assert_eq!(spec.image.as_deref(), Some("tmpl"));
        assert_eq!(spec.network, Network::Allow(vec!["relay.example".into()]));
        assert!(spec.env.is_empty() && spec.public_ports.is_empty());
        let start = issuer_start(&plan).unwrap();
        assert!(start.contains(
            "exec han credits serve --data \"$C\" --relay 'https://relay.example/' > \"$C/serve.log\""
        ));
        assert_eq!(
            grant_command("aKMAl4em-Cx_v", 5_000_000, "journey-1").unwrap(),
            "han credits grant --data '/home/node/.han/credits' --account 'aKMAl4em-Cx_v' --amount-micros 5000000 --key 'journey-1'"
        );
        assert!(grant_command("a; rm -rf", 1, "k").is_err());
        assert!(grant_command("a", 0, "k").is_err());
        assert_eq!(
            balance_command("acct_1").unwrap(),
            "han credits balance --data '/home/node/.han/credits' --account 'acct_1'"
        );
        assert!(balance_command("$(x)").is_err());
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
        let spec = session_spec(&plan, &hosted()).unwrap();
        assert_eq!(
            spec.env,
            BTreeMap::from([(
                ISOLATION_ENV.into(),
                "test sandbox holding one session".into()
            )])
        );
        assert_eq!(spec.budget_micros, Some(3_000_000));
        assert!(spec.public_ports.is_empty());
        assert_eq!(
            spec.network,
            Network::Allow(vec![
                "relay.example".into(),
                "router.example".into(),
                GITHUB.into()
            ])
        );
        let start = session_start(&hosted()).unwrap();
        // the token is read from the environment at each start, never baked in
        assert!(start.contains("\"${ROUTER_TOKEN:-}\" > \"$S/model-key\""));
        assert!(start.contains("han host --spec \"$S/spec.json\""));
        assert!(
            start.find("host.exit\" ]; then exit 0").unwrap() < start.find("han host").unwrap()
        );
        // a session reaches its model only through the provider's router: none, no session
        assert!(session_spec(&plan, &own_host()).is_err());
        assert!(session_start(&own_host()).is_err());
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
            mint_url: None,
        };
        assert!(executor_spec(&plan, &hosted(), Some(" ")).is_err());
        assert!(executor_spec(&plan, &hosted(), None).is_err());
        let spec = executor_spec(&plan, &hosted(), Some("ghp_secret")).unwrap();
        assert_eq!(spec.image.as_deref(), Some("tmpl"));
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
        assert!(start.contains("if [ -z \"${HAN_GITHUB_TOKEN:-}\" ]"));
        assert!(!start.contains("--mint-url"));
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
    fn an_executor_with_a_minting_service_holds_no_credential_and_reaches_the_service() {
        let plan = ExecutorPlan {
            name: "han-exec".into(),
            actor: "@exec:lars-1.han.home.arpa".into(),
            space: "s1".into(),
            home_ticket: "han1home.x".into(),
            relay: "https://relay.example/".into(),
            region: "us".into(),
            repos: vec![ExecRepo {
                name: "github:lmvdz/han-journey".into(),
                base: "main".into(),
                required: vec!["full".into()],
            }],
            mint_url: Some("https://MessageMyAgent.ai/github/token".into()),
        };
        let spec = executor_spec(&plan, &hosted(), None).unwrap();
        assert!(spec.env.is_empty(), "{:?}", spec.env.keys());
        assert_eq!(
            spec.network,
            Network::Allow(vec![
                "relay.example".into(),
                GITHUB.into(),
                GITHUB_API.into(),
                "messagemyagent.ai".into()
            ])
        );
        // a token beside the service is refused: the instance would hold a credential it does not need
        assert!(executor_spec(&plan, &hosted(), Some("ghp_secret")).is_err());
        let start = executor_start(&plan).unwrap();
        assert!(start.contains(" --mint-url 'https://MessageMyAgent.ai/github/token' "));
        assert!(!start.contains(GITHUB_TOKEN_ENV), "{start}");
        for bad in [
            "http://messagemyagent.ai/github/token",
            "https://messagemyagent.ai:8443/github/token",
            "https://user@messagemyagent.ai/github/token",
            "messagemyagent.ai",
        ] {
            let mut p = plan.clone();
            p.mint_url = Some(bad.into());
            assert!(executor_spec(&p, &hosted(), None).is_err(), "{bad}");
            assert!(executor_start(&p).is_err(), "{bad}");
        }
        assert_eq!(
            mint_host("https://messagemyagent.ai:443/github/token").unwrap(),
            "messagemyagent.ai"
        );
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
            url_host("https://web-ab.example.app/#setup=1"),
            Some("web-ab.example.app")
        );
        assert_eq!(url_host("http://x"), None);
        assert_eq!(role_key_name("@gate:s.example"), "agent-gate-s.example");
    }
}
