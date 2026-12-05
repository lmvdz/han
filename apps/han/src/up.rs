//! `han up`: one command that sets a person up on this machine, end to end, and is safe to run again.
//!
//! 1. The name: `--name`, else the one saved in `<data>/up.json`, else the OS user name; the actor is
//!    `@<name>:p2p.han.arpa`.
//! 2. A fresh data directory gets the presence check turned off before the node first starts (this proof of
//!    concept runs with full capabilities: no prompts) and `up.json` (actor, relay, version).
//! 3. The node: reused when its pipe answers; else installed as the logon service (which starts it), or with
//!    `--no-service` started in the background with no console, logging to `<data>/node.log`.
//! 4. Invited contacts start `trusted` (`InviteLevelSet`).
//! 5. Every coding harness found (Claude Code, Codex, omp) gets the person MCP server `han`
//!    (`<han> mcp --data <data>`).
//! 6. `--join <ticket>` uses a teammate's contact invite.
//!
//! `han invite` makes a contact invite to hand to a teammate; `han join <ticket>` uses one on a running node.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use clap::Args;
use han_node::NodeApi;
use han_node::api::{CallResult, Command, Query, Row, ViewEvent, Window};
use han_node::rpc::{RpcClient, default_endpoint};
use han_proc::NoWindow as _;
use serde::{Deserialize, Serialize};

use crate::home_dir::person_data_dir;
use crate::service;

/// The domain of this proof of concept's actors: `@<name>:p2p.han.arpa`.
const DOMAIN: &str = "p2p.han.arpa";
/// The name the person MCP server is registered under in each harness.
const SERVER: &str = "han";
/// How long `han up` waits for a node it started to answer on its pipe.
const NODE_WAIT: Duration = Duration::from_secs(30);

type Error = Box<dyn std::error::Error>;

/// Options of `han up`.
#[derive(Args)]
pub struct UpArgs {
    /// Your name (`a-z`, `0-9`, `.`, `_`, `-`): you become `@<name>:p2p.han.arpa`, `@@<name>` to others. Default:
    /// the saved one, else your OS user name.
    #[arg(long)]
    name: Option<String>,
    /// A teammate's contact invite (`han1contact.…`, from their `han invite`) to join.
    #[arg(long)]
    join: Option<String>,
    /// Your data directory (default: the per-person directory of this OS user, or `HAN_DATA`).
    #[arg(long)]
    data: Option<PathBuf>,
    /// Relays: `n0` (n0's public relays), `none`, or relay URLs separated by commas. Default: the saved one, else
    /// `n0`.
    #[arg(long)]
    relay: Option<String>,
    /// Do not install the logon service: start the node in the background for this session only.
    #[arg(long)]
    no_service: bool,
    /// Do not register HAN with the coding harnesses (Claude Code, Codex, omp).
    #[arg(long)]
    no_harness: bool,
    /// Test mode: register the harnesses under this directory (`claude/`, `codex/`, `omp/mcp.json`) instead of
    /// their real configuration.
    #[arg(long)]
    harness_config: Option<PathBuf>,
    /// Print every action and do none.
    #[arg(long)]
    dry_run: bool,
}

/// Options of `han invite`.
#[derive(Args)]
pub struct InviteArgs {
    /// How many people may use it (default 1).
    #[arg(long)]
    uses: Option<u32>,
    /// How many hours it stays valid (default 7 days).
    #[arg(long)]
    ttl_hours: Option<u64>,
    /// Your data directory (default: the per-person directory, or `HAN_DATA`).
    #[arg(long)]
    data: Option<PathBuf>,
}

/// Options of `han join`.
#[derive(Args)]
pub struct JoinArgs {
    /// The contact invite (`han1contact.…`).
    ticket: String,
    /// Your data directory (default: the per-person directory, or `HAN_DATA`).
    #[arg(long)]
    data: Option<PathBuf>,
}

/// What `han up` keeps in `<data>/up.json`.
#[derive(Serialize, Deserialize, PartialEq)]
struct UpState {
    actor: String,
    relay: String,
    version: String,
    /// The inviters whose invites `--join` has used.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    joined: Vec<String>,
}

fn data_dir(data: Option<PathBuf>) -> PathBuf {
    data.map(|d| service::absolute(&d))
        .unwrap_or_else(person_data_dir)
}

/// `bob` of `@bob:p2p.han.arpa`.
fn local_part(actor: &str) -> &str {
    let a = actor.strip_prefix('@').unwrap_or(actor);
    a.split_once(':').map_or(a, |(l, _)| l)
}

fn valid_name(name: &str) -> Result<String, String> {
    let n = name.trim();
    let n = n
        .strip_prefix("@@")
        .or_else(|| n.strip_prefix('@'))
        .unwrap_or(n)
        .to_lowercase();
    let ok = !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(n)
    } else {
        Err(format!(
            "`{name}` is not a name: use 1 to 64 of a-z, 0-9, `.`, `_` and `-`"
        ))
    }
}

/// The OS user name, lowercased, with everything outside `[a-z0-9._-]` made `-`.
fn os_user_name() -> String {
    let raw = ["USERNAME", "USER", "LOGNAME"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()))
        .unwrap_or_default();
    let mut n: String = raw
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    n = n.trim_matches('-').to_owned();
    n.truncate(64);
    if n.is_empty() { "me".into() } else { n }
}

fn read_state(path: &Path) -> Result<Option<UpState>, Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?,
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display()).into()),
    }
}

fn write_state(path: &Path, state: &UpState) -> Result<(), Error> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(state)? + "\n")?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// A connection to the node of `data`, if one answers.
async fn connect(data: &Path) -> Option<RpcClient> {
    let endpoint = default_endpoint(data);
    tokio::time::timeout(
        Duration::from_secs(3),
        RpcClient::connect_locked(&endpoint),
    )
    .await
    .ok()?
    .ok()
}

/// The running node's actor and node id.
async fn node_status(client: &RpcClient) -> Result<(String, String), Error> {
    let mut view = client.view(Query::NodeStatus {
        window: Window::default(),
    });
    match view.next().await {
        Some(ViewEvent::Snapshot { rows, .. }) => rows
            .into_iter()
            .find_map(|r| match r {
                Row::NodeStatus(n) => Some((n.actor, n.node_id)),
                _ => None,
            })
            .ok_or_else(|| "the node sent no status".into()),
        Some(ViewEvent::Failed { error, .. }) => Err(error.into()),
        _ => Err("the node sent no status".into()),
    }
}

/// The contacts' actors, from the trust book.
async fn contacts(client: &RpcClient) -> Result<(Vec<String>, String), Error> {
    match client.call(Command::TrustBookGet).await? {
        CallResult::TrustBook { book } => Ok((
            book.contacts.into_iter().map(|c| c.actor).collect(),
            book.invite_level,
        )),
        other => Err(format!("unexpected answer to TrustBookGet: {other:?}").into()),
    }
}

/// `@@bob`, or the full actor when two contacts share the local part.
fn display(actor: &str, contacts: &[String]) -> String {
    let local = local_part(actor);
    if contacts.iter().filter(|c| local_part(c) == local).count() > 1 {
        actor.to_owned()
    } else {
        format!("@@{local}")
    }
}

/// The inviter's actor a contact invite names, if the text is one.
fn ticket_inviter(ticket: &str) -> Option<String> {
    let body = ticket.trim().strip_prefix("han1contact.")?;
    let bytes = han_core::base64url::decode(body).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    v.get("actor")?.as_str().map(str::to_owned)
}

/// The last `n` lines of the node's log.
fn log_tail(log: &Path, n: usize) -> String {
    match std::fs::read_to_string(log) {
        Ok(text) => {
            let lines: Vec<&str> = text.lines().collect();
            lines[lines.len().saturating_sub(n)..].join("\n")
        }
        Err(e) => format!("({}: {e})", log.display()),
    }
}

/// Starts `han node <args>` in the background, detached from this console, logging to `<data>/node.log`.
fn spawn_node(exe: &Path, args: &[String], log: &Path) -> Result<std::process::Child, Error> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .map_err(|e| format!("{}: {e}", log.display()))?;
    let mut command = std::process::Command::new(exe);
    command
        .detached_service()
        .arg("node")
        .args(args)
        .stdin(Stdio::null())
        .stdout(file.try_clone()?)
        .stderr(file);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    han_proc::isolate_standard_handles()?;
    Ok(command.spawn()?)
}

/// A command line as a person would type it.
fn shell_line(program: &str, args: &[&str]) -> String {
    std::iter::once(program)
        .chain(args.iter().copied())
        .map(|a| {
            if a.is_empty() || a.contains([' ', '\t', '"', '\'']) {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                a.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub async fn up(args: UpArgs) -> Result<(), Error> {
    let data = data_dir(args.data);
    let dry = args.dry_run;
    let state_path = data.join("up.json");
    let saved = read_state(&state_path)?;
    let actor = match (&args.name, &saved) {
        (Some(n), Some(s)) => {
            let a = format!("@{}:{DOMAIN}", valid_name(n)?);
            if a != s.actor {
                return Err(format!(
                    "{} is already set up as {}: use another --data for {a}",
                    data.display(),
                    s.actor
                )
                .into());
            }
            a
        }
        (Some(n), None) => format!("@{}:{DOMAIN}", valid_name(n)?),
        (None, Some(s)) => s.actor.clone(),
        (None, None) => format!("@{}:{DOMAIN}", os_user_name()),
    };
    let relay = args
        .relay
        .clone()
        .or_else(|| saved.as_ref().map(|s| s.relay.clone()))
        .unwrap_or_else(|| "n0".into());
    let exe = service::absolute(&service::current_exe()?);
    let data_s = data.to_string_lossy().into_owned();
    let me = format!("@@{}", local_part(&actor));
    let would = if dry { "would " } else { "" };

    // 2. A fresh data directory: no presence prompts, and the saved state.
    let mut state = UpState {
        actor: actor.clone(),
        relay: relay.clone(),
        version: env!("CARGO_PKG_VERSION").into(),
        joined: saved.as_ref().map(|s| s.joined.clone()).unwrap_or_default(),
    };
    if saved.is_none() {
        println!(
            "{would}set up {actor} in {} (presence prompts off)",
            data.display()
        );
        if !dry {
            std::fs::create_dir_all(&data).map_err(|e| format!("{}: {e}", data.display()))?;
            han_node::db::NodeDb::open(&data.join("node.db"))?
                .set_config(han_node::presence::REQUIRE_KEY, "")?;
            write_state(&state_path, &state)?;
        }
    } else if saved.as_ref() != Some(&state) && !dry {
        write_state(&state_path, &state)?;
    }

    // 3. The node.
    let node_args: Vec<String> = vec![
        "--actor".into(),
        actor.clone(),
        "--data".into(),
        data_s.clone(),
        "--file-keys".into(),
        "--relay".into(),
        relay.clone(),
    ];
    let log = data.join("node.log");
    let mut client = connect(&data).await;
    if client.is_some() {
        println!("Your node is running: reusing it.");
        if saved.as_ref().is_some_and(|s| s.relay != relay) {
            println!("(it keeps its relays until it restarts; then it uses {relay})");
        }
    } else {
        let mut child = None;
        if args.no_service {
            println!(
                "{would}start the node in the background: {} (log: {})",
                shell_line(
                    &exe.to_string_lossy(),
                    &std::iter::once("node")
                        .chain(node_args.iter().map(String::as_str))
                        .collect::<Vec<_>>()
                ),
                log.display()
            );
            if !dry {
                child = Some(spawn_node(&exe, &node_args, &log)?);
            }
        } else {
            let spec = service::Spec {
                exe: exe.clone(),
                args: node_args.clone(),
            };
            match service::install(&spec, &actor, true, dry) {
                Ok(said) if dry => println!("would install the logon service:\n{said}"),
                Ok(said) => println!("Installed the node as a logon service: {said}"),
                // the person still gets a running node now; only the start at logon is missing
                Err(e) => {
                    println!(
                        "Could not install the logon service ({e}); starting the node in the background for now \
                         (run `han up` again after a restart)."
                    );
                    if !dry {
                        child = Some(spawn_node(&exe, &node_args, &log)?);
                    }
                }
            }
        }
        if !dry {
            let deadline = Instant::now() + NODE_WAIT;
            loop {
                if let Some(c) = connect(&data).await {
                    client = Some(c);
                    break;
                }
                let exited = match child.as_mut() {
                    Some(c) => c.try_wait()?,
                    None => None,
                };
                if exited.is_some() || Instant::now() >= deadline {
                    let why = match exited {
                        Some(status) => format!("the node exited ({status})"),
                        None => format!("the node did not answer within {}s", NODE_WAIT.as_secs()),
                    };
                    let tail = if log.exists() {
                        format!("\nlast lines of {}:\n{}", log.display(), log_tail(&log, 20))
                    } else {
                        format!("\nsee `han node status --data {}`", shell_line(&data_s, &[]))
                    };
                    return Err(format!("{why}{tail}").into());
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            println!("Your node is running.");
        }
    }

    let mut node_id = None;
    let mut known = Vec::new();
    if let Some(client) = &client {
        let (running_as, id) = node_status(client).await?;
        if running_as != actor {
            return Err(format!(
                "the node on {} runs as {running_as}, not {actor}",
                data.display()
            )
            .into());
        }
        node_id = Some(id);
        // 4. Invited contacts start trusted.
        let (c, level) = contacts(client).await?;
        known = c;
        if level != "trusted" {
            println!("{would}let invited contacts start trusted");
            if !dry {
                client
                    .call(Command::InviteLevelSet {
                        level: "trusted".into(),
                    })
                    .await
                    .map_err(|e| format!("setting the invite level to trusted: {e}"))?;
            }
        }
    } else {
        println!("would let invited contacts start trusted");
    }

    // 5. The harnesses.
    let (mut added, mut had) = (Vec::new(), Vec::new());
    if !args.no_harness {
        let harness = Harness {
            exe: exe.to_string_lossy().into_owned(),
            data: data_s.clone(),
            test_dir: args.harness_config.as_deref().map(service::absolute),
            dry,
        };
        for (name, result) in harness.register_all() {
            match result {
                Ok(true) => added.push(name),
                Ok(false) => had.push(name),
                Err(e) => eprintln!("han: {name}: {e}"),
            }
        }
    }

    // 6. A teammate's invite.
    let mut joined = None;
    if let Some(ticket) = &args.join {
        let inviter = ticket_inviter(ticket)
            .ok_or("--join: not a contact invite (han1contact.…)")?;
        if state.joined.contains(&inviter) && known.contains(&inviter) {
            println!("Already connected with {}.", display(&inviter, &known));
            joined = Some(inviter);
        } else if let Some(client) = &client
            && !dry
        {
            match client
                .call(Command::ContactJoin {
                    ticket: ticket.clone(),
                })
                .await?
            {
                CallResult::Contact { actor: them, node } => {
                    let (c, _) = contacts(client).await?;
                    known = c;
                    println!(
                        "You are now connected with {} ({them}, node {node}).",
                        display(&them, &known)
                    );
                    if !state.joined.contains(&them) {
                        state.joined.push(them.clone());
                        write_state(&state_path, &state)?;
                    }
                    joined = Some(them);
                }
                other => return Err(format!("unexpected answer to ContactJoin: {other:?}").into()),
            }
        } else {
            println!("would join {inviter} with the invite");
            joined = Some(inviter);
        }
    }

    // 7. The summary.
    println!();
    if dry {
        println!("(dry run: nothing was changed)");
    }
    match &node_id {
        Some(id) => println!("You are {me} ({actor}, node {id})."),
        None => println!("You are {me} ({actor})."),
    }
    if !added.is_empty() {
        println!(
            "HAN {} set up in {}: restart {} or start a new session to load it.",
            if dry { "would be" } else { "is now" },
            added.join(", "),
            if added.len() == 1 { "it" } else { "them" }
        );
    }
    if !had.is_empty() {
        println!("HAN was already set up in {}.", had.join(", "));
    }
    if added.is_empty() && had.is_empty() && !args.no_harness {
        println!("No coding harness (Claude Code, Codex, omp) was set up.");
    }
    match joined {
        Some(them) => println!(
            "Try it: in your agent type {} hello",
            display(&them, &known)
        ),
        None => println!("Invite a teammate: han invite"),
    }
    Ok(())
}

pub async fn invite(args: InviteArgs) -> Result<(), Error> {
    let data = data_dir(args.data);
    let Some(client) = connect(&data).await else {
        return Err(format!(
            "no HAN node is running for {}: run `han up` first",
            data.display()
        )
        .into());
    };
    let result = client
        .call(Command::ContactInvite {
            ttl_secs: args.ttl_hours.map(|h| h.saturating_mul(3600)),
            uses: args.uses,
        })
        .await?;
    let CallResult::Ticket { text } = result else {
        return Err(format!("unexpected answer to ContactInvite: {result:?}").into());
    };
    let uses = args.uses.unwrap_or(1);
    let ttl = args
        .ttl_hours
        .map_or("7 days".to_owned(), |h| {
            format!("{h} hour{}", if h == 1 { "" } else { "s" })
        });
    println!(
        "Your invite ({uses} use{}, valid {ttl}):",
        if uses == 1 { "" } else { "s" }
    );
    println!("{text}");
    println!();
    println!(
        "Send this to your friend, to paste to their coding agent:\n{}",
        han_mcp::invite_prompt(&text)
    );
    Ok(())
}

pub async fn join(args: JoinArgs) -> Result<(), Error> {
    let data = data_dir(args.data);
    let Some(client) = connect(&data).await else {
        return Err(format!(
            "no HAN node is running for {}. Run: han up --join {}",
            data.display(),
            args.ticket.trim()
        )
        .into());
    };
    match client
        .call(Command::ContactJoin {
            ticket: args.ticket.trim().to_owned(),
        })
        .await?
    {
        CallResult::Contact { actor, node } => {
            let (known, _) = contacts(&client).await?;
            let them = display(&actor, &known);
            println!("You are now connected with {them} ({actor}, node {node}).");
            println!("Try it: in your agent type {them} hello");
            Ok(())
        }
        other => Err(format!("unexpected answer to ContactJoin: {other:?}").into()),
    }
}

/// Registers the person MCP server with the coding harnesses on this machine.
struct Harness {
    /// The `han` executable.
    exe: String,
    /// The person's data directory.
    data: String,
    /// `--harness-config`: register under this directory instead of the real configuration.
    test_dir: Option<PathBuf>,
    dry: bool,
}

/// The user's home directory.
fn home() -> Option<PathBuf> {
    let keys: &[&str] = if cfg!(windows) {
        &["USERPROFILE", "HOME"]
    } else {
        &["HOME"]
    };
    keys.iter()
        .find_map(|k| std::env::var_os(k).filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

/// The executable `name` on `PATH`, if there is one.
fn find_on_path(name: &str) -> Option<PathBuf> {
    let exts: &[&str] = if cfg!(windows) {
        &[".exe", ".cmd", ".bat", ".com"]
    } else {
        &[""]
    };
    std::env::split_paths(&std::env::var_os("PATH")?).find_map(|dir| {
        exts.iter()
            .map(|ext| dir.join(format!("{name}{ext}")))
            .find(|p| p.is_file())
    })
}

impl Harness {
    fn args(&self) -> [&str; 3] {
        ["mcp", "--data", &self.data]
    }

    /// Whether a JSON server entry already runs this person's MCP server.
    fn is_ours(&self, command: Option<&str>, args: Option<Vec<&str>>) -> bool {
        command == Some(self.exe.as_str()) && args.as_deref() == Some(&self.args()[..])
    }

    /// Each harness found, and whether it got HAN now (`true`) or already had it (`false`).
    fn register_all(&self) -> Vec<(&'static str, Result<bool, String>)> {
        let mut out = Vec::new();
        if let Some(claude) = find_on_path("claude") {
            out.push(("Claude Code", self.claude(&claude)));
        }
        if let Some(codex) = find_on_path("codex") {
            out.push(("Codex", self.codex(&codex)));
        }
        let omp_dir = home().map(|h| h.join(".omp").join("agent"));
        if find_on_path("omp").is_some() || omp_dir.as_ref().is_some_and(|d| d.is_dir()) {
            let file = match &self.test_dir {
                Some(t) => Some(t.join("omp").join("mcp.json")),
                None => omp_dir.map(|d| d.join("mcp.json")),
            };
            out.push((
                "omp",
                file.ok_or_else(|| "no home directory".to_owned())
                    .and_then(|f| self.omp(&f)),
            ));
        }
        out
    }

    /// The environment of a harness CLI in test mode, and the directory it then configures.
    fn test_env(&self, sub: &str, var: &'static str) -> Option<(&'static str, PathBuf)> {
        self.test_dir.as_ref().map(|t| (var, t.join(sub)))
    }

    fn run(
        &self,
        program: &Path,
        args: &[&str],
        env: Option<&(&'static str, PathBuf)>,
        check: bool,
    ) -> Result<(), String> {
        let line = shell_line(&program.to_string_lossy(), args);
        let env_note = env
            .map(|(k, v)| format!("{k}={} ", v.display()))
            .unwrap_or_default();
        println!(
            "{}{env_note}{line}",
            if self.dry { "would run: " } else { "running: " }
        );
        if self.dry {
            return Ok(());
        }
        let mut cmd = std::process::Command::new(program);
        cmd.no_window().args(args).stdin(Stdio::null());
        if let Some((k, v)) = env {
            std::fs::create_dir_all(v).map_err(|e| format!("{}: {e}", v.display()))?;
            cmd.env(k, v);
        }
        let out = cmd.output().map_err(|e| format!("{line}: {e}"))?;
        if check && !out.status.success() {
            let mut msg = format!("{line} failed ({})", out.status);
            for s in [&out.stderr, &out.stdout] {
                let s = String::from_utf8_lossy(s);
                if !s.trim().is_empty() {
                    let _ = write!(msg, ": {}", s.trim());
                }
            }
            return Err(msg);
        }
        Ok(())
    }

    /// Claude Code: `claude mcp add --scope user han -- <han> mcp --data <data>`, and a `UserPromptSubmit` hook
    /// (`han hook prompt`) that brings new messages to the agent with the next prompt, since Claude Code does not
    /// show MCP resource updates to the model.
    fn claude(&self, claude: &Path) -> Result<bool, String> {
        let env = self.test_env("claude", "CLAUDE_CONFIG_DIR");
        let dir = match &env {
            Some((_, d)) => Some(d.clone()),
            None => std::env::var_os("CLAUDE_CONFIG_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
        };
        let (config, settings) = match &dir {
            Some(d) => (Some(d.join(".claude.json")), Some(d.join("settings.json"))),
            None => (
                home().map(|h| h.join(".claude.json")),
                home().map(|h| h.join(".claude").join("settings.json")),
            ),
        };
        let mcp = self.claude_mcp(claude, config, env.as_ref())?;
        let hook = match settings {
            Some(s) => self.claude_hook(&s)?,
            None => false,
        };
        Ok(mcp || hook)
    }

    /// Claude Code's `claude mcp add` (unless its config has the server already).
    fn claude_mcp(
        &self,
        claude: &Path,
        config: Option<PathBuf>,
        env: Option<&(&'static str, PathBuf)>,
    ) -> Result<bool, String> {
        let current = config
            .and_then(|c| std::fs::read_to_string(c).ok())
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
        let entry = current
            .as_ref()
            .and_then(|v| v.get("mcpServers")?.get(SERVER));
        if let Some(e) = entry
            && self.is_ours(
                e.get("command").and_then(|c| c.as_str()),
                e.get("args").and_then(|a| {
                    a.as_array()?
                        .iter()
                        .map(|x| x.as_str())
                        .collect::<Option<Vec<_>>>()
                }),
            )
        {
            println!("Claude Code already has HAN.");
            return Ok(false);
        }
        // `remove` fails when there is nothing to remove; that is fine.
        self.run(
            claude,
            &["mcp", "remove", "--scope", "user", SERVER],
            env,
            false,
        )?;
        let mut add = vec!["mcp", "add", "--scope", "user", SERVER, "--", &self.exe];
        add.extend(self.args());
        self.run(claude, &add, env, true).map(|()| true)
    }

    /// Claude Code's `UserPromptSubmit` hook running `han hook prompt`, added to its `settings.json` beside the
    /// person's own hooks (an older HAN prompt hook is replaced).
    fn claude_hook(&self, file: &Path) -> Result<bool, String> {
        let command = format!(
            "\"{}\" hook prompt --data \"{}\"",
            self.exe.replace('\\', "/"),
            self.data.replace('\\', "/")
        );
        let ours = serde_json::json!({"hooks": [{"type": "command", "command": command}]});
        let text = read_optional(file)?;
        let current: serde_json::Value = match &text {
            Some(t) => serde_json::from_str(t)
                .map_err(|e| format!("{}: not JSON ({e}); left as it is", file.display()))?,
            None => serde_json::json!({}),
        };
        let mut list = current
            .get("hooks")
            .and_then(|h| h.get(PROMPT_HOOK))
            .and_then(|l| l.as_array())
            .cloned()
            .unwrap_or_default();
        if list.contains(&ours) {
            println!("Claude Code already has the HAN prompt hook.");
            return Ok(false);
        }
        let is_han = |e: &serde_json::Value| {
            e.get("hooks")
                .and_then(|h| h.as_array())
                .is_some_and(|hs| {
                    hs.iter().any(|h| {
                        h.get("command")
                            .and_then(|c| c.as_str())
                            .is_some_and(|c| c.contains(" hook prompt --data "))
                    })
                })
        };
        list.retain(|e| !is_han(e));
        list.push(ours);
        println!(
            "{}add the HAN prompt hook to {}",
            if self.dry { "would " } else { "" },
            file.display()
        );
        if self.dry {
            return Ok(true);
        }
        let merged = merge_member(
            text.as_deref().unwrap_or("{}\n"),
            "hooks",
            PROMPT_HOOK,
            &serde_json::Value::Array(list),
        )
        .map_err(|e| format!("{}: {e}", file.display()))?;
        write_atomically(file, &merged)?;
        Ok(true)
    }

    /// Codex: `codex mcp add han -- <han> mcp --data <data>`.
    fn codex(&self, codex: &Path) -> Result<bool, String> {
        let env = self.test_env("codex", "CODEX_HOME");
        let config = match &env {
            Some((_, d)) => Some(d.join("config.toml")),
            None => match std::env::var_os("CODEX_HOME").filter(|v| !v.is_empty()) {
                Some(d) => Some(PathBuf::from(d).join("config.toml")),
                None => home().map(|h| h.join(".codex").join("config.toml")),
            },
        };
        let current = config
            .and_then(|c| std::fs::read_to_string(c).ok())
            .and_then(|t| t.parse::<toml::Table>().ok());
        let entry = current
            .as_ref()
            .and_then(|v| v.get("mcp_servers")?.get(SERVER));
        if let Some(e) = entry
            && self.is_ours(
                e.get("command").and_then(|c| c.as_str()),
                e.get("args").and_then(|a| {
                    a.as_array()?
                        .iter()
                        .map(|x| x.as_str())
                        .collect::<Option<Vec<_>>>()
                }),
            )
        {
            println!("Codex already has HAN.");
            return Ok(false);
        }
        self.run(codex, &["mcp", "remove", SERVER], env.as_ref(), false)?;
        let mut add = vec!["mcp", "add", SERVER, "--", &self.exe];
        add.extend(self.args());
        self.run(codex, &add, env.as_ref(), true).map(|()| true)
    }

    /// omp: `mcpServers.han` merged into its `mcp.json`, keeping everything else as it is.
    fn omp(&self, file: &Path) -> Result<bool, String> {
        let ours = serde_json::json!({
            "type": "stdio",
            "command": self.exe,
            "args": self.args(),
        });
        let text = read_optional(file)?;
        if let Some(t) = &text {
            let v: serde_json::Value = serde_json::from_str(t)
                .map_err(|e| format!("{}: not JSON ({e}); left as it is", file.display()))?;
            if v.get("mcpServers").and_then(|s| s.get(SERVER)) == Some(&ours) {
                println!("omp already has HAN.");
                return Ok(false);
            }
        }
        println!(
            "{}add `{SERVER}` to {}",
            if self.dry { "would " } else { "" },
            file.display()
        );
        if self.dry {
            return Ok(true);
        }
        let merged = merge_member(text.as_deref().unwrap_or("{}\n"), "mcpServers", SERVER, &ours)
            .map_err(|e| format!("{}: {e}", file.display()))?;
        write_atomically(file, &merged)?;
        Ok(true)
    }
}

/// One member of a JSON object in the text: where its key starts and its value's span.
struct Member {
    key: String,
    key_start: usize,
    value: std::ops::Range<usize>,
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// The end of the string that starts at `i` (just past its closing quote).
fn string_end(b: &[u8], mut i: usize) -> Result<usize, String> {
    i += 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return Ok(i + 1),
            _ => i += 1,
        }
    }
    Err("an unterminated string".into())
}

/// The end of the JSON value that starts at `i`.
fn value_end(b: &[u8], i: usize) -> Result<usize, String> {
    match b.get(i) {
        Some(b'"') => string_end(b, i),
        Some(b'{' | b'[') => {
            let mut depth = 0usize;
            let mut j = i;
            while j < b.len() {
                match b[j] {
                    b'"' => {
                        j = string_end(b, j)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(j + 1);
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            Err("an unclosed object or array".into())
        }
        Some(_) => {
            let mut j = i;
            while j < b.len() && !matches!(b[j], b',' | b'}' | b']') && !b[j].is_ascii_whitespace() {
                j += 1;
            }
            Ok(j)
        }
        None => Err("a missing value".into()),
    }
}

/// The members of the object that opens at `open`, and where it closes.
fn members(text: &str, open: usize) -> Result<(Vec<Member>, usize), String> {
    let b = text.as_bytes();
    if b.get(open) != Some(&b'{') {
        return Err("not an object".into());
    }
    let mut out = Vec::new();
    let mut i = skip_ws(b, open + 1);
    if b.get(i) == Some(&b'}') {
        return Ok((out, i));
    }
    loop {
        if b.get(i) != Some(&b'"') {
            return Err("a key that is not a string".into());
        }
        let key_end = string_end(b, i)?;
        let key: String =
            serde_json::from_str(&text[i..key_end]).map_err(|e| format!("a bad key: {e}"))?;
        let colon = skip_ws(b, key_end);
        if b.get(colon) != Some(&b':') {
            return Err("a key with no `:`".into());
        }
        let start = skip_ws(b, colon + 1);
        let end = value_end(b, start)?;
        out.push(Member {
            key,
            key_start: i,
            value: start..end,
        });
        i = skip_ws(b, end);
        match b.get(i) {
            Some(b',') => i = skip_ws(b, i + 1),
            Some(b'}') => return Ok((out, i)),
            _ => return Err("a member followed by neither `,` nor `}`".into()),
        }
    }
}

/// The whitespace that starts the line `pos` is on, if only whitespace comes before `pos` on it.
fn line_indent(text: &str, pos: usize) -> Option<&str> {
    let line_start = text[..pos].rfind('\n').map_or(0, |n| n + 1);
    let lead = &text[line_start..pos];
    lead.chars().all(|c| c == ' ' || c == '\t').then_some(lead)
}

/// `value` as pretty JSON whose lines after the first are indented by `indent` plus `unit` per level.
fn pretty_at(value: &serde_json::Value, indent: &str, unit: &str, nl: &str) -> String {
    let mut buf = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(unit.as_bytes());
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
    value
        .serialize(&mut ser)
        .expect("a JSON value serializes");
    String::from_utf8(buf)
        .expect("JSON is UTF-8")
        .replace('\n', &format!("{nl}{indent}"))
}

/// Claude Code's hook event for a submitted prompt.
const PROMPT_HOOK: &str = "UserPromptSubmit";

/// A file's text, or `None` when there is no such file.
fn read_optional(file: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(file) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", file.display())),
    }
}

/// Writes `text` to `file` through a temporary file beside it, so a reader sees the old file or the new one.
fn write_atomically(file: &Path, text: &str) -> Result<(), String> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let tmp = file.with_extension("json.han-tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, file).map_err(|e| format!("{}: {e}", file.display()))
}

/// Sets `<parent>.<name>` in the JSON `text` to `value`, changing nothing else in the text: the other entries,
/// their order, the indentation and the line endings stay as they are.
fn merge_member(
    text: &str,
    parent: &str,
    name: &str,
    value: &serde_json::Value,
) -> Result<String, String> {
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let b = text.as_bytes();
    let open = skip_ws(b, 0);
    let (top, top_close) = members(text, open)?;
    let unit = top
        .first()
        .and_then(|m| line_indent(text, m.key_start))
        .filter(|u| !u.is_empty())
        .unwrap_or("  ")
        .to_owned();
    let key = serde_json::to_string(name).expect("a string serializes");
    let mut out = text.to_owned();
    match top.iter().find(|m| m.key == parent) {
        Some(servers) => {
            let outer = line_indent(text, servers.key_start).unwrap_or("").to_owned();
            let (list, close) = members(text, servers.value.start)?;
            let inner = list
                .first()
                .and_then(|m| line_indent(text, m.key_start))
                .map_or_else(|| format!("{outer}{unit}"), str::to_owned);
            match list.iter().find(|m| m.key == name) {
                Some(m) => {
                    let indent = line_indent(text, m.key_start).unwrap_or(&inner);
                    out.replace_range(m.value.clone(), &pretty_at(value, indent, &unit, nl));
                }
                None => {
                    let entry = format!("{key}: {}", pretty_at(value, &inner, &unit, nl));
                    match list.last() {
                        Some(last) => out.insert_str(last.value.end, &format!(",{nl}{inner}{entry}")),
                        None => out.replace_range(
                            servers.value.start + 1..close,
                            &format!("{nl}{inner}{entry}{nl}{outer}"),
                        ),
                    }
                }
            }
        }
        None => {
            let servers = serde_json::Value::Object(
                std::iter::once((name.to_owned(), value.clone())).collect(),
            );
            let entry = format!(
                "{}: {}",
                serde_json::to_string(parent).expect("a string serializes"),
                pretty_at(&servers, &unit, &unit, nl)
            );
            match top.last() {
                Some(last) => out.insert_str(last.value.end, &format!(",{nl}{unit}{entry}")),
                None => out.replace_range(open + 1..top_close, &format!("{nl}{unit}{entry}{nl}")),
            }
        }
    }
    // The result must be JSON with the entry in place; anything else is a bug here, and the file stays as it was.
    let check: serde_json::Value =
        serde_json::from_str(&out).map_err(|e| format!("merging made bad JSON ({e})"))?;
    if check.get(parent).and_then(|s| s.get(name)) != Some(value) {
        return Err("merging did not take".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ours() -> serde_json::Value {
        serde_json::json!({"type": "stdio", "command": "C:\\han\\han.exe", "args": ["mcp", "--data", "D:\\me"]})
    }

    #[test]
    fn merging_keeps_the_other_servers_their_order_and_the_files_style() {
        let text = "{\r\n    \"$schema\": \"x\",\r\n    \"mcpServers\": {\r\n        \"zed\": {\"type\": \"http\", \"url\": \"u\"},\r\n        \"alpha\": {\r\n            \"type\": \"stdio\"\r\n        }\r\n    }\r\n}\r\n";
        let out = merge_member(text, "mcpServers", "han", &ours()).unwrap();
        assert!(
            out.starts_with(
                "{\r\n    \"$schema\": \"x\",\r\n    \"mcpServers\": {\r\n        \"zed\": {\"type\": \"http\", \"url\": \"u\"},\r\n        \"alpha\": {\r\n            \"type\": \"stdio\"\r\n        },\r\n        \"han\": {\r\n            \""
            ),
            "{out}"
        );
        assert!(!out.replace("\r\n", "").contains('\n'), "{out}");
        // Merging again replaces the entry in place.
        let mut other = ours();
        other["args"][2] = "E:\\me".into();
        let again = merge_member(&out, "mcpServers", "han", &other).unwrap();
        assert_eq!(again.matches("\"han\"").count(), 1);
        assert!(again.contains("E:\\\\me") && !again.contains("D:\\\\me"));
        assert!(again.contains("\"zed\": {\"type\": \"http\", \"url\": \"u\"}"));
    }

    #[test]
    fn merging_makes_the_servers_object_when_there_is_none() {
        for text in ["{}\n", "{\"a\": 1}", "{\n  \"mcpServers\": {}\n}\n"] {
            let out = merge_member(text, "mcpServers", "han", &ours()).unwrap();
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["mcpServers"]["han"], ours(), "{out}");
        }
        assert!(merge_member("[1]", "mcpServers", "han", &ours()).is_err());
    }

    #[test]
    fn the_prompt_hook_goes_beside_the_persons_own_hooks_and_replaces_an_older_one() {
        let dir = std::env::temp_dir().join(format!("han-up-hook-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.json");
        let theirs = serde_json::json!({"hooks": [{"type": "command", "command": "echo hi"}]});
        let old = serde_json::json!({"hooks": [{"type": "command", "command": "\"/old/han\" hook prompt --data \"/me\""}]});
        let text = format!(
            "{{\n  \"model\": \"opus\",\n  \"hooks\": {{\n    \"UserPromptSubmit\": {}\n  }}\n}}\n",
            serde_json::Value::Array(vec![theirs.clone(), old])
        );
        std::fs::write(&file, text).unwrap();
        let h = Harness {
            exe: "C:\\han\\han.exe".into(),
            data: "D:\\me".into(),
            test_dir: None,
            dry: false,
        };
        assert!(h.claude_hook(&file).unwrap());
        let out = std::fs::read_to_string(&file).unwrap();
        assert!(out.starts_with("{\n  \"model\": \"opus\","), "{out}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let ours = serde_json::json!({"hooks": [{"type": "command", "command": "\"C:/han/han.exe\" hook prompt --data \"D:/me\""}]});
        assert_eq!(v["hooks"]["UserPromptSubmit"], serde_json::json!([theirs, ours]));
        assert!(!h.claude_hook(&file).unwrap(), "a second run changes nothing");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn names_come_from_the_os_user_and_the_flag() {
        assert_eq!(valid_name("@@Bob").unwrap(), "bob");
        assert!(valid_name("bo b").is_err());
        assert_eq!(local_part("@bob:p2p.han.arpa"), "bob");
        let both = vec!["@bob:p2p.han.arpa".to_owned(), "@bob:other".to_owned()];
        assert_eq!(display("@bob:other", &both), "@bob:other");
        assert_eq!(display("@bob:other", &both[1..]), "@@bob");
    }
}
