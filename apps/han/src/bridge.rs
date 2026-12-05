//! `han bridge`: other agent systems on HAN (`docs/plugin-points.md`, "Bridge").
//!
//! * `han bridge add <name> [--title <t>] -- <command> [args]` (a face command over the running node's pipe):
//!   publishes the agent card `<name>` (visible to contacts) and keeps the bridge in `<data>/bridges/<name>.toml`.
//! * `han bridge list`, `han bridge remove <name>` (which withdraws the card too).
//! * `han bridge echo`: the reference bridge (`han_node::bridge::echo`), for trying the point out.
//!
//! The node runs the bridges ([`supervise`]): it starts each registered one with `HAN_ENDPOINT` (its host
//! endpoint), `HAN_BRIDGE` (the card name) and `HAN_DATA`, restarts it with backoff when it exits, stops one
//! that is removed and restarts one whose file changed, and appends what the bridge prints, and each start and
//! exit, to `<data>/bridges/<name>.log`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use clap::{Args, Subcommand};
use han_node::NodeApi;
use han_node::api::{CallResult, Command, NodeError};
use han_node::bridge::{BRIDGE_ENV, DATA_ENV, ENDPOINT_ENV};
use han_node::rpc::{RpcClient, default_endpoint};
use han_proc::NoWindow as _;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;

type Error = Box<dyn std::error::Error>;

/// How often the node looks at `<data>/bridges` for bridges added, changed or removed.
const SCAN: Duration = Duration::from_secs(2);
/// The first wait before a bridge that exited starts again; it doubles up to [`MAX_BACKOFF`].
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// A bridge that ran this long before it exited starts again after [`MIN_BACKOFF`].
const STABLE: Duration = Duration::from_secs(60);

/// Options of `han bridge`.
#[derive(Args)]
pub struct BridgeArgs {
    #[command(subcommand)]
    cmd: BridgeCmd,
    /// The person's data directory (default: `HAN_DATA`, else the per-person directory `han up` uses).
    #[arg(long, global = true)]
    data: Option<PathBuf>,
}

#[derive(Subcommand)]
enum BridgeCmd {
    /// Registers a bridge: publishes the agent card `<name>` to your contacts, and the node runs `<command>`
    /// from now on (and restarts it when it exits).
    Add {
        /// The card's name: what `@@you/<name>` reaches (`A-Z a-z 0-9 _ . -`, 1 to 64, starting with a letter or
        /// digit).
        name: String,
        /// The card's line for people (default: `<name> (bridge)`).
        #[arg(long)]
        title: Option<String>,
        /// The program and its arguments, after `--`. It runs in the current directory.
        #[arg(last = true, required = true, num_args = 1..)]
        command: Vec<String>,
    },
    /// The registered bridges.
    List,
    /// Stops a bridge, forgets it and withdraws its card.
    Remove {
        /// The bridge's name.
        name: String,
    },
    /// The reference bridge: answers each request to its card with its own text. Run by the node
    /// (`han bridge add echo -- han bridge echo`).
    Echo,
}

/// A registered bridge, as `<data>/bridges/<name>.toml` keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct BridgeFile {
    /// The program.
    command: String,
    /// Its arguments.
    #[serde(default)]
    args: Vec<String>,
    /// The directory it runs in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dir: Option<PathBuf>,
}

fn bridges_dir(data: &Path) -> PathBuf {
    data.join("bridges")
}

fn file_of(data: &Path, name: &str) -> PathBuf {
    bridges_dir(data).join(format!("{name}.toml"))
}

fn log_of(data: &Path, name: &str) -> PathBuf {
    bridges_dir(data).join(format!("{name}.log"))
}

/// A card name that is also a file name: `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`.
fn valid_name(name: &str) -> Result<(), String> {
    let ok = (1..=64).contains(&name.len())
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{name:?} is no bridge name: 1 to 64 of A-Z a-z 0-9 _ . -, starting with a letter or digit"
        ))
    }
}

/// The registered bridges, by name. A file that does not read is left out, with a warning.
fn registered(data: &Path) -> BTreeMap<String, BridgeFile> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(bridges_dir(data)) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let Some(name) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if valid_name(name).is_err() {
            continue;
        }
        match std::fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|t| toml::from_str::<BridgeFile>(&t).map_err(|e| e.to_string()))
        {
            Ok(file) => {
                out.insert(name.to_owned(), file);
            }
            Err(e) => tracing::warn!("bridge {}: {e}", path.display()),
        }
    }
    out
}

async fn face(data: &Path) -> Result<RpcClient, Error> {
    let endpoint = default_endpoint(data);
    RpcClient::connect(&endpoint).await.map_err(|e| {
        format!(
            "HAN is not running for {} ({endpoint}: {e}): start it with `han up`",
            data.display()
        )
        .into()
    })
}

/// Runs `han bridge`.
pub async fn run(args: BridgeArgs) -> Result<(), Error> {
    let data = args.data.unwrap_or_else(crate::home_dir::person_data_dir);
    match args.cmd {
        BridgeCmd::Add {
            name,
            title,
            command,
        } => add(&data, &name, title, command).await,
        BridgeCmd::List => {
            list(&data);
            Ok(())
        }
        BridgeCmd::Remove { name } => remove(&data, &name).await,
        BridgeCmd::Echo => echo().await,
    }
}

async fn add(
    data: &Path,
    name: &str,
    title: Option<String>,
    command: Vec<String>,
) -> Result<(), Error> {
    valid_name(name)?;
    let mut words = command.into_iter();
    let program = words.next().ok_or("give the bridge's command after `--`")?;
    let file = BridgeFile {
        command: program,
        args: words.collect(),
        dir: std::env::current_dir().ok(),
    };
    let client = face(data).await?;
    let title = title.unwrap_or_else(|| format!("{name} (bridge)"));
    match client
        .call(Command::CardPublish {
            name: name.to_owned(),
            title,
            skills: Vec::new(),
            visibility: "contacts".into(),
            pricing: None,
        })
        .await?
    {
        CallResult::Card { .. } | CallResult::Done => {}
        other => return Err(format!("unexpected answer: {other:?}").into()),
    }
    std::fs::create_dir_all(bridges_dir(data))?;
    let path = file_of(data, name);
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, toml::to_string(&file)?)?;
    std::fs::rename(&tmp, &path)?;
    println!(
        "Added bridge {name}: your contacts reach it as @@you/{name}. The node runs it (log: {}).",
        log_of(data, name).display()
    );
    Ok(())
}

fn list(data: &Path) {
    let bridges = registered(data);
    if bridges.is_empty() {
        println!("No bridges (`han bridge add <name> -- <command>`).");
        return;
    }
    for (name, file) in bridges {
        let mut line = std::iter::once(file.command.as_str())
            .chain(file.args.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ");
        if let Some(last) = std::fs::read_to_string(log_of(data, &name))
            .ok()
            .and_then(|t| t.lines().last().map(str::to_owned))
        {
            line.push_str(&format!("  [{last}]"));
        }
        println!("{name}: {line}");
    }
}

async fn remove(data: &Path, name: &str) -> Result<(), Error> {
    valid_name(name)?;
    let path = file_of(data, name);
    if !path.exists() {
        return Err(format!("no bridge {name}").into());
    }
    let client = face(data).await?;
    match client
        .call(Command::CardRemove {
            name: name.to_owned(),
        })
        .await
    {
        Ok(_) | Err(NodeError::NotFound { .. }) => {}
        Err(e) => return Err(e.into()),
    }
    std::fs::remove_file(&path)?;
    println!("Removed bridge {name}: the node stops it and its card is withdrawn.");
    Ok(())
}

/// `han bridge echo`: the reference bridge on the endpoint the node gives it. It ends when the connection does;
/// the node starts it again.
async fn echo() -> Result<(), Error> {
    let endpoint = std::env::var(ENDPOINT_ENV).map_err(|_| {
        format!("{ENDPOINT_ENV} is not set: the node runs a bridge (`han bridge add`)")
    })?;
    let name = std::env::var(BRIDGE_ENV).map_err(|_| {
        format!("{BRIDGE_ENV} is not set: the node runs a bridge (`han bridge add`)")
    })?;
    let client = RpcClient::connect(&endpoint)
        .await
        .map_err(|e| format!("{endpoint}: {e}"))?;
    println!("bridge {name}: answering requests to it on {endpoint}");
    han_node::bridge::echo(&client, &name).await?;
    Err("the node ended the view".into())
}

/// The node's bridges, running: [`Bridges::stop`] stops them.
pub struct Bridges {
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Bridges {
    /// Stops every bridge and waits until they are gone.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

/// Runs the bridges registered in `data` for the node whose host endpoint is `host_endpoint`, for as long as the
/// result is not stopped.
pub fn supervise(data: PathBuf, host_endpoint: String) -> Bridges {
    let (stop, stopped) = watch::channel(false);
    let task = tokio::spawn(scan(data, host_endpoint, stopped));
    Bridges { stop, task }
}

/// One running bridge: its file as it was started, and how to stop it.
struct Run {
    file: BridgeFile,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Run {
    async fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

async fn scan(data: PathBuf, endpoint: String, mut stopped: watch::Receiver<bool>) {
    let mut running: HashMap<String, Run> = HashMap::new();
    loop {
        let wanted = registered(&data);
        let changed: Vec<String> = running
            .iter()
            .filter(|(name, run)| wanted.get(*name) != Some(&run.file))
            .map(|(name, _)| name.clone())
            .collect();
        for name in changed {
            if let Some(run) = running.remove(&name) {
                run.stop().await;
            }
        }
        for (name, file) in wanted {
            if running.contains_key(&name) {
                continue;
            }
            let (stop, stop_rx) = watch::channel(false);
            let task = tokio::spawn(keep_running(
                name.clone(),
                file.clone(),
                data.clone(),
                endpoint.clone(),
                stop_rx,
            ));
            running.insert(name, Run { file, stop, task });
        }
        tokio::select! {
            _ = stopped.changed() => break,
            _ = tokio::time::sleep(SCAN) => {}
        }
    }
    for (_, run) in running {
        run.stop().await;
    }
}

/// Appends `line` to the bridge's log, with the time. A failure to write it is ignored.
fn log_line(log: &Path, line: &str) {
    use std::io::Write as _;
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
    {
        let _ = writeln!(f, "{at} han: {line}");
    }
}

fn spawn(
    file: &BridgeFile,
    name: &str,
    data: &Path,
    endpoint: &str,
    log: &Path,
) -> std::io::Result<tokio::process::Child> {
    let out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)?;
    let mut cmd = tokio::process::Command::new(&file.command);
    cmd.args(&file.args)
        .env(ENDPOINT_ENV, endpoint)
        .env(BRIDGE_ENV, name)
        .env(DATA_ENV, data)
        .stdin(Stdio::null())
        .stdout(out.try_clone()?)
        .stderr(out)
        .kill_on_drop(true)
        .no_window();
    if let Some(dir) = &file.dir {
        cmd.current_dir(dir);
    }
    cmd.spawn()
}

/// Stops a bridge and what it started (a bridge run through a shell or a launcher has children of its own).
async fn kill(child: &mut tokio::process::Child) {
    #[cfg(windows)]
    if let Some(pid) = child.id() {
        let _ = std::process::Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .no_window()
            .status();
    }
    let _ = child.kill().await;
}

/// Runs one bridge until `stop`: starts it, and starts it again after it exits, waiting [`MIN_BACKOFF`],
/// doubled at each quick exit up to [`MAX_BACKOFF`].
async fn keep_running(
    name: String,
    file: BridgeFile,
    data: PathBuf,
    endpoint: String,
    mut stop: watch::Receiver<bool>,
) {
    let log = log_of(&data, &name);
    let mut backoff = MIN_BACKOFF;
    loop {
        let started = Instant::now();
        match spawn(&file, &name, &data, &endpoint, &log) {
            Ok(mut child) => {
                log_line(
                    &log,
                    &format!("started {} (pid {})", file.command, child.id().unwrap_or(0)),
                );
                tokio::select! {
                    status = child.wait() => match status {
                        Ok(s) => log_line(&log, &format!("exited ({s})")),
                        Err(e) => log_line(&log, &format!("lost: {e}")),
                    },
                    _ = stop.changed() => {
                        kill(&mut child).await;
                        log_line(&log, "stopped");
                        return;
                    }
                }
            }
            Err(e) => log_line(&log, &format!("could not start {}: {e}", file.command)),
        }
        if started.elapsed() >= STABLE {
            backoff = MIN_BACKOFF;
        }
        log_line(&log, &format!("starting again in {}s", backoff.as_secs()));
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = stop.changed() => return,
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bridge_name_is_a_card_name_and_a_file_name() {
        for ok in ["echo", "coven", "ci.main", "a-b_c", "9"] {
            assert!(valid_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "-x",
            "a/b",
            "a\\b",
            "a b",
            &"x".repeat(65),
        ] {
            assert!(valid_name(bad).is_err(), "{bad}");
        }
    }
}
