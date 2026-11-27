//! `han-github run --config <file>`: poll the configured repositories until stopped, or with `[relay]`, take
//! GitHub's webhook deliveries and reconcile by polling only now and then.
//! `han-github request --config <file> github:owner/repo#N`: ask for a task on one issue now.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use han_github::{Config, Fanout, Inbox, Reader, SyncError, Syncer, relay};
use han_node::rpc::RpcClient;

/// Polls in a row that fail at the node before `run` gives up (see there).
const MAX_NODE_FAILURES: u32 = 3;

#[derive(Parser)]
#[command(name = "han-github", version, about = "HAN's GitHub integration")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Poll the repositories of the config every `poll_secs` (with `[relay]`: take webhook deliveries, and poll
    /// every `relay.reconcile_secs`) and surface their issues in the space.
    Run {
        /// The config file (TOML).
        #[arg(long)]
        config: PathBuf,
    },
    /// A human's request: create the task for one issue now, unless it has one.
    Request {
        /// The config file (TOML).
        #[arg(long)]
        config: PathBuf,
        /// The issue, `github:owner/repo#N`.
        reference: String,
        /// The issue's title, for the task's ask.
        #[arg(long, default_value = "")]
        title: String,
    },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "han_github=info".into()),
        )
        .init();
    if let Err(e) = real_main(Cli::parse()).await {
        eprintln!("han-github: {e}");
        std::process::exit(1);
    }
}

async fn real_main(cli: Cli) -> Result<(), String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    match cli.command {
        Cmd::Run { config } => {
            let cfg = Config::load(&config).map_err(|e| e.to_string())?;
            let mut syncer = connect(&cfg).await?;
            // With the relay, GitHub pushes each event once and polling only reconciles what a lost delivery
            // would leave behind; without it, every repository is polled every `poll_secs`.
            let (every, mut events, _receiver) = match &cfg.relay {
                Some(r) => {
                    let secret = r.secret().map_err(|e| e.to_string())?;
                    let inbox = Arc::new(Inbox::new(secret, cfg.repos.iter().cloned()));
                    let fanout = Arc::new(Fanout::default());
                    let events = fanout.subscribe_all(&cfg.repos);
                    let (addr, task) = relay::serve(r.bind, inbox, fanout)
                        .await
                        .map_err(|e| format!("listening for webhooks: {e}"))?;
                    tracing::info!(%addr, "webhook relay listening");
                    (r.reconcile_secs, Some(events), Some(task))
                }
                None => (cfg.poll_secs, None, None),
            };
            let mut tick = tokio::time::interval(Duration::from_secs(every));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The client does not reconnect: a node that restarted leaves every call failing, so after a few
            // ticks in a row that failed on the node's side, exit and let the service manager start us again.
            let mut node_failures = 0u32;
            let mut gone = false;
            loop {
                let next_event = async {
                    match events.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    _ = tick.tick() => {
                        let mut node_failed = false;
                        for repo in syncer.repos() {
                            match syncer.poll(&repo).await {
                                Ok(t) if t.not_modified && t.tasks.is_empty() => tracing::debug!(%repo, "not modified"),
                                Ok(t) => tracing::info!(%repo, published = t.published, tasks = t.tasks.len(), cancelled = t.cancelled.len(), "polled"),
                                Err(e) => {
                                    node_failed |= matches!(e, SyncError::Node(_));
                                    tracing::warn!(%repo, error = %e, "poll failed");
                                }
                            }
                        }
                        node_failures = if node_failed { node_failures + 1 } else { 0 };
                        if node_failures >= MAX_NODE_FAILURES {
                            gone = true;
                            break;
                        }
                    }
                    Some(ev) = next_event => {
                        match syncer.on_event(&ev).await {
                            Ok(t) => {
                                node_failures = 0;
                                tracing::info!(repo = %ev.repo, event = %ev.kind, published = t.applied.published, tasks = t.applied.tasks.len(), cancelled = t.applied.cancelled.len(), "relayed");
                            }
                            Err(e) => {
                                if matches!(e, SyncError::Node(_)) {
                                    node_failures += 1;
                                }
                                tracing::warn!(repo = %ev.repo, error = %e, "relaying an event failed");
                                if node_failures >= MAX_NODE_FAILURES {
                                    gone = true;
                                    break;
                                }
                            }
                        }
                    }
                    _ = tokio::signal::ctrl_c() => break,
                }
            }
            if gone {
                return Err(format!(
                    "the node failed {MAX_NODE_FAILURES} polls in a row"
                ));
            }
            syncer.close().await;
            Ok(())
        }
        Cmd::Request {
            config,
            reference,
            title,
        } => {
            let cfg = Config::load(&config).map_err(|e| e.to_string())?;
            let (repo, number) = parse_ref(&reference)?;
            if !cfg.repos.contains(&repo) {
                return Err(format!("{repo} is not in the config"));
            }
            if cfg.tasks.addressees().is_empty() {
                return Err("tasks.pool is empty in the config".into());
            }
            let mut syncer = connect(&cfg).await?;
            let r = syncer
                .request(&format!("github:{repo}#{number}"), &title)
                .await
                .map_err(|e| e.to_string())?;
            match r {
                Some(id) => println!("task {id}"),
                None => println!("{reference} already has a task"),
            }
            Ok(())
        }
    }
}

async fn connect(cfg: &Config) -> Result<Syncer<Reader>, String> {
    let reader = Reader::from_config(&cfg.app)?;
    let api = RpcClient::connect(&cfg.node_endpoint())
        .await
        .map_err(|e| format!("connecting to the node: {}", e.kind()))?;
    Ok(Syncer::new(cfg, Arc::new(api), reader))
}

fn parse_ref(r: &str) -> Result<(String, u64), String> {
    let bad = || format!("not github:owner/repo#N: {r}");
    let rest = r.strip_prefix("github:").ok_or_else(bad)?;
    let (repo, n) = rest.split_once('#').ok_or_else(bad)?;
    if !han_github::config::valid_repo(repo) {
        return Err(bad());
    }
    Ok((repo.to_owned(), n.parse().map_err(|_| bad())?))
}
