//! `han exec`: the executor role (PLAN §3: always its own process, because it holds the credentials). It runs
//! as its service actor's node, watches the effects it is the executor of, and runs approved ones.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, ValueEnum};
use han_exec::checks::warm::{WarmConfig, WarmRunner};
use han_exec::checks::{Checks, GithubChecks, RoutedChecks, WarmChecks};
use han_exec::creds::Credentials;
use han_exec::creds::cred::{AGENT_TOKEN_ENV, CredConfig, CredSource};
use han_exec::github::{GithubAccess, GithubMinter};
use han_exec::{
    ChecksBackend, ExecConfig, Executor, ExecutorConfig, Lane, NeedsApproval, SystemElapsed,
    SystemWall,
};
use han_node::api::ConnectionClass;
use han_registry::HomeRef;
use han_vcs::GitVcs;

use crate::rolenode;

/// Options of `han exec`.
#[derive(Args)]
pub struct ExecArgs {
    /// The executor actor, for example `@exec:han.example`.
    #[arg(long)]
    actor: String,
    /// The id of the executor instance's key in the actor's profile (X-01: `effect.claim.instance`).
    #[arg(long, default_value = "k1")]
    key_id: String,
    /// The name of the instance's key in the key store.
    #[arg(long)]
    key_name: Option<String>,
    /// The space to serve.
    #[arg(long)]
    space: String,
    /// The space's home: a home ticket (`han1home.…`) or a ServerName.
    #[arg(long, env = "HAN_HOME")]
    home: HomeRef,
    /// The executor's state directory: ledger, lock, scratch, its node's data.
    #[arg(long, default_value = "han-exec")]
    data: PathBuf,
    /// Where the key store is (`<keys>/keys` for file keys; else the keychain).
    #[arg(long, default_value = "han-data")]
    keys: PathBuf,
    /// The executor's configuration (JSON `ExecConfig`): repositories, HTTP hosts and their credentials, branch
    /// prefixes, GitHub App. With `--credentials files` and no GitHub App, GitHub actions get their tokens from the
    /// minting service of `--mint-url`, or else use the token in `HAN_GITHUB_TOKEN` (read at start, never written
    /// anywhere).
    #[arg(long)]
    config: PathBuf,
    /// Where the executor's credentials come from: `files` (the GitHub App in the configuration, `--mint-url` or
    /// `HAN_GITHUB_TOKEN`), or `cred`, a Cred server (`--cred-url`) that delegates them to the executor's own key
    /// as its `did:key` agent.
    #[arg(long, value_enum, env = "HAN_CREDENTIALS", default_value = "files")]
    credentials: CredentialsFrom,
    /// The Cred server, for `--credentials cred`: its base URL, exactly its `REDIRECT_BASE_URI` (`https://…`, or
    /// `http://` to this machine). The deployment's agent token is read from `HAN_CRED_AGENT_TOKEN`.
    #[arg(long, env = "HAN_CRED_URL")]
    cred_url: Option<String>,
    /// The Cred user whose provider connections the executor uses, for `--credentials cred`.
    #[arg(long, env = "HAN_CRED_USER")]
    cred_user: Option<String>,
    /// The Cred app client id, for `--credentials cred`.
    #[arg(long, default_value = "local")]
    cred_app_client_id: String,
    /// A Cred scope rule `<provider>/<action>=<scope>[,<scope>…]` (repeatable): the Cred scopes an action needs,
    /// for example `github/contents:write=public_repo`. Without one, a GitHub permission needs `repo`, and any other
    /// provider's action is a Cred scope name.
    #[arg(long)]
    cred_scope: Vec<String>,
    /// A minting service that holds the GitHub App's key (`https://…`, for example
    /// `https://messagemyagent.ai/github/token`): the executor asks it for a short-lived token for one repository
    /// at a time, signing each request with its own node key. Used when the configuration has no GitHub App;
    /// `HAN_GITHUB_TOKEN` is then not read.
    #[arg(long, env = "HAN_GITHUB_MINT_URL")]
    mint_url: Option<String>,
    /// The merge queues (JSON `{"queues": [{"repo": …, "base": "main", "batchMax": 4, "required": ["full"]}]}`):
    /// HAN's own merge queue for each named repository of the configuration, fed by `queue.land` effects. Needs a
    /// GitHub credential: the App, `--mint-url`, `HAN_GITHUB_TOKEN` or `--credentials cred`.
    #[arg(long)]
    queue: Option<PathBuf>,
    /// Relays: `n0`, `none`, or URLs.
    #[arg(long, env = "HAN_RELAY", default_value = "n0")]
    relay: String,
}

/// Where `han exec` gets its credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CredentialsFrom {
    /// The GitHub App's key file, a minting service, or `HAN_GITHUB_TOKEN`.
    Files,
    /// A Cred server.
    Cred,
}

/// The Cred configuration of `args`, checked before anything starts.
fn cred_config(
    args: &ExecArgs,
    config: &ExecConfig,
    mint_url: Option<&str>,
) -> Result<CredConfig, Box<dyn std::error::Error>> {
    if config.github.is_some() || mint_url.is_some() {
        return Err(
            "--credentials cred takes no GitHub App in the configuration and no --mint-url".into(),
        );
    }
    let given = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let url = given(&args.cred_url).ok_or("--credentials cred needs --cred-url")?;
    let user = given(&args.cred_user).ok_or("--credentials cred needs --cred-user")?;
    han_exec::github::check_mint_url(&url).map_err(|e| e.replace("mint URL", "Cred URL"))?;
    let token = given(&std::env::var(AGENT_TOKEN_ENV).ok()).ok_or_else(|| {
        format!("--credentials cred needs the Cred agent token in {AGENT_TOKEN_ENV}")
    })?;
    let mut c = CredConfig::new(&url, han_exec::Secret::new(token), &user);
    c.app_client_id.clone_from(&args.cred_app_client_id);
    for rule in &args.cred_scope {
        c.scope_rule(rule)?;
    }
    Ok(c)
}

pub async fn run(args: ExecArgs) -> Result<(), Box<dyn std::error::Error>> {
    run_with_ready(args, None).await
}

pub(crate) async fn run_with_ready(
    args: ExecArgs,
    ready: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let config: ExecConfig = serde_json::from_slice(&std::fs::read(&args.config)?)?;
    let queue_file: Option<han_exec::queues::QueueFile> = match &args.queue {
        Some(p) => Some(serde_json::from_slice(&std::fs::read(p)?)?),
        None => None,
    };
    // Which credential source. `files`: the App in the configuration, else the minting service, else the fixed
    // token (only from the environment, held in memory). `cred`: a Cred server, its agent token from the
    // environment.
    let mint_url = args
        .mint_url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty());
    let files = args.credentials == CredentialsFrom::Files;
    let token = if files && config.github.is_none() && mint_url.is_none() {
        std::env::var(han_exec::github::TOKEN_ENV)
            .ok()
            .filter(|t| !t.trim().is_empty())
            .map(|t| han_exec::Secret::new(t.trim()))
    } else {
        None
    };
    if let (true, None, Some(url)) = (files, &config.github, mint_url) {
        han_exec::github::check_mint_url(url)?;
    }
    let cred = if files {
        None
    } else {
        Some(cred_config(&args, &config, mint_url)?)
    };
    let key_name = args
        .key_name
        .clone()
        .unwrap_or_else(|| rolenode::key_name(&args.actor));
    let node_data = args.data.join("node");
    let starting = rolenode::start(
        &args.actor,
        &args.key_id,
        &key_name,
        &args.keys,
        &node_data,
        &args.relay,
        &args.home,
        &args.space,
        ConnectionClass::Executor,
    );
    let role = tokio::select! {
        biased;
        _ = crate::shutdown::requested() => return Ok(()),
        result = starting => result?,
    };
    // The executor's own node key: credentials are granted for it, it signs mint requests (its node id is who the
    // service knows), and it is the Cred agent's did:key.
    let signer = || -> Result<han_core::SigningKey, Box<dyn std::error::Error>> {
        let seed = rolenode::key_store(&args.keys, &key_name)?
            .load(han_node::keys::DEVICE_KEY)?
            .ok_or_else(|| format!("no key {key_name}"))?;
        Ok(han_core::SigningKey::from_seed(seed))
    };
    let (credentials, github): (Option<Arc<Credentials>>, Option<Arc<GithubAccess>>) = match cred {
        Some(c) => {
            let key = signer()?;
            let actor_key = key.public_key();
            let source = CredSource::new(c, key)?;
            tracing::info!(agent = source.did(), "credentials from Cred");
            let creds = Arc::new(Credentials::new(
                Arc::new(source),
                actor_key,
                Arc::new(SystemWall),
            ));
            let github = Arc::new(GithubAccess::new(creds.clone(), None, true));
            (Some(creds), Some(github))
        }
        None => {
            let minter = match (&config.github, mint_url, &token) {
                (Some(app), _, _) => Some(GithubMinter::from_app(app)?),
                (None, Some(url), _) => Some(GithubMinter::from_remote(url, signer()?)?),
                (None, None, Some(t)) => Some(GithubMinter::from_token(t.clone(), None)?),
                (None, None, None) => None,
            };
            match minter {
                Some(m) => {
                    let github = Arc::new(GithubAccess::files(Arc::new(m), signer()?.public_key()));
                    (Some(github.credentials().clone()), Some(github))
                }
                None => (None, None),
            }
        }
    };
    // The landing lane runs only for a configuration that names landing refs (default: none). A repository's
    // `checks.backend` picks where its checks run: GitHub Actions (read through the App) or the warm runner.
    let vcs = Arc::new(GitVcs::new(args.data.join("objects")));
    let lane_checks = if Lane::configured(&config) {
        let uses = |b: ChecksBackend| {
            config
                .repos
                .iter()
                .any(|r| !r.landing_refs.is_empty() && r.checks.backend == b)
        };
        let github: Option<Arc<dyn Checks>> = if uses(ChecksBackend::Github) {
            let minter = github.clone().ok_or(
                "a repository's checks are read from GitHub, which needs a GitHub credential (a GitHub App in the configuration, --mint-url, HAN_GITHUB_TOKEN or --credentials cred)",
            )?;
            Some(Arc::new(GithubChecks::new(minter)))
        } else {
            None
        };
        let warm: Option<Arc<dyn Checks>> = if uses(ChecksBackend::Warm) {
            let runner = Arc::new(WarmRunner::new(WarmConfig::new(args.data.join("warm")))?);
            let vcs = vcs.clone();
            // the lane's commit is in the repository its bundle was imported into
            Some(Arc::new(WarmChecks::new(
                runner,
                Arc::new(move |repo| vcs.landing_for(&repo.remote)),
            )))
        } else {
            None
        };
        Some(Arc::new(RoutedChecks::new(github, warm)))
    } else {
        None
    };
    let queues = match &queue_file {
        Some(file) => {
            let minter = github.as_ref().ok_or(
                "a merge queue (--queue) needs a GitHub credential: a GitHub App in the configuration, --mint-url, HAN_GITHUB_TOKEN or --credentials cred",
            )?;
            Some(Arc::new(han_exec::Queues::open_github(
                file,
                &config,
                minter,
                vcs.clone(),
                Arc::new(han_exec::queues::SystemClock),
                &args.data.join("state"),
            )?))
        }
        None => None,
    };
    let mut actions = han_exec::actions::builtin();
    if let Some(q) = &queues {
        actions.push(Arc::new(han_exec::actions::QueueLand::new(q.clone())));
    }
    let exec = Arc::new(Executor::open(
        ExecutorConfig {
            actor: args.actor.clone(),
            actions,
            gate: Arc::new(NeedsApproval),
            config: Arc::new(config),
            vcs,
            github,
            credentials,
            state_dir: args.data.join("state"),
            stall_bound: Duration::from_secs(10),
        },
        role.api.clone(),
        Arc::new(SystemElapsed::new()),
    )?);
    let lane = lane_checks.map(|c| Lane::new(exec.clone(), c, Arc::new(SystemWall)));
    if let Some(ready) = ready {
        ready
            .send(())
            .map_err(|_| "executor readiness receiver closed")?;
    }
    let (stop, rx) = tokio::sync::watch::channel(false);
    let runner = async { exec.run(rx.clone()).await };
    let landing = async {
        let lane_part = async {
            match &lane {
                Some(l) => l.run(rx.clone()).await,
                None => {
                    let mut stopped = rx.clone();
                    while !*stopped.borrow_and_update() {
                        if stopped.changed().await.is_err() {
                            break;
                        }
                    }
                }
            }
        };
        let queue_part = async {
            if let Some(q) = &queues {
                q.run(rx.clone()).await;
            }
        };
        tokio::join!(lane_part, queue_part);
    };
    tokio::pin!(runner, landing);
    let mut runner_done = false;
    let mut landing_done = false;
    let result = tokio::select! {
        biased;
        _ = crate::shutdown::requested() => Ok(()),
        r = &mut runner => { runner_done = true; r.map_err(|e| e.to_string()) },
        () = &mut landing => { landing_done = true; Ok(()) }
    };
    let _ = stop.send(true);
    // Keep the transport alive while an in-flight pass records its outcome.
    let drained = tokio::time::timeout(Duration::from_secs(7), async {
        let r = async {
            if !runner_done {
                (&mut runner).await.map_err(|e| e.to_string())
            } else {
                Ok(())
            }
        };
        let l = async {
            if !landing_done {
                (&mut landing).await;
            }
        };
        let (r, ()) = tokio::join!(r, l);
        r
    })
    .await;
    role.node.shutdown();
    role.transport.shutdown().await;
    result?;
    drained.map_err(
        |_| "executor stop exceeded 7 seconds; inspect retained ledger before restarting",
    )??;
    Ok(())
}
