//! `han cloud`: a person's HAN on a compute provider, with nothing on their own hardware but a passkey
//! (docs/cloud.md). The provider is `--provider` (or `HAN_CLOUD_PROVIDER`), one of `han_cloud::provider::NAMES`,
//! configured from its own environment variables (docs/plugin-points.md); nothing below names one.
//!
//! * `han cloud person up|down`: the person's instance: their home, their node (passkey presence, file keys,
//!   sessions sent to the cloud) and their face on a public URL.
//! * `han cloud sessions serve`: the broker: each session the person's node queues runs on a fresh sandboxed
//!   instance of its own, with no credential, and its instance is deleted when it ends.
//! * `han cloud executor up|down`: the executor, the only instance that writes to GitHub: with the GitHub token,
//!   or with no credential at all when it asks a minting service for its tokens (`--mint-url`).
//! * `han cloud local …` (hidden): what the broker runs inside the person's instance to read and answer the queue.
//!
//! The provider's credential is read from its environment and the GitHub token from `HAN_GITHUB_TOKEN`, in this
//! process only; neither is written anywhere, and only the executor's instance is given the token (none is, when
//! the executor uses a minting service).

mod broker;
pub mod queue;
mod signup;
pub mod spawner;

use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::builder::PossibleValuesParser;
use clap::{Args, Subcommand};
use han_cloud::orchestrate;
use han_cloud::provider::{NAMES, PROVIDER_ENV, Provider};
use han_cloud::roles::{
    self, ExecRepo, ExecutorPlan, GITHUB_TOKEN_ENV, PERSON_HOME, PersonPlan, SESSION_DRIVER,
    SESSION_KEYS, SESSION_LOGIN, SESSION_MODEL_KEY, SESSION_STATE, sh,
};
use han_cloud::{ComputeProvider, ModelRouter};
use han_host::driver::{CredentialMode, KeyHeader, builtin};
use han_registry::{Dirs, HarnessSpec, HostSpec, SandboxPolicy};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// Where the template keeps Node 22 (`deploy/agent37/Dockerfile`).
pub const TEMPLATE_NODE: &str = roles::TEMPLATE_NODE;
/// Where the template keeps the pi ACP adapter.
pub const TEMPLATE_PI_ADAPTER: &str = "/opt/han/pi/node_modules/pi-acp";
/// The team relay.
const TEAM_RELAY: &str = "https://relay.3-16-206-80.sslip.io/";
/// How long `executor up` waits for the person's node to read the executor's new profile from the home.
const PROFILE_WAIT_SECS: u64 = 180;

/// Options of `han cloud`.
#[derive(Args)]
pub struct CloudArgs {
    /// The compute provider: `agent37` (hosted gVisor sandboxes) or `ssh` (gVisor containers on a host of one's
    /// own, prepared by `deploy/ssh-host/setup.sh`). Each reads its configuration from its environment
    /// (docs/cloud.md).
    #[arg(long, global = true, env = PROVIDER_ENV, default_value = "agent37", value_parser = PossibleValuesParser::new(NAMES))]
    provider: String,
    #[command(subcommand)]
    cmd: CloudCmd,
}

#[derive(Subcommand)]
enum CloudCmd {
    /// A person's instance: home, node and face.
    Person {
        #[command(subcommand)]
        cmd: PersonCmd,
    },
    /// The session broker: runs the sessions a person's node queues, each on its own instance.
    Sessions {
        #[command(subcommand)]
        cmd: SessionsCmd,
    },
    /// The executor's instance: the merge queue, with the GitHub token.
    Executor {
        #[command(subcommand)]
        cmd: ExecutorCmd,
    },
    /// The credits issuer's instance: the ledger people's nodes pay on.
    Credits {
        #[command(subcommand)]
        cmd: CreditsCmd,
    },
    /// The sign-up page: a person opens its link, types a name and taps Sign up; their instance is made with the
    /// provider key held here, and their browser goes on to their face to create a passkey.
    Signup {
        #[command(subcommand)]
        cmd: SignupCmd,
    },
    /// Inside a person's instance: the session queue, for the broker.
    #[command(hide = true)]
    Local {
        #[command(subcommand)]
        cmd: LocalCmd,
    },
}

#[derive(Subcommand)]
enum SignupCmd {
    /// Serves the sign-up page until stopped. Prints `link <url>` (hand it to the people who may sign up) and one
    /// `signup instance … actor … node … face …` line per person.
    Serve {
        /// Where the page listens (put it behind HTTPS to hand the link out beyond this machine).
        #[arg(long, default_value = "127.0.0.1:8090")]
        bind: std::net::SocketAddr,
        /// The team's home: a person's instance that runs it. Without it, the first person to sign up founds it.
        #[arg(long)]
        team: Option<String>,
        /// The ServerName of the home the first person founds (default `<name>-<random>.han.home.arpa`).
        #[arg(long, conflicts_with = "team")]
        server: Option<String>,
        /// The team relay (one `https://` URL).
        #[arg(long, default_value = TEAM_RELAY)]
        relay: String,
        /// The provider region (default: the provider's own).
        #[arg(long)]
        region: Option<String>,
        /// Model budget of each person's own instance (their front door), in US cents.
        #[arg(long, default_value_t = 0)]
        budget_cents: u64,
        /// The node id of the credits issuer.
        #[arg(long, env = "HAN_CREDITS_ISSUER")]
        credits_issuer: Option<String>,
        /// How many people may sign up through this server.
        #[arg(long, default_value_t = 10)]
        max: usize,
        /// How long to wait for a new person's face to answer at its public URL before their browser is sent
        /// there, in seconds (0: do not wait).
        #[arg(long, default_value_t = 180)]
        face_wait_secs: u64,
    },
}

#[derive(Subcommand)]
enum PersonCmd {
    /// Creates the person's instance and starts it. Prints the instance, the node id and the face URL (with the
    /// one-time code that enrolls the person's first passkey; the face makes invite links after that).
    Up {
        /// The person's short name (`lars`); the actor is `@<name>:<server>`.
        #[arg(long)]
        name: String,
        /// The team relay (one `https://` URL).
        #[arg(long, default_value = TEAM_RELAY)]
        relay: String,
        /// The home's ServerName (default `<name>-<random>.han.home.arpa`).
        #[arg(long, conflicts_with = "team")]
        server: Option<String>,
        /// Join a team: the instance of the person whose home the team uses. This instance then runs no home;
        /// the person and their agents are registered at the team's (its ServerName is theirs).
        #[arg(long)]
        team: Option<String>,
        /// The provider region (default: the provider's own).
        #[arg(long)]
        region: Option<String>,
        /// Model budget of the person's own instance, in US cents (its front-door agent).
        #[arg(long, default_value_t = 0)]
        budget_cents: u64,
        /// The node id of the credits issuer (`han credits serve` prints it).
        #[arg(long, env = "HAN_CREDITS_ISSUER")]
        credits_issuer: Option<String>,
    },
    /// Deletes the person's instance and its disk (home, node, keys).
    Down {
        /// The instance.
        #[arg(long)]
        instance: String,
    },
}

#[derive(Subcommand)]
enum SessionsCmd {
    /// Runs the broker for one person: every few seconds, starts queued sessions, ends finished or stopped ones.
    Serve {
        /// The person's instance.
        #[arg(long)]
        person: String,
        /// The team relay (one `https://` URL).
        #[arg(long, default_value = TEAM_RELAY)]
        relay: String,
        /// The provider region of session instances (default: the provider's own).
        #[arg(long)]
        region: Option<String>,
        /// The model router's model (`default` is the router's own pick).
        #[arg(long, default_value = "default")]
        model: String,
        /// Each session's model budget, in US cents.
        #[arg(long, default_value_t = 200)]
        budget_cents: u64,
        /// A host every session may reach (HTTPS), on top of the relay, the router and github.com. Repeatable.
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        /// Seconds between two passes.
        #[arg(long, default_value_t = 5)]
        every_secs: u64,
        /// One pass, then exit.
        #[arg(long)]
        once: bool,
        /// Hours of session instances this person may run per calendar month (UTC); past them, queued
        /// sessions wait for the next month and running ones are stopped. Unbounded when absent.
        #[arg(long, requires = "usage_file")]
        hours_per_month: Option<u64>,
        /// Sessions this person may start per calendar month (UTC). Unbounded when absent.
        #[arg(long, requires = "usage_file")]
        starts_per_month: Option<u32>,
        /// Sessions running at once.
        #[arg(long, default_value_t = 4)]
        max_running: usize,
        /// The broker's ledger: the instances it started (it acts on no other) and the month's use. Without
        /// it the broker remembers its instances only while it runs.
        #[arg(long)]
        usage_file: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum ExecutorCmd {
    /// Creates the executor's instance, makes its key there and starts `han exec` with the merge queue. Its
    /// GitHub credential is `HAN_GITHUB_TOKEN`, put in the instance's environment, or with `--mint-url` none at
    /// all: the executor asks the minting service for short-lived tokens with its own key. With `--person` and
    /// `--operator`, registers its profile at the person's home and returns once the person's node has read it
    /// (so the operator's face can confirm it).
    Up {
        /// The executor actor (`@exec:<server>`).
        #[arg(long)]
        actor: String,
        /// The space it serves: where the proposals it carries out land. Default with `--person`: the one space
        /// the person's node follows (their gatekeeper and coder work there).
        #[arg(long, required_unless_present = "person")]
        space: Option<String>,
        /// The GitHub token minting service (`https://…`, on 443), for example
        /// `https://messagemyagent.ai/github/token`: the executor asks it for each repository's token, signing
        /// with its own key (its node id, printed below, is what the service must know as the executor). The
        /// instance then holds no GitHub credential and `HAN_GITHUB_TOKEN` is not read.
        #[arg(long, env = "HAN_GITHUB_MINT_URL")]
        mint_url: Option<String>,
        /// A repository it lands on, `github:owner/repo`. Repeatable.
        #[arg(long = "repo", required = true)]
        repos: Vec<String>,
        /// The branch the merge queue lands on.
        #[arg(long, default_value = "main")]
        base: String,
        /// The checks a queue batch must pass, comma separated.
        #[arg(long, default_value = "full")]
        required: String,
        /// The person's instance, whose home serves the space: its ticket is read there and the executor's
        /// profile is registered there.
        #[arg(long, conflicts_with = "home_ticket")]
        person: Option<String>,
        /// The space's home ticket, when the home is not a cloud person's.
        #[arg(long, required_unless_present = "person")]
        home_ticket: Option<String>,
        /// The executor's operator (a person), for its profile.
        #[arg(long)]
        operator: Option<String>,
        /// The team relay (one `https://` URL).
        #[arg(long, default_value = TEAM_RELAY)]
        relay: String,
        /// The provider region (default: the provider's own).
        #[arg(long)]
        region: Option<String>,
    },
    /// Deletes the executor's instance.
    Down {
        /// The instance.
        #[arg(long)]
        instance: String,
    },
}

#[derive(Subcommand)]
enum CreditsCmd {
    /// Creates the issuer's instance and starts its ledger on the team relay. Prints the instance and the
    /// issuer's node id (give it to `han cloud person up --credits-issuer`).
    Up {
        /// The team relay (one `https://` URL).
        #[arg(long, default_value = TEAM_RELAY)]
        relay: String,
        /// The provider region (default: the provider's own).
        #[arg(long)]
        region: Option<String>,
        /// The instance's name.
        #[arg(long, default_value = "han-credits")]
        name: String,
    },
    /// Issues credits to an account (a person's node id), once per `--key`.
    Grant {
        /// The issuer's instance.
        #[arg(long)]
        instance: String,
        /// The account: a node id (`han cloud person up` prints the person's).
        #[arg(long)]
        account: String,
        /// How much, in millionths of a credit (XHC).
        #[arg(long)]
        amount_micros: u64,
        /// The idempotency key: the same key grants once.
        #[arg(long)]
        key: String,
    },
    /// Shows an account's funds on the issuer's ledger (balance, held, available).
    Balance {
        /// The issuer's instance.
        #[arg(long)]
        instance: String,
        /// The account: a node id.
        #[arg(long)]
        account: String,
    },
    /// Deletes the issuer's instance and its ledger.
    Down {
        /// The instance.
        #[arg(long)]
        instance: String,
    },
}

#[derive(Subcommand)]
enum LocalCmd {
    /// Prints the session queue as JSON.
    List {
        /// The node's data directory.
        #[arg(long)]
        data: PathBuf,
    },
    /// Records the broker's answer for one queued session.
    Mark {
        /// The node's data directory.
        #[arg(long)]
        data: PathBuf,
        /// The queue entry.
        #[arg(long)]
        entry: String,
        /// The answer (JSON).
        #[arg(long)]
        progress: String,
    },
}

/// The host spec of a queued session, rewritten for its own instance: the template's pi on the provider's model
/// router (the key file is the instance's own budget token), the instance as the sandbox, the session's
/// directories, the team relay. What the node decided (space, agent, work, toolchains, egress, budget) stays.
pub fn session_host_spec(spec: &HostSpec, relay: &str) -> Result<HostSpec, String> {
    if spec.harness.name != "pi" {
        return Err(format!(
            "{} uses the harness {}: a cloud session runs pi on the provider model router",
            spec.agent, spec.harness.name
        ));
    }
    if let Some(repo) = &spec.work.repo
        && !(repo.starts_with("github:") || repo.starts_with("https://"))
    {
        return Err(format!(
            "{repo} is a local path: a cloud session clones its repository over https"
        ));
    }
    let mut s = spec.clone();
    s.harness = HarnessSpec {
        name: "pi".into(),
        driver: Some(SESSION_DRIVER.into()),
        node: Some(TEMPLATE_NODE.into()),
        adapter_dir: Some(TEMPLATE_PI_ADAPTER.into()),
    };
    s.dirs = Dirs {
        state: SESSION_STATE.into(),
        keys: SESSION_KEYS.into(),
        login: SESSION_LOGIN.into(),
    };
    s.sandbox = SandboxPolicy {
        backend: "instance".into(),
        allow_advisory: false,
    };
    s.proxy.model_key_file = Some(SESSION_MODEL_KEY.into());
    s.toolchains.cargo_home = None;
    relay.clone_into(&mut s.relay);
    s.node_endpoint = None;
    Ok(s)
}

/// The pi driver pointed at the provider's OpenAI-compatible model router: the proxy holds the instance's token
/// and sends it as a bearer; the agent sees a dummy.
pub fn router_driver(router: &ModelRouter, model: &str) -> Result<String, String> {
    broker::check_model(model)?;
    let mut d = builtin("pi").ok_or("the pi driver is not built in")?;
    let dummy_key = match &d.credentials {
        CredentialMode::ApiKey { dummy_key, .. } => dummy_key.clone(),
        CredentialMode::Subscription { .. } => "han-dummy-key-not-a-secret".into(),
    };
    d.credentials = CredentialMode::ApiKey {
        provider_base: router.base_url.clone(),
        header: KeyHeader::Bearer,
        dummy_key,
        paths: vec!["/chat/completions".into(), "/models".into()],
        provider_id: Some(router.id.clone()),
        api: Some("openai-completions".into()),
        models: vec![model.to_owned()],
        ca_file: None,
    };
    serde_json::to_string_pretty(&d).map_err(|e| e.to_string())
}

fn random_hex(bytes: usize) -> Res<String> {
    let mut b = vec![0u8; bytes];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

fn cents_to_micros(cents: u64) -> u64 {
    cents.saturating_mul(10_000)
}

/// The provider `name` (`--provider`), configured from its environment.
fn provider(name: &str) -> Res<Provider> {
    Ok(Provider::from_env(name)?)
}

/// `region`, or the provider's own; checked either way.
fn region_of(p: &impl ComputeProvider, region: Option<String>) -> Res<String> {
    let region = region.unwrap_or_else(|| p.platform().default_region);
    broker::check_region(&region)?;
    Ok(region)
}

/// `han cloud`.
pub async fn run(args: CloudArgs) -> Res<()> {
    let name = args.provider.as_str();
    match args.cmd {
        CloudCmd::Local { cmd } => local(cmd),
        CloudCmd::Person { cmd } => person(name, cmd).await,
        CloudCmd::Sessions { cmd } => sessions(name, cmd).await,
        CloudCmd::Executor { cmd } => executor(name, cmd).await,
        CloudCmd::Credits { cmd } => credits(name, cmd).await,
        CloudCmd::Signup { cmd } => signup_cmd(name, cmd).await,
    }
}

async fn signup_cmd(provider_name: &str, cmd: SignupCmd) -> Res<()> {
    let SignupCmd::Serve {
        bind,
        team,
        server,
        relay,
        region,
        budget_cents,
        credits_issuer,
        max,
        face_wait_secs,
    } = cmd;
    let p = provider(provider_name)?;
    let region = region_of(&p, region)?;
    let team = match team {
        Some(instance) => Some(signup::team_of(&p, &instance).await?),
        None => None,
    };
    let terms = signup::Terms {
        relay,
        region,
        budget_micros: Some(cents_to_micros(budget_cents)).filter(|b| *b > 0),
        credits_issuer,
        server,
        max,
        face_wait: (face_wait_secs > 0).then(|| Duration::from_secs(face_wait_secs)),
    };
    signup::serve(signup::Signups::new(p, terms, random_hex(16)?, team), bind).await
}

fn local(cmd: LocalCmd) -> Res<()> {
    match cmd {
        LocalCmd::List { data } => {
            println!("{}", serde_json::to_string(&queue::list(&data))?);
            Ok(())
        }
        LocalCmd::Mark {
            data,
            entry,
            progress,
        } => {
            let progress: queue::Progress = serde_json::from_str(&progress)?;
            queue::mark(&data, &entry, &progress)?;
            Ok(())
        }
    }
}

/// The ServerName of the home the person's instance `home` runs (its `home.json`).
async fn team_server(p: &impl ComputeProvider, home: &str) -> Res<String> {
    let text = orchestrate::run_ok(
        p,
        home,
        &format!("cat {}", sh(&format!("{PERSON_HOME}/home.json"))),
    )
    .await?;
    server_of_settings(&text)
}

/// The `server` of a home's `home.json`.
fn server_of_settings(text: &str) -> Res<String> {
    let v: serde_json::Value = serde_json::from_str(text)?;
    v["server"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| "the team's home names no ServerName".into())
}

async fn person(provider_name: &str, cmd: PersonCmd) -> Res<()> {
    match cmd {
        PersonCmd::Up {
            name,
            relay,
            server,
            team,
            region,
            budget_cents,
            credits_issuer,
        } => {
            let p = provider(provider_name)?;
            let region = region_of(&p, region)?;
            let server = match (server, &team) {
                (Some(s), _) => s,
                (None, Some(home)) => team_server(&p, home).await?,
                (None, None) => format!("{name}-{}.han.home.arpa", random_hex(3)?),
            };
            let plan = PersonPlan {
                name,
                server,
                relay,
                region,
                budget_micros: Some(cents_to_micros(budget_cents)).filter(|b| *b > 0),
                credits_issuer,
                team: team.is_some(),
            };
            let code = random_hex(16)?;
            eprintln!("creating {} (a few minutes)…", plan.instance_name());
            let up = orchestrate::person_up(&p, &plan, &code, team.as_deref()).await?;
            println!("instance {}", up.instance);
            println!("actor {}", up.actor);
            println!("node {}", up.node_id);
            println!("face {}", up.face_url);
            println!(
                "Open the face on the phone or laptop that holds your passkey: the link enrolls your first passkey once. Invite links are made there (Invite)."
            );
            println!(
                "Sessions: han cloud sessions serve --person {} --relay {}",
                up.instance, plan.relay
            );
            Ok(())
        }
        PersonCmd::Down { instance } => {
            orchestrate::person_down(&provider(provider_name)?, &instance).await?;
            println!("deleted {instance}");
            Ok(())
        }
    }
}

async fn sessions(provider_name: &str, cmd: SessionsCmd) -> Res<()> {
    let SessionsCmd::Serve {
        person,
        relay,
        region,
        model,
        budget_cents,
        allow_hosts,
        every_secs,
        once,
        hours_per_month,
        starts_per_month,
        max_running,
        usage_file,
    } = cmd;
    broker::check_relay(&relay)?;
    broker::check_model(&model)?;
    let p = provider(provider_name)?;
    let region = region_of(&p, region)?;
    // a session reaches its model only through the provider's router: none, no broker
    roles::model_router(&p.platform())?;
    let b = broker::Broker {
        person,
        relay,
        region,
        model,
        budget_micros: cents_to_micros(budget_cents),
        extra_hosts: allow_hosts,
        limits: broker::Limits {
            secs_per_month: hours_per_month.map(|h| h.saturating_mul(3600)),
            starts_per_month,
            max_running: max_running.max(1),
        },
        ledger: usage_file,
        now: broker::system_now,
        memory: Default::default(),
    };
    let every = Duration::from_secs(every_secs.clamp(2, 600));
    loop {
        match b.once(&p).await {
            Ok(did) => did.iter().for_each(|l| println!("{l}")),
            Err(e) if once => return Err(e.into()),
            Err(e) => eprintln!("han cloud: {e}"),
        }
        if once {
            return Ok(());
        }
        tokio::select! {
            _ = tokio::time::sleep(every) => {}
            r = crate::shutdown::requested() => return r.map_err(Into::into),
        }
    }
}

async fn credits(provider_name: &str, cmd: CreditsCmd) -> Res<()> {
    let p = provider(provider_name)?;
    match cmd {
        CreditsCmd::Up {
            relay,
            region,
            name,
        } => {
            let plan = roles::IssuerPlan {
                name,
                relay,
                region: region_of(&p, region)?,
            };
            let up = orchestrate::credits_up(&p, &plan).await?;
            println!("instance {}", up.instance);
            println!("issuer {}", up.issuer);
            Ok(())
        }
        CreditsCmd::Grant {
            instance,
            account,
            amount_micros,
            key,
        } => {
            let command = roles::grant_command(&account, amount_micros, &key)?;
            print!("{}", orchestrate::run_ok(&p, &instance, &command).await?);
            Ok(())
        }
        CreditsCmd::Balance { instance, account } => {
            let command = roles::balance_command(&account)?;
            print!("{}", orchestrate::run_ok(&p, &instance, &command).await?);
            Ok(())
        }
        CreditsCmd::Down { instance } => {
            p.delete(&instance).await?;
            println!("deleted {instance}");
            Ok(())
        }
    }
}

async fn executor(provider_name: &str, cmd: ExecutorCmd) -> Res<()> {
    let p = provider(provider_name)?;
    match cmd {
        ExecutorCmd::Up {
            actor,
            space,
            mint_url,
            repos,
            base,
            required,
            person,
            home_ticket,
            operator,
            relay,
            region,
        } => {
            let region = region_of(&p, region)?;
            let mint_url = mint_url
                .map(|u| u.trim().to_owned())
                .filter(|u| !u.is_empty());
            if let Some(url) = &mint_url {
                roles::mint_host(url)?;
            }
            // with a minting service the instance gets no GitHub credential, so none is read here
            let token =
                match &mint_url {
                    Some(_) => None,
                    None => Some(std::env::var(GITHUB_TOKEN_ENV).map_err(|_| {
                        format!("{GITHUB_TOKEN_ENV} is not set (or give --mint-url)")
                    })?),
                };
            let space = match (space, &person) {
                (Some(s), _) => s,
                (None, Some(id)) => person_space(&p, id).await?,
                (None, None) => return Err("give --space or --person".into()),
            };
            let home_ticket = match (&person, home_ticket) {
                (_, Some(t)) => t,
                (Some(id), None) => {
                    orchestrate::run_ok(
                        &p,
                        id,
                        &format!("cat {}", sh(&format!("{PERSON_HOME}/home.ticket"))),
                    )
                    .await?
                }
                (None, None) => return Err("give --person or --home-ticket".into()),
            };
            let required: Vec<String> = required
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            let plan = ExecutorPlan {
                name: format!("han-exec-{}", roles::role_key_name(&actor)),
                actor: actor.clone(),
                space: space.clone(),
                home_ticket,
                relay,
                region,
                repos: repos
                    .into_iter()
                    .map(|name| ExecRepo {
                        name,
                        base: base.clone(),
                        required: required.clone(),
                    })
                    .collect(),
                mint_url: mint_url.clone(),
            };
            let up = orchestrate::executor_up(&p, &plan, token.as_deref()).await?;
            drop(token);
            println!("instance {}", up.instance);
            println!("actor {actor}");
            println!("node {}", up.public_key);
            println!("public key {}", up.public_key);
            println!("space {space}");
            if let Some(url) = &mint_url {
                println!(
                    "mint {url}: the service must know node {} as this account's executor",
                    up.public_key
                );
            }
            match (&person, &operator) {
                (Some(id), Some(op)) => {
                    register_executor(&p, id, &actor, &up.public_key, op).await?;
                    println!(
                        "registered {actor} at the home, operated by {op}; the person's node has read its profile"
                    );
                }
                _ => println!(
                    "to do: the home's admin registers it: han home register {actor} --kind service --key-id k1 --public-key {} --operator <person>",
                    up.public_key
                ),
            }
            println!(
                "to do in the operator's face: confirm {actor} as its operator, and make it a member of {space}"
            );
            Ok(())
        }
        ExecutorCmd::Down { instance } => {
            p.delete(&instance).await?;
            println!("deleted {instance}");
            Ok(())
        }
    }
}

/// The space a cloud person's work lands in, for the executor to serve: the one space, other than profiles, that
/// the node on the person's instance `person` follows (`han space list`). The front door starts work only in a
/// space the node follows (`TalkWork`), and the coder's proposals land there; a person who follows none or
/// several must name it (`--space`).
async fn person_space(p: &impl ComputeProvider, person: &str) -> Res<String> {
    let list = orchestrate::run_ok(
        p,
        person,
        &format!("han space list --data {}", sh(roles::PERSON_NODE)),
    )
    .await?;
    work_space(&list)
}

/// The one work space in `han space list`'s output (`<space> <link> head …`, one line each).
fn work_space(list: &str) -> Res<String> {
    let spaces: Vec<&str> = list
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|s| !s.starts_with("profile:"))
        .collect();
    match spaces.as_slice() {
        [one] => Ok((*one).to_owned()),
        [] => Err(
            "the person's node follows no space yet: create one in their face (with the repository, for a Trusted team space), or give --space"
                .into(),
        ),
        many => Err(format!(
            "the person's node follows several spaces ({}): give --space",
            many.join(", ")
        )
        .into()),
    }
}

/// Registers the executor `actor` (key `public_key`, operated by `operator`) at the home on the person's instance
/// `person`, and returns once the person's node there has read the profile from the home: the operator confirms
/// it from the face on that node, which then finds it at once.
async fn register_executor(
    p: &impl ComputeProvider,
    person: &str,
    actor: &str,
    public_key: &str,
    operator: &str,
) -> Res<()> {
    orchestrate::run_ok(
        p,
        person,
        &format!(
            "han home register {} --data {} --kind service --key-id k1 --public-key {} --operator {}",
            sh(actor),
            sh(PERSON_HOME),
            sh(public_key),
            sh(operator)
        ),
    )
    .await?;
    orchestrate::run_ok(
        p,
        person,
        &format!(
            "han space follow {} --data {} --wait {PROFILE_WAIT_SECS}",
            sh(&format!("profile:{actor}")),
            sh(roles::PERSON_NODE)
        ),
    )
    .await?;
    Ok(())
}

/// The supervisor of a cloud person's node over its data directory `data` (`han node --sessions cloud`): working
/// sessions go to the broker, the front door to `local` (the node's ordinary supervisor, which gives it the host
/// endpoint).
pub fn supervisor(
    data: &Path,
    local: Box<dyn han_node::supervisor::Supervisor>,
) -> spawner::CloudSpawner {
    spawner::CloudSpawner::new(data.to_path_buf(), local)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::queue::tests::spec;

    #[test]
    fn a_session_spec_runs_pi_on_the_router_in_its_instance() {
        let s = session_host_spec(&spec(), "https://relay.example/").unwrap();
        assert_eq!(s.harness.driver.as_deref(), Some(Path::new(SESSION_DRIVER)));
        assert_eq!(s.sandbox.backend, "instance");
        assert!(!s.sandbox.allow_advisory);
        assert_eq!(s.dirs.keys, Path::new(SESSION_KEYS));
        assert_eq!(s.node_endpoint, None);
        // what the node decided stays
        assert_eq!(
            (s.space.as_str(), s.agent.as_str()),
            ("s1", "@coder:lars-1.han.home.arpa")
        );
        assert_eq!(s.work.repo.as_deref(), Some("github:lmvdz/han-journey"));
        let mut local = spec();
        local.work.repo = Some("/srv/repo".into());
        assert!(session_host_spec(&local, "r").is_err());
        let mut claude = spec();
        claude.harness.name = "claude".into();
        assert!(session_host_spec(&claude, "r").is_err());
    }

    #[test]
    fn the_router_driver_is_pi_with_a_bearer_key_held_by_the_proxy() {
        let router = ModelRouter {
            id: "rtr".into(),
            host: "router.example".into(),
            base_url: "https://router.example/llm/v1".into(),
            token_env: "ROUTER_TOKEN".into(),
        };
        let text = router_driver(&router, "default").unwrap();
        let d: han_host::driver::DriverConfig = serde_json::from_str(&text).unwrap();
        assert_eq!(
            d.name, "pi",
            "pi writes its models.json only under its own name"
        );
        match d.credentials {
            CredentialMode::ApiKey {
                provider_base,
                header,
                paths,
                models,
                provider_id,
                ..
            } => {
                assert_eq!(provider_base, router.base_url);
                assert_eq!(provider_id.as_deref(), Some("rtr"));
                assert_eq!(header, KeyHeader::Bearer);
                assert!(paths.contains(&"/chat/completions".to_owned()));
                assert_eq!(models, ["default"]);
            }
            CredentialMode::Subscription { .. } => panic!("not API-key mode"),
        }
        assert!(router_driver(&router, "bad model").is_err());
    }

    #[test]
    fn the_cloud_names_agree_with_the_host_and_the_node() {
        assert_eq!(roles::ISOLATION_ENV, han_host::sandbox::INSTANCE_ENV);
        assert_eq!(
            roles::role_key_name("@exec:s.example"),
            crate::rolenode::key_name("@exec:s.example")
        );
        let gate = "@gatekeeper:s-1.han.home.arpa";
        assert_eq!(
            Path::new(&roles::agent_state_dir(gate)),
            han_registry::AgentsFile::default().state_dir(Path::new(roles::PERSON_NODE), gate)
        );
        assert!(TEMPLATE_PI_ADAPTER.starts_with(roles::TEMPLATE_HARNESS_DIR));
        assert_eq!(cents_to_micros(200), 2_000_000);
    }

    #[test]
    fn a_team_members_server_is_the_one_its_home_json_names() {
        let settings = crate::homecmd::HomeSettings {
            server: Some("lars-1.han.home.arpa".into()),
            ..Default::default()
        };
        let text = serde_json::to_string(&settings).unwrap();
        assert_eq!(server_of_settings(&text).unwrap(), "lars-1.han.home.arpa");
        assert!(server_of_settings("{}").is_err());
    }

    /// A person's instance whose node reads the executor's profile only when `readable`.
    async fn person_instance(readable: bool) -> (han_cloud::memory::Memory, String) {
        use han_cloud::ComputeProvider as _;
        let m = han_cloud::memory::Memory::with_responder(move |_, cmd| {
            (cmd.starts_with("han space follow") && !readable).then(|| {
                han_cloud::memory::failed(
                    1,
                    "han space: unavailable: the records of profile:@exec:h.example have not arrived yet",
                )
            })
        });
        let id = m
            .create(&han_cloud::InstanceSpec::sandbox(
                "person",
                han_cloud::Network::AllowAll,
            ))
            .await
            .unwrap()
            .id;
        (m, id)
    }

    #[tokio::test]
    async fn executor_up_returns_once_the_persons_node_has_read_the_profile() {
        let (m, id) = person_instance(true).await;
        register_executor(&m, &id, "@exec:h.example", "PK", "@lars:h.example")
            .await
            .unwrap();
        let ran: Vec<String> = m.execs(&id).into_iter().map(|(c, _)| c).collect();
        assert_eq!(ran.len(), 2, "{ran:?}");
        assert!(
            ran[0].starts_with(&format!("han home register {}", sh("@exec:h.example"))),
            "{ran:?}"
        );
        assert_eq!(
            ran[1],
            format!(
                "han space follow {} --data {} --wait {PROFILE_WAIT_SECS}",
                sh("profile:@exec:h.example"),
                sh(roles::PERSON_NODE)
            )
        );
        // a profile the person's node cannot read in time fails `executor up`, saying so
        let (m, id) = person_instance(false).await;
        let e = register_executor(&m, &id, "@exec:h.example", "PK", "@lars:h.example")
            .await
            .unwrap_err();
        assert!(e.to_string().contains("have not arrived yet"), "{e}");
    }

    #[tokio::test]
    async fn an_executor_for_a_person_serves_the_one_space_their_node_follows() {
        use han_cloud::ComputeProvider as _;
        let m = han_cloud::memory::Memory::with_responder(|_, cmd| {
            cmd.starts_with("han space list").then(|| {
                han_cloud::memory::ok(
                    "profile:@lars:h.example Live head 3 sessions 0 home h.example\nsp-work Live head 9 sessions 1 home h.example\nprofile:@lars-coder:h.example Live head 1 sessions 0 home h.example\n",
                )
            })
        });
        let id = m
            .create(&han_cloud::InstanceSpec::sandbox(
                "person",
                han_cloud::Network::AllowAll,
            ))
            .await
            .unwrap()
            .id;
        assert_eq!(person_space(&m, &id).await.unwrap(), "sp-work");
        let ran: Vec<String> = m.execs(&id).into_iter().map(|(c, _)| c).collect();
        assert_eq!(
            ran,
            [format!("han space list --data {}", sh(roles::PERSON_NODE))]
        );
        // none, or several: the operator names it
        let e = work_space("profile:@lars:h.example Live head 3\n").unwrap_err();
        assert!(e.to_string().contains("follows no space yet"), "{e}");
        let e = work_space("a Live head 1\nb Live head 2\n").unwrap_err();
        assert!(e.to_string().contains("several spaces (a, b)"), "{e}");
    }
}
