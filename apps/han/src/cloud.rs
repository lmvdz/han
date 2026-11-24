//! `han cloud`: a person's HAN on a compute provider (Agent37), with nothing on their own hardware but a
//! passkey (docs/cloud.md).
//!
//! * `han cloud person up|down`: the person's instance: their home, their node (passkey presence, file keys,
//!   sessions sent to the cloud) and their face on a public URL.
//! * `han cloud sessions serve`: the broker: each session the person's node queues runs on a fresh gVisor
//!   instance of its own, with no credential, and its instance is deleted when it ends.
//! * `han cloud executor up|down`: the executor, the only instance with the GitHub token.
//! * `han cloud local …` (hidden): what the broker runs inside the person's instance to read and answer the queue.
//!
//! The provider key is read from `AGENT37_API_KEY` and the GitHub token from `HAN_GITHUB_TOKEN`, in this process
//! only; neither is written anywhere, and only the executor's instance is given the token.

mod broker;
pub mod queue;
pub mod spawner;

use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use han_cloud::agent37::Agent37;
use han_cloud::orchestrate;
use han_cloud::roles::{
    self, ExecRepo, ExecutorPlan, GITHUB_TOKEN_ENV, MODEL_ROUTER, PERSON_HOME, PersonPlan,
    SESSION_DRIVER, SESSION_KEYS, SESSION_LOGIN, SESSION_MODEL_KEY, SESSION_STATE, sh,
};
use han_host::driver::{CredentialMode, KeyHeader, builtin};
use han_registry::{Dirs, HarnessSpec, HostSpec, SandboxPolicy};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// Where the template keeps Node 22 (`deploy/agent37/Dockerfile`).
pub const TEMPLATE_NODE: &str = roles::TEMPLATE_NODE;
/// Where the template keeps the pi ACP adapter.
pub const TEMPLATE_PI_ADAPTER: &str = "/opt/han/pi/node_modules/pi-acp";
/// The team relay.
const TEAM_RELAY: &str = "https://relay.3-16-206-80.sslip.io/";

/// Options of `han cloud`.
#[derive(Args)]
pub struct CloudArgs {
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
    /// Inside a person's instance: the session queue, for the broker.
    #[command(hide = true)]
    Local {
        #[command(subcommand)]
        cmd: LocalCmd,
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
        /// The provider region.
        #[arg(long, default_value = "us")]
        region: String,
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
        /// The provider region of session instances.
        #[arg(long, default_value = "us")]
        region: String,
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
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum ExecutorCmd {
    /// Creates the executor's instance with `HAN_GITHUB_TOKEN` in its environment, makes its key there and
    /// starts `han exec` with the merge queue. With `--person`, registers its profile at the person's home.
    Up {
        /// The executor actor (`@exec:<server>`).
        #[arg(long)]
        actor: String,
        /// The space it serves.
        #[arg(long)]
        space: String,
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
        /// The provider region.
        #[arg(long, default_value = "us")]
        region: String,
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
        /// The provider region.
        #[arg(long, default_value = "us")]
        region: String,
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
pub fn router_driver(model: &str) -> Result<String, String> {
    broker::check_model(model)?;
    let mut d = builtin("pi").ok_or("the pi driver is not built in")?;
    let dummy_key = match &d.credentials {
        CredentialMode::ApiKey { dummy_key, .. } => dummy_key.clone(),
        CredentialMode::Subscription { .. } => "han-dummy-key-not-a-secret".into(),
    };
    d.credentials = CredentialMode::ApiKey {
        provider_base: MODEL_ROUTER.into(),
        header: KeyHeader::Bearer,
        dummy_key,
        paths: vec!["/chat/completions".into(), "/models".into()],
        provider_id: Some("agent37".into()),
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

fn provider() -> Res<Agent37> {
    Ok(Agent37::from_env()?)
}

/// `han cloud`.
pub async fn run(args: CloudArgs) -> Res<()> {
    match args.cmd {
        CloudCmd::Local { cmd } => local(cmd),
        CloudCmd::Person { cmd } => person(cmd).await,
        CloudCmd::Sessions { cmd } => sessions(cmd).await,
        CloudCmd::Executor { cmd } => executor(cmd).await,
        CloudCmd::Credits { cmd } => credits(cmd).await,
    }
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
async fn team_server(p: &Agent37, home: &str) -> Res<String> {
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

async fn person(cmd: PersonCmd) -> Res<()> {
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
            broker::check_region(&region)?;
            let p = provider()?;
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
            orchestrate::person_down(&provider()?, &instance).await?;
            println!("deleted {instance}");
            Ok(())
        }
    }
}

async fn sessions(cmd: SessionsCmd) -> Res<()> {
    let SessionsCmd::Serve {
        person,
        relay,
        region,
        model,
        budget_cents,
        allow_hosts,
        every_secs,
        once,
    } = cmd;
    broker::check_relay(&relay)?;
    broker::check_region(&region)?;
    broker::check_model(&model)?;
    let b = broker::Broker {
        person,
        relay,
        region,
        model,
        budget_micros: cents_to_micros(budget_cents),
        extra_hosts: allow_hosts,
    };
    let p = provider()?;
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

async fn credits(cmd: CreditsCmd) -> Res<()> {
    match cmd {
        CreditsCmd::Up {
            relay,
            region,
            name,
        } => {
            broker::check_region(&region)?;
            let plan = roles::IssuerPlan {
                name,
                relay,
                region,
            };
            let up = orchestrate::credits_up(&provider()?, &plan).await?;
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
            print!(
                "{}",
                orchestrate::run_ok(&provider()?, &instance, &command).await?
            );
            Ok(())
        }
        CreditsCmd::Balance { instance, account } => {
            let command = roles::balance_command(&account)?;
            print!(
                "{}",
                orchestrate::run_ok(&provider()?, &instance, &command).await?
            );
            Ok(())
        }
        CreditsCmd::Down { instance } => {
            han_cloud::ComputeProvider::delete(&provider()?, &instance).await?;
            println!("deleted {instance}");
            Ok(())
        }
    }
}

async fn executor(cmd: ExecutorCmd) -> Res<()> {
    match cmd {
        ExecutorCmd::Up {
            actor,
            space,
            repos,
            base,
            required,
            person,
            home_ticket,
            operator,
            relay,
            region,
        } => {
            broker::check_region(&region)?;
            let token = std::env::var(GITHUB_TOKEN_ENV)
                .map_err(|_| format!("{GITHUB_TOKEN_ENV} is not set"))?;
            let p = provider()?;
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
            };
            let up = orchestrate::executor_up(&p, &plan, &token).await?;
            drop(token);
            println!("instance {}", up.instance);
            println!("actor {actor}");
            println!("public key {}", up.public_key);
            match (&person, &operator) {
                (Some(id), Some(op)) => {
                    orchestrate::run_ok(
                        &p,
                        id,
                        &format!(
                            "han home register {} --data {} --kind service --key-id k1 --public-key {} --operator {}",
                            sh(&actor),
                            sh(PERSON_HOME),
                            sh(&up.public_key),
                            sh(op)
                        ),
                    )
                    .await?;
                    println!("registered {actor} at the home, operated by {op}");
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
            han_cloud::ComputeProvider::delete(&provider()?, &instance).await?;
            println!("deleted {instance}");
            Ok(())
        }
    }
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
        let text = router_driver("default").unwrap();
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
                ..
            } => {
                assert_eq!(provider_base, MODEL_ROUTER);
                assert_eq!(header, KeyHeader::Bearer);
                assert!(paths.contains(&"/chat/completions".to_owned()));
                assert_eq!(models, ["default"]);
            }
            CredentialMode::Subscription { .. } => panic!("not API-key mode"),
        }
        assert!(router_driver("bad model").is_err());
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
}
