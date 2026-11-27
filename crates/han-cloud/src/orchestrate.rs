//! Bringing a person's instances up and down over any [`ComputeProvider`]: the person, an agent session, the
//! executor. What each instance is comes from [`crate::roles`]; this module only creates, writes, starts,
//! watches and deletes. An instance made by a call that then fails is deleted before the error returns.

use std::time::Duration;

use crate::roles::{
    self, ExecutorPlan, FileSpec, PERSON_NODE, PersonPlan, SESSION_EXIT, START_FILE, START_LOG,
    SessionPlan, WEB_PORT, WEB_SETUP_CODE,
};
use crate::{CloudError, ComputeProvider, ExecOptions, ExecResult};

/// How long an instance may take to run.
pub const RUN_TIMEOUT: Duration = Duration::from_secs(300);
/// How long a person's node may take to answer after its instance runs.
pub const NODE_TIMEOUT: Duration = Duration::from_secs(240);
/// How long a stopped session's host has to close its session before its instance is deleted.
pub const STOP_GRACE: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_secs(2);

fn cut(s: &str) -> &str {
    let end = s.char_indices().nth(400).map_or(s.len(), |(i, _)| i);
    s[..end].trim()
}

/// Runs `command` in `id` and returns its standard output, or the failure with its standard error.
pub async fn run_ok<P: ComputeProvider>(
    p: &P,
    id: &str,
    command: &str,
) -> Result<String, CloudError> {
    match p.exec(id, command, &ExecOptions::default()).await? {
        ExecResult::Done {
            exit_code: 0,
            stdout,
            ..
        } => Ok(stdout),
        ExecResult::Done {
            exit_code, stderr, ..
        } => Err(CloudError::Provider {
            provider: p.name(),
            status: format!("exit {exit_code}"),
            message: cut(&stderr).to_owned(),
        }),
        ExecResult::Started { .. } => {
            Err(CloudError::Io("the command did not run to the end".into()))
        }
    }
}

/// Writes `files` into `id`.
pub async fn put_files<P: ComputeProvider>(
    p: &P,
    id: &str,
    files: &[FileSpec],
) -> Result<(), CloudError> {
    for f in files {
        run_ok(p, id, &f.command())
            .await
            .map_err(|e| CloudError::Io(format!("writing {}: {e}", f.path)))?;
    }
    Ok(())
}

/// Starts the instance's start script now, in the background (the template runs it again at every start).
pub async fn start_role<P: ComputeProvider>(p: &P, id: &str) -> Result<(), CloudError> {
    let command = format!("{} >> {} 2>&1", roles::sh(START_FILE), roles::sh(START_LOG));
    let opts = ExecOptions {
        root: false,
        background: true,
    };
    p.exec(id, &command, &opts).await.map(|_| ())
}

/// Deletes `id` when `result` is an error, then returns `result`.
async fn or_delete<P: ComputeProvider, T>(
    p: &P,
    id: &str,
    result: Result<T, CloudError>,
) -> Result<T, CloudError> {
    if result.is_err() {
        let _ = p.delete(id).await;
    }
    result
}

/// A person's instance, up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonUp {
    /// The instance.
    pub instance: String,
    /// The person's actor.
    pub actor: String,
    /// The node id of the person's node (its device key).
    pub node_id: String,
    /// The face, with the one-time setup code in its fragment (which never reaches a server or a log).
    pub face_url: String,
}

/// The node id in the output of `han node status` for `actor`.
pub fn node_id_of(status: &str, actor: &str) -> Option<String> {
    status.lines().find_map(|l| {
        let rest = l.strip_prefix("running: ")?;
        let mut words = rest.split_whitespace();
        (words.next()? == actor && words.next()? == "node")
            .then(|| words.next().map(str::to_owned))
            .flatten()
    })
}

/// Makes the person's instance, writes its start script and the face's one-time `setup_code`, starts it and
/// waits for the person's node to answer. With `team_home` (the instance of the person whose home the team
/// uses; `plan.team` must say so), the instance runs no home: the person's and their agents' keys are made in
/// it, their public keys registered at the team home, and the team home's ticket written beside the node.
pub async fn person_up<P: ComputeProvider>(
    p: &P,
    plan: &PersonPlan,
    setup_code: &str,
    team_home: Option<&str>,
) -> Result<PersonUp, CloudError> {
    if plan.team != team_home.is_some() {
        return Err(CloudError::Io(
            "a team member names the instance whose home the team uses, and only a team member does".into(),
        ));
    }
    let platform = p.platform();
    let spec = roles::person_spec(plan, &platform)?;
    let made = p.create(&spec).await?;
    let id = made.id.clone();
    let up = async {
        p.wait_running(&id, RUN_TIMEOUT).await?;
        let face = made
            .public_urls
            .get(&WEB_PORT)
            .map(|u| u.trim_end_matches('/').to_owned())
            .ok_or_else(|| {
                CloudError::Io(format!(
                    "{} reported no public URL for the face's port {WEB_PORT}",
                    p.name()
                ))
            })?;
        let host = roles::url_host(&face)
            .ok_or_else(|| CloudError::Io(format!("not an https URL: {face}")))?
            .to_owned();
        let mut files = vec![FileSpec::new(WEB_SETUP_CODE, setup_code, 0o600)];
        if let Some(home) = team_home {
            let ticket = run_ok(
                p,
                home,
                &format!(
                    "cat {}",
                    roles::sh(&format!("{}/home.ticket", roles::PERSON_HOME))
                ),
            )
            .await?;
            files.push(FileSpec::new(roles::TEAM_TICKET, ticket.trim(), 0o600));
            for profile in roles::team_profiles(plan) {
                let public_key =
                    run_ok(p, &id, &format!("han key {}", roles::sh(&profile.key_file)))
                        .await?
                        .trim()
                        .to_owned();
                if public_key.is_empty() {
                    return Err(CloudError::Io(format!(
                        "no key was made for {}",
                        profile.actor
                    )));
                }
                run_ok(p, home, &profile.register_command(&public_key)).await?;
            }
        }
        files.push(FileSpec::new(
            START_FILE,
            roles::person_start(plan, &platform, &host)?,
            0o700,
        ));
        put_files(p, &id, &files).await?;
        start_role(p, &id).await?;
        let actor = plan.actor();
        let status = format!("han node status --data {}", roles::sh(PERSON_NODE));
        let until = tokio::time::Instant::now() + NODE_TIMEOUT;
        let node_id = loop {
            let out = p.exec(&id, &status, &ExecOptions::default()).await?;
            if let Some(n) = out.done().and_then(|(_, o)| node_id_of(o, &actor)) {
                break n;
            }
            if tokio::time::Instant::now() >= until {
                return Err(CloudError::Timeout(format!(
                    "the node of {actor} (see {START_LOG} in {id})"
                )));
            }
            tokio::time::sleep(POLL).await;
        };
        Ok(PersonUp {
            instance: id.clone(),
            actor,
            node_id,
            face_url: format!("{face}/#setup={setup_code}"),
        })
    }
    .await;
    or_delete(p, &id, up).await
}

/// Waits until the face at `face` (its public `https://` URL, no fragment) answers `GET /api/session` with 200
/// from here, as the person's browser will reach it: the provider's HTTPS front may route a new instance's public
/// port a little after the instance runs. Gives up after `timeout`.
pub async fn face_ready(face: &str, timeout: Duration) -> Result<(), CloudError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| CloudError::Io(e.to_string()))?;
    let url = format!("{}/api/session", face.trim_end_matches('/'));
    let until = tokio::time::Instant::now() + timeout;
    loop {
        let last = match http.get(&url).send().await {
            Ok(r) if r.status().is_success() => return Ok(()),
            Ok(r) => format!("status {}", r.status()),
            Err(e) => e.to_string(),
        };
        if tokio::time::Instant::now() >= until {
            return Err(CloudError::Timeout(format!("the face at {face} ({last})")));
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Deletes a person's instance and its disk: the person's home, node and keys are gone with it.
pub async fn person_down<P: ComputeProvider>(p: &P, id: &str) -> Result<(), CloudError> {
    p.delete(id).await
}

/// An executor's instance, up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutorUp {
    /// The instance.
    pub instance: String,
    /// The executor's public key (made in the instance), for its profile at the home.
    pub public_key: String,
}

/// Makes the executor's instance, writes its configuration, makes its key there and starts it. Its GitHub
/// credential is either the fixed `github_token`, put in its environment at creation (it goes to the provider's
/// create call only), or, with the plan's minting service, none at all: the executor asks the service for
/// tokens with its own key.
pub async fn executor_up<P: ComputeProvider>(
    p: &P,
    plan: &ExecutorPlan,
    github_token: Option<&str>,
) -> Result<ExecutorUp, CloudError> {
    let spec = roles::executor_spec(plan, &p.platform(), github_token)?;
    let mut files = roles::executor_files(plan)?;
    files.push(FileSpec::new(
        START_FILE,
        roles::executor_start(plan)?,
        0o700,
    ));
    let made = p.create(&spec).await?;
    let id = made.id;
    let up = async {
        p.wait_running(&id, RUN_TIMEOUT).await?;
        put_files(p, &id, &files).await?;
        let public_key = run_ok(p, &id, &roles::executor_key_command(plan))
            .await?
            .trim()
            .to_owned();
        if public_key.is_empty() {
            return Err(CloudError::Io("the executor's key was not made".into()));
        }
        start_role(p, &id).await?;
        Ok(ExecutorUp {
            instance: id.clone(),
            public_key,
        })
    }
    .await;
    or_delete(p, &id, up).await
}

/// The credits issuer's instance, up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerUp {
    /// The instance.
    pub instance: String,
    /// The issuer's node id: what people's nodes are started with (`--credits-issuer`).
    pub issuer: String,
}

/// The issuer's node id in the first lines of `han credits serve`.
pub fn issuer_of(log: &str) -> Option<String> {
    log.lines()
        .find_map(|l| l.strip_prefix("issuer "))
        .map(|i| i.trim().to_owned())
        .filter(|i| !i.is_empty())
}

/// Makes the credits issuer's instance, starts its ledger and waits until it names itself.
pub async fn credits_up<P: ComputeProvider>(
    p: &P,
    plan: &roles::IssuerPlan,
) -> Result<IssuerUp, CloudError> {
    let spec = roles::issuer_spec(plan, &p.platform())?;
    let start = roles::issuer_start(plan)?;
    let made = p.create(&spec).await?;
    let id = made.id;
    let up = async {
        p.wait_running(&id, RUN_TIMEOUT).await?;
        put_files(p, &id, &[FileSpec::new(START_FILE, start, 0o700)]).await?;
        start_role(p, &id).await?;
        let read = format!("cat {} 2>/dev/null || true", roles::sh(roles::CREDITS_LOG));
        let until = tokio::time::Instant::now() + NODE_TIMEOUT;
        loop {
            let out = p.exec(&id, &read, &ExecOptions::default()).await?;
            if let Some(issuer) = out.done().and_then(|(_, o)| issuer_of(o)) {
                break Ok(IssuerUp {
                    instance: id.clone(),
                    issuer,
                });
            }
            if tokio::time::Instant::now() >= until {
                return Err(CloudError::Timeout(format!(
                    "the credits issuer (see {} in {id})",
                    roles::CREDITS_LOG
                )));
            }
            tokio::time::sleep(POLL).await;
        }
    }
    .await;
    or_delete(p, &id, up).await
}

/// Makes a session's instance, writes the broker's files and the start script, and starts `han host`.
/// Returns the instance.
pub async fn session_start<P: ComputeProvider>(
    p: &P,
    plan: &SessionPlan,
) -> Result<String, CloudError> {
    let platform = p.platform();
    let spec = roles::session_spec(plan, &platform)?;
    let start = roles::session_start(&platform)?;
    let made = p.create(&spec).await?;
    let id = made.id;
    let up = async {
        p.wait_running(&id, RUN_TIMEOUT).await?;
        let mut files = plan.files.clone();
        files.push(FileSpec::new(START_FILE, start, 0o700));
        put_files(p, &id, &files).await?;
        start_role(p, &id).await
    }
    .await;
    or_delete(p, &id, up).await.map(|()| id)
}

/// How a session's instance stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// `han host` is running (or starting).
    Running,
    /// `han host` ended with this exit code.
    Ended(i32),
    /// The instance is gone or failed (the provider's word).
    Gone(String),
}

/// Looks at a session's instance.
pub async fn session_poll<P: ComputeProvider>(p: &P, id: &str) -> Result<SessionState, CloudError> {
    let instance = match p.get(id).await {
        Ok(i) => i,
        Err(CloudError::Provider { status, .. }) if status == "404" => {
            return Ok(SessionState::Gone("deleted".into()));
        }
        Err(e) => return Err(e),
    };
    if matches!(instance.status.as_str(), "failed" | "stopped" | "deleted") {
        return Ok(SessionState::Gone(instance.status));
    }
    if instance.status != "running" {
        return Ok(SessionState::Running);
    }
    let out = p
        .exec(
            id,
            &format!("cat {} 2>/dev/null || true", roles::sh(SESSION_EXIT)),
            &ExecOptions::default(),
        )
        .await?;
    Ok(
        match out.done().and_then(|(_, o)| o.trim().parse::<i32>().ok()) {
            Some(code) => SessionState::Ended(code),
            None => SessionState::Running,
        },
    )
}

/// Stops a session: asks `han host` to close its session (SIGINT), gives it [`STOP_GRACE`], then deletes the
/// instance. Returns the host's exit code when it ended in time.
pub async fn session_stop<P: ComputeProvider>(
    p: &P,
    id: &str,
    grace: Duration,
) -> Result<Option<i32>, CloudError> {
    let _ = p
        .exec(
            id,
            "pkill -INT -f '^han host' || true",
            &ExecOptions::default(),
        )
        .await;
    let until = tokio::time::Instant::now() + grace;
    let code = loop {
        match session_poll(p, id).await {
            Ok(SessionState::Ended(c)) => break Some(c),
            Ok(SessionState::Gone(_)) => break None,
            Ok(SessionState::Running) | Err(_) => {}
        }
        if tokio::time::Instant::now() >= until {
            break None;
        }
        tokio::time::sleep(POLL).await;
    };
    p.delete(id).await?;
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{Memory, ROUTER_HOST, ok};
    use crate::roles::{CREDENTIAL_ENV, ExecRepo, ISOLATION_ENV, SESSION_SPEC};
    use crate::{Network, PublicPort};

    fn person() -> PersonPlan {
        PersonPlan {
            name: "sam".into(),
            server: "sam-1.han.home.arpa".into(),
            relay: "https://relay.example/".into(),
            region: "us".into(),
            budget_micros: None,
            credits_issuer: None,
            team: false,
        }
    }

    #[tokio::test]
    async fn a_person_comes_up_with_a_node_id_and_a_face_and_goes_down() {
        let m = Memory::with_responder(|_, cmd| {
            cmd.starts_with("han node status").then(|| {
                ok("service: none\nrunning: @sam:sam-1.han.home.arpa node n0de1d version 0.1.0\n")
            })
        });
        let up = person_up(&m, &person(), "code-1234567890abcdef", None)
            .await
            .unwrap();
        assert_eq!(up.node_id, "n0de1d");
        assert_eq!(up.actor, "@sam:sam-1.han.home.arpa");
        assert_eq!(
            up.face_url,
            format!(
                "https://web-{}.memory.test/#setup=code-1234567890abcdef",
                up.instance
            )
        );
        let spec = m.spec(&up.instance).unwrap();
        assert_eq!(
            spec.public_ports,
            [PublicPort {
                port: WEB_PORT,
                prefix: Some("web".into())
            }]
        );
        assert!(
            spec.env.is_empty(),
            "no credential in the person's instance"
        );
        let (start, mode) = m.file(&up.instance, START_FILE).unwrap();
        assert_eq!(mode, 0o700);
        let start = String::from_utf8(start).unwrap();
        assert!(start.contains(&format!("--rp-id 'web-{}.memory.test'", up.instance)));
        assert_eq!(
            m.file(&up.instance, WEB_SETUP_CODE),
            Some((b"code-1234567890abcdef".to_vec(), 0o600))
        );
        // started in the background, after the files were written
        let execs = m.execs(&up.instance);
        let started = execs.iter().position(|(_, o)| o.background).unwrap();
        assert!(
            execs[..started]
                .iter()
                .any(|(c, _)| c.contains("base64 -d"))
        );
        person_down(&m, &up.instance).await.unwrap();
        assert_eq!(m.deleted(), [up.instance]);
    }

    #[tokio::test]
    async fn an_invalid_person_plan_makes_no_instance() {
        let m = Memory::new();
        let mut bad = person();
        bad.relay = "n0".into();
        assert!(person_up(&m, &bad, "c", None).await.is_err());
        assert!(m.ids().is_empty());
        // a team member names the team's home, and only a team member does
        assert!(person_up(&m, &person(), "c", Some("home")).await.is_err());
        let mut member = person();
        member.team = true;
        assert!(person_up(&m, &member, "c", None).await.is_err());
        assert!(m.ids().is_empty());
    }

    #[tokio::test]
    async fn a_team_member_runs_no_home_and_is_registered_at_the_teams() {
        let m = Memory::with_responder(|_, cmd| {
            if cmd.starts_with("cat '/home/node/.han/home/home.ticket'") {
                Some(ok("han1home.team\n"))
            } else if let Some(file) = cmd.strip_prefix("han key ") {
                Some(ok(&format!("PK{}\n", file.len())))
            } else if cmd.starts_with("han home register") {
                Some(ok("registered\n"))
            } else {
                cmd.starts_with("han node status")
                    .then(|| ok("running: @sam:lars-1.han.home.arpa node n0de1d version 0.1.0\n"))
            }
        });
        let home = m
            .create(
                &roles::person_spec(
                    &PersonPlan {
                        name: "lars".into(),
                        server: "lars-1.han.home.arpa".into(),
                        ..person()
                    },
                    &m.platform(),
                )
                .unwrap(),
            )
            .await
            .unwrap()
            .id;
        let plan = PersonPlan {
            server: "lars-1.han.home.arpa".into(),
            team: true,
            ..person()
        };
        let up = person_up(&m, &plan, "code", Some(&home)).await.unwrap();
        assert_eq!(up.actor, "@sam:lars-1.han.home.arpa");
        assert_eq!(
            m.file(&up.instance, roles::TEAM_TICKET),
            Some((b"han1home.team".to_vec(), 0o600))
        );
        let registered: Vec<String> = m
            .execs(&home)
            .into_iter()
            .map(|(c, _)| c)
            .filter(|c| c.starts_with("han home register"))
            .collect();
        assert_eq!(registered.len(), 3, "{registered:?}");
        assert!(
            registered[0].contains("'@sam:lars-1.han.home.arpa'")
                && registered[0].contains("--kind human")
        );
        // the agents are Sam's own, never the team owner's of the same name
        assert!(registered[1].contains("'@sam-gatekeeper:lars-1.han.home.arpa'"));
        assert!(registered[2].contains("--operator '@sam:lars-1.han.home.arpa'"));
        let start = String::from_utf8(m.file(&up.instance, START_FILE).unwrap().0).unwrap();
        assert!(!start.contains("han seq") && !start.contains("han home"));
        assert!(start.contains("--home \"$(cat \"/home/node/.han/team.ticket\")\""));
    }

    #[tokio::test]
    async fn the_credits_issuer_comes_up_and_names_itself() {
        let m = Memory::with_responder(|_, cmd| {
            cmd.starts_with("cat '/home/node/.han/credits/serve.log'")
                .then(|| ok("issuer iSsUeR_1\njournal seq 0 hash 00\n"))
        });
        let plan = roles::IssuerPlan {
            name: "han-credits".into(),
            relay: "https://relay.example/".into(),
            region: "us".into(),
        };
        let up = credits_up(&m, &plan).await.unwrap();
        assert_eq!(up.issuer, "iSsUeR_1");
        let spec = m.spec(&up.instance).unwrap();
        assert!(spec.env.is_empty());
        assert_eq!(spec.network, Network::Allow(vec!["relay.example".into()]));
        assert!(m.file(&up.instance, START_FILE).is_some());
        assert_eq!(issuer_of("addr x\n"), None);
    }

    #[tokio::test]
    async fn a_session_runs_its_host_with_no_credential_and_ends_deleted() {
        let m = Memory::with_responder(|_, cmd| {
            cmd.starts_with("cat '/home/node/.han/session/host.exit'")
                .then(|| ok("0\n"))
        });
        let plan = SessionPlan {
            name: "han-session-a".into(),
            relay: "https://relay.example/".into(),
            region: "us".into(),
            extra_hosts: vec!["crates.io".into()],
            budget_micros: 2_000_000,
            files: vec![FileSpec::new(SESSION_SPEC, "{}", 0o600)],
        };
        let id = session_start(&m, &plan).await.unwrap();
        let spec = m.spec(&id).unwrap();
        assert_eq!(spec.env.keys().collect::<Vec<_>>(), [ISOLATION_ENV]);
        for name in CREDENTIAL_ENV {
            assert!(!spec.env.contains_key(*name));
        }
        assert_eq!(
            spec.network,
            Network::Allow(vec![
                "relay.example".into(),
                ROUTER_HOST.into(),
                "github.com".into(),
                "crates.io".into()
            ])
        );
        assert_eq!(spec.budget_micros, Some(2_000_000));
        assert!(m.file(&id, SESSION_SPEC).is_some());
        assert!(m.file(&id, START_FILE).is_some());
        assert_eq!(session_poll(&m, &id).await.unwrap(), SessionState::Ended(0));
        assert_eq!(
            session_stop(&m, &id, Duration::ZERO).await.unwrap(),
            Some(0)
        );
        assert_eq!(m.deleted(), std::slice::from_ref(&id));
        assert_eq!(
            session_poll(&m, &id).await.unwrap(),
            SessionState::Gone("deleted".into())
        );
    }

    #[tokio::test]
    async fn a_running_session_reads_running_and_a_failed_instance_is_gone() {
        let m = Memory::new();
        let plan = SessionPlan {
            name: "s".into(),
            relay: "https://relay.example/".into(),
            region: "us".into(),
            extra_hosts: vec![],
            budget_micros: 1,
            files: vec![],
        };
        let id = session_start(&m, &plan).await.unwrap();
        assert_eq!(session_poll(&m, &id).await.unwrap(), SessionState::Running);
        m.set_status(&id, "failed");
        assert_eq!(
            session_poll(&m, &id).await.unwrap(),
            SessionState::Gone("failed".into())
        );
    }

    #[tokio::test]
    async fn the_executor_gets_its_token_at_creation_and_nowhere_else() {
        let m =
            Memory::with_responder(|_, cmd| cmd.starts_with("han key ").then(|| ok("PUBKEY\n")));
        let plan = ExecutorPlan {
            name: "han-exec-sam".into(),
            actor: "@exec:sam-1.han.home.arpa".into(),
            space: "space-1".into(),
            home_ticket: "han1home.t".into(),
            relay: "https://relay.example/".into(),
            region: "us".into(),
            repos: vec![ExecRepo {
                name: "github:lmvdz/han-journey".into(),
                base: "main".into(),
                required: vec!["full".into()],
            }],
            mint_url: None,
        };
        let up = executor_up(&m, &plan, Some("ghp_token")).await.unwrap();
        assert_eq!(up.public_key, "PUBKEY");
        assert_eq!(
            m.spec(&up.instance).unwrap().env["HAN_GITHUB_TOKEN"],
            "ghp_token"
        );
        for (cmd, _) in m.execs(&up.instance) {
            assert!(!cmd.contains("ghp_token"), "{cmd}");
        }
        for (_, contents) in m.files(&up.instance) {
            assert!(!String::from_utf8_lossy(&contents).contains("ghp_token"));
        }
        // a key that could not be made: the instance is deleted
        let none = Memory::new();
        assert!(executor_up(&none, &plan, Some("ghp_token")).await.is_err());
        assert_eq!(none.deleted().len(), 1);
        // neither a token nor a minting service: nothing is made
        let empty = Memory::new();
        assert!(executor_up(&empty, &plan, None).await.is_err());
        assert!(empty.ids().is_empty());
    }

    #[tokio::test]
    async fn an_executor_with_a_minting_service_is_made_with_no_credential() {
        let m =
            Memory::with_responder(|_, cmd| cmd.starts_with("han key ").then(|| ok("PUBKEY\n")));
        let plan = ExecutorPlan {
            name: "han-exec-sam".into(),
            actor: "@exec:sam-1.han.home.arpa".into(),
            space: "space-1".into(),
            home_ticket: "han1home.t".into(),
            relay: "https://relay.example/".into(),
            region: "us".into(),
            repos: vec![ExecRepo {
                name: "github:lmvdz/han-journey".into(),
                base: "main".into(),
                required: vec!["full".into()],
            }],
            mint_url: Some("https://messagemyagent.ai/github/token".into()),
        };
        let up = executor_up(&m, &plan, None).await.unwrap();
        assert_eq!(up.public_key, "PUBKEY");
        let spec = m.spec(&up.instance).unwrap();
        for name in CREDENTIAL_ENV {
            assert!(!spec.env.contains_key(*name), "{name}");
        }
        assert!(spec.env.is_empty());
        match &spec.network {
            Network::Allow(hosts) => {
                assert!(hosts.iter().any(|h| h == "messagemyagent.ai"), "{hosts:?}");
                assert!(hosts.iter().any(|h| h == roles::GITHUB_API), "{hosts:?}");
            }
            other => panic!("not an allow-list: {other:?}"),
        }
        let start = String::from_utf8(m.file(&up.instance, START_FILE).unwrap().0).unwrap();
        assert!(start.contains("--mint-url 'https://messagemyagent.ai/github/token'"));
        // a token is never given beside a minting service
        let other =
            Memory::with_responder(|_, cmd| cmd.starts_with("han key ").then(|| ok("PUBKEY\n")));
        assert!(executor_up(&other, &plan, Some("ghp_token")).await.is_err());
        assert!(other.ids().is_empty());
    }

    #[tokio::test]
    async fn a_provider_without_a_model_router_runs_no_session_and_makes_nothing() {
        let m = Memory::new().without_router();
        let plan = SessionPlan {
            name: "han-session-b".into(),
            relay: "https://relay.example/".into(),
            region: "us".into(),
            extra_hosts: vec![],
            budget_micros: 1_000_000,
            files: vec![],
        };
        let err = session_start(&m, &plan).await.unwrap_err().to_string();
        assert!(err.contains("no model router"), "{err}");
        assert!(m.ids().is_empty(), "nothing was created");
    }

    #[test]
    fn the_node_id_is_read_for_the_right_actor_only() {
        let out = "running: @a:s node abc version 1\nrunning: @b:s node def version 1\n";
        assert_eq!(node_id_of(out, "@b:s").as_deref(), Some("def"));
        assert_eq!(node_id_of(out, "@c:s"), None);
        assert_eq!(node_id_of("not running", "@a:s"), None);
    }
}
