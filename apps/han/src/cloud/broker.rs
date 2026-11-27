//! The session broker (`han cloud sessions serve`): the one process that holds the provider key. It reads the
//! person's session queue over the provider's exec, starts each queued session on a fresh instance of its own
//! (the host spec rewritten for that instance, the agent's key copied in, the model through the provider's
//! router on the instance's own budget), watches it, and deletes its instance when `han host` ends or the node
//! asks for a stop. Status needs no broker: the session's host publishes it to the space as the agent.

use std::collections::BTreeMap;
use std::path::PathBuf;

use han_cloud::orchestrate::{self, SessionState};
use han_cloud::roles::{
    self, FileSpec, PERSON_NODE, SESSION_DRIVER, SESSION_KEYS, SESSION_SPEC, SessionPlan, sh,
};
use han_cloud::{CloudError, ComputeProvider};

use super::queue::{Entry, Phase, Progress};
use crate::rolenode::key_name;

/// What the broker serves.
#[derive(Clone, Debug)]
pub struct Broker {
    /// The person's instance.
    pub person: String,
    /// The team relay URL.
    pub relay: String,
    /// The provider region of session instances.
    pub region: String,
    /// The router's model for sessions.
    pub model: String,
    /// Each session's model budget, in micros.
    pub budget_micros: u64,
    /// Hosts every session may reach on top of its own.
    pub extra_hosts: Vec<String>,
    /// The person's monthly compute allowance, when the operator bounds it.
    pub allowance: Option<Allowance>,
}

/// A monthly bound on the seconds session instances run (each costs the operator while it runs). The
/// broker meters every running session at every pass into `ledger`, so time it was down is counted at its
/// next pass. Once the month's seconds are used, queued sessions wait for the next month and running ones
/// are stopped.
#[derive(Clone, Debug)]
pub struct Allowance {
    /// Seconds of session instances per calendar month (UTC).
    pub secs_per_month: u64,
    /// Where the month's use is kept.
    pub ledger: PathBuf,
    /// The clock, in Unix seconds.
    pub now: fn() -> u64,
}

/// What the ledger holds: the month, its seconds used, and when each running instance was last counted.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Usage {
    month: String,
    used_secs: u64,
    counted: BTreeMap<String, u64>,
}

/// `YYYY-MM` (UTC) of Unix seconds `secs`.
fn month_of(secs: u64) -> String {
    // civil-from-days (H. Hinnant), for the proleptic Gregorian calendar
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}")
}

impl Allowance {
    /// Unix seconds now.
    pub fn system_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn load(&self) -> Usage {
        std::fs::read(&self.ledger)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self, usage: &Usage) -> Result<(), CloudError> {
        let io = |e: std::io::Error| CloudError::Io(format!("the allowance ledger: {e}"));
        let tmp = self.ledger.with_extension("tmp");
        let bytes = serde_json::to_vec(usage).map_err(|e| CloudError::Io(e.to_string()))?;
        std::fs::write(&tmp, bytes).map_err(io)?;
        std::fs::rename(&tmp, &self.ledger).map_err(io)
    }

    /// Counts the seconds each of `running` ran since it was last counted; returns whether the month's
    /// allowance is used.
    fn meter(&self, usage: &mut Usage, running: &[String]) -> bool {
        let now = (self.now)();
        let month = month_of(now);
        if usage.month != month {
            usage.month = month;
            usage.used_secs = 0;
        }
        let mut counted = BTreeMap::new();
        for id in running {
            let last = usage.counted.get(id).copied().unwrap_or(now).min(now);
            usage.used_secs = usage.used_secs.saturating_add(now - last);
            counted.insert(id.clone(), now);
        }
        usage.counted = counted;
        usage.used_secs >= self.secs_per_month
    }
}

/// The instance name of a queued session.
fn instance_name(entry: &str) -> String {
    let short: String = entry
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    format!("han-session-{short}")
}

fn is_seed(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Broker {
    async fn entries<P: ComputeProvider>(&self, p: &P) -> Result<Vec<Entry>, CloudError> {
        let out = orchestrate::run_ok(
            p,
            &self.person,
            &format!("han cloud local list --data {}", sh(PERSON_NODE)),
        )
        .await?;
        serde_json::from_str(&out).map_err(|e| CloudError::Io(format!("the session queue: {e}")))
    }

    async fn mark<P: ComputeProvider>(
        &self,
        p: &P,
        entry: &str,
        progress: &Progress,
    ) -> Result<(), CloudError> {
        let json = serde_json::to_string(progress).map_err(|e| CloudError::Io(e.to_string()))?;
        orchestrate::run_ok(
            p,
            &self.person,
            &format!(
                "han cloud local mark --data {} --entry {} --progress {}",
                sh(PERSON_NODE),
                sh(entry),
                sh(&json)
            ),
        )
        .await
        .map(|_| ())
    }

    /// The files a session's instance gets: its host spec, the agent's key and the router driver.
    async fn session_files<P: ComputeProvider>(
        &self,
        p: &P,
        e: &Entry,
    ) -> Result<Vec<FileSpec>, String> {
        let spec = super::session_host_spec(&e.request.spec, &self.relay)?;
        let seed = orchestrate::run_ok(
            p,
            &self.person,
            &format!("cat {}", sh(&e.request.key_file.to_string_lossy())),
        )
        .await
        .map_err(|err| format!("reading the agent's key: {err}"))?;
        let seed = seed.trim();
        if !is_seed(seed) {
            return Err("the agent's key file is not a key".into());
        }
        let spec_json = serde_json::to_vec_pretty(&spec).map_err(|e| e.to_string())?;
        Ok(vec![
            FileSpec::new(SESSION_SPEC, spec_json, 0o600),
            FileSpec::new(
                &format!("{SESSION_KEYS}/keys/{}.key", key_name(&spec.agent)),
                seed,
                0o600,
            ),
            FileSpec::new(
                SESSION_DRIVER,
                super::router_driver(
                    roles::model_router(&p.platform()).map_err(|e| e.to_string())?,
                    &self.model,
                )?,
                0o644,
            ),
        ])
    }

    async fn start<P: ComputeProvider>(&self, p: &P, e: &Entry) -> Result<Progress, String> {
        let files = self.session_files(p, e).await?;
        let mut extra = self.extra_hosts.clone();
        extra.extend(e.request.spec.proxy.allow_hosts.iter().cloned());
        let plan = SessionPlan {
            name: instance_name(&e.entry),
            relay: self.relay.clone(),
            region: self.region.clone(),
            extra_hosts: extra,
            budget_micros: self.budget_micros,
            files,
        };
        let id = orchestrate::session_start(p, &plan)
            .await
            .map_err(|err| err.to_string())?;
        Ok(Progress {
            phase: Phase::Running,
            instance: Some(id),
            exit_code: None,
            detail: String::new(),
        })
    }

    /// One pass over the queue; returns a line for each thing it did.
    pub async fn once<P: ComputeProvider>(&self, p: &P) -> Result<Vec<String>, CloudError> {
        let mut did = Vec::new();
        let entries = self.entries(p).await?;
        let mut usage = self.allowance.as_ref().map(|a| (a, a.load()));
        let spent = usage.as_mut().is_some_and(|(a, u)| {
            let running: Vec<String> = entries
                .iter()
                .filter_map(|e| e.progress.as_ref())
                .filter(|p| p.phase == Phase::Running)
                .filter_map(|p| p.instance.clone())
                .collect();
            a.meter(u, &running)
        });
        if let Some((a, u)) = &usage {
            a.save(u)?;
        }
        for e in entries {
            let name = &e.request.name;
            let running = e.progress.as_ref().filter(|p| p.phase == Phase::Running);
            let next = match (running, e.over(), e.stop) {
                (_, true, _) => None,
                (None, false, true) => Some(Progress {
                    phase: Phase::Ended,
                    instance: None,
                    exit_code: None,
                    detail: "stopped before it started".into(),
                }),
                (None, false, false) if spent => {
                    did.push(format!(
                        "{name}: waiting (the monthly compute allowance is used)"
                    ));
                    continue;
                }
                (None, false, false) => Some(match self.start(p, &e).await {
                    Ok(progress) => {
                        // charged from now: the next pass counts the time since
                        if let (Some((a, u)), Some(id)) = (usage.as_mut(), &progress.instance) {
                            u.counted.insert(id.clone(), (a.now)());
                            a.save(u)?;
                        }
                        progress
                    }
                    Err(why) => Progress {
                        phase: Phase::Failed,
                        instance: None,
                        exit_code: None,
                        detail: why,
                    },
                }),
                (Some(r), _, stop) => {
                    let Some(id) = r.instance.clone() else {
                        continue;
                    };
                    if stop || spent {
                        let code =
                            orchestrate::session_stop(p, &id, orchestrate::STOP_GRACE).await?;
                        Some(Progress {
                            phase: Phase::Ended,
                            instance: Some(id),
                            exit_code: code,
                            detail: if stop {
                                "stopped".into()
                            } else {
                                "stopped: the monthly compute allowance is used".into()
                            },
                        })
                    } else {
                        match orchestrate::session_poll(p, &id).await? {
                            SessionState::Running => None,
                            SessionState::Ended(code) => {
                                p.delete(&id).await?;
                                Some(Progress {
                                    phase: Phase::Ended,
                                    instance: Some(id),
                                    exit_code: Some(code),
                                    detail: String::new(),
                                })
                            }
                            SessionState::Gone(why) => Some(Progress {
                                phase: Phase::Failed,
                                instance: Some(id),
                                exit_code: None,
                                detail: format!("its instance is {why}"),
                            }),
                        }
                    }
                }
            };
            if let Some(progress) = next {
                self.mark(p, &e.entry, &progress).await?;
                did.push(format!(
                    "{name}: {:?}{}{}",
                    progress.phase,
                    progress
                        .instance
                        .as_deref()
                        .map(|i| format!(" on {i}"))
                        .unwrap_or_default(),
                    if progress.detail.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", progress.detail)
                    }
                ));
            }
        }
        Ok(did)
    }
}

/// The router's model name must be one word the driver file can carry.
pub fn check_model(model: &str) -> Result<(), String> {
    if !model.is_empty()
        && model
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':'))
    {
        Ok(())
    } else {
        Err(format!("{model:?} is not a model name"))
    }
}

/// The provider's region names are lowercase words.
pub fn check_region(region: &str) -> Result<(), String> {
    if !region.is_empty() && region.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
        Ok(())
    } else {
        Err(format!("{region:?} is not a region"))
    }
}

/// The relay is checked once, before anything is made.
pub fn check_relay(relay: &str) -> Result<(), String> {
    roles::relay_host(relay)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use han_cloud::memory::{Memory, ok};
    use han_cloud::roles::{CREDENTIAL_ENV, ISOLATION_ENV, SESSION_MODEL_KEY};
    use han_registry::HostSpec;

    use super::*;
    use crate::cloud::queue::{Request, tests::spec};

    const SEED: &str = "0101010101010101010101010101010101010101010101010101010101010101";

    fn broker(person: &str) -> Broker {
        Broker {
            person: person.into(),
            relay: "https://relay.example/".into(),
            region: "us".into(),
            model: "default".into(),
            budget_micros: 2_000_000,
            extra_hosts: vec![],
            allowance: None,
        }
    }

    /// A person instance whose queue is `queue` (shared, so marks show up in the next listing).
    fn person_double(queue: Arc<Mutex<Vec<Entry>>>, exit: Arc<Mutex<Option<i32>>>) -> Memory {
        Memory::with_responder(move |_, cmd| {
            if cmd.starts_with("han cloud local list") {
                return Some(ok(&serde_json::to_string(&*queue.lock().unwrap()).unwrap()));
            }
            if let Some(rest) = cmd.strip_prefix("han cloud local mark ") {
                let entry = rest
                    .split("--entry '")
                    .nth(1)?
                    .split('\'')
                    .next()?
                    .to_owned();
                let json = rest.split("--progress '").nth(1)?.trim_end_matches('\'');
                let progress: Progress = serde_json::from_str(json).ok()?;
                let mut q = queue.lock().unwrap();
                let e = q.iter_mut().find(|e| e.entry == entry)?;
                e.progress = Some(progress);
                return Some(ok(""));
            }
            if cmd.starts_with("cat '/home/node/.han/person/") {
                return Some(ok(SEED));
            }
            if cmd.starts_with("cat '/home/node/.han/session/host.exit'") {
                return Some(ok(&exit
                    .lock()
                    .unwrap()
                    .map(|c| c.to_string())
                    .unwrap_or_default()));
            }
            None
        })
    }

    fn queued(name: &str) -> Entry {
        Entry {
            entry: crate::cloud::queue::entry_name(name),
            request: Request {
                name: name.into(),
                spec: spec(),
                key_file:
                    "/home/node/.han/person/agents/coder/keys/agent-coder-lars-1.han.home.arpa.key"
                        .into(),
                at_ms: 0,
            },
            progress: None,
            stop: false,
        }
    }

    #[tokio::test]
    async fn a_queued_session_runs_on_its_own_instance_and_is_deleted_when_it_ends() {
        let queue = Arc::new(Mutex::new(vec![queued(
            "host-@coder:lars-1.han.home.arpa#t1",
        )]));
        let exit = Arc::new(Mutex::new(None));
        let m = person_double(queue.clone(), exit.clone());
        let person = m
            .create(&han_cloud::InstanceSpec::sandbox(
                "person",
                han_cloud::Network::AllowAll,
            ))
            .await
            .unwrap()
            .id;
        let b = broker(&person);
        let did = b.once(&m).await.unwrap();
        assert_eq!(did.len(), 1, "{did:?}");
        let session = queue.lock().unwrap()[0]
            .progress
            .clone()
            .unwrap()
            .instance
            .unwrap();
        assert_ne!(session, person);
        // its instance: the instance backend, no credential, its own budget
        let made = m.spec(&session).unwrap();
        assert_eq!(made.env.keys().collect::<Vec<_>>(), [ISOLATION_ENV]);
        for name in CREDENTIAL_ENV {
            assert!(!made.env.contains_key(*name));
        }
        assert_eq!(made.budget_micros, Some(2_000_000));
        // its files: the rewritten spec, the agent's key, the router driver; nothing else of the person's
        let files = m.files(&session);
        let host: HostSpec = serde_json::from_slice(&files[SESSION_SPEC]).unwrap();
        assert_eq!(host.sandbox.backend, "instance");
        assert_eq!(
            host.proxy.model_key_file.as_deref(),
            Some(std::path::Path::new(SESSION_MODEL_KEY))
        );
        assert_eq!(host.relay, "https://relay.example/");
        assert_eq!(
            files["/home/node/.han/session/keys/keys/agent-coder-lars-1.han.home.arpa.key"],
            SEED.as_bytes()
        );
        let driver: serde_json::Value = serde_json::from_slice(&files[SESSION_DRIVER]).unwrap();
        assert_eq!(
            driver["credentials"]["provider_base"],
            format!("https://{}/v1", han_cloud::memory::ROUTER_HOST)
        );
        for (path, contents) in &files {
            let text = String::from_utf8_lossy(contents);
            for name in CREDENTIAL_ENV {
                assert!(!text.contains(name), "{name} in {path}");
            }
        }
        // still running: nothing to do
        assert!(b.once(&m).await.unwrap().is_empty());
        // the host ends: the instance is deleted and the node is told
        *exit.lock().unwrap() = Some(0);
        b.once(&m).await.unwrap();
        assert_eq!(m.deleted(), [session]);
        let p = queue.lock().unwrap()[0].progress.clone().unwrap();
        assert_eq!((p.phase, p.exit_code), (Phase::Ended, Some(0)));
        assert!(
            b.once(&m).await.unwrap().is_empty(),
            "an ended session is left alone"
        );
    }

    #[tokio::test]
    async fn a_stop_ends_the_session_and_a_bad_request_fails_with_its_reason() {
        let mut bad = queued("host-@other:lars-1.han.home.arpa");
        bad.request.spec.harness.name = "claude".into();
        let queue = Arc::new(Mutex::new(vec![
            queued("host-@coder:lars-1.han.home.arpa#t1"),
            bad,
        ]));
        let exit = Arc::new(Mutex::new(None));
        let m = person_double(queue.clone(), exit.clone());
        let person = m
            .create(&han_cloud::InstanceSpec::sandbox(
                "person",
                han_cloud::Network::AllowAll,
            ))
            .await
            .unwrap()
            .id;
        let b = broker(&person);
        b.once(&m).await.unwrap();
        let failed = queue.lock().unwrap()[1].progress.clone().unwrap();
        assert_eq!(failed.phase, Phase::Failed);
        assert!(failed.detail.contains("pi"), "{}", failed.detail);
        assert_eq!(m.ids().len(), 2, "the bad request made no instance");
        let session = queue.lock().unwrap()[0]
            .progress
            .clone()
            .unwrap()
            .instance
            .unwrap();
        queue.lock().unwrap()[0].stop = true;
        *exit.lock().unwrap() = Some(130);
        b.once(&m).await.unwrap();
        assert_eq!(m.deleted(), [session]);
        let p = queue.lock().unwrap()[0].progress.clone().unwrap();
        assert_eq!((p.phase, p.exit_code), (Phase::Ended, Some(130)));
    }

    static CLOCK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn clock() -> u64 {
        CLOCK.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[tokio::test]
    async fn a_used_allowance_stops_running_sessions_and_holds_queued_ones_until_next_month() {
        const JAN_1_2026: u64 = 1_767_225_600;
        CLOCK.store(JAN_1_2026 + 86_400, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("han-allowance-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let queue = Arc::new(Mutex::new(vec![queued(
            "host-@coder:lars-1.han.home.arpa#t1",
        )]));
        let exit = Arc::new(Mutex::new(None));
        let m = person_double(queue.clone(), exit.clone());
        let person = m
            .create(&han_cloud::InstanceSpec::sandbox(
                "person",
                han_cloud::Network::AllowAll,
            ))
            .await
            .unwrap()
            .id;
        let mut b = broker(&person);
        b.allowance = Some(Allowance {
            secs_per_month: 3600,
            ledger: dir.join("usage.json"),
            now: clock,
        });
        b.once(&m).await.unwrap();
        let first = queue.lock().unwrap()[0].progress.clone().unwrap();
        assert_eq!(first.phase, Phase::Running);
        queue
            .lock()
            .unwrap()
            .push(queued("host-@coder:lars-1.han.home.arpa#t2"));
        // an hour later the month's allowance is used: the running one is stopped, the queued one waits
        CLOCK.fetch_add(3600, std::sync::atomic::Ordering::SeqCst);
        *exit.lock().unwrap() = Some(143);
        let did = b.once(&m).await.unwrap();
        let q = queue.lock().unwrap().clone();
        assert_eq!(
            q[0].progress.as_ref().unwrap().phase,
            Phase::Ended,
            "{did:?}"
        );
        assert!(q[0].progress.as_ref().unwrap().detail.contains("allowance"));
        assert!(q[1].progress.is_none(), "{did:?}");
        assert!(did.iter().any(|l| l.contains("waiting")), "{did:?}");
        // a restart of the broker keeps the month's use
        assert!(
            b.once(&m)
                .await
                .unwrap()
                .iter()
                .any(|l| l.contains("waiting"))
        );
        // the next month, the queued one starts
        CLOCK.fetch_add(40 * 86_400, std::sync::atomic::Ordering::SeqCst);
        b.once(&m).await.unwrap();
        assert_eq!(
            queue.lock().unwrap()[1].progress.as_ref().unwrap().phase,
            Phase::Running
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn months_are_utc_calendar_months() {
        assert_eq!(month_of(0), "1970-01");
        assert_eq!(month_of(1_767_225_600 - 1), "2025-12");
        assert_eq!(month_of(1_767_225_600), "2026-01");
        assert_eq!(month_of(1_772_323_200), "2026-03"); // 2026-03-01
    }

    #[test]
    fn names_and_checks() {
        assert_eq!(
            instance_name("host__coder-ab12"),
            "han-session-host--coder-ab12"
        );
        assert!(check_model("anthropic/claude-sonnet-4.5").is_ok());
        assert!(check_model("a b").is_err());
        assert!(check_region("us").is_ok() && check_region("US").is_err());
        assert!(check_relay("n0").is_err());
        assert!(is_seed(SEED) && !is_seed("zz"));
    }
}
