//! The supervisor of a cloud person's node (`han node --sessions cloud`): an agent session that works runs on
//! a fresh instance of its own, never on the person's. A start queues the session (see [`super::queue`]) for the
//! broker, which runs it there; the status is what the broker answered; a stop asks the broker to end it.
//! Everything that starts a session on the node (`AgentStart`, a talk request a gatekeeper accepted) goes through
//! here unchanged.
//!
//! The one exception is the person's front door ([`LOCAL_HARNESSES`]): it talks to the person's node through
//! its host endpoint, so it runs beside the node, started by the ordinary local supervisor.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use han_node::supervisor::{RoleSpec, RoleStatus, Supervisor, SupervisorError};

use super::queue::{self, Phase, Request};
use crate::rolenode::{key_dir, key_name};

/// How long a queued session may wait for a broker before the node names it as a problem.
const UNTAKEN: Duration = Duration::from_secs(120);

/// Harnesses that run beside the person's node rather than on an instance of their own: the front door, which
/// works through the node's host endpoint and runs no code of anyone's.
pub const LOCAL_HARNESSES: &[&str] = &["gatekeeper"];

/// The cloud supervisor over the node data `data`, with `local` for the front door.
pub struct CloudSpawner {
    data: PathBuf,
    local: Box<dyn Supervisor>,
}

impl CloudSpawner {
    /// The supervisor of the node whose data is in `data`; `local` starts the front door beside the node.
    pub fn new(data: PathBuf, local: Box<dyn Supervisor>) -> Self {
        CloudSpawner { data, local }
    }

    fn is_local(&self, name: &str) -> bool {
        self.local.status().iter().any(|(n, _)| n == name)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl Supervisor for CloudSpawner {
    fn start(&self, role: RoleSpec) -> Result<(), SupervisorError> {
        if LOCAL_HARNESSES.contains(&role.spec.harness.name.as_str()) {
            return self.local.start(role);
        }
        if role.run_as.is_some() {
            return Err(SupervisorError::Spawn(
                "an agent set to run as an OS user runs on a runner, not on a cloud node".into(),
            ));
        }
        super::session_host_spec(&role.spec, &role.spec.relay)
            .map_err(SupervisorError::SandboxUnavailable)?;
        if queue::find(&self.data, &role.name).is_some_and(|e| !e.over()) {
            return Err(SupervisorError::Running(role.name));
        }
        let key_file =
            key_dir(&role.spec.dirs.keys).join(format!("{}.key", key_name(&role.spec.agent)));
        if !key_file.is_file() {
            return Err(SupervisorError::Spawn(format!(
                "the key of {} is not in a key file ({}): a cloud node keeps keys in files (--file-keys)",
                role.spec.agent,
                key_file.display()
            )));
        }
        queue::enqueue(
            &self.data,
            &Request {
                name: role.name,
                spec: role.spec,
                key_file,
                at_ms: now_ms(),
            },
        )
        .map_err(|e| SupervisorError::Spawn(format!("queueing the session: {e}")))
    }

    fn stop(&self, name: &str) -> Result<(), SupervisorError> {
        if self.is_local(name) {
            return self.local.stop(name);
        }
        match queue::find(&self.data, name) {
            Some(e) if !e.over() => queue::request_stop(&self.data, name)
                .map_err(|e| SupervisorError::Spawn(format!("asking the broker to stop: {e}"))),
            _ => Err(SupervisorError::NotRunning(name.to_owned())),
        }
    }

    fn status(&self) -> Vec<(String, RoleStatus)> {
        let mut out = self.local.status();
        out.extend(queue::list(&self.data).into_iter().map(|e| {
            let status = match &e.progress {
                Some(p) if p.phase == Phase::Ended => RoleStatus::Exited(p.exit_code),
                Some(p) if p.phase == Phase::Failed => RoleStatus::Exited(None),
                _ => RoleStatus::Running,
            };
            (e.request.name, status)
        }));
        out
    }

    fn problems(&self) -> Vec<String> {
        let now = now_ms();
        let untaken = u64::try_from(UNTAKEN.as_millis()).unwrap_or(u64::MAX);
        let mut out = self.local.problems();
        out.extend(queue::list(&self.data).into_iter().filter_map(|e| match &e.progress {
            None if now.saturating_sub(e.request.at_ms) > untaken => Some(format!(
                "no cloud broker has started {} for {} s: run `han cloud sessions serve --person <this instance>` where the provider key is",
                e.request.name,
                now.saturating_sub(e.request.at_ms) / 1000
            )),
            Some(p) if p.phase == Phase::Failed => {
                Some(format!("cloud session {} failed: {}", e.request.name, p.detail))
            }
            _ => None,
        }));
        out
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use han_node::supervisor::NoSupervisor;

    use super::*;
    use crate::cloud::queue::{Progress, tests::spec};

    /// A local supervisor that records what it started and stopped.
    #[derive(Clone, Default)]
    struct Local(Arc<Mutex<Vec<(String, RoleStatus)>>>);

    impl Supervisor for Local {
        fn start(&self, spec: RoleSpec) -> Result<(), SupervisorError> {
            self.0
                .lock()
                .unwrap()
                .push((spec.name, RoleStatus::Running));
            Ok(())
        }

        fn stop(&self, name: &str) -> Result<(), SupervisorError> {
            let mut roles = self.0.lock().unwrap();
            let r = roles
                .iter_mut()
                .find(|(n, _)| n == name)
                .ok_or_else(|| SupervisorError::NotRunning(name.to_owned()))?;
            r.1 = RoleStatus::Exited(Some(0));
            Ok(())
        }

        fn status(&self) -> Vec<(String, RoleStatus)> {
            self.0.lock().unwrap().clone()
        }
    }

    fn role(dir: &std::path::Path) -> RoleSpec {
        let mut s = spec();
        s.dirs.keys = dir.join("agentkeys");
        s.relay = "https://relay.example/".into();
        RoleSpec {
            name: "host-@coder:lars-1.han.home.arpa#t1".into(),
            spec: s,
            run_as: None,
        }
    }

    #[test]
    fn a_start_queues_the_session_and_the_status_follows_the_broker() {
        let dir = tempfile::tempdir().unwrap();
        let sup = CloudSpawner::new(dir.path().to_path_buf(), Box::new(NoSupervisor));
        let r = role(dir.path());
        // no key file: refused before anything is queued
        assert!(matches!(
            sup.start(r.clone()),
            Err(SupervisorError::Spawn(_))
        ));
        assert!(sup.status().is_empty());
        let key = key_dir(&r.spec.dirs.keys).join(format!("{}.key", key_name(&r.spec.agent)));
        std::fs::create_dir_all(key.parent().unwrap()).unwrap();
        std::fs::write(&key, "00".repeat(32)).unwrap();
        sup.start(r.clone()).unwrap();
        assert_eq!(sup.status(), [(r.name.clone(), RoleStatus::Running)]);
        assert!(matches!(
            sup.start(r.clone()),
            Err(SupervisorError::Running(_))
        ));
        sup.stop(&r.name).unwrap();
        assert!(queue::find(dir.path(), &r.name).unwrap().stop);
        let e = queue::find(dir.path(), &r.name).unwrap();
        assert_eq!(e.request.key_file, key);
        queue::mark(
            dir.path(),
            &e.entry,
            &Progress {
                phase: Phase::Ended,
                instance: Some("i".into()),
                exit_code: Some(0),
                detail: String::new(),
            },
        )
        .unwrap();
        assert_eq!(
            sup.status(),
            [(r.name.clone(), RoleStatus::Exited(Some(0)))]
        );
        assert!(matches!(
            sup.stop(&r.name),
            Err(SupervisorError::NotRunning(_))
        ));
        // over: the same role may start again
        sup.start(r.clone()).unwrap();
        assert_eq!(sup.status(), [(r.name, RoleStatus::Running)]);
    }

    #[test]
    fn a_harness_the_cloud_cannot_run_is_refused_and_an_untaken_session_is_a_problem() {
        let dir = tempfile::tempdir().unwrap();
        let sup = CloudSpawner::new(dir.path().to_path_buf(), Box::new(NoSupervisor));
        let mut r = role(dir.path());
        r.spec.harness.name = "claude".into();
        assert!(matches!(
            sup.start(r.clone()),
            Err(SupervisorError::SandboxUnavailable(m)) if m.contains("pi")
        ));
        let mut old = Request {
            name: "host-x".into(),
            spec: role(dir.path()).spec,
            key_file: "/k".into(),
            at_ms: 0,
        };
        queue::enqueue(dir.path(), &old).unwrap();
        assert!(sup.problems()[0].contains("han cloud sessions serve"));
        old.at_ms = now_ms();
        queue::enqueue(dir.path(), &old).unwrap();
        assert!(sup.problems().is_empty());
    }

    #[test]
    fn the_front_door_runs_beside_the_node_and_queues_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::default();
        let sup = CloudSpawner::new(dir.path().to_path_buf(), Box::new(local.clone()));
        let mut gate = role(dir.path());
        gate.name = "host-@gate:lars-1.han.home.arpa".into();
        gate.spec.harness.name = "gatekeeper".into();
        // no key file needed and no queue entry: the local supervisor starts it
        sup.start(gate.clone()).unwrap();
        assert!(queue::list(dir.path()).is_empty());
        assert_eq!(sup.status(), [(gate.name.clone(), RoleStatus::Running)]);
        sup.stop(&gate.name).unwrap();
        assert_eq!(
            local.status(),
            [(gate.name.clone(), RoleStatus::Exited(Some(0)))]
        );
    }
}
