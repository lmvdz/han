//! The cloud session queue in a person's node data: `<data>/cloud/sessions/<entry>/`. The node's
//! [`CloudSpawner`](super::spawner::CloudSpawner) leaves one `request.json` per session it is asked to start
//! (the host spec, which holds no secret, and where the agent's key file is) and a `stop` file to end one; the
//! broker (`han cloud sessions serve`, the only holder of the provider key) answers in `progress.json`. The node
//! never talks to the provider and the broker never reaches the node's API: files on the person's own disk,
//! read and written over the provider's exec, are the whole interface.

use std::path::{Path, PathBuf};

use han_registry::HostSpec;
use serde::{Deserialize, Serialize};

const REQUEST: &str = "request.json";
const PROGRESS: &str = "progress.json";
const STOP: &str = "stop";

/// A session the node asked for. A member of a later version is ignored (G5); the host spec inside is an
/// instruction and stays closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    /// The role's name (`host-<agent>#<work>`).
    pub name: String,
    /// The host spec as the node made it (paths of the person's instance; the broker rewrites them).
    pub spec: HostSpec,
    /// The agent's key file on the person's instance.
    pub key_file: PathBuf,
    /// When it was asked for, in milliseconds since the epoch.
    pub at_ms: u64,
}

/// Where a session stands, as the broker says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Its instance runs `han host`.
    Running,
    /// `han host` ended (or was stopped) and the instance is deleted.
    Ended,
    /// It could not start, or its instance was lost.
    Failed,
}

/// The broker's answer to a request. A member of a later version is ignored (G5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    /// The phase.
    pub phase: Phase,
    /// The session's instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// `han host`'s exit code, when it ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// What happened, in words.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// One queued session with everything known of it. A member of a later version is ignored (G5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    /// The entry's directory name.
    pub entry: String,
    /// The request.
    pub request: Request,
    /// The broker's answer, once it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<Progress>,
    /// The node asked for it to stop.
    #[serde(default)]
    pub stop: bool,
}

impl Entry {
    /// Whether the session is over (ended or failed).
    pub fn over(&self) -> bool {
        self.progress
            .as_ref()
            .is_some_and(|p| matches!(p.phase, Phase::Ended | Phase::Failed))
    }
}

/// The queue's directory in the node data `data`.
pub fn queue_dir(data: &Path) -> PathBuf {
    data.join("cloud").join("sessions")
}

/// The entry directory name of the role `name`: readable, and distinct for distinct names.
pub fn entry_name(name: &str) -> String {
    let readable: String = han_registry::agents::safe_name(name)
        .chars()
        .take(48)
        .collect();
    format!(
        "{readable}-{}",
        &han_core::ids::sha256_hex(name.as_bytes())[..8]
    )
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(tmp, path)
}

/// Queues `request`, replacing an entry of the same name that is over.
pub fn enqueue(data: &Path, request: &Request) -> std::io::Result<()> {
    let dir = queue_dir(data).join(entry_name(&request.name));
    if dir.exists() {
        std::fs::remove_dir_all(&dir)?;
    }
    std::fs::create_dir_all(&dir)?;
    write_atomic(
        &dir.join(REQUEST),
        &serde_json::to_vec_pretty(request).map_err(std::io::Error::other)?,
    )
}

/// The entry of the role `name`, if there is one.
pub fn find(data: &Path, name: &str) -> Option<Entry> {
    read_entry(&queue_dir(data).join(entry_name(name)))
}

fn read_entry(dir: &Path) -> Option<Entry> {
    let request: Request = serde_json::from_slice(&std::fs::read(dir.join(REQUEST)).ok()?).ok()?;
    let progress = std::fs::read(dir.join(PROGRESS))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    Some(Entry {
        entry: dir.file_name()?.to_string_lossy().into_owned(),
        request,
        progress,
        stop: dir.join(STOP).exists(),
    })
}

/// Every entry, by entry name. An entry that does not read is skipped.
pub fn list(data: &Path) -> Vec<Entry> {
    let Ok(dirs) = std::fs::read_dir(queue_dir(data)) else {
        return Vec::new();
    };
    let mut out: Vec<Entry> = dirs
        .filter_map(Result::ok)
        .filter_map(|d| read_entry(&d.path()))
        .collect();
    out.sort_by(|a, b| a.entry.cmp(&b.entry));
    out
}

/// Records the broker's answer for the entry `entry`.
pub fn mark(data: &Path, entry: &str, progress: &Progress) -> std::io::Result<()> {
    if entry.is_empty() || entry.contains(['/', '\\']) || entry.starts_with('.') {
        return Err(std::io::Error::other(format!("not an entry: {entry}")));
    }
    let dir = queue_dir(data).join(entry);
    if !dir.join(REQUEST).is_file() {
        return Err(std::io::Error::other(format!("no queued session {entry}")));
    }
    write_atomic(
        &dir.join(PROGRESS),
        &serde_json::to_vec_pretty(progress).map_err(std::io::Error::other)?,
    )
}

/// Asks for the session of the role `name` to stop.
pub fn request_stop(data: &Path, name: &str) -> std::io::Result<()> {
    std::fs::write(queue_dir(data).join(entry_name(name)).join(STOP), b"")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn spec() -> HostSpec {
        serde_json::from_value(serde_json::json!({
            "space": "s1", "agent": "@coder:lars-1.han.home.arpa",
            "harness": {"name": "pi"},
            "home": {"server": "lars-1.han.home.arpa"},
            "work": {"repo": "github:lmvdz/han-journey"},
            "dirs": {"state": "/home/node/.han/person/agents/coder", "keys": "/home/node/.han/person/agents/coder",
                     "login": "/home/node/.han/person/agents/coder/login"}
        }))
        .unwrap()
    }

    #[test]
    fn a_request_is_queued_answered_stopped_and_replaced_once_over() {
        let dir = tempfile::tempdir().unwrap();
        let request = Request {
            name: "host-@coder:lars-1.han.home.arpa#t1".into(),
            spec: spec(),
            key_file: "/k".into(),
            at_ms: 1,
        };
        enqueue(dir.path(), &request).unwrap();
        let e = find(dir.path(), &request.name).unwrap();
        assert_eq!((e.progress.clone(), e.stop, e.over()), (None, false, false));
        assert_ne!(entry_name("a#1"), entry_name("a_1"), "names stay distinct");
        let running = Progress {
            phase: Phase::Running,
            instance: Some("i1".into()),
            exit_code: None,
            detail: String::new(),
        };
        mark(dir.path(), &e.entry, &running).unwrap();
        assert!(mark(dir.path(), "../x", &running).is_err());
        assert!(mark(dir.path(), "nothing", &running).is_err());
        request_stop(dir.path(), &request.name).unwrap();
        let listed = list(dir.path());
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].progress.as_ref(), Some(&running));
        assert!(listed[0].stop);
        // the JSON the broker reads round-trips
        let text = serde_json::to_string(&listed).unwrap();
        assert_eq!(serde_json::from_str::<Vec<Entry>>(&text).unwrap(), listed);
        mark(
            dir.path(),
            &e.entry,
            &Progress {
                phase: Phase::Ended,
                instance: Some("i1".into()),
                exit_code: Some(0),
                detail: String::new(),
            },
        )
        .unwrap();
        assert!(find(dir.path(), &request.name).unwrap().over());
        enqueue(dir.path(), &request).unwrap();
        let again = find(dir.path(), &request.name).unwrap();
        assert!(again.progress.is_none() && !again.stop);
    }
}
