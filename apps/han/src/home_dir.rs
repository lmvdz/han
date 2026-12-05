//! Where a person's HAN lives on this machine by default: the data directory of `han up`, `han mcp`,
//! `han invite` and `han join` (node keys, `node.db`, `up.json`, `node.log`).
//!
//! * Windows: `%LOCALAPPDATA%\han\me`
//! * macOS: `~/Library/Application Support/han/me`
//! * Linux and others: `${XDG_DATA_HOME:-~/.local/share}/han/me`
//!
//! `HAN_DATA` overrides it, as `--data` does on each command.

use std::path::PathBuf;

/// The person's data directory: `HAN_DATA` if set, else the platform default above. Always absolute when the
/// platform's base directory is known (relative `HAN_DATA` is made absolute against the current directory).
pub fn person_data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("HAN_DATA").filter(|d| !d.is_empty()) {
        let d = PathBuf::from(d);
        return std::path::absolute(&d).unwrap_or(d);
    }
    base_dir().join("han").join("me")
}

fn env_dir(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn home() -> PathBuf {
    env_dir("HOME")
        .or_else(|| env_dir("USERPROFILE"))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn base_dir() -> PathBuf {
    if cfg!(windows) {
        env_dir("LOCALAPPDATA").unwrap_or_else(|| home().join("AppData").join("Local"))
    } else if cfg!(target_os = "macos") {
        home().join("Library").join("Application Support")
    } else {
        env_dir("XDG_DATA_HOME").unwrap_or_else(|| home().join(".local").join("share"))
    }
}
