//! `han node install-service`, `han up` and `han node status`: the node as a per-user background service that
//! starts at logon, with no admin rights.
//!
//! * Windows: a scheduled task `HAN Node` for the current user, triggered at logon (`Register-ScheduledTask`
//!   works for your own tasks without elevation), restarted if it fails.
//! * Linux: a systemd user unit `han-node.service` in `~/.config/systemd/user`. For it to run without a login
//!   session, an admin runs `loginctl enable-linger <user>` once.
//! * macOS: a LaunchAgent `net.han.node` in `~/Library/LaunchAgents`, loaded with `launchctl bootstrap
//!   gui/<uid>`, restarted if it fails; it logs to `node.log` in the node's data directory.

use han_proc::NoWindow as _;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The scheduled task's name.
pub const TASK_NAME: &str = "HAN Node";

/// The systemd user unit's name.
pub const UNIT_NAME: &str = "han-node.service";

/// The launchd label of the macOS LaunchAgent.
pub const LAUNCHD_LABEL: &str = "net.han.node";

/// What the service runs: `<exe> node <args>`.
pub struct Spec {
    /// The `han` executable.
    pub exe: PathBuf,
    /// The arguments of `han node`.
    pub args: Vec<String>,
}

/// A command-line argument as the Windows command line takes it.
fn win_quote(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_owned();
    }
    format!("\"{}\"", a.replace('"', "\\\""))
}

/// A word of a systemd `ExecStart=` line.
fn unit_quote(a: &str) -> String {
    let a = a.replace('%', "%%").replace('$', "$$");
    if !a.is_empty() && !a.contains([' ', '\t', '"', '\\', '\'']) {
        return a;
    }
    format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The PowerShell that registers the task for the current user and optionally starts it.
pub fn windows_script(spec: &Spec, start: bool) -> String {
    let arguments = std::iter::once("node".to_owned())
        .chain(spec.args.iter().cloned())
        .map(|a| win_quote(&a))
        .collect::<Vec<_>>()
        .join(" ");
    let ps = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let mut script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         $a = New-ScheduledTaskAction -Execute {exe} -Argument {arguments}\n\
         $t = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME\n\
         $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries \
         -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 5 \
         -RestartInterval (New-TimeSpan -Minutes 1)\n\
         Register-ScheduledTask -TaskName {name} -Action $a -Trigger $t -Settings $s -Force | Out-Null\n",
        exe = ps(&spec.exe.to_string_lossy()),
        arguments = ps(&arguments),
        name = ps(TASK_NAME),
    );
    if start {
        script.push_str(&format!(
            "Start-ScheduledTask -TaskName {}\n",
            ps(TASK_NAME)
        ));
    }
    script
}

/// The text of the systemd user unit.
pub fn unit_text(spec: &Spec, description: &str) -> String {
    let exec = std::iter::once(spec.exe.to_string_lossy().into_owned())
        .chain(std::iter::once("node".to_owned()))
        .chain(spec.args.iter().cloned())
        .map(|a| unit_quote(&a))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "[Unit]\nDescription=HAN node ({description})\nAfter=network-online.target\n\n\
         [Service]\nExecStart={exec}\nRestart=on-failure\nRestartSec=5\n\n\
         [Install]\nWantedBy=default.target\n"
    )
}

/// Where the user unit goes.
pub fn unit_path() -> Result<PathBuf, String> {
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(x) if !x.is_empty() => PathBuf::from(x),
        _ => PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?).join(".config"),
    };
    Ok(base.join("systemd").join("user").join(UNIT_NAME))
}

fn run(program: &str, args: &[&str]) -> Result<std::process::Output, String> {
    Command::new(program)
        .no_window()
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))
}

/// Escapes text for a plist `<string>`.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Where the node logs under launchd: `node.log` in its `--data` directory, when the arguments name one.
fn launchd_log(spec: &Spec) -> Option<PathBuf> {
    let i = spec.args.iter().position(|a| a == "--data")?;
    spec.args.get(i + 1).map(|d| Path::new(d).join("node.log"))
}

/// The text of the macOS LaunchAgent.
pub fn plist_text(spec: &Spec) -> String {
    let args = std::iter::once(spec.exe.to_string_lossy().into_owned())
        .chain(std::iter::once("node".to_owned()))
        .chain(spec.args.iter().cloned())
        .map(|a| format!("    <string>{}</string>\n", xml_escape(&a)))
        .collect::<String>();
    let log = launchd_log(spec)
        .map(|l| {
            let l = xml_escape(&l.to_string_lossy());
            format!(
                "  <key>StandardOutPath</key>\n  <string>{l}</string>\n  \
                 <key>StandardErrorPath</key>\n  <string>{l}</string>\n"
            )
        })
        .unwrap_or_default();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n  \
         <key>Label</key>\n  <string>{LAUNCHD_LABEL}</string>\n  \
         <key>ProgramArguments</key>\n  <array>\n{args}  </array>\n  \
         <key>RunAtLoad</key>\n  <true/>\n  \
         <key>KeepAlive</key>\n  <dict>\n    <key>SuccessfulExit</key>\n    <false/>\n  </dict>\n  \
         <key>ProcessType</key>\n  <string>Background</string>\n\
         {log}</dict>\n</plist>\n"
    )
}

/// Where the LaunchAgent goes.
pub fn plist_path() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist")))
}

/// The launchd domain of the current user's GUI session: `gui/<uid>`.
fn gui_domain() -> Result<String, String> {
    let out = run("id", &["-u"])?;
    let uid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !out.status.success() || uid.is_empty() {
        return Err("id -u: no user id".into());
    }
    Ok(format!("gui/{uid}"))
}

/// Writes the LaunchAgent and, with `start`, (re)loads it so launchd starts the node now.
fn launchd_install(spec: &Spec, start: bool, dry_run: bool) -> Result<String, String> {
    let text = plist_text(spec);
    if dry_run {
        return Ok(text);
    }
    let path = plist_path()?;
    for dir in [path.parent(), launchd_log(spec).as_deref().and_then(Path::parent)]
        .into_iter()
        .flatten()
    {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    if start {
        let domain = gui_domain()?;
        // An older copy may be loaded: unload it first (an error here only means there was none).
        let _ = run("launchctl", &["bootout", &format!("{domain}/{LAUNCHD_LABEL}")]);
        let plist = path.to_string_lossy();
        let mut tries = 0;
        loop {
            let out = run("launchctl", &["bootstrap", &domain, &plist])?;
            if out.status.success() {
                break;
            }
            // `bootout` finishes asynchronously; `bootstrap` fails until it has.
            tries += 1;
            if tries == 10 {
                return Err(format!(
                    "launchctl bootstrap {domain} {plist}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
    }
    Ok(format!(
        "{} installed; launchd starts the node at login{}",
        path.display(),
        if start { " (started now)" } else { "" }
    ))
}

/// Installs the service for the current user. With `dry_run` it only returns what it would do.
pub fn install(
    spec: &Spec,
    description: &str,
    start: bool,
    dry_run: bool,
) -> Result<String, String> {
    if cfg!(windows) {
        let script = windows_script(spec, start);
        if dry_run {
            return Ok(script);
        }
        let out = run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        )?;
        if !out.status.success() {
            return Err(format!(
                "registering the scheduled task failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(format!(
            "scheduled task \"{TASK_NAME}\" will start the node at logon{}",
            if start { " (started now)" } else { "" }
        ))
    } else if cfg!(target_os = "linux") {
        let text = unit_text(spec, description);
        if dry_run {
            return Ok(text);
        }
        let path = unit_path()?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut steps: Vec<Vec<&str>> = vec![vec!["--user", "daemon-reload"]];
        steps.push(if start {
            vec!["--user", "enable", "--now", UNIT_NAME]
        } else {
            vec!["--user", "enable", UNIT_NAME]
        });
        for step in steps {
            let out = run("systemctl", &step)?;
            if !out.status.success() {
                return Err(format!(
                    "systemctl {}: {}",
                    step.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }
        Ok(format!(
            "{} installed; it starts with your session (for a headless runner an admin runs `loginctl enable-linger $USER` once)",
            path.display()
        ))
    } else if cfg!(target_os = "macos") {
        launchd_install(spec, start, dry_run)
    } else {
        Err("install-service is for Windows, Linux and macOS".into())
    }
}

/// Removes the service.
pub fn uninstall() -> Result<String, String> {
    if cfg!(windows) {
        let script = format!(
            "Unregister-ScheduledTask -TaskName '{TASK_NAME}' -Confirm:$false -ErrorAction Stop"
        );
        let out = run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        )?;
        if out.status.success() {
            Ok(format!("scheduled task \"{TASK_NAME}\" removed"))
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
        }
    } else if cfg!(target_os = "macos") {
        let path = plist_path()?;
        if let Ok(domain) = gui_domain() {
            let _ = run("launchctl", &["bootout", &format!("{domain}/{LAUNCHD_LABEL}")]);
        }
        let _ = std::fs::remove_file(&path);
        Ok(format!("{} removed", path.display()))
    } else {
        let _ = run("systemctl", &["--user", "disable", "--now", UNIT_NAME]);
        let path = unit_path()?;
        let _ = std::fs::remove_file(&path);
        let _ = run("systemctl", &["--user", "daemon-reload"]);
        Ok(format!("{} removed", path.display()))
    }
}

/// How the background service stands, if there is one: a line for `han node status`.
pub fn service_state() -> String {
    if cfg!(windows) {
        let script = format!("(Get-ScheduledTask -TaskName '{TASK_NAME}' -ErrorAction Stop).State");
        match run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        ) {
            Ok(o) if o.status.success() => format!(
                "scheduled task \"{TASK_NAME}\": {}",
                String::from_utf8_lossy(&o.stdout).trim()
            ),
            _ => format!("no scheduled task \"{TASK_NAME}\" (han node install-service)"),
        }
    } else if cfg!(target_os = "macos") {
        let Ok(domain) = gui_domain() else {
            return "launchctl is not available".into();
        };
        match run("launchctl", &["print", &format!("{domain}/{LAUNCHD_LABEL}")]) {
            Ok(o) if o.status.success() => {
                let out = String::from_utf8_lossy(&o.stdout);
                let state = out
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("state = "))
                    .unwrap_or("loaded");
                format!("LaunchAgent {LAUNCHD_LABEL}: {state}")
            }
            _ => format!("no LaunchAgent {LAUNCHD_LABEL} (han node install-service)"),
        }
    } else {
        match run("systemctl", &["--user", "is-active", UNIT_NAME]) {
            Ok(o) => {
                let s = String::from_utf8_lossy(&o.stdout).trim().to_owned();
                if s.is_empty() {
                    format!("no user unit {UNIT_NAME} (han node install-service)")
                } else {
                    format!("user unit {UNIT_NAME}: {s}")
                }
            }
            Err(_) => "systemd is not available".into(),
        }
    }
}

/// The `han` executable path to put in the service.
pub fn current_exe() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| e.to_string())
}

/// Makes `p` absolute, so a service started from another directory finds the same files.
pub fn absolute(p: &Path) -> PathBuf {
    std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> Spec {
        Spec {
            exe: PathBuf::from(r"C:\Program Files\han\han.exe"),
            args: vec![
                "--actor".into(),
                "@lars:han.example".into(),
                "--data".into(),
                r"C:\Users\Lars\han data".into(),
            ],
        }
    }

    #[test]
    fn the_windows_task_runs_at_logon_for_the_current_user_without_admin() {
        let s = windows_script(&spec(), true);
        assert!(
            s.contains("New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME"),
            "{s}"
        );
        assert!(s.contains("Register-ScheduledTask -TaskName 'HAN Node'"));
        // no principal with elevated rights, no SYSTEM
        assert!(!s.contains("-RunLevel") && !s.contains("SYSTEM"));
        assert!(s.contains(r#"-Execute 'C:\Program Files\han\han.exe'"#));
        assert!(
            s.contains(
                r#"-Argument 'node --actor @lars:han.example --data "C:\Users\Lars\han data"'"#
            ),
            "{s}"
        );
        assert!(s.contains("Start-ScheduledTask"));
        assert!(!windows_script(&spec(), false).contains("Start-ScheduledTask"));
    }

    #[test]
    fn the_user_unit_restarts_the_node_and_quotes_its_paths() {
        let u = unit_text(
            &Spec {
                exe: PathBuf::from("/usr/local/bin/han"),
                args: vec![
                    "--data".into(),
                    "/home/l/han data".into(),
                    "--actor".into(),
                    "@l:h".into(),
                ],
            },
            "@l:h",
        );
        assert!(
            u.contains(
                r#"ExecStart=/usr/local/bin/han node --data "/home/l/han data" --actor @l:h"#
            ),
            "{u}"
        );
        assert!(u.contains("Restart=on-failure"));
        assert!(u.contains("WantedBy=default.target"));
        assert!(!u.contains("User="), "a user unit runs as its user");
        assert_eq!(unit_quote("50%"), "50%%");
    }

    #[test]
    fn the_launch_agent_restarts_the_node_logs_to_its_data_and_escapes_its_args() {
        let p = plist_text(&Spec {
            exe: PathBuf::from("/Applications/han & co/han"),
            args: vec![
                "--actor".into(),
                "@l:p2p.han.arpa".into(),
                "--data".into(),
                "/Users/l/han <me>".into(),
            ],
        });
        assert!(
            p.contains(
                "    <string>/Applications/han &amp; co/han</string>\n    <string>node</string>\n"
            ),
            "{p}"
        );
        let log = Path::new("/Users/l/han <me>").join("node.log");
        let log = xml_escape(&log.to_string_lossy());
        assert!(p.contains(&format!("<key>StandardOutPath</key>\n  <string>{log}</string>")), "{p}");
        assert!(p.contains("<key>SuccessfulExit</key>\n    <false/>"));
        assert!(p.contains(&format!("<string>{LAUNCHD_LABEL}</string>")));
    }
}
