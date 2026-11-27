//! A Linux host of one's own, reached over ssh: each instance is a rootful podman container run by gVisor
//! (`runsc`), on a network of its own, with its egress enforced by the host's nftables
//! (`deploy/ssh-host/setup.sh` prepares the host; docs/cloud.md, "Your own host").
//!
//! * **Isolation.** gVisor's user-space kernel between the instance and the host kernel, as on Agent37. The
//!   container's writable layer is the instance's disk: a restart keeps it, [`ComputeProvider::fork`] commits it
//!   to an image and starts a new instance from that.
//! * **Egress.** Every instance has its own bridge (`hb<id>`). A table `inet han` filters what leaves it, before
//!   podman's own rules: private, shared, loopback, link-local (the cloud metadata service) and multicast
//!   addresses are dropped whatever the list says, so instances reach neither each other nor the host's network;
//!   nothing from an instance reaches the host itself (DNS included, except under `allow-all`). A list allows its
//!   IPv4 ranges on every port and its domains, resolved on the host when the list is set, on HTTPS (443) only;
//!   the instance's `/etc/hosts` (a file of the host's, mounted read-only) names those addresses, since it has no
//!   DNS. Anything else is refused at once. Any bridge without rules of its own is dropped (fail closed), and the
//!   rules are reloaded at boot before podman restarts the instances.
//! * **Access.** Every call is one `ssh <host> sudo -n sh -s` with its script on standard input, so nothing an
//!   instance is given (its environment) appears in a command line on either machine. The ssh key is the
//!   credential; nothing of it is read here.
//!
//! What it does not offer: VMs, disk sizes, a managed model router (so no budget and no session; persons,
//! executors and issuers run) and public HTTPS. Public ports are published on the host and reported at
//! `HAN_SSH_PUBLIC_URL`; a face needs HTTPS in front of them.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher};
use std::net::Ipv4Addr;
use std::process::Stdio;
use std::time::Duration;

use base64::Engine as _;
use han_proc::NoWindow as _;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::roles::sh;
use crate::{
    CloudError, ComputeProvider, ExecOptions, ExecResult, Instance, InstanceSpec, Isolation,
    Network, Platform,
};

/// The ssh destination of the host (`user@host` or a `~/.ssh/config` name).
pub const HOST_ENV: &str = "HAN_SSH_HOST";
/// The host's region name (default [`DEFAULT_REGION`]).
pub const REGION_ENV: &str = "HAN_SSH_REGION";
/// The base URL published ports are reported under (`http://203.0.113.7`); none, no public ports.
pub const PUBLIC_ENV: &str = "HAN_SSH_PUBLIC_URL";
/// The image HAN roles are made from (default [`TEMPLATE`]).
pub const TEMPLATE_ENV: &str = "HAN_SSH_TEMPLATE";
/// The image of an instance that names none (default [`IMAGE`]).
pub const IMAGE_ENV: &str = "HAN_SSH_IMAGE";
/// The region of a host that names none.
pub const DEFAULT_REGION: &str = "local";
/// The HAN template, built by `deploy/ssh-host/setup.sh <han binary>` from `deploy/agent37/Dockerfile`.
pub const TEMPLATE: &str = "localhost/han:latest";
/// The default image (a shell, curl, git and the user `node`), built by `deploy/ssh-host/setup.sh`.
pub const IMAGE: &str = "localhost/han-base:latest";
/// Where the host keeps each instance's files (`<id>/`) and the egress rules.
pub const STATE: &str = "/var/lib/han-ssh-host";
/// Destinations no instance reaches, whatever its list says: this host, private and shared networks (other
/// instances, the host's VPC, a tailnet), link-local (the cloud metadata service), multicast and reserved.
pub const BLOCKED: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/3",
];

const NAME: &str = "ssh";
const TABLE: &str = "inet han";
const MARK: &str = "HAN-SSH-EXIT ";
/// The exit code of a script that found no such instance.
const GONE: i32 = 44;
/// An exec waits for its command as long as Agent37's does.
const EXEC_TIMEOUT: Duration = Duration::from_secs(960);
/// A create may pull its image.
const CALL_TIMEOUT: Duration = Duration::from_secs(900);
const PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Where and how the host is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshConfig {
    /// The ssh destination.
    pub target: String,
    /// The one region the host is.
    pub region: String,
    /// The image of an instance that names none.
    pub image: String,
    /// The image HAN roles are made from.
    pub template: String,
    /// The base URL published ports are reported under.
    pub public_url: Option<String>,
}

impl SshConfig {
    /// A host reached at `target`, with the default images and region.
    pub fn new(target: &str) -> Self {
        SshConfig {
            target: target.to_owned(),
            region: DEFAULT_REGION.to_owned(),
            image: IMAGE.to_owned(),
            template: TEMPLATE.to_owned(),
            public_url: None,
        }
    }

    /// The host named by [`HOST_ENV`] and the other `HAN_SSH_*` variables.
    pub fn from_env() -> Result<Self, CloudError> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let target =
            var(HOST_ENV).ok_or_else(|| CloudError::Io(format!("{HOST_ENV} is not set")))?;
        let mut c = SshConfig::new(target.trim());
        if let Some(r) = var(REGION_ENV) {
            c.region = r;
        }
        if let Some(i) = var(IMAGE_ENV) {
            c.image = i;
        }
        if let Some(t) = var(TEMPLATE_ENV) {
            c.template = t;
        }
        c.public_url = var(PUBLIC_ENV);
        Ok(c)
    }
}

/// A Linux host running instances as gVisor containers.
#[derive(Clone, Debug)]
pub struct SshHost {
    cfg: SshConfig,
}

/// An instance's egress with its domains resolved: what the rules and `/etc/hosts` are made from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "mode")]
pub enum Egress {
    /// The public internet (and DNS through the host).
    All,
    /// Nothing.
    Nothing,
    /// IPv4 ranges on every port, and domains on 443.
    List {
        /// `a.b.c.d/len`.
        ranges: Vec<String>,
        /// Each domain and the addresses it had when the list was set.
        domains: BTreeMap<String, Vec<Ipv4Addr>>,
    },
}

/// What the host keeps of an instance beyond the container: how to make it again (a fork).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    name: String,
    image: String,
    cpu: u32,
    memory_gb: u32,
    ports: Vec<u16>,
}

/// What a script printed and how it ended.
#[derive(Debug, PartialEq, Eq)]
struct Remote {
    code: i32,
    stdout: String,
    stderr: String,
}

fn refused(message: impl Into<String>) -> CloudError {
    CloudError::Provider {
        provider: NAME,
        status: "400".into(),
        message: message.into(),
    }
}

fn gone(id: &str) -> CloudError {
    CloudError::Provider {
        provider: NAME,
        status: "404".into(),
        message: format!("no instance {id}"),
    }
}

fn cut(s: &str) -> String {
    let end = s.char_indices().nth(600).map_or(s.len(), |(i, _)| i);
    s[..end].trim().to_owned()
}

/// A fresh instance id: 12 lowercase hex digits (the bridge `hb<id>` fits Linux's 15).
fn new_id() -> String {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    format!("{:012x}", h.finish() & 0xffff_ffff_ffff)
}

/// Only ids this provider makes reach a script.
fn check_id(id: &str) -> Result<(), CloudError> {
    if id.len() == 12
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(gone(id))
    }
}

fn bridge(id: &str) -> String {
    format!("hb{id}")
}

fn container(id: &str) -> String {
    format!("han-{id}")
}

fn dir(id: &str) -> String {
    format!("{STATE}/{id}")
}

/// An IPv4 address or range, as a range with its host bits cleared.
fn range(s: &str) -> Option<String> {
    let (ip, len) = match s.split_once('/') {
        Some((ip, len)) => (ip, len.parse::<u8>().ok()?),
        None => (s, 32),
    };
    let ip: Ipv4Addr = ip.parse().ok()?;
    if len > 32 {
        return None;
    }
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    Some(format!("{}/{len}", Ipv4Addr::from(u32::from(ip) & mask)))
}

/// A domain name: dotted labels of letters, digits and inner hyphens.
fn is_domain(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// An allow-list split into ranges and domains, every entry checked.
fn classify(list: &[String]) -> Result<(Vec<String>, Vec<String>), CloudError> {
    let mut ranges = BTreeSet::new();
    let mut domains = BTreeSet::new();
    for entry in list {
        let e = entry.trim().to_ascii_lowercase();
        if let Some(r) = range(&e) {
            ranges.insert(r);
        } else if is_domain(&e) {
            domains.insert(e);
        } else {
            return Err(refused(format!(
                "{entry:?} is neither a domain nor an IPv4 address or range"
            )));
        }
    }
    Ok((ranges.into_iter().collect(), domains.into_iter().collect()))
}

/// The script that prints `<domain> <address>` for each IPv4 address the host resolves each domain to.
fn resolve_script(domains: &[String]) -> String {
    let words: Vec<String> = domains.iter().map(|d| sh(d)).collect();
    format!(
        "for d in {}; do getent ahostsv4 \"$d\" | while read -r ip _; do echo \"$d $ip\"; done; done",
        words.join(" ")
    )
}

fn parse_resolved(out: &str, domains: &[String]) -> BTreeMap<String, Vec<Ipv4Addr>> {
    let mut found: BTreeMap<String, BTreeSet<Ipv4Addr>> = domains
        .iter()
        .map(|d| (d.clone(), BTreeSet::new()))
        .collect();
    for line in out.lines() {
        let mut w = line.split_whitespace();
        if let (Some(d), Some(ip)) = (w.next(), w.next())
            && let (Some(set), Ok(ip)) = (found.get_mut(d), ip.parse::<Ipv4Addr>())
        {
            set.insert(ip);
        }
    }
    found
        .into_iter()
        .map(|(d, s)| (d, s.into_iter().collect()))
        .collect()
}

/// The rules every instance's rules hang off: the blocked set, one dispatch map per direction, and a catch-all
/// that drops any HAN bridge without rules of its own. Applying it again changes nothing.
fn base_rules() -> String {
    let blocked = BLOCKED.join(", ");
    format!(
        "add table {TABLE}
add set {TABLE} blocked {{ type ipv4_addr; flags interval; }}
flush set {TABLE} blocked
add element {TABLE} blocked {{ {blocked} }}
add map {TABLE} fwd_out {{ type ifname : verdict; }}
add map {TABLE} fwd_in {{ type ifname : verdict; }}
add map {TABLE} to_host {{ type ifname : verdict; }}
add chain {TABLE} forward {{ type filter hook forward priority -10; policy accept; }}
flush chain {TABLE} forward
add rule {TABLE} forward iifname vmap @fwd_out
add rule {TABLE} forward oifname vmap @fwd_in
add rule {TABLE} forward iifname \"hb*\" drop
add rule {TABLE} forward oifname \"hb*\" drop
add chain {TABLE} input {{ type filter hook input priority -10; policy accept; }}
flush chain {TABLE} input
add rule {TABLE} input iifname vmap @to_host
add rule {TABLE} input iifname \"hb*\" drop
"
    )
}

/// One instance's rules: what may leave its bridge (`o_<id>`), what may come back (`i_<id>`) and what of the
/// host it reaches (`h_<id>`). Applying it replaces the instance's earlier rules in one transaction.
fn instance_rules(id: &str, egress: &Egress) -> String {
    let br = bridge(id);
    let mut r = String::new();
    let mut rule = |chain: &str, body: &str| {
        r.push_str(&format!("add rule {TABLE} {chain}_{id} {body}\n"));
    };
    let mut head = String::new();
    for c in ["o", "i", "h"] {
        head.push_str(&format!(
            "add chain {TABLE} {c}_{id}\nflush chain {TABLE} {c}_{id}\n"
        ));
    }
    rule("o", "meta nfproto ipv6 drop");
    rule("o", "ip daddr @blocked drop");
    match egress {
        Egress::All => rule("o", "accept"),
        Egress::Nothing => {}
        Egress::List { ranges, domains } => {
            if !ranges.is_empty() {
                rule("o", &format!("ip daddr {{ {} }} accept", ranges.join(", ")));
            }
            let ips: BTreeSet<String> = domains
                .values()
                .flatten()
                .map(ToString::to_string)
                .collect();
            if !ips.is_empty() {
                let ips: Vec<String> = ips.into_iter().collect();
                rule(
                    "o",
                    &format!("ip daddr {{ {} }} tcp dport 443 accept", ips.join(", ")),
                );
            }
        }
    }
    rule("o", "reject with icmpx admin-prohibited");
    rule("i", "ct state established,related accept");
    rule("i", "ct status dnat accept");
    rule("i", "drop");
    if *egress == Egress::All {
        rule("h", "udp dport 53 accept");
        rule("h", "tcp dport 53 accept");
    }
    rule("h", "meta l4proto udp reject");
    rule("h", "meta l4proto tcp reject with tcp reset");
    rule("h", "drop");
    let mut out = head;
    out.push_str(&r);
    for (map, c) in [("fwd_out", "o"), ("fwd_in", "i"), ("to_host", "h")] {
        out.push_str(&format!(
            "add element {TABLE} {map} {{ \"{br}\" : jump {c}_{id} }}\n"
        ));
    }
    out
}

/// Removes an instance's rules, whether or not they exist (each is added, then deleted, in one transaction).
fn removal_rules(id: &str) -> String {
    let br = bridge(id);
    let mut out = String::new();
    for c in ["o", "i", "h"] {
        out.push_str(&format!("add chain {TABLE} {c}_{id}\n"));
    }
    for (map, c) in [("fwd_out", "o"), ("fwd_in", "i"), ("to_host", "h")] {
        out.push_str(&format!(
            "add element {TABLE} {map} {{ \"{br}\" : jump {c}_{id} }}\ndelete element {TABLE} {map} {{ \"{br}\" }}\n"
        ));
    }
    for c in ["o", "i", "h"] {
        out.push_str(&format!("delete chain {TABLE} {c}_{id}\n"));
    }
    out
}

/// The instance's `/etc/hosts`: itself, and the addresses of the domains on its list.
fn hosts_file(egress: &Egress) -> String {
    let mut s = String::from("127.0.0.1\tlocalhost\n::1\tlocalhost\n");
    if let Egress::List { domains, .. } = egress {
        for (d, ips) in domains {
            for ip in ips {
                s.push_str(&format!("{ip}\t{d}\n"));
            }
        }
    }
    s
}

/// The `--env-file` of an instance; podman's format takes no line breaks, so a value with one is refused.
fn env_file(env: &BTreeMap<String, String>) -> Result<String, CloudError> {
    let mut s = String::new();
    for (k, v) in env {
        let name_ok = !k.is_empty()
            && !k.starts_with(|c: char| c.is_ascii_digit())
            && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !name_ok || v.contains(['\n', '\r', '\0']) {
            return Err(refused(format!(
                "environment variable {k:?}: a name of letters, digits and _, a value of one line"
            )));
        }
        s.push_str(&format!("{k}={v}\n"));
    }
    Ok(s)
}

/// The shell command that writes `contents` to `path` (base64 in a quoted word, so no byte of it is a token).
fn put(path: &str, contents: &[u8], mode: u32) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(contents);
    format!(
        "printf '%s' {} | base64 -d > {p}.tmp && chmod {mode:o} {p}.tmp && mv {p}.tmp {p}",
        sh(&b64),
        p = sh(path)
    )
}

/// The commands that apply the base rules and `fragment` atomically, under the host's lock.
fn apply_rules(fragment: &str) -> String {
    format!(
        "{base}\nexec 9>{lock}\nflock 9\n{{ cat {STATE}/base.nft; printf '%s' {frag} | base64 -d; }} | nft -f -\nexec 9>&-",
        base = put(&format!("{STATE}/base.nft"), base_rules().as_bytes(), 0o600),
        lock = sh(&format!("{STATE}/lock")),
        frag = sh(&base64::engine::general_purpose::STANDARD.encode(fragment)),
    )
}

/// A host name for the container from the instance's name.
fn hostname(name: &str) -> String {
    let s: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(63)
        .collect();
    let s = s.trim_matches('-');
    if s.is_empty() {
        "han".to_owned()
    } else {
        s.to_owned()
    }
}

fn image_ok(image: &str) -> bool {
    !image.is_empty()
        && image
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/:@-".contains(&b))
}

/// The status of a container, in the contract's words.
fn status_word(podman: &str) -> String {
    match podman.trim() {
        "running" => "running",
        "created" | "configured" | "initialized" => "provisioning",
        "exited" | "stopped" | "stopping" => "stopped",
        "paused" => "sleeping",
        "removing" => "deleted",
        other => other,
    }
    .to_owned()
}

/// The host port of each published container port in `podman port` output (`8080/tcp -> 0.0.0.0:41234`).
fn parse_ports(out: &str) -> BTreeMap<u16, u16> {
    out.lines()
        .filter_map(|l| {
            let (inner, outer) = l.split_once("->")?;
            let port = inner.trim().strip_suffix("/tcp")?.parse().ok()?;
            let host = outer.trim().rsplit_once(':')?.1.parse().ok()?;
            Some((port, host))
        })
        .collect()
}

/// Splits the exit marker off what a script wrote to standard error.
fn split_marker(stderr: &str) -> Option<(i32, String)> {
    let at = stderr.rfind(&format!("\n{MARK}"))?;
    let code = stderr[at + 1 + MARK.len()..].trim().parse().ok()?;
    Some((code, stderr[..at].to_owned()))
}

impl SshHost {
    /// A host reached as `cfg` says.
    pub fn new(cfg: SshConfig) -> Self {
        SshHost { cfg }
    }

    /// The host named by the `HAN_SSH_*` environment variables.
    pub fn from_env() -> Result<Self, CloudError> {
        SshConfig::from_env().map(SshHost::new)
    }

    /// How the host is reached.
    pub fn config(&self) -> &SshConfig {
        &self.cfg
    }

    /// Runs `script` as root on the host and returns what it printed and its exit code.
    async fn call(&self, script: &str, timeout: Duration) -> Result<Remote, CloudError> {
        let full = format!(
            "{PATH}\n(\nexec </dev/null\n{script}\n)\nprintf '\\n{MARK}%d\\n' \"$?\" >&2\n"
        );
        let mut child = Command::new("ssh")
            .no_window()
            .args([
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=20",
                "-o",
                "ServerAliveInterval=30",
                "--",
                &self.cfg.target,
                "sudo -n sh -s",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| CloudError::Io(format!("ssh: {e}")))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| CloudError::Io("ssh: no stdin".into()))?;
        stdin
            .write_all(full.as_bytes())
            .await
            .map_err(|e| CloudError::Io(format!("ssh: {e}")))?;
        drop(stdin);
        let out = tokio::time::timeout(timeout, child.wait_with_output())
            .await
            .map_err(|_| CloudError::Timeout(format!("ssh {}", self.cfg.target)))?
            .map_err(|e| CloudError::Io(format!("ssh: {e}")))?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        let (code, stderr) = split_marker(&stderr)
            .ok_or_else(|| CloudError::Io(format!("ssh {}: {}", self.cfg.target, cut(&stderr))))?;
        Ok(Remote {
            code,
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr,
        })
    }

    /// Runs `script` and fails unless it ended with 0; [`GONE`] is the instance's 404.
    async fn run(&self, id: &str, script: &str) -> Result<String, CloudError> {
        let r = self.call(script, CALL_TIMEOUT).await?;
        match r.code {
            0 => Ok(r.stdout),
            GONE => Err(gone(id)),
            code => Err(CloudError::Provider {
                provider: NAME,
                status: format!("exit {code}"),
                message: cut(&r.stderr),
            }),
        }
    }

    /// The egress `network` stands for, with its domains resolved on the host.
    async fn resolve(&self, network: &Network) -> Result<Egress, CloudError> {
        Ok(match network {
            Network::AllowAll => Egress::All,
            Network::DenyAll => Egress::Nothing,
            Network::Allow(list) => {
                let (ranges, domains) = classify(list)?;
                let resolved = if domains.is_empty() {
                    BTreeMap::new()
                } else {
                    let out = self.run("", &resolve_script(&domains)).await?;
                    parse_resolved(&out, &domains)
                };
                Egress::List {
                    ranges,
                    domains: resolved,
                }
            }
        })
    }

    fn check_spec(&self, spec: &InstanceSpec) -> Result<(), CloudError> {
        if spec.isolation == Isolation::Vm {
            return Err(refused(
                "a host of one's own runs gVisor containers, not VMs",
            ));
        }
        if spec.disk_gb.is_some() {
            return Err(refused(
                "disk sizes are not offered: an instance's disk is the host's",
            ));
        }
        if spec.budget_micros.is_some_and(|b| b > 0) {
            return Err(refused("no managed model router, so no model budget"));
        }
        if spec.region != self.cfg.region {
            return Err(refused(format!(
                "region {:?}: this host is {:?}",
                spec.region, self.cfg.region
            )));
        }
        if !spec.public_ports.is_empty() && self.cfg.public_url.is_none() {
            return Err(refused(format!(
                "public ports need {PUBLIC_ENV}, the URL the host's published ports are reached at"
            )));
        }
        if spec.cpu == 0 || spec.memory_gb == 0 {
            return Err(refused("an instance needs a CPU and memory"));
        }
        Ok(())
    }

    /// The script that makes instance `id` from `record`, its environment written from `env` or copied from
    /// another instance's, its rules from `egress`, and starts it. With `fork_of`, the image is first committed
    /// from that instance's disk. Whatever fails, nothing of the instance is left.
    fn make_script(
        &self,
        id: &str,
        record: &Record,
        env: Result<&str, &str>,
        egress: &Egress,
        fork_of: Option<&str>,
    ) -> Result<String, CloudError> {
        let d = dir(id);
        let c = container(id);
        let image = match fork_of {
            Some(_) => format!("localhost/han-fork:{id}"),
            None => record.image.clone(),
        };
        if !image_ok(&image) {
            return Err(refused(format!("{image:?} is not an image name")));
        }
        let mut s = vec![
            "set -e".to_owned(),
            "umask 077".to_owned(),
            format!("D={}", sh(&d)),
            format!(
                "trap 'rc=$?; if [ $rc -ne 0 ]; then podman rm -f -t 0 {c} >/dev/null 2>&1; podman network rm -f {c} >/dev/null 2>&1; podman rmi -f {img} >/dev/null 2>&1; printf %s {rm} | base64 -d | nft -f - >/dev/null 2>&1; rm -rf \"$D\"; fi; exit $rc' EXIT",
                img = if fork_of.is_some() {
                    sh(&image)
                } else {
                    "''".into()
                },
                rm = sh(&base64::engine::general_purpose::STANDARD.encode(removal_rules(id))),
            ),
            format!("mkdir -p {STATE} \"$D\""),
        ];
        if let Some(src) = fork_of {
            s.push(format!(
                "podman container exists {} || exit {GONE}",
                container(src)
            ));
            s.push(format!(
                "podman commit --pause=true {} {} >/dev/null",
                container(src),
                sh(&image)
            ));
            s.push(format!("echo {} > \"$D/fork-image\"", sh(&image)));
        }
        match env {
            Ok(text) => s.push(put(&format!("{d}/env"), text.as_bytes(), 0o600)),
            Err(src) => s.push(format!(
                "cp {} \"$D/env\"",
                sh(&format!("{}/env", dir(src)))
            )),
        }
        let record_json = serde_json::to_vec(record).map_err(|e| CloudError::Io(e.to_string()))?;
        let egress_json = serde_json::to_vec(egress).map_err(|e| CloudError::Io(e.to_string()))?;
        let rules = instance_rules(id, egress);
        s.extend([
            put(&format!("{d}/record.json"), &record_json, 0o600),
            put(&format!("{d}/egress.json"), &egress_json, 0o600),
            put(&format!("{d}/egress.nft"), rules.as_bytes(), 0o600),
            put(&format!("{d}/hosts"), hosts_file(egress).as_bytes(), 0o644),
            // the rules exist before the bridge does: no instance runs a moment without them
            apply_rules(&rules),
            format!(
                "podman network create --interface-name {} --label han.instance={id} {c} >/dev/null",
                bridge(id)
            ),
        ]);
        let mut create = format!(
            "podman create --name {c} --hostname {} --label han.instance={id} --network {c} --restart always --init --cpus {} --memory {}g --env-file \"$D/env\" -v \"$D/hosts:/etc/hosts:ro\"",
            sh(&hostname(&record.name)),
            record.cpu,
            record.memory_gb,
        );
        for p in &record.ports {
            create.push_str(&format!(" -p 0.0.0.0::{p}"));
        }
        create.push_str(&format!(" {} >/dev/null", sh(&image)));
        s.extend([create, format!("podman start {c} >/dev/null")]);
        Ok(s.join("\n"))
    }

    async fn instance(&self, id: &str) -> Result<Instance, CloudError> {
        check_id(id)?;
        let c = container(id);
        let out = self
            .run(
                id,
                &format!(
                    "podman container exists {c} || exit {GONE}\npodman container inspect {c} --format '{{{{.State.Status}}}}'\npodman port {c} || true"
                ),
            )
            .await?;
        let mut lines = out.splitn(2, '\n');
        let status = status_word(lines.next().unwrap_or_default());
        let base = self
            .cfg
            .public_url
            .as_deref()
            .map(|u| u.trim_end_matches('/').to_owned());
        let public_urls = match base {
            Some(base) => parse_ports(lines.next().unwrap_or_default())
                .into_iter()
                .map(|(port, host)| (port, format!("{base}:{host}")))
                .collect(),
            None => BTreeMap::new(),
        };
        Ok(Instance {
            id: id.to_owned(),
            status,
            public_urls,
        })
    }

    /// The host's own addresses (`hostname -I`): what no instance may reach.
    pub async fn host_addresses(&self) -> Result<Vec<String>, CloudError> {
        Ok(self
            .run("", "hostname -I")
            .await?
            .split_whitespace()
            .filter(|a| a.parse::<Ipv4Addr>().is_ok())
            .map(str::to_owned)
            .collect())
    }
}

impl ComputeProvider for SshHost {
    fn name(&self) -> &'static str {
        NAME
    }

    fn platform(&self) -> Platform {
        Platform {
            template: self.cfg.template.clone(),
            default_region: self.cfg.region.clone(),
            isolation: format!("gVisor (runsc) container on {}", self.cfg.target),
            model_router: None,
            credential_env: Vec::new(),
        }
    }

    async fn create(&self, spec: &InstanceSpec) -> Result<Instance, CloudError> {
        self.check_spec(spec)?;
        let env = env_file(&spec.env)?;
        let egress = self.resolve(&spec.network).await?;
        let record = Record {
            name: spec.name.clone(),
            image: spec.image.clone().unwrap_or_else(|| self.cfg.image.clone()),
            cpu: spec.cpu,
            memory_gb: spec.memory_gb,
            ports: spec.public_ports.iter().map(|p| p.port).collect(),
        };
        let id = new_id();
        self.run(
            &id,
            &self.make_script(&id, &record, Ok(&env), &egress, None)?,
        )
        .await?;
        self.instance(&id).await
    }

    async fn get(&self, id: &str) -> Result<Instance, CloudError> {
        self.instance(id).await
    }

    async fn exec(
        &self,
        id: &str,
        command: &str,
        opts: &ExecOptions,
    ) -> Result<ExecResult, CloudError> {
        check_id(id)?;
        let c = container(id);
        let user = if opts.root { " --user root" } else { "" };
        let run = if opts.background {
            format!(
                "podman exec{user} {c} sh -c 'nohup sh -c \"$1\" </dev/null >/dev/null 2>&1 & echo $!' sh {}",
                sh(command)
            )
        } else {
            format!("podman exec{user} {c} sh -c {}", sh(command))
        };
        let r = self
            .call(
                &format!("podman container exists {c} || exit {GONE}\n{run}"),
                EXEC_TIMEOUT,
            )
            .await?;
        if r.code == GONE {
            return Err(gone(id));
        }
        if r.code == 125 && r.stderr.contains("running container") {
            return Err(CloudError::Provider {
                provider: NAME,
                status: "409".into(),
                message: cut(&r.stderr),
            });
        }
        if opts.background && r.code == 0 {
            let pid = r
                .stdout
                .trim()
                .parse()
                .map_err(|_| CloudError::Io(format!("no process id: {}", cut(&r.stdout))))?;
            return Ok(ExecResult::Started { pid });
        }
        Ok(ExecResult::Done {
            exit_code: r.code,
            stdout: r.stdout,
            stderr: r.stderr,
        })
    }

    async fn set_network(&self, id: &str, network: &Network) -> Result<(), CloudError> {
        check_id(id)?;
        let egress = self.resolve(network).await?;
        let d = dir(id);
        let rules = instance_rules(id, &egress);
        let egress_json = serde_json::to_vec(&egress).map_err(|e| CloudError::Io(e.to_string()))?;
        let script = [
            "set -e".to_owned(),
            format!("podman container exists {} || exit {GONE}", container(id)),
            put(&format!("{d}/egress.json"), &egress_json, 0o600),
            put(&format!("{d}/egress.nft"), rules.as_bytes(), 0o600),
            // A running container's bind mount keeps the original inode.
            // Overwrite it in place instead of replacing it with `put`.
            format!(
                "printf '%s' {} | base64 -d > {}",
                sh(&base64::engine::general_purpose::STANDARD.encode(hosts_file(&egress))),
                sh(&format!("{d}/hosts")),
            ),
            apply_rules(&rules),
        ]
        .join("\n");
        self.run(id, &script).await.map(|_| ())
    }

    async fn fork(&self, id: &str, name: &str) -> Result<Instance, CloudError> {
        check_id(id)?;
        let d = dir(id);
        let out = self
            .run(
                id,
                &format!(
                    "podman container exists {} || exit {GONE}\ncat {}/record.json\necho\ncat {}/egress.json",
                    container(id),
                    sh(&d),
                    sh(&d)
                ),
            )
            .await?;
        let mut parts = out.splitn(2, '\n');
        let parse = |s: Option<&str>| s.unwrap_or_default().trim().to_owned();
        let mut record: Record = serde_json::from_str(&parse(parts.next()))
            .map_err(|e| CloudError::Io(format!("{id}'s record: {e}")))?;
        let egress: Egress = serde_json::from_str(&parse(parts.next()))
            .map_err(|e| CloudError::Io(format!("{id}'s egress: {e}")))?;
        name.clone_into(&mut record.name);
        let new = new_id();
        self.run(
            &new,
            &self.make_script(&new, &record, Err(id), &egress, Some(id))?,
        )
        .await?;
        self.instance(&new).await
    }

    async fn delete(&self, id: &str) -> Result<(), CloudError> {
        check_id(id)?;
        let c = container(id);
        let script = [
            format!("podman container exists {c} || exit {GONE}"),
            format!("D={}", sh(&dir(id))),
            format!("podman rm -f -t 0 {c} >/dev/null || exit 1"),
            format!("podman network rm -f {c} >/dev/null 2>&1 || true"),
            "[ ! -s \"$D/fork-image\" ] || podman rmi -f \"$(cat \"$D/fork-image\")\" >/dev/null 2>&1 || true".to_owned(),
            apply_rules(&removal_rules(id)),
            "rm -rf \"$D\"".to_owned(),
        ]
        .join("\n");
        self.run(id, &script).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PublicPort;

    fn host() -> SshHost {
        SshHost::new(SshConfig::new("omp-vps"))
    }

    fn list(ranges: &[&str], domains: &[(&str, &[&str])]) -> Egress {
        Egress::List {
            ranges: ranges.iter().map(|r| (*r).to_owned()).collect(),
            domains: domains
                .iter()
                .map(|(d, ips)| {
                    (
                        (*d).to_owned(),
                        ips.iter().map(|i| i.parse().unwrap()).collect(),
                    )
                })
                .collect(),
        }
    }

    /// The rules of the chain `<c>_<id>`, in order.
    fn chain<'a>(rules: &'a str, c: &str, id: &str) -> Vec<&'a str> {
        let prefix = format!("add rule {TABLE} {c}_{id} ");
        rules
            .lines()
            .filter_map(|l| l.strip_prefix(prefix.as_str()))
            .collect()
    }

    #[test]
    fn ids_fit_a_bridge_name_and_only_ours_reach_a_script() {
        let id = new_id();
        assert_eq!(id.len(), 12);
        assert!(check_id(&id).is_ok());
        assert!(
            bridge(&id).len() <= 15,
            "Linux interface names are 15 bytes"
        );
        for bad in ["", "abc", "0123456789aB", "0123456789a;", "../etc/passw"] {
            assert!(check_id(bad).is_err(), "{bad}");
        }
        assert_ne!(new_id(), new_id());
    }

    #[test]
    fn a_list_keeps_blocked_addresses_out_and_domains_on_443() {
        let e = list(
            &["203.0.113.0/24"],
            &[("example.com", &["93.184.215.14", "93.184.215.15"])],
        );
        let rules = instance_rules("0123456789ab", &e);
        let out = chain(&rules, "o", "0123456789ab");
        assert_eq!(
            out,
            [
                "meta nfproto ipv6 drop",
                "ip daddr @blocked drop",
                "ip daddr { 203.0.113.0/24 } accept",
                "ip daddr { 93.184.215.14, 93.184.215.15 } tcp dport 443 accept",
                "reject with icmpx admin-prohibited",
            ]
        );
        // nothing of the host, DNS included
        let to_host = chain(&rules, "h", "0123456789ab");
        assert!(
            !to_host.iter().any(|r| r.ends_with("accept")),
            "{to_host:?}"
        );
        assert!(
            rules.contains(
                "add element inet han fwd_out { \"hb0123456789ab\" : jump o_0123456789ab }"
            )
        );
        assert_eq!(
            hosts_file(&e),
            "127.0.0.1\tlocalhost\n::1\tlocalhost\n93.184.215.14\texample.com\n93.184.215.15\texample.com\n"
        );
    }

    #[test]
    fn allow_all_still_blocks_private_networks_and_deny_all_allows_nothing() {
        let all = instance_rules("0123456789ab", &Egress::All);
        let out = chain(&all, "o", "0123456789ab");
        let blocked = out
            .iter()
            .position(|r| *r == "ip daddr @blocked drop")
            .unwrap();
        let accept = out.iter().position(|r| *r == "accept").unwrap();
        assert!(blocked < accept);
        assert!(chain(&all, "h", "0123456789ab").contains(&"udp dport 53 accept"));
        let none = instance_rules("0123456789ab", &Egress::Nothing);
        for c in ["o", "h"] {
            assert!(
                !chain(&none, c, "0123456789ab")
                    .iter()
                    .any(|r| r.ends_with("accept")),
                "{c}"
            );
        }
        assert_eq!(
            hosts_file(&Egress::Nothing),
            "127.0.0.1\tlocalhost\n::1\tlocalhost\n"
        );
        // replies and published ports come back in; nothing else does
        assert_eq!(
            chain(&none, "i", "0123456789ab"),
            [
                "ct state established,related accept",
                "ct status dnat accept",
                "drop"
            ]
        );
    }

    #[test]
    fn every_private_and_link_local_range_is_blocked_and_unruled_bridges_drop() {
        for must in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "127.0.0.0/8",
        ] {
            assert!(BLOCKED.contains(&must), "{must}");
        }
        let base = base_rules();
        let vmap = base.find("forward iifname vmap @fwd_out").unwrap();
        let catch_all = base.find("forward iifname \"hb*\" drop").unwrap();
        assert!(vmap < catch_all);
        assert!(base.contains("input iifname \"hb*\" drop"));
        assert!(base.contains("priority -10"));
    }

    #[test]
    fn removal_is_idempotent_by_construction() {
        let r = removal_rules("0123456789ab");
        let add = r.find("add element inet han fwd_out").unwrap();
        let del = r.find("delete element inet han fwd_out").unwrap();
        let chain = r.find("delete chain inet han o_0123456789ab").unwrap();
        assert!(add < del && del < chain);
    }

    #[test]
    fn allow_lists_are_checked_and_normalized() {
        let (ranges, domains) = classify(&[
            "Example.COM".into(),
            "10.1.2.3/8".into(),
            "203.0.113.9".into(),
            "relay.example".into(),
        ])
        .unwrap();
        assert_eq!(ranges, ["10.0.0.0/8", "203.0.113.9/32"]);
        assert_eq!(domains, ["example.com", "relay.example"]);
        for bad in [
            "*.github.com",
            "a b",
            "1.2.3.4/33",
            "x",
            "-a.com",
            "$(id).com",
            "::1",
        ] {
            assert!(classify(&[bad.into()]).is_err(), "{bad}");
        }
        let script = resolve_script(&domains);
        assert!(script.contains("for d in 'example.com' 'relay.example';"));
        let resolved = parse_resolved(
            "example.com 93.184.215.14\nexample.com 93.184.215.14\nrelay.example 3.16.206.80\nother.com 1.1.1.1\njunk\n",
            &domains,
        );
        assert_eq!(resolved["example.com"], [Ipv4Addr::new(93, 184, 215, 14)]);
        assert_eq!(resolved["relay.example"], [Ipv4Addr::new(3, 16, 206, 80)]);
        assert_eq!(resolved.len(), 2, "only asked-for domains");
    }

    #[test]
    fn what_the_host_does_not_offer_is_refused_before_anything_is_made() {
        let h = host();
        let ok = InstanceSpec {
            region: DEFAULT_REGION.into(),
            ..InstanceSpec::sandbox("t", Network::DenyAll)
        };
        assert!(h.check_spec(&ok).is_ok());
        let mut vm = ok.clone();
        vm.isolation = Isolation::Vm;
        let mut disk = ok.clone();
        disk.disk_gb = Some(10);
        let mut budget = ok.clone();
        budget.budget_micros = Some(1);
        let mut region = ok.clone();
        region.region = "us".into();
        let mut ports = ok.clone();
        ports.public_ports = vec![PublicPort {
            port: 8080,
            prefix: None,
        }];
        for bad in [vm, disk, budget, region, ports.clone()] {
            assert!(matches!(
                h.check_spec(&bad),
                Err(CloudError::Provider { status, .. }) if status == "400"
            ));
        }
        let mut cfg = SshConfig::new("omp-vps");
        cfg.public_url = Some("http://203.0.113.7".into());
        assert!(SshHost::new(cfg).check_spec(&ports).is_ok());
    }

    #[test]
    fn the_environment_goes_to_a_file_never_to_a_command_line() {
        let h = host();
        let env = env_file(&BTreeMap::from([(
            "HAN_GITHUB_TOKEN".to_owned(),
            "ghp_secret".to_owned(),
        )]))
        .unwrap();
        assert_eq!(env, "HAN_GITHUB_TOKEN=ghp_secret\n");
        let record = Record {
            name: "han-exec".into(),
            image: TEMPLATE.into(),
            cpu: 2,
            memory_gb: 4,
            ports: vec![8080],
        };
        let script = h
            .make_script("0123456789ab", &record, Ok(&env), &Egress::Nothing, None)
            .unwrap();
        assert!(!script.contains("ghp_secret"));
        let create = script
            .lines()
            .find(|l| l.starts_with("podman create"))
            .unwrap();
        assert!(create.contains("--env-file \"$D/env\""));
        assert!(create.contains("--network han-0123456789ab"));
        assert!(create.contains("-v \"$D/hosts:/etc/hosts:ro\""));
        assert!(create.contains("-p 0.0.0.0::8080"));
        assert!(create.ends_with("'localhost/han:latest' >/dev/null"));
        // the rules are in place before the network (its bridge) exists, and the container starts last
        let rules = script.find("| nft -f -").unwrap();
        assert!(rules < script.find("podman network create").unwrap());
        assert!(script.find("podman create").unwrap() < script.find("podman start").unwrap());
        for bad in [("1X", "v"), ("A-B", "v"), ("A", "two\nlines")] {
            assert!(env_file(&BTreeMap::from([(bad.0.into(), bad.1.into())])).is_err());
        }
        let mut bad = record.clone();
        bad.image = "x; rm -rf /".into();
        assert!(
            h.make_script("0123456789ab", &bad, Ok(""), &Egress::Nothing, None)
                .is_err()
        );
    }

    #[test]
    fn a_fork_commits_the_disk_and_copies_the_environment() {
        let record = Record {
            name: "b".into(),
            image: IMAGE.into(),
            cpu: 2,
            memory_gb: 4,
            ports: vec![],
        };
        let script = host()
            .make_script(
                "bbbbbbbbbbbb",
                &record,
                Err("aaaaaaaaaaaa"),
                &Egress::All,
                Some("aaaaaaaaaaaa"),
            )
            .unwrap();
        let commit = script
            .find("podman commit --pause=true han-aaaaaaaaaaaa 'localhost/han-fork:bbbbbbbbbbbb'")
            .unwrap();
        assert!(commit < script.find("podman create").unwrap());
        assert!(script.contains("cp '/var/lib/han-ssh-host/aaaaaaaaaaaa/env' \"$D/env\""));
        assert!(script.contains("'localhost/han-fork:bbbbbbbbbbbb' >/dev/null"));
    }

    #[test]
    fn statuses_ports_and_the_exit_marker_are_read() {
        assert_eq!(status_word("running\n"), "running");
        assert_eq!(status_word("created"), "provisioning");
        assert_eq!(status_word("exited"), "stopped");
        assert_eq!(
            parse_ports("8080/tcp -> 0.0.0.0:41234\n9000/udp -> 0.0.0.0:1\n"),
            BTreeMap::from([(8080, 41234)])
        );
        assert_eq!(
            split_marker("warn\n\nHAN-SSH-EXIT 7\n"),
            Some((7, "warn\n".to_owned()))
        );
        assert_eq!(split_marker("Permission denied (publickey)."), None);
        assert_eq!(hostname("Han Contract_Fork"), "han-contract-fork");
        assert_eq!(range("10.1.2.3/8").as_deref(), Some("10.0.0.0/8"));
        assert_eq!(range("0.0.0.0/0").as_deref(), Some("0.0.0.0/0"));
    }
}
