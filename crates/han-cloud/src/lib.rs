//! `han-cloud`: where a person's HAN parts run when nothing runs on their own hardware.
//!
//! A [`ComputeProvider`] makes isolated, persistent instances: a person's node, their front-door agent, one
//! instance per agent session, an executor. The contract is small on purpose:
//!
//! * [`ComputeProvider::create`] an instance from an [`InstanceSpec`] (isolation, size, environment, egress);
//! * [`ComputeProvider::exec`] a shell command in it;
//! * [`ComputeProvider::set_network`] its egress: everything, nothing, or a list of domains and IPv4 ranges;
//! * [`ComputeProvider::fork`] it (its disk, not its memory) and [`ComputeProvider::delete`] it;
//! * [`ComputeProvider::platform`]: what it offers a HAN instance beyond the calls (the template, the isolation
//!   it names, its model router if it has one, the environment variables its own credential lives in).
//!
//! Every implementation must keep instances from reaching each other, the host and private networks, whatever
//! their egress list says ([`contract`] checks what can be checked from outside). Two implementations exist:
//! [`agent37::Agent37`] (hosted gVisor sandboxes) and [`ssh_host::SshHost`] (gVisor containers on a Linux host
//! reached over ssh, egress enforced by the host's nftables); [`provider::Provider`] picks one by name.
//!
//! On top of the contract, [`roles`] says what each of a person's instances is (its template, egress,
//! environment and start script, with no credential where none belongs) and [`orchestrate`] brings them up and
//! down over any provider (docs/cloud.md, docs/plugin-points.md).

pub mod agent37;
pub mod contract;
#[cfg(any(test, feature = "memory"))]
pub mod memory;
pub mod orchestrate;
pub mod provider;
pub mod roles;
pub mod ssh_host;

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// How strongly an instance is isolated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Isolation {
    /// A user-space kernel sandbox (gVisor on Agent37): the default for agent sessions.
    Sandbox,
    /// A full virtual machine with its own kernel.
    Vm,
}

/// Where an instance may connect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Network {
    /// The public internet.
    AllowAll,
    /// Nothing, DNS included.
    DenyAll,
    /// Only these domains (HTTPS) and IPv4 addresses or ranges.
    Allow(Vec<String>),
}

/// What to make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceSpec {
    /// A name for people.
    pub name: String,
    /// A provider region, such as `us`.
    pub region: String,
    /// Sandbox or VM.
    pub isolation: Isolation,
    /// Virtual CPUs.
    pub cpu: u32,
    /// Memory, in GB.
    pub memory_gb: u32,
    /// Disk, in GB; `None` is the provider's default for the shape.
    pub disk_gb: Option<u32>,
    /// The image or template; `None` is the provider's default Linux.
    pub image: Option<String>,
    /// Environment variables. Never put credentials here for an agent session: sessions hold none.
    pub env: BTreeMap<String, String>,
    /// Egress.
    pub network: Network,
    /// One-time spending headroom of the instance's own token for the provider's managed services (its model
    /// router), in millionths of a dollar. `None` (or 0) lets the instance spend nothing.
    pub budget_micros: Option<u64>,
    /// Ports to serve at public HTTPS URLs (no credential: the service on the port authenticates).
    pub public_ports: Vec<PublicPort>,
}

/// A port of an instance served at a public URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicPort {
    /// The port in the instance.
    pub port: u16,
    /// A readable, stable host name prefix (`web` makes `web-<instance>`); `None` lets the provider pick an
    /// unguessable one.
    pub prefix: Option<String>,
}

impl InstanceSpec {
    /// A small sandbox with the given egress.
    pub fn sandbox(name: &str, network: Network) -> Self {
        InstanceSpec {
            name: name.to_owned(),
            region: "us".to_owned(),
            isolation: Isolation::Sandbox,
            cpu: 2,
            memory_gb: 4,
            disk_gb: None,
            image: None,
            env: BTreeMap::new(),
            network,
            budget_micros: None,
            public_ports: Vec::new(),
        }
    }

    /// A small sandbox created from the template `template` (an image registered once with the provider, such as
    /// [`Platform::template`]).
    pub fn from_template(name: &str, template: &str, network: Network) -> Self {
        InstanceSpec {
            image: Some(template.to_owned()),
            ..InstanceSpec::sandbox(name, network)
        }
    }
}

/// An instance's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instance {
    /// The provider's id.
    pub id: String,
    /// `provisioning`, `running`, `sleeping`, `stopped`, `failed` or the provider's own word.
    pub status: String,
    /// The public URL of each public port, when the provider reported it.
    #[serde(default)]
    pub public_urls: BTreeMap<u16, String>,
}

/// How to run a command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecOptions {
    /// As root rather than the image's user.
    pub root: bool,
    /// Start it and return at once with its process id.
    pub background: bool,
}

/// What a command did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecResult {
    /// It ran to the end.
    Done {
        /// Its exit code.
        exit_code: i32,
        /// Its standard output (possibly cut).
        stdout: String,
        /// Its standard error (possibly cut).
        stderr: String,
    },
    /// It was started in the background.
    Started {
        /// Its process id in the instance.
        pid: u64,
    },
}

impl ExecResult {
    /// The exit code and standard output of a command that ran to the end.
    pub fn done(&self) -> Option<(i32, &str)> {
        match self {
            ExecResult::Done {
                exit_code, stdout, ..
            } => Some((*exit_code, stdout)),
            ExecResult::Started { .. } => None,
        }
    }
}

/// What failed.
#[derive(Debug, thiserror::Error)]
pub enum CloudError {
    /// The provider refused or failed the call.
    #[error("{provider}: {status}: {message}")]
    Provider {
        /// The provider.
        provider: &'static str,
        /// Its status (HTTP code, exit code). `404` means the instance does not exist: every provider answers
        /// so for an unknown or deleted instance (`orchestrate::session_poll` relies on it).
        status: String,
        /// What it said.
        message: String,
    },
    /// The network or the process.
    #[error("{0}")]
    Io(String),
    /// Waiting ran out.
    #[error("timed out waiting for {0}")]
    Timeout(String),
}

/// A provider's managed model router: an OpenAI-compatible endpoint each instance reaches with a token of its own
/// that the provider puts in the instance's environment and caps by the instance's budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelRouter {
    /// The provider id a harness driver names it by.
    pub id: String,
    /// Its host, for the allow-lists.
    pub host: String,
    /// Its OpenAI-compatible base URL.
    pub base_url: String,
    /// The environment variable the provider puts the instance's own router token in.
    pub token_env: String,
}

/// What a provider offers a HAN instance beyond the calls: everything [`roles`] needs to know about it, so that
/// no role names a provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Platform {
    /// The image or template every HAN role is made from (the `han` binary, Node and the pinned pi adapter;
    /// `deploy/agent37/Dockerfile`), as this provider names it.
    pub template: String,
    /// The region used when none is given.
    pub default_region: String,
    /// What an instance's isolation is, in words a session's status shows.
    pub isolation: String,
    /// The managed model router, when the provider has one. Without one, an instance gets no model token and
    /// sessions (which reach their model only through it) cannot run.
    pub model_router: Option<ModelRouter>,
    /// The environment variables the provider's own credential is read from by the orchestrator. Never given
    /// to an instance.
    pub credential_env: Vec<String>,
}

/// Makes and runs isolated instances.
pub trait ComputeProvider: Send + Sync {
    /// The provider's name.
    fn name(&self) -> &'static str;

    /// What the provider offers a HAN instance.
    fn platform(&self) -> Platform;

    /// Makes an instance; it may still be provisioning. The returned instance reports a public URL for every
    /// port in [`InstanceSpec::public_ports`]; a provider that cannot serve one fails the call instead.
    fn create(
        &self,
        spec: &InstanceSpec,
    ) -> impl Future<Output = Result<Instance, CloudError>> + Send;

    /// An instance's state; an unknown or deleted instance is [`CloudError::Provider`] with status `404`.
    fn get(&self, id: &str) -> impl Future<Output = Result<Instance, CloudError>> + Send;

    /// Runs a shell command in a running instance.
    fn exec(
        &self,
        id: &str,
        command: &str,
        opts: &ExecOptions,
    ) -> impl Future<Output = Result<ExecResult, CloudError>> + Send;

    /// Changes where the instance may connect.
    fn set_network(
        &self,
        id: &str,
        network: &Network,
    ) -> impl Future<Output = Result<(), CloudError>> + Send;

    /// Copies an instance's disk into a new instance.
    fn fork(
        &self,
        id: &str,
        name: &str,
    ) -> impl Future<Output = Result<Instance, CloudError>> + Send;

    /// Deletes an instance and its disk.
    fn delete(&self, id: &str) -> impl Future<Output = Result<(), CloudError>> + Send;

    /// Waits until the instance is running.
    fn wait_running(
        &self,
        id: &str,
        timeout: Duration,
    ) -> impl Future<Output = Result<Instance, CloudError>> + Send {
        async move {
            let until = tokio::time::Instant::now() + timeout;
            loop {
                let i = self.get(id).await?;
                if i.status == "running" {
                    return Ok(i);
                }
                if i.status == "failed" {
                    return Err(CloudError::Provider {
                        provider: self.name(),
                        status: i.status,
                        message: format!("instance {id} failed"),
                    });
                }
                if tokio::time::Instant::now() >= until {
                    return Err(CloudError::Timeout(format!("{id} to run")));
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}
