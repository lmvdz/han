//! A provider chosen by name at run time (`han cloud --provider`, the contract example): every implementation
//! of [`ComputeProvider`] behind one type, so what drives a provider is written once.

use std::time::Duration;

use crate::agent37::Agent37;
use crate::ssh_host::SshHost;
use crate::{
    CloudError, ComputeProvider, ExecOptions, ExecResult, Instance, InstanceSpec, Network, Platform,
};

/// The names [`Provider::from_env`] takes.
pub const NAMES: &[&str] = &["agent37", "ssh"];

/// The environment variable that names the provider when no flag does.
pub const PROVIDER_ENV: &str = "HAN_CLOUD_PROVIDER";

/// One of the providers.
#[derive(Debug)]
pub enum Provider {
    /// Agent37's hosted sandboxes ([`crate::agent37`]), configured by `AGENT37_API_KEY`.
    Agent37(Agent37),
    /// A Linux host of one's own over ssh ([`crate::ssh_host`]), configured by the `HAN_SSH_*` variables.
    SshHost(SshHost),
}

impl Provider {
    /// The provider called `name` (one of [`NAMES`]), configured from its environment variables.
    pub fn from_env(name: &str) -> Result<Self, CloudError> {
        match name {
            "agent37" => Agent37::from_env().map(Provider::Agent37),
            "ssh" => SshHost::from_env().map(Provider::SshHost),
            other => Err(CloudError::Io(format!(
                "no provider {other:?}: one of {}",
                NAMES.join(", ")
            ))),
        }
    }
}

macro_rules! each {
    ($self:ident, $p:ident => $e:expr) => {
        match $self {
            Provider::Agent37($p) => $e,
            Provider::SshHost($p) => $e,
        }
    };
}

impl ComputeProvider for Provider {
    fn name(&self) -> &'static str {
        each!(self, p => p.name())
    }

    fn platform(&self) -> Platform {
        each!(self, p => p.platform())
    }

    async fn create(&self, spec: &InstanceSpec) -> Result<Instance, CloudError> {
        each!(self, p => p.create(spec).await)
    }

    async fn get(&self, id: &str) -> Result<Instance, CloudError> {
        each!(self, p => p.get(id).await)
    }

    async fn exec(
        &self,
        id: &str,
        command: &str,
        opts: &ExecOptions,
    ) -> Result<ExecResult, CloudError> {
        each!(self, p => p.exec(id, command, opts).await)
    }

    async fn set_network(&self, id: &str, network: &Network) -> Result<(), CloudError> {
        each!(self, p => p.set_network(id, network).await)
    }

    async fn fork(&self, id: &str, name: &str) -> Result<Instance, CloudError> {
        each!(self, p => p.fork(id, name).await)
    }

    async fn delete(&self, id: &str) -> Result<(), CloudError> {
        each!(self, p => p.delete(id).await)
    }

    async fn wait_running(&self, id: &str, timeout: Duration) -> Result<Instance, CloudError> {
        each!(self, p => p.wait_running(id, timeout).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_provider_is_named_with_the_known_ones() {
        let err = Provider::from_env("aws").unwrap_err().to_string();
        assert!(err.contains("agent37, ssh"), "{err}");
    }
}
