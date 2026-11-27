//! An in-memory [`ComputeProvider`] for tests: it keeps the instances it was asked to make, the files written
//! into them with [`FileSpec::command`](crate::roles::FileSpec::command), every command run, and what was
//! deleted, and answers other commands with what a test scripted. It runs nothing.

use std::collections::BTreeMap;
use std::sync::Mutex;

use base64::Engine as _;

use crate::{
    CloudError, ComputeProvider, ExecOptions, ExecResult, Instance, InstanceSpec, ModelRouter,
    Network, Platform,
};

/// The model router the in-memory provider names (its host is on allow-lists like any provider's).
pub const ROUTER_HOST: &str = "router.memory.test";

type Responder = Box<dyn Fn(&str, &str) -> Option<ExecResult> + Send + Sync>;

#[derive(Default)]
struct State {
    next: u32,
    instances: BTreeMap<String, (InstanceSpec, String)>,
    files: BTreeMap<(String, String), (Vec<u8>, u32)>,
    execs: Vec<(String, String, ExecOptions)>,
    deleted: Vec<String>,
}

/// The in-memory provider.
#[derive(Default)]
pub struct Memory {
    state: Mutex<State>,
    responder: Option<Responder>,
    no_router: bool,
}

/// A command that ran to the end with `stdout` and exit code 0.
pub fn ok(stdout: &str) -> ExecResult {
    ExecResult::Done {
        exit_code: 0,
        stdout: stdout.to_owned(),
        stderr: String::new(),
    }
}

/// A command that failed with `code`.
pub fn failed(code: i32, stderr: &str) -> ExecResult {
    ExecResult::Done {
        exit_code: code,
        stdout: String::new(),
        stderr: stderr.to_owned(),
    }
}

impl Memory {
    /// A provider that answers every command other than a file write with success and no output.
    pub fn new() -> Self {
        Memory::default()
    }

    /// A provider whose `respond(instance, command)` answers commands; `None` falls back to success.
    pub fn with_responder(
        respond: impl Fn(&str, &str) -> Option<ExecResult> + Send + Sync + 'static,
    ) -> Self {
        Memory {
            responder: Some(Box::new(respond)),
            ..Memory::default()
        }
    }

    /// The same provider without a managed model router (like a host of one's own).
    pub fn without_router(self) -> Self {
        Memory {
            no_router: true,
            ..self
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The spec an instance was made from.
    pub fn spec(&self, id: &str) -> Option<InstanceSpec> {
        self.lock().instances.get(id).map(|(s, _)| s.clone())
    }

    /// The ids of the instances that exist, in creation order.
    pub fn ids(&self) -> Vec<String> {
        let mut ids: Vec<(u32, String)> = self
            .lock()
            .instances
            .keys()
            .map(|k| (k.trim_start_matches('m').parse().unwrap_or(0), k.clone()))
            .collect();
        ids.sort();
        ids.into_iter().map(|(_, k)| k).collect()
    }

    /// A file written into an instance, with its mode.
    pub fn file(&self, id: &str, path: &str) -> Option<(Vec<u8>, u32)> {
        self.lock()
            .files
            .get(&(id.to_owned(), path.to_owned()))
            .cloned()
    }

    /// Every file written into an instance, by path.
    pub fn files(&self, id: &str) -> BTreeMap<String, Vec<u8>> {
        self.lock()
            .files
            .iter()
            .filter(|((i, _), _)| i == id)
            .map(|((_, p), (c, _))| (p.clone(), c.clone()))
            .collect()
    }

    /// The commands run in an instance (file writes included), with how.
    pub fn execs(&self, id: &str) -> Vec<(String, ExecOptions)> {
        self.lock()
            .execs
            .iter()
            .filter(|(i, _, _)| i == id)
            .map(|(_, c, o)| (c.clone(), o.clone()))
            .collect()
    }

    /// The instances deleted, in order.
    pub fn deleted(&self) -> Vec<String> {
        self.lock().deleted.clone()
    }

    /// Marks an instance with a provider status (`failed`, `stopped`).
    pub fn set_status(&self, id: &str, status: &str) {
        if let Some((_, s)) = self.lock().instances.get_mut(id) {
            status.clone_into(s);
        }
    }
}

/// The file a [`crate::roles::FileSpec::command`] writes: its path, contents and mode.
fn parse_write(command: &str) -> Option<(String, Vec<u8>, u32)> {
    let quoted = |s: &str| -> Option<String> {
        let mut out = String::new();
        let mut rest = s.strip_prefix('\'')?;
        loop {
            let end = rest.find('\'')?;
            out.push_str(&rest[..end]);
            rest = &rest[end + 1..];
            match rest.strip_prefix("\\''") {
                Some(r) => {
                    out.push('\'');
                    rest = r;
                }
                None => return Some(out),
            }
        }
    };
    let b64 = command.split("printf '%s' ").nth(1)?;
    let b64 = quoted(b64)?;
    let mode = command.split("&& chmod ").nth(1)?.split(' ').next()?;
    let path = command.rsplit(" ").next()?;
    let path = quoted(path)?;
    Some((
        path,
        base64::engine::general_purpose::STANDARD.decode(b64).ok()?,
        u32::from_str_radix(mode, 8).ok()?,
    ))
}

impl ComputeProvider for Memory {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn platform(&self) -> Platform {
        Platform {
            template: "han".to_owned(),
            default_region: "us".to_owned(),
            isolation: "memory sandbox".to_owned(),
            model_router: (!self.no_router).then(|| ModelRouter {
                id: "memory".to_owned(),
                host: ROUTER_HOST.to_owned(),
                base_url: format!("https://{ROUTER_HOST}/v1"),
                token_env: "MEMORY_ROUTER_TOKEN".to_owned(),
            }),
            credential_env: vec!["MEMORY_PROVIDER_KEY".to_owned()],
        }
    }

    async fn create(&self, spec: &InstanceSpec) -> Result<Instance, CloudError> {
        let mut st = self.lock();
        st.next += 1;
        let id = format!("m{}", st.next);
        st.instances
            .insert(id.clone(), (spec.clone(), "running".to_owned()));
        Ok(Instance {
            public_urls: spec
                .public_ports
                .iter()
                .map(|p| {
                    let prefix = p.prefix.clone().unwrap_or_else(|| "port".into());
                    (p.port, format!("https://{prefix}-{id}.memory.test"))
                })
                .collect(),
            id,
            status: "running".to_owned(),
        })
    }

    async fn get(&self, id: &str) -> Result<Instance, CloudError> {
        match self.lock().instances.get(id) {
            Some((_, status)) => Ok(Instance {
                id: id.to_owned(),
                status: status.clone(),
                public_urls: BTreeMap::new(),
            }),
            None => Err(CloudError::Provider {
                provider: "memory",
                status: "404".into(),
                message: format!("no instance {id}"),
            }),
        }
    }

    async fn exec(
        &self,
        id: &str,
        command: &str,
        opts: &ExecOptions,
    ) -> Result<ExecResult, CloudError> {
        {
            let mut st = self.lock();
            if !st.instances.contains_key(id) {
                return Err(CloudError::Provider {
                    provider: "memory",
                    status: "404".into(),
                    message: format!("no instance {id}"),
                });
            }
            st.execs
                .push((id.to_owned(), command.to_owned(), opts.clone()));
            if let Some((path, contents, mode)) = parse_write(command) {
                st.files.insert((id.to_owned(), path), (contents, mode));
                return Ok(ok(""));
            }
        }
        if opts.background {
            return Ok(ExecResult::Started { pid: 1 });
        }
        Ok(self
            .responder
            .as_ref()
            .and_then(|r| r(id, command))
            .unwrap_or_else(|| ok("")))
    }

    async fn set_network(&self, id: &str, network: &Network) -> Result<(), CloudError> {
        match self.lock().instances.get_mut(id) {
            Some((spec, _)) => {
                spec.network = network.clone();
                Ok(())
            }
            None => Err(CloudError::Io(format!("no instance {id}"))),
        }
    }

    async fn fork(&self, id: &str, name: &str) -> Result<Instance, CloudError> {
        let spec = self
            .spec(id)
            .ok_or_else(|| CloudError::Io(format!("no instance {id}")))?;
        let mut copy = spec;
        name.clone_into(&mut copy.name);
        self.create(&copy).await
    }

    async fn delete(&self, id: &str) -> Result<(), CloudError> {
        let mut st = self.lock();
        st.instances.remove(id);
        st.files.retain(|(i, _), _| i != id);
        st.deleted.push(id.to_owned());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roles::FileSpec;

    #[tokio::test]
    async fn a_written_file_is_kept_with_its_mode() {
        let m = Memory::new();
        let i = m
            .create(&InstanceSpec::sandbox("t", Network::DenyAll))
            .await
            .unwrap();
        let f = FileSpec::new("/home/node/.han/it's", "x'$(y)\n", 0o700);
        m.exec(&i.id, &f.command(), &ExecOptions::default())
            .await
            .unwrap();
        assert_eq!(
            m.file(&i.id, "/home/node/.han/it's"),
            Some((b"x'$(y)\n".to_vec(), 0o700))
        );
        m.delete(&i.id).await.unwrap();
        assert!(m.get(&i.id).await.is_err());
        assert_eq!(m.deleted(), [i.id]);
    }
}
