//! [Agent37](https://www.agent37.com/docs): gVisor sandboxes and KVM VMs, egress lists, fork, exec.
//!
//! Two planes take the same `sk_live_` key: `api.agent37.com` (instances) with `Authorization: Bearer`, and
//! `sandbox.agent37.app` (exec) with `X-Agent37-Key`. The key is held in memory only; it is never written to an
//! instance, a log or a file by this crate.

use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use crate::{
    CloudError, ComputeProvider, ExecOptions, ExecResult, Instance, InstanceSpec, Isolation,
    ModelRouter, Network, Platform,
};

const API: &str = "https://api.agent37.com/v1/instances";
const EXEC: &str = "https://sandbox.agent37.app/v1/instances";
/// The environment variable the orchestrator reads the workspace key from (never given to an instance).
pub const KEY_ENV: &str = "AGENT37_API_KEY";
/// The workspace template every HAN instance is made from (`deploy/agent37/build.sh`).
pub const TEMPLATE: &str = "han";
/// Agent37's managed LLM router host.
pub const ROUTER_HOST: &str = "api.agent37.com";
/// The router's OpenAI-compatible base URL.
pub const ROUTER_URL: &str = "https://api.agent37.com/llm/v1";
/// The environment variable Agent37 puts each instance's own router token in (rotated at every start).
pub const ROUTER_TOKEN_ENV: &str = "AGENT37_MANAGED_TOKEN";
/// The domain of the public URL of a prefixed port: `https://<prefix>-<instance>.agent37.app`.
const PUBLIC_DOMAIN: &str = "agent37.app";

/// An Agent37 workspace.
pub struct Agent37 {
    key: String,
    http: reqwest::Client,
}

impl std::fmt::Debug for Agent37 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Agent37 { key: <redacted> }")
    }
}

fn io(e: impl std::fmt::Display) -> CloudError {
    CloudError::Io(e.to_string())
}

impl Agent37 {
    /// A workspace reached with `key`.
    pub fn new(key: String) -> Result<Self, CloudError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(960)) // exec waits up to 15 minutes for its command
            .tcp_keepalive(Duration::from_secs(30)) // a long exec is silent until it ends
            .pool_max_idle_per_host(4)
            .build()
            .map_err(io)?;
        Ok(Agent37 { key, http })
    }

    /// A workspace whose key is in the environment variable [`KEY_ENV`].
    pub fn from_env() -> Result<Self, CloudError> {
        let key =
            std::env::var(KEY_ENV).map_err(|_| CloudError::Io(format!("{KEY_ENV} is not set")))?;
        Self::new(key)
    }

    async fn api(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, CloudError> {
        let mut req = self
            .http
            .request(method, format!("{API}{path}"))
            .bearer_auth(&self.key);
        if let Some(b) = body {
            req = req.json(&b);
        }
        answer(req.send().await.map_err(io)?).await
    }
}

async fn answer(resp: reqwest::Response) -> Result<Value, CloudError> {
    let status = resp.status();
    let text = resp.text().await.map_err(io)?;
    if !status.is_success() {
        let message = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v["error"]["message"].as_str().map(str::to_owned))
            .unwrap_or(text);
        return Err(CloudError::Provider {
            provider: "agent37",
            status: status.as_u16().to_string(),
            message,
        });
    }
    if status == StatusCode::NO_CONTENT || text.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&text).map_err(io)
}

fn network_json(n: &Network) -> Value {
    match n {
        Network::AllowAll => json!("allow-all"),
        Network::DenyAll => json!("deny-all"),
        Network::Allow(list) => json!({ "allow": list }),
    }
}

fn instance(v: &Value) -> Result<Instance, CloudError> {
    match (v["id"].as_str(), v["status"].as_str()) {
        (Some(id), Some(status)) => Ok(Instance {
            id: id.to_owned(),
            status: status.to_owned(),
            public_urls: v["public_ports"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| {
                    let port = u16::try_from(p["port"].as_u64()?).ok()?;
                    Some((port, p["url"].as_str()?.to_owned()))
                })
                .collect(),
        }),
        _ => Err(io(format!("not an instance: {v}"))),
    }
}

/// Fills in the public URL of each prefixed port Agent37 did not report: it names a prefixed port
/// `https://<prefix>-<instance>.agent37.app` (a create answers before the URL is assigned at times).
fn with_public_urls(made: &mut Instance, spec: &InstanceSpec) {
    for p in &spec.public_ports {
        if let Some(prefix) = &p.prefix {
            made.public_urls
                .entry(p.port)
                .or_insert_with(|| format!("https://{prefix}-{}.{PUBLIC_DOMAIN}", made.id));
        }
    }
}

/// The body of `POST /v1/instances` for `spec`.
fn create_body(spec: &InstanceSpec) -> Value {
    let mut resources = json!({ "cpu": spec.cpu, "memory": spec.memory_gb });
    if let Some(d) = spec.disk_gb {
        resources["disk"] = json!(d);
    }
    let mut body = json!({
        "name": spec.name,
        "region": spec.region,
        "resources": resources,
        "env": spec.env,
        "network": network_json(&spec.network),
    });
    if spec.isolation == Isolation::Vm {
        body["type"] = json!("vm");
    }
    if let Some(t) = &spec.image {
        body["template"] = json!(t);
    }
    if let Some(credit) = spec.budget_micros.filter(|c| *c > 0) {
        body["budget"] = json!({ "credit_micros": credit });
    }
    if !spec.public_ports.is_empty() {
        body["public_ports"] = spec
            .public_ports
            .iter()
            .map(|p| match &p.prefix {
                Some(prefix) => json!({ "port": p.port, "prefix": prefix }),
                None => json!({ "port": p.port }),
            })
            .collect();
    }
    body
}

impl ComputeProvider for Agent37 {
    fn name(&self) -> &'static str {
        "agent37"
    }

    fn platform(&self) -> Platform {
        Platform {
            template: TEMPLATE.to_owned(),
            default_region: "us".to_owned(),
            isolation: "agent37 gVisor sandbox".to_owned(),
            model_router: Some(ModelRouter {
                id: "agent37".to_owned(),
                host: ROUTER_HOST.to_owned(),
                base_url: ROUTER_URL.to_owned(),
                token_env: ROUTER_TOKEN_ENV.to_owned(),
            }),
            credential_env: vec![KEY_ENV.to_owned()],
        }
    }

    async fn create(&self, spec: &InstanceSpec) -> Result<Instance, CloudError> {
        let mut made = instance(&self.api(Method::POST, "", Some(create_body(spec))).await?)?;
        with_public_urls(&mut made, spec);
        Ok(made)
    }

    async fn get(&self, id: &str) -> Result<Instance, CloudError> {
        instance(&self.api(Method::GET, &format!("/{id}"), None).await?)
    }

    async fn exec(
        &self,
        id: &str,
        command: &str,
        opts: &ExecOptions,
    ) -> Result<ExecResult, CloudError> {
        let mut body = json!({ "command": command });
        if opts.root {
            body["user"] = json!("root");
        }
        if opts.background {
            body["background"] = json!(true);
        }
        let resp = self
            .http
            .post(format!("{EXEC}/{id}/exec"))
            .header("X-Agent37-Key", &self.key)
            .json(&body)
            .send()
            .await
            .map_err(io)?;
        let v = answer(resp).await?;
        if let Some(pid) = v["pid"].as_u64() {
            return Ok(ExecResult::Started { pid });
        }
        Ok(ExecResult::Done {
            exit_code: v["exit_code"]
                .as_i64()
                .and_then(|c| i32::try_from(c).ok())
                .ok_or_else(|| io(format!("no exit code: {v}")))?,
            stdout: v["stdout"].as_str().unwrap_or_default().to_owned(),
            stderr: v["stderr"].as_str().unwrap_or_default().to_owned(),
        })
    }

    async fn set_network(&self, id: &str, network: &Network) -> Result<(), CloudError> {
        self.api(
            Method::PATCH,
            &format!("/{id}"),
            Some(json!({ "network": network_json(network) })),
        )
        .await
        .map(|_| ())
    }

    async fn fork(&self, id: &str, name: &str) -> Result<Instance, CloudError> {
        instance(
            &self
                .api(
                    Method::POST,
                    &format!("/{id}/fork"),
                    Some(json!({ "name": name })),
                )
                .await?,
        )
    }

    async fn delete(&self, id: &str) -> Result<(), CloudError> {
        self.api(Method::DELETE, &format!("/{id}"), None)
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PublicPort;

    #[test]
    fn a_create_carries_budget_ports_and_template_and_reads_public_urls() {
        let mut spec = InstanceSpec::from_template(
            "han-person-lars",
            "han",
            Network::Allow(vec!["relay.example".into()]),
        );
        spec.budget_micros = Some(2_000_000);
        spec.public_ports = vec![PublicPort {
            port: 8080,
            prefix: Some("web".into()),
        }];
        let body = create_body(&spec);
        assert_eq!(body["template"], "han");
        assert_eq!(body["budget"]["credit_micros"], 2_000_000);
        assert_eq!(body["public_ports"][0]["prefix"], "web");
        assert_eq!(body["network"]["allow"][0], "relay.example");
        // no budget and no ports: neither member is sent
        let plain = create_body(&InstanceSpec::sandbox("s", Network::DenyAll));
        assert!(plain.get("budget").is_none() && plain.get("public_ports").is_none());
        let made = instance(&json!({
            "id": "ab12", "status": "running",
            "public_ports": [{"port": 8080, "url": "https://web-ab12.agent37.app"}]
        }))
        .unwrap();
        assert_eq!(made.public_urls[&8080], "https://web-ab12.agent37.app");
        // a prefixed port Agent37 has not reported yet gets the URL it will have
        let mut early = instance(&json!({ "id": "cd34", "status": "provisioning" })).unwrap();
        with_public_urls(&mut early, &spec);
        assert_eq!(early.public_urls[&8080], "https://web-cd34.agent37.app");
    }
}
