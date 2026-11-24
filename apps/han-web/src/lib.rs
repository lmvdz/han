//! `han web`: the person's face in a browser or on a phone. It serves one page (embedded in the binary) and
//! bridges it to the person's node API, the JSON-RPC face endpoint of the running `han node`.
//!
//! * **Sign-in is the node's passkey unlock** (P-18, SR-108). `POST /api/login` opens a face connection to the
//!   node and asks it to `unlock`; the node answers what the person's passkey must sign. The page runs
//!   `navigator.credentials.get`, `POST /api/login/finish` answers the node on the same connection, and only
//!   when the node accepts the assertion does the browser get a session cookie (`HttpOnly`, `Secure`,
//!   `SameSite=Strict`). The unlocked connection belongs to that session.
//! * **One WebSocket per session** (`GET /api/ws`, same origin only) carries calls, unlocks and views over that
//!   connection: the node's own gates (presence for governing, a passkey per approval) apply as for any face.
//! * **The first passkey** is added with a one-time setup code that only whoever started the server sees, so a
//!   stranger who reaches the URL first cannot make the profile theirs.
//!
//! See `docs/web-face.md`.

mod assets;
mod auth;
mod bridge;
mod routes;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Args;
use tokio::task::JoinHandle;

/// Options of `han web` (and of the `han-web` binary).
#[derive(Args, Clone, Debug)]
pub struct WebArgs {
    /// The data directory of the running `han node` (names its face endpoint).
    #[arg(long, env = "HAN_DATA", default_value = "han-data")]
    pub data: PathBuf,
    /// The node's face endpoint, if it is not the default of `--data`.
    #[arg(long)]
    pub endpoint: Option<String>,
    /// Where to listen for browsers. A cloud instance's HTTPS front reaches it here.
    #[arg(long, env = "HAN_WEB_BIND", default_value = "0.0.0.0:8080")]
    pub bind: SocketAddr,
    /// The WebAuthn relying party id: the public host name the page is reached at, such as
    /// `web-123.agent37.app`. Passkeys are made for it.
    #[arg(long, env = "HAN_WEB_RP_ID")]
    pub rp_id: String,
    /// The page's origin as the browser names it (default `https://<rp-id>`). Requests and WebSocket upgrades
    /// from any other origin are refused. `http://` only for `localhost`.
    #[arg(long, env = "HAN_WEB_ORIGIN")]
    pub origin: Option<String>,
    /// The one-time code that admits adding the first passkey (16 to 128 of `A-Za-z0-9-_`). Without it a
    /// random one is made and printed to stderr.
    #[arg(long, env = "HAN_WEB_SETUP_CODE", hide_env_values = true)]
    pub setup_code: Option<String>,
    /// Close enrollment: no setup code at all (the profile already has its passkey).
    #[arg(long, conflicts_with = "setup_code")]
    pub no_setup: bool,
    /// How long a sign-in lasts, in hours (1 to 168).
    #[arg(long, default_value_t = 12)]
    pub session_hours: u64,
}

/// What the server needs to run.
#[derive(Clone, Debug)]
pub struct WebConfig {
    /// Where to listen.
    pub bind: SocketAddr,
    /// The node's face endpoint.
    pub endpoint: String,
    /// The WebAuthn relying party id.
    pub rp_id: String,
    /// The one origin requests may come from.
    pub origin: String,
    /// The one-time setup code; `None` when enrollment is closed.
    pub setup_code: Option<String>,
    /// How long a sign-in lasts.
    pub session_ttl: Duration,
}

/// Why a configuration cannot run.
#[derive(Debug)]
pub struct ConfigError(String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

impl WebConfig {
    /// The configuration `args` describe, checked. A missing setup code is made here (and is the caller's to
    /// show the person) unless `--no-setup`.
    pub fn from_args(args: &WebArgs) -> Result<WebConfig, ConfigError> {
        let endpoint = args
            .endpoint
            .clone()
            .unwrap_or_else(|| han_node::rpc::default_endpoint(&args.data));
        let origin = args
            .origin
            .clone()
            .unwrap_or_else(|| format!("https://{}", args.rp_id));
        let setup_code = match (&args.setup_code, args.no_setup) {
            (_, true) => None,
            (Some(code), false) => Some(code.clone()),
            (None, false) => Some(auth::new_setup_code()),
        };
        if !(1..=168).contains(&args.session_hours) {
            return Err(ConfigError("--session-hours: 1 to 168".into()));
        }
        let cfg = WebConfig {
            bind: args.bind,
            endpoint,
            rp_id: args.rp_id.clone(),
            origin,
            setup_code,
            session_ttl: Duration::from_secs(args.session_hours * 3600),
        };
        cfg.check()?;
        Ok(cfg)
    }

    /// Checks the relying party id, the origin and the setup code.
    pub fn check(&self) -> Result<(), ConfigError> {
        let host_ok = |h: &str| {
            !h.is_empty()
                && h.len() <= 253
                && h.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
        };
        if !host_ok(&self.rp_id) {
            return Err(ConfigError(format!(
                "--rp-id {:?}: a lowercase host name, with no scheme, port or path",
                self.rp_id
            )));
        }
        let (scheme, rest) = self.origin.split_once("://").ok_or_else(|| {
            ConfigError(format!("--origin {:?}: scheme://host[:port]", self.origin))
        })?;
        let host = match rest.rsplit_once(':') {
            Some((h, port)) if !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit()) => h,
            _ => rest,
        };
        if !host_ok(host) {
            return Err(ConfigError(format!(
                "--origin {:?}: scheme://host[:port], lowercase, with no path",
                self.origin
            )));
        }
        if !(host == self.rp_id || host.ends_with(&format!(".{}", self.rp_id))) {
            return Err(ConfigError(format!(
                "--origin {:?}: its host must be --rp-id {:?} or under it (WebAuthn)",
                self.origin, self.rp_id
            )));
        }
        match scheme {
            "https" => {}
            "http" if host == "localhost" => {}
            _ => {
                return Err(ConfigError(format!(
                    "--origin {:?}: https (http only for localhost)",
                    self.origin
                )));
            }
        }
        if let Some(code) = &self.setup_code
            && !auth::setup_code_ok(code)
        {
            return Err(ConfigError(
                "the setup code: 16 to 128 of A-Za-z0-9-_".into(),
            ));
        }
        Ok(())
    }
}

/// A running web face. Dropping it stops the server and ends every session.
pub struct WebServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl WebServer {
    /// The address it listens on (the bound port when the configuration asked for port 0).
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Runs until the server ends (it does not on its own).
    pub async fn wait(mut self) {
        let _ = (&mut self.task).await;
    }
}

impl Drop for WebServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Starts serving `config`.
pub async fn start(config: WebConfig) -> std::io::Result<WebServer> {
    let listener = tokio::net::TcpListener::bind(config.bind).await?;
    let addr = listener.local_addr()?;
    let app = Arc::new(routes::App::new(config));
    let router = routes::router(app);
    let task = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, router).await {
            tracing::error!("han web: {e}");
        }
    });
    Ok(WebServer { addr, task })
}

/// `han web`: checks the options, prints where to go and the setup code, and serves until Ctrl-C.
pub async fn run(args: WebArgs) -> Result<(), Box<dyn std::error::Error>> {
    let config = WebConfig::from_args(&args)?;
    let origin = config.origin.clone();
    let code = config.setup_code.clone();
    let server = start(config).await?;
    eprintln!(
        "han web: listening on {}; open {origin}/",
        server.local_addr()
    );
    if let Some(code) = code {
        // Only whoever started the server sees this: it admits adding the first passkey, once.
        eprintln!("han web: first passkey: open {origin}/#setup={code} (one use)");
    }
    tokio::select! {
        () = server.wait() => Err("han web: the server stopped".into()),
        r = tokio::signal::ctrl_c() => r.map_err(Into::into),
    }
}
