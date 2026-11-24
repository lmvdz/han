//! The HTTP side: the page, sign-in, enrollment and the WebSocket upgrade.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ORIGIN, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use han_node::NodeApi as _;
use han_node::api::{
    CallResult, Command, NodeError, PasskeyAssertion, Query, Row, ViewEvent, Window,
};
use han_node::rpc::RpcClient;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::WebConfig;
use crate::assets;
use crate::auth::{self, Auth, SetupCheck};
use crate::bridge;

/// The largest request body: a passkey assertion with room to spare.
const MAX_BODY: usize = 64 * 1024;

/// The server's shared state.
pub(crate) struct App {
    pub cfg: WebConfig,
    pub auth: Auth,
}

/// A refused request: its status and `{"error": …}` body.
pub(crate) struct Refusal {
    status: StatusCode,
    error: Value,
}

impl Refusal {
    fn new(status: StatusCode, code: &str, message: &str) -> Refusal {
        Refusal {
            status,
            error: json!({ "code": code, "message": message }),
        }
    }

    /// A node error, with the status that fits it.
    fn node(e: &NodeError) -> Refusal {
        let status = match e {
            NodeError::Denied { .. } | NodeError::PresenceRequired { .. } => {
                StatusCode::UNAUTHORIZED
            }
            NodeError::Invalid { .. } => StatusCode::BAD_REQUEST,
            NodeError::NotFound { .. } => StatusCode::NOT_FOUND,
            NodeError::Conflict { .. } => StatusCode::CONFLICT,
            NodeError::Unavailable { .. } => StatusCode::SERVICE_UNAVAILABLE,
        };
        Refusal {
            status,
            error: serde_json::to_value(e).unwrap_or(Value::Null),
        }
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        reply(self.status, json!({ "error": self.error }))
    }
}

type Answer = Result<Response, Refusal>;

impl App {
    pub fn new(cfg: WebConfig) -> App {
        let auth = Auth::new(cfg.setup_code.as_deref(), cfg.session_ttl);
        App { cfg, auth }
    }

    /// Whether the request comes from the face's own origin. A browser always sends `Origin` on a `POST` and on
    /// a WebSocket upgrade, so a missing one is refused too (CSRF, cross-site WebSocket hijacking, DNS
    /// rebinding).
    fn same_origin(&self, headers: &HeaderMap) -> bool {
        headers
            .get(ORIGIN)
            .is_some_and(|o| o.as_bytes() == self.cfg.origin.as_bytes())
    }

    /// The checks every `POST` passes: same origin and a JSON body (which a cross-site form cannot send
    /// without a preflight).
    fn check_post(&self, headers: &HeaderMap) -> Result<(), Refusal> {
        if !self.same_origin(headers) {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "denied",
                "wrong origin",
            ));
        }
        let json = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/json"));
        if !json {
            return Err(Refusal::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "invalid",
                "send application/json",
            ));
        }
        Ok(())
    }

    /// A new face connection to the node that never asks a prompt on its own: every presence the web face
    /// gives is a passkey's.
    async fn connect(&self) -> Result<RpcClient, Refusal> {
        RpcClient::connect_locked(&self.cfg.endpoint)
            .await
            .map_err(|e| {
                tracing::warn!(
                    "han web: the node at {} cannot be reached: {e}",
                    self.cfg.endpoint
                );
                Refusal::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "unavailable",
                    "the node is not running",
                )
            })
    }
}

/// The routes.
pub(crate) fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(page))
        .route("/{file}", get(asset))
        .route("/api/session", get(session_info))
        .route("/api/login", post(login_start))
        .route("/api/login/finish", post(login_finish))
        .route("/api/logout", post(logout))
        .route("/api/setup", post(setup_begin))
        .route("/api/setup/add", post(setup_add))
        .route("/api/setup/answer", post(setup_answer))
        .route("/api/ws", get(ws))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(app)
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn reply(status: StatusCode, body: Value) -> Response {
    no_store(
        (
            status,
            [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            body.to_string(),
        )
            .into_response(),
    )
}

fn with_cookie(mut r: Response, cookie: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(cookie) {
        r.headers_mut().insert(SET_COOKIE, v);
    }
    r
}

fn parse<T: for<'de> Deserialize<'de>>(body: &Bytes) -> Result<T, Refusal> {
    serde_json::from_slice(body)
        .map_err(|e| Refusal::new(StatusCode::BAD_REQUEST, "invalid", &format!("body: {e}")))
}

async fn page(State(app): State<Arc<App>>) -> Response {
    assets::page(&app.cfg.origin)
}

async fn asset(State(app): State<Arc<App>>, Path(file): Path<String>) -> Response {
    assets::file(&file, &app.cfg.origin)
}

/// `GET /api/session`: whether this browser is signed in, and whether enrollment is open. Nothing secret.
async fn session_info(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let signed_in = app.auth.session(&headers).is_some();
    reply(
        StatusCode::OK,
        json!({
            "signed_in": signed_in,
            "setup_open": app.auth.setup_open(),
            "rp_id": app.cfg.rp_id,
        }),
    )
}

/// `POST /api/login`: asks the node what the passkey must sign to unlock a new connection.
async fn login_start(State(app): State<Arc<App>>, headers: HeaderMap) -> Answer {
    app.check_post(&headers)?;
    let client = app.connect().await?;
    let request = match client.unlock().await {
        Err(NodeError::PresenceRequired {
            passkey: Some(request),
            ..
        }) => request,
        // The face signs in by passkey only: a node that unlocks any other way would let anyone in.
        Ok(_) | Err(NodeError::PresenceRequired { passkey: None, .. }) => {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "conflict",
                "this node does not take passkey presence: run `han node presence --backend passkey`",
            ));
        }
        Err(e) => return Err(Refusal::node(&e)),
    };
    let login = app.auth.login_started(client).map_err(|()| {
        Refusal::new(
            StatusCode::TOO_MANY_REQUESTS,
            "unavailable",
            "too many sign-ins are waiting; try again in a minute",
        )
    })?;
    Ok(reply(
        StatusCode::OK,
        json!({ "login": login, "request": request }),
    ))
}

#[derive(Deserialize)]
struct LoginFinish {
    login: String,
    assertion: PasskeyAssertion,
}

/// `POST /api/login/finish`: answers the node with the passkey's assertion; the session cookie once the node
/// accepts it.
async fn login_finish(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Answer {
    app.check_post(&headers)?;
    let req: LoginFinish = parse(&body)?;
    let client = app.auth.login_take(&req.login).ok_or_else(|| {
        Refusal::new(
            StatusCode::UNAUTHORIZED,
            "denied",
            "no such sign-in: it was answered, or it ran out",
        )
    })?;
    let window = client
        .unlock_with_passkey(&req.assertion)
        .await
        .map_err(|e| Refusal::node(&e))?;
    let token = app.auth.session_start(client, auth::cookie(&headers));
    tracing::info!("han web: a browser signed in");
    let r = reply(
        StatusCode::OK,
        json!({ "window_ms": window.as_millis() as u64 }),
    );
    Ok(with_cookie(
        r,
        &auth::set_cookie(&token, app.auth.session_ttl()),
    ))
}

/// `POST /api/logout`: ends the session and its WebSocket.
async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> Answer {
    app.check_post(&headers)?;
    app.auth.session_end(&headers);
    Ok(with_cookie(
        reply(StatusCode::OK, json!({})),
        &auth::clear_cookie(),
    ))
}

#[derive(Deserialize)]
struct SetupBegin {
    code: String,
}

/// `POST /api/setup`: the one-time code admits one enrollment; its ticket, the relying party and the actor to
/// make the passkey for.
async fn setup_begin(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Answer {
    app.check_post(&headers)?;
    let req: SetupBegin = parse(&body)?;
    match app.auth.setup_check(&req.code) {
        SetupCheck::Admitted => {}
        SetupCheck::Wrong => {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "denied",
                "that is not the setup code",
            ));
        }
        SetupCheck::Closed => {
            return Err(Refusal::new(
                StatusCode::GONE,
                "denied",
                "enrollment is closed: the setup code was used (restart han web for a new one)",
            ));
        }
    }
    let client = app.connect().await?;
    let actor = node_actor(&client).await.unwrap_or_default();
    let setup = app.auth.setup_started(client);
    tracing::info!("han web: the setup code was used; enrollment is running");
    Ok(reply(
        StatusCode::OK,
        json!({ "setup": setup, "rp_id": app.cfg.rp_id, "actor": actor }),
    ))
}

/// The node's actor, from its status view.
async fn node_actor(client: &RpcClient) -> Option<String> {
    let mut view = client.view(Query::NodeStatus {
        window: Window::default(),
    });
    let first = tokio::time::timeout(Duration::from_secs(5), view.next()).await;
    match first {
        Ok(Some(ViewEvent::Snapshot { rows, .. })) => rows.into_iter().find_map(|r| match r {
            Row::NodeStatus(s) => Some(s.actor),
            _ => None,
        }),
        _ => None,
    }
}

#[derive(Deserialize)]
struct SetupAdd {
    setup: String,
    key_id: String,
    public_key: String,
    credential_id: String,
}

fn setup_client(app: &App, ticket: &str) -> Result<Arc<RpcClient>, Refusal> {
    app.auth.setup_client(ticket).ok_or_else(|| {
        Refusal::new(
            StatusCode::UNAUTHORIZED,
            "denied",
            "no enrollment with that ticket",
        )
    })
}

/// `POST /api/setup/add`: `PasskeyAdd` for the credential the browser made; what the passkey must sign.
async fn setup_add(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Answer {
    app.check_post(&headers)?;
    let req: SetupAdd = parse(&body)?;
    let client = setup_client(&app, &req.setup)?;
    let add = Command::PasskeyAdd {
        key_id: req.key_id,
        public_key: req.public_key,
        credential_id: req.credential_id,
        rp_id: app.cfg.rp_id.clone(),
    };
    match client.call(add).await {
        Err(NodeError::PresenceRequired {
            passkey: Some(request),
            ..
        }) => Ok(reply(StatusCode::OK, json!({ "request": request }))),
        Err(e) => Err(Refusal::node(&e)),
        Ok(r) => Ok(reply(StatusCode::OK, json!({ "result": r }))),
    }
}

#[derive(Deserialize)]
struct SetupAnswer {
    setup: String,
    assertion: PasskeyAssertion,
}

/// `POST /api/setup/answer`: the passkey's assertion for its own `key.add`; enrollment ends once it is in.
async fn setup_answer(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Answer {
    app.check_post(&headers)?;
    let req: SetupAnswer = parse(&body)?;
    let client = setup_client(&app, &req.setup)?;
    let a = req.assertion;
    let answer = Command::PresenceAnswer {
        pending: a.pending,
        key_id: a.key_id,
        authenticator_data: a.authenticator_data,
        client_data_json: a.client_data_json,
        signature: a.signature,
    };
    let result = client.call(answer).await.map_err(|e| Refusal::node(&e))?;
    if matches!(
        result,
        CallResult::Receipt { .. } | CallResult::Queued { .. }
    ) {
        app.auth.setup_done(&req.setup);
        tracing::info!("han web: a passkey was added");
    }
    Ok(reply(StatusCode::OK, json!({ "result": result })))
}

/// `GET /api/ws`: the session's WebSocket, from the face's origin, one at a time.
async fn ws(State(app): State<Arc<App>>, headers: HeaderMap, upgrade: WebSocketUpgrade) -> Answer {
    if !app.same_origin(&headers) {
        return Err(Refusal::new(
            StatusCode::FORBIDDEN,
            "denied",
            "wrong origin",
        ));
    }
    let session = app
        .auth
        .session(&headers)
        .ok_or_else(|| Refusal::new(StatusCode::UNAUTHORIZED, "denied", "sign in first"))?;
    let attached = session.attach().ok_or_else(|| {
        Refusal::new(
            StatusCode::CONFLICT,
            "conflict",
            "this session's page is open elsewhere",
        )
    })?;
    Ok(no_store(
        upgrade
            .max_message_size(bridge::MAX_MESSAGE)
            .on_upgrade(move |socket| bridge::run(socket, attached)),
    ))
}
