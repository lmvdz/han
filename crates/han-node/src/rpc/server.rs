//! The JSON-RPC server: a [`NodeApi`] on a named pipe (Windows, current user only) or a Unix socket (mode 0600).

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use interprocess::local_socket::ListenerOptions;
use interprocess::local_socket::tokio::{Stream, prelude::*};
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};

use super::{ErrorObject, Message, code, local_name, read_line};
use crate::api::{
    Command, ConnectionClass, NodeApi, NodeError, PasskeyAssertion, PasskeyRequest, PasskeyUnlock,
    Query,
};

/// A listening node API. Dropping it stops accepting, closes the connections that are open and ends their
/// views.
pub struct RpcServer {
    task: JoinHandle<()>,
    endpoint: String,
}

impl RpcServer {
    /// The endpoint it listens on.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl Drop for RpcServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Serves `api` at `endpoint` (see [`super::default_endpoint`]) to faces. On Windows the pipe's access list
/// names the current user and nobody else; on Unix the socket file is mode 0600.
pub fn serve(api: Arc<dyn NodeApi>, endpoint: &str) -> io::Result<RpcServer> {
    serve_as(api, endpoint, ConnectionClass::Face)
}

/// Like [`serve`], for connections of `class`: a command above the class is refused as `denied` before it
/// reaches the node. A host or an executor gets its own endpoint of the class it is, so it cannot send a
/// face's command (an approval) even if it is compromised.
pub fn serve_as(
    api: Arc<dyn NodeApi>,
    endpoint: &str,
    class: ConnectionClass,
) -> io::Result<RpcServer> {
    serve_with_clock(api, endpoint, class, Arc::default())
}

/// The time a server counts unlock windows by: the real time, plus whatever [`ServerClock::advance`] added.
/// A seam for the process that embeds the server (a test that must not sleep through a window): it only moves
/// time forward, which ends unlocks sooner and never extends one, and nothing on the pipe can reach it.
#[derive(Default)]
pub struct ServerClock {
    skew_ms: std::sync::atomic::AtomicU64,
}

impl ServerClock {
    /// Moves this server's time forward by `by`.
    pub fn advance(&self, by: Duration) {
        let ms = u64::try_from(by.as_millis()).unwrap_or(u64::MAX);
        self.skew_ms.fetch_add(ms, Ordering::SeqCst);
    }

    fn now(&self) -> (Instant, SystemTime) {
        let skew = Duration::from_millis(self.skew_ms.load(Ordering::SeqCst));
        (Instant::now() + skew, SystemTime::now() + skew)
    }
}

/// Like [`serve_as`], counting unlock windows by `clock`.
pub fn serve_with_clock(
    api: Arc<dyn NodeApi>,
    endpoint: &str,
    class: ConnectionClass,
    clock: Arc<ServerClock>,
) -> io::Result<RpcServer> {
    let listener = bind_private(endpoint)?;
    let task = tokio::spawn(async move {
        // Aborting this task drops the set, and the set aborts every connection in it.
        let mut conns = JoinSet::new();
        loop {
            match listener.accept().await {
                Ok(conn) => {
                    while conns.try_join_next().is_some() {}
                    conns.spawn(connection(
                        conn,
                        Arc::clone(&api),
                        class,
                        Arc::clone(&clock),
                    ));
                }
                Err(e) => {
                    tracing::warn!("rpc accept: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
    });
    Ok(RpcServer {
        task,
        endpoint: endpoint.to_owned(),
    })
}

/// The three endpoints of a node: one per [`ConnectionClass`], each its own owner-only pipe or socket with
/// its own name ([`super::role_endpoint`]). Faces get the face endpoint; a spawned host is given the host one
/// and an executor the executor one, and neither is told the others (SR-107).
pub struct NodeServers {
    face: RpcServer,
    host: RpcServer,
    executor: RpcServer,
}

impl NodeServers {
    /// The face endpoint.
    pub fn endpoint(&self) -> &str {
        self.face.endpoint()
    }

    /// The endpoint of `class`.
    pub fn endpoint_of(&self, class: ConnectionClass) -> &str {
        match class {
            ConnectionClass::Face => self.face.endpoint(),
            ConnectionClass::Host => self.host.endpoint(),
            ConnectionClass::Executor => self.executor.endpoint(),
        }
    }
}

/// Serves `api` on the face endpoint `endpoint` and on a host and an executor endpoint beside it.
pub fn serve_roles(api: Arc<dyn NodeApi>, endpoint: &str) -> io::Result<NodeServers> {
    let on = |class| {
        serve_as(
            Arc::clone(&api),
            &super::role_endpoint(endpoint, class),
            class,
        )
    };
    Ok(NodeServers {
        face: on(ConnectionClass::Face)?,
        host: on(ConnectionClass::Host)?,
        executor: on(ConnectionClass::Executor)?,
    })
}

/// A listener on `endpoint` that only the current user can reach (same restriction as [`serve`]), for local
/// tools with their own protocol, such as a home's admin socket.
pub fn listen_local(endpoint: &str) -> io::Result<interprocess::local_socket::tokio::Listener> {
    bind_private(endpoint)
}

/// Binds `endpoint` so that only the current user can ever connect to it.
#[cfg(not(target_os = "macos"))]
fn bind_private(endpoint: &str) -> io::Result<interprocess::local_socket::tokio::Listener> {
    let options = ListenerOptions::new().name(local_name(endpoint)?);
    restrict(options)?.create_tokio()
}

/// macOS refuses `fchmod` on a socket (EINVAL, which the listener options report as `Unsupported`), so the
/// mode cannot be set at creation. The socket is bound inside a fresh directory only its owner can enter,
/// narrowed to 0600 there, and renamed into place: nobody else can reach it at any point, and a socket left
/// by a daemon that died is replaced by the rename.
#[cfg(target_os = "macos")]
fn bind_private(endpoint: &str) -> io::Result<interprocess::local_socket::tokio::Listener> {
    use std::os::unix::fs::DirBuilderExt as _;
    let target = std::path::Path::new(endpoint);
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    let dir = parent.join(format!(".han-sock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let bound = stage(&dir, target);
    let _ = std::fs::remove_dir_all(&dir);
    bound
}

/// Binds `<dir>/s`, narrows it to 0600 and moves it to `target`. `dir` is private to the current user.
#[cfg(target_os = "macos")]
fn stage(
    dir: &std::path::Path,
    target: &std::path::Path,
) -> io::Result<interprocess::local_socket::tokio::Listener> {
    use std::os::unix::fs::PermissionsExt as _;
    let staged = dir.join("s");
    let staged_str = staged
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path is not UTF-8"))?;
    // The staged name goes with its directory; the final name is not this listener's to reclaim.
    let listener = ListenerOptions::new()
        .name(local_name(staged_str)?)
        .reclaim_name(false)
        .create_tokio()?;
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&staged, target)?;
    Ok(listener)
}

#[cfg(windows)]
fn restrict(options: ListenerOptions<'_>) -> io::Result<ListenerOptions<'_>> {
    use interprocess::os::windows::local_socket::ListenerOptionsExt as _;
    use interprocess::os::windows::security_descriptor::SecurityDescriptor;
    let sid = current_user_sid()?;
    // Protected DACL (no inherited entries) with one allow entry: generic all for the current user.
    let sddl = widestring::U16CString::from_str(format!("D:P(A;;GA;;;{sid})"))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(options.security_descriptor(SecurityDescriptor::deserialize(&sddl)?))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn restrict(options: ListenerOptions<'_>) -> io::Result<ListenerOptions<'_>> {
    use interprocess::os::unix::local_socket::ListenerOptionsExt as _;
    // A socket left by a daemon that died is replaced; the file is readable and writable by its owner only.
    Ok(options.mode(0o600).try_overwrite(true))
}

/// The SID of the user running this process, read once from the process token. It spawns nothing: a child
/// process of a node that has no console (the scheduled task) can stall the node before it serves anything.
#[cfg(windows)]
fn current_user_sid() -> io::Result<String> {
    static SID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(sid) = SID.get() {
        return Ok(sid.clone());
    }
    let sid = super::winsid::current_user_sid()?;
    Ok(SID.get_or_init(|| sid).clone())
}

/// A task that ends when its owner lets go of it, so a connection that ends takes its work with it.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

type Views = Arc<Mutex<HashMap<u64, AbortOnDrop>>>;

fn respond(id: &Value, result: Result<Value, ErrorObject>) -> String {
    let msg = match result {
        Ok(v) => json!({"jsonrpc": "2.0", "id": id, "result": v}),
        Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": e}),
    };
    msg.to_string()
}

fn protocol_error(code: i64, message: &str) -> ErrorObject {
    ErrorObject {
        code,
        message: message.to_owned(),
        data: None,
    }
}

/// The lock of one face connection. It belongs to the connection: another connection to the same pipe starts
/// locked and needs its own check.
struct Lock {
    clock: Arc<ServerClock>,
    /// When the person's unlock ends, by the monotonic clock and by the wall clock; the unlock holds only
    /// while both say it has not ended, so neither a suspend nor a clock change can stretch it.
    until: Mutex<Option<(Instant, SystemTime)>>,
    /// An unlock waits for the person.
    pending: AtomicBool,
    /// Spacing after refused unlocks on this connection.
    backoff: Mutex<crate::presence::Backoff>,
    /// The passkey request this connection was given, the only one it may answer (P-18).
    passkey_pending: Mutex<Option<String>>,
}

impl Lock {
    fn new(clock: Arc<ServerClock>) -> Self {
        Lock {
            clock,
            until: Mutex::default(),
            pending: AtomicBool::new(false),
            backoff: Mutex::default(),
            passkey_pending: Mutex::default(),
        }
    }

    /// How long the unlock still holds, if it does.
    fn remaining(&self) -> Option<Duration> {
        let (mono, wall) = (*self.until.lock().unwrap_or_else(|e| e.into_inner()))?;
        let (now_mono, now_wall) = self.clock.now();
        let by_mono = mono.checked_duration_since(now_mono)?;
        let by_wall = wall.duration_since(now_wall).ok()?;
        Some(by_mono.min(by_wall)).filter(|d| !d.is_zero())
    }
}

/// Clears `pending` when the unlock ends, however it ends (a closed connection aborts it).
struct Pending<'a>(&'a AtomicBool);

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Whether `cmd` may go to the node now: a face connection sends a command that governs or steers only while
/// it is unlocked and only if the node requires a person for it.
fn gate(api: &dyn NodeApi, lock: &Lock, cmd: &Command) -> Result<(), NodeError> {
    if !cmd.needs_presence() || !api.presence_required()? {
        return Ok(());
    }
    if lock.remaining().is_some() {
        return Ok(());
    }
    Err(NodeError::presence_required(
        "this connection has not confirmed a person on the device, or the confirmation ran out",
    ))
}

/// What the prompt may say about the peer: its process name (where the system tells) and pid.
fn describe_peer(conn: &Stream) -> Option<String> {
    let pid = conn.peer_creds().ok()?.pid()?;
    #[cfg(target_os = "linux")]
    if let Ok(name) = std::fs::read_to_string(format!("/proc/{pid}/comm")) {
        return Some(format!("{} (pid {pid})", name.trim()));
    }
    Some(format!("process {pid}"))
}

/// One `unlock` request on a face connection. On a passkey node, `answer` is the `passkey` member of the
/// request: none asks for what the passkey must sign; one answers the request this connection was given.
async fn unlock(
    api: Arc<dyn NodeApi>,
    lock: Arc<Lock>,
    client: Option<String>,
    answer: Option<PasskeyAssertion>,
) -> Result<Value, ErrorObject> {
    let reply = |window: Duration| Ok(json!({ "window_ms": window.as_millis() as u64 }));
    // already unlocked: nothing to ask
    if let Some(left) = lock.remaining() {
        return reply(left);
    }
    if lock.pending.swap(true, Ordering::SeqCst) {
        let e = NodeError::conflict("an unlock already waits for a person on this connection");
        return Err(ErrorObject::node(&e));
    }
    let _pending = Pending(&lock.pending);
    let wait = lock
        .backoff
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .wait();
    if let Some(wait) = wait {
        return Err(ErrorObject::node(&crate::presence::spaced_out(wait)));
    }
    if api.passkey_presence() {
        return passkey_unlock(api, &lock, answer).await.map(|w| match w {
            Ok(window) => reply_window(&lock, window),
            Err(request) => json!({ "passkey": request }),
        });
    }
    match api.confirm_unlock(client).await {
        Ok(window) => {
            lock.backoff
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .allowed();
            Ok(reply_window(&lock, window))
        }
        Err(e) => {
            if matches!(e, NodeError::Denied { .. }) {
                lock.backoff
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .refused();
            }
            Err(ErrorObject::node(&e))
        }
    }
}

/// Opens `lock` for `window` and says so.
fn reply_window(lock: &Lock, window: Duration) -> Value {
    *lock.until.lock().unwrap_or_else(|e| e.into_inner()) = Some({
        let (mono, wall) = lock.clock.now();
        (mono + window, wall + window)
    });
    json!({ "window_ms": window.as_millis() as u64 })
}

/// The passkey step of an unlock: `Ok(Ok(window))` once the assertion checks, `Ok(Err(request))` when the
/// passkey must sign first. An answer must answer this connection's own request.
async fn passkey_unlock(
    api: Arc<dyn NodeApi>,
    lock: &Lock,
    answer: Option<PasskeyAssertion>,
) -> Result<Result<Duration, PasskeyRequest>, ErrorObject> {
    let slot = || {
        lock.passkey_pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    };
    if let Some(a) = &answer {
        let mine = slot().take();
        if mine.as_deref() != Some(a.pending.as_str()) {
            let e = NodeError::denied(format!(
                "{}the passkey answered a request this connection was not given",
                crate::presence::NOT_UNLOCKED
            ));
            return Err(ErrorObject::node(&e));
        }
    }
    match api.passkey_unlock(answer).await {
        Ok(PasskeyUnlock::Request(r)) => {
            *slot() = Some(r.pending.clone());
            Ok(Err(r))
        }
        Ok(PasskeyUnlock::Unlocked(window)) => {
            lock.backoff
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .allowed();
            Ok(Ok(window))
        }
        Err(e) => {
            if matches!(e, NodeError::Denied { .. }) {
                lock.backoff
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .refused();
            }
            Err(ErrorObject::node(&e))
        }
    }
}

async fn connection(
    conn: Stream,
    api: Arc<dyn NodeApi>,
    class: ConnectionClass,
    clock: Arc<ServerClock>,
) {
    let client = describe_peer(&conn);
    let (recv, mut send) = conn.split();
    let (out, mut lines) = mpsc::unbounded_channel::<String>();
    // Every task of the connection is owned by it: when the connection is aborted (the server dropped) or
    // ends, these drop and abort, the writer's half of the pipe closes, and the client sees the end.
    let writer = AbortOnDrop(tokio::spawn(async move {
        while let Some(line) = lines.recv().await {
            if send.write_all(line.as_bytes()).await.is_err()
                || send.write_all(b"\n").await.is_err()
                || send.flush().await.is_err()
            {
                break;
            }
        }
    }));
    let mut calls = JoinSet::new();
    let views: Views = Arc::default();
    let lock = Arc::new(Lock::new(clock));
    let mut reader = BufReader::new(recv);
    let mut buf = Vec::new();
    loop {
        match read_line(&mut reader, &mut buf).await {
            Ok(Some(())) => {}
            Ok(None) => break,
            Err(_) => {
                let e = protocol_error(code::INVALID_REQUEST, "message too long");
                let _ = out.send(respond(&Value::Null, Err(e)));
                break;
            }
        }
        let msg: Message = match serde_json::from_slice(&buf) {
            Ok(m) => m,
            Err(_) => {
                let e = protocol_error(code::PARSE, "parse error");
                let _ = out.send(respond(&Value::Null, Err(e)));
                continue;
            }
        };
        let id = msg.id.clone().unwrap_or(Value::Null);
        let params = msg.params.unwrap_or(Value::Null);
        match msg.method.as_deref() {
            Some("call") => match serde_json::from_value::<Command>(params) {
                Ok(cmd) if !class.permits_command(&cmd) => {
                    let e = NodeError::denied(format!(
                        "a {class:?} connection may not send a {:?} command",
                        cmd.class()
                    ));
                    let _ = out.send(respond(&id, Err(ErrorObject::node(&e))));
                }
                Ok(cmd) => {
                    if class == ConnectionClass::Face
                        && let Err(e) = gate(&*api, &lock, &cmd)
                    {
                        let _ = out.send(respond(&id, Err(ErrorObject::node(&e))));
                        continue;
                    }
                    let (api, out) = (Arc::clone(&api), out.clone());
                    while calls.try_join_next().is_some() {}
                    calls.spawn(async move {
                        let result = match api.call(cmd).await {
                            Ok(r) => serde_json::to_value(r)
                                .map_err(|e| ErrorObject::node(&NodeError::invalid(e.to_string()))),
                            Err(e) => Err(ErrorObject::node(&e)),
                        };
                        let _ = out.send(respond(&id, result));
                    });
                }
                Err(e) => {
                    let data = serde_json::to_value(NodeError::invalid(e.to_string())).ok();
                    let err = ErrorObject {
                        code: code::INVALID_PARAMS,
                        message: format!("invalid params: {e}"),
                        data,
                    };
                    let _ = out.send(respond(&id, Err(err)));
                }
            },
            Some("unlock") if class != ConnectionClass::Face => {
                let e = NodeError::denied(format!("a {class:?} connection cannot unlock"));
                let _ = out.send(respond(&id, Err(ErrorObject::node(&e))));
            }
            Some("unlock") => {
                let answer = match params.get("passkey") {
                    None | Some(Value::Null) => Ok(None),
                    Some(p) => serde_json::from_value::<PasskeyAssertion>(p.clone()).map(Some),
                };
                let answer = match answer {
                    Ok(a) => a,
                    Err(e) => {
                        let e = NodeError::invalid(format!("unlock: bad passkey answer: {e}"));
                        let _ = out.send(respond(&id, Err(ErrorObject::node(&e))));
                        continue;
                    }
                };
                let (api, out, lock, client) = (
                    Arc::clone(&api),
                    out.clone(),
                    Arc::clone(&lock),
                    client.clone(),
                );
                calls.spawn(async move {
                    let _ = out.send(respond(&id, unlock(api, lock, client, answer).await));
                });
            }
            Some("view") => match (id.as_u64(), serde_json::from_value::<Query>(params)) {
                (Some(sub), Ok(query)) => {
                    let _ = out.send(respond(&id, Ok(json!({ "sub": sub }))));
                    let mut stream = api.view(query);
                    let out = out.clone();
                    let task = AbortOnDrop(tokio::spawn(async move {
                        while let Some(event) = stream.next().await {
                            let note = json!({
                                "jsonrpc": "2.0",
                                "method": "view.event",
                                "params": {"sub": sub, "event": event},
                            });
                            if out.send(note.to_string()).is_err() {
                                break;
                            }
                        }
                    }));
                    views
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(sub, task);
                }
                (None, _) => {
                    let e = protocol_error(code::INVALID_REQUEST, "a view needs a numeric id");
                    let _ = out.send(respond(&id, Err(e)));
                }
                (_, Err(e)) => {
                    let data = serde_json::to_value(NodeError::invalid(e.to_string())).ok();
                    let err = ErrorObject {
                        code: code::INVALID_PARAMS,
                        message: format!("invalid params: {e}"),
                        data,
                    };
                    let _ = out.send(respond(&id, Err(err)));
                }
            },
            Some("unsubscribe") => {
                if let Some(sub) = params["sub"].as_u64() {
                    // Dropping the task aborts it.
                    views.lock().unwrap_or_else(|e| e.into_inner()).remove(&sub);
                }
            }
            Some(_) => {
                let e = protocol_error(code::METHOD_NOT_FOUND, "method not found");
                let _ = out.send(respond(&id, Err(e)));
            }
            None => {} // a response or a malformed message: nothing to do
        }
    }
    views.lock().unwrap_or_else(|e| e.into_inner()).clear();
    calls.abort_all();
    // Let what was already answered reach the client, then end.
    drop(out);
    let mut writer = writer;
    let _ = (&mut writer.0).await;
}
