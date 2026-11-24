//! One signed-in browser's WebSocket, bridged to its session's node connection.
//!
//! Text frames of JSON, one message each. From the browser:
//!
//! * `{"id": n, "op": "call", "cmd": Command}` answers `{"id": n, "ok": CallResult}` or `{"id": n, "err": NodeError}`;
//! * `{"id": n, "op": "view", "query": Query}` opens a view whose events come as `{"sub": n, "event": ViewEvent}`;
//! * `{"op": "unview", "sub": n}` closes it;
//! * `{"id": n, "op": "unlock"}` answers `{"ok": {"passkey": PasskeyRequest}}` (what the passkey must sign) and
//!   `{"id": n, "op": "unlock", "passkey": PasskeyAssertion}` answers `{"ok": {"window_ms": ms}}`.
//!
//! When the session ends (sign-out, expiry, a newer sign-in) the server sends `{"bye": reason}` and closes.

use std::collections::HashMap;

use axum::extract::ws::{CloseFrame, Message, WebSocket};
use han_node::NodeApi as _;
use han_node::api::{Command, NodeError, PasskeyAssertion, Query, ViewEvent};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};

use crate::auth::Attached;

/// The largest message either way (a `BlobPut` of the node's largest blob fits).
pub(crate) const MAX_MESSAGE: usize = 4 * 1024 * 1024;

/// The most views one page holds open.
pub(crate) const MAX_VIEWS: usize = 64;

/// The most calls one page has in flight.
pub(crate) const MAX_CALLS: usize = 32;

/// Messages waiting for the socket; a view that is not read fast enough waits on it, and the node resyncs it.
const OUT_QUEUE: usize = 256;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum In {
    Call {
        id: u64,
        cmd: Command,
    },
    View {
        id: u64,
        query: Query,
    },
    Unview {
        sub: u64,
    },
    Unlock {
        id: u64,
        #[serde(default)]
        passkey: Option<PasskeyAssertion>,
    },
}

/// A task that ends when its owner lets go of it.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn ok(id: u64, v: Value) -> String {
    json!({ "id": id, "ok": v }).to_string()
}

fn err(id: Option<u64>, e: &NodeError) -> String {
    json!({ "id": id, "err": e }).to_string()
}

/// Serves the socket until the browser leaves or the session ends.
pub(crate) async fn run(mut socket: WebSocket, attached: Attached) {
    let session = std::sync::Arc::clone(attached.session());
    let mut ended = session.ended();
    let (tx, mut rx) = mpsc::channel::<String>(OUT_QUEUE);
    let mut views: HashMap<u64, AbortOnDrop> = HashMap::new();
    let mut calls: JoinSet<()> = JoinSet::new();
    let expiry = tokio::time::sleep_until(session.expires.into());
    tokio::pin!(expiry);
    let bye = loop {
        tokio::select! {
            msg = socket.recv() => match msg {
                Some(Ok(Message::Text(text))) => {
                    let reply = handle(text.as_str(), &session.client, &tx, &mut views, &mut calls);
                    if let Some(line) = reply
                        && socket.send(Message::Text(line.into())).await.is_err()
                    {
                        break None;
                    }
                }
                Some(Ok(Message::Binary(_))) => break Some("binary frames are not spoken here"),
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Close(_)) | Err(_)) | None => break None,
            },
            Some(line) = rx.recv() => {
                if socket.send(Message::Text(line.into())).await.is_err() {
                    break None;
                }
            }
            Some(_) = calls.join_next(), if !calls.is_empty() => {}
            () = &mut expiry => break Some("the sign-in ran out"),
            _ = ended.changed() => break Some("signed out"),
        }
    };
    if let Some(reason) = bye {
        let _ = socket
            .send(Message::Text(json!({ "bye": reason }).to_string().into()))
            .await;
        let _ = socket
            .send(Message::Close(Some(CloseFrame {
                code: 4001,
                reason: reason.into(),
            })))
            .await;
    }
    // The views' tasks abort and drop their streams, which unsubscribes them on the node connection.
    views.clear();
    calls.abort_all();
    drop(attached);
}

/// One message from the browser: an immediate answer, or `None` when the answer comes later through `tx`.
fn handle(
    text: &str,
    client: &std::sync::Arc<han_node::rpc::RpcClient>,
    tx: &mpsc::Sender<String>,
    views: &mut HashMap<u64, AbortOnDrop>,
    calls: &mut JoinSet<()>,
) -> Option<String> {
    let msg: In = match serde_json::from_str(text) {
        Ok(m) => m,
        Err(e) => {
            let id = serde_json::from_str::<Value>(text)
                .ok()
                .and_then(|v| v.get("id").and_then(Value::as_u64));
            return Some(err(id, &NodeError::invalid(format!("message: {e}"))));
        }
    };
    match msg {
        In::Call { id, cmd } => {
            if calls.len() >= MAX_CALLS {
                return Some(err(
                    Some(id),
                    &NodeError::unavailable("too many calls in flight on this page"),
                ));
            }
            let (client, tx) = (std::sync::Arc::clone(client), tx.clone());
            calls.spawn(async move {
                let line = match client.call(cmd).await {
                    Ok(r) => ok(id, serde_json::to_value(r).unwrap_or(Value::Null)),
                    Err(e) => err(Some(id), &e),
                };
                let _ = tx.send(line).await;
            });
            None
        }
        In::Unlock { id, passkey } => {
            if calls.len() >= MAX_CALLS {
                return Some(err(
                    Some(id),
                    &NodeError::unavailable("too many calls in flight on this page"),
                ));
            }
            let (client, tx) = (std::sync::Arc::clone(client), tx.clone());
            calls.spawn(async move {
                let result = match &passkey {
                    None => client.unlock().await,
                    Some(a) => client.unlock_with_passkey(a).await,
                };
                let line = match result {
                    Ok(window) => ok(id, json!({ "window_ms": window.as_millis() as u64 })),
                    Err(NodeError::PresenceRequired {
                        passkey: Some(request),
                        ..
                    }) if passkey.is_none() => ok(id, json!({ "passkey": request })),
                    Err(e) => err(Some(id), &e),
                };
                let _ = tx.send(line).await;
            });
            None
        }
        In::View { id, query } => {
            views.retain(|_, t| !t.0.is_finished());
            if !views.contains_key(&id) && views.len() >= MAX_VIEWS {
                return Some(err(
                    Some(id),
                    &NodeError::unavailable("too many views open on this page"),
                ));
            }
            let mut stream = client.view(query);
            let tx = tx.clone();
            let task = tokio::spawn(async move {
                while let Some(event) = stream.next().await {
                    let last = matches!(
                        event,
                        ViewEvent::Resync { .. } | ViewEvent::End { .. } | ViewEvent::Failed { .. }
                    );
                    let line = json!({ "sub": id, "event": event }).to_string();
                    if tx.send(line).await.is_err() || last {
                        break;
                    }
                }
            });
            // A view opened again under the same id replaces the old one.
            views.insert(id, AbortOnDrop(task));
            None
        }
        In::Unview { sub } => {
            views.remove(&sub);
            None
        }
    }
}
