//! The issuer's side of `han-pay/1`: its credits ledger, served to other nodes over a [`Transport`].
//!
//! Each request is judged as the node its connection proved: that node id is the caller's account. Requests on a
//! connection are answered one at a time, in the order their streams were opened.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use han_net::frame::{read_frame, write_frame};
use han_net::transport::{SendStream as _, close};
use han_net::{Connection, NodeId, Transport};
use tokio::task::{JoinHandle, JoinSet};

use crate::PayError;
use crate::ledger::{CreditsLedger, HoldRequest};
use crate::wire::{Answer, Envelope, Reply, Request};

/// Callers whose rate windows are kept before stale ones are dropped.
const MAX_RATE_ENTRIES: usize = 65_536;

/// The bounds a [`CreditsService`] keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceConfig {
    /// Requests one node may make per minute (by the ledger's clock); 0 refuses every request.
    pub requests_per_minute: u32,
    /// Connections open at once, from all nodes together.
    pub max_connections: usize,
    /// Connections open at once from one node.
    pub max_connections_per_node: usize,
    /// How long a request frame may take to arrive, and its answer to be taken.
    pub request_timeout: Duration,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        ServiceConfig {
            requests_per_minute: 600,
            max_connections: 1024,
            max_connections_per_node: 4,
            request_timeout: Duration::from_secs(30),
        }
    }
}

struct Shared {
    ledger: Arc<CreditsLedger>,
    config: ServiceConfig,
    /// Per node: the minute of its window and the requests in it.
    rates: Mutex<HashMap<NodeId, (u64, u32)>>,
    /// Per node: its open connections.
    conns: Mutex<HashMap<NodeId, usize>>,
}

/// A credits ledger served on a transport. Stops when dropped.
pub struct CreditsService {
    task: JoinHandle<()>,
}

impl Drop for CreditsService {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl CreditsService {
    /// Serves `ledger` on `transport` (a `han-pay/1` transport), within `config`'s bounds.
    pub fn start<T: Transport>(
        transport: T,
        ledger: Arc<CreditsLedger>,
        config: ServiceConfig,
    ) -> Self {
        let shared = Arc::new(Shared {
            ledger,
            config,
            rates: Mutex::new(HashMap::new()),
            conns: Mutex::new(HashMap::new()),
        });
        CreditsService {
            task: tokio::spawn(accept_loop(transport, shared)),
        }
    }
}

/// One open connection of a node, counted while it lives.
struct Slot {
    shared: Arc<Shared>,
    node: NodeId,
}

impl Slot {
    fn take(shared: &Arc<Shared>, node: NodeId) -> Option<Slot> {
        let mut conns = shared.conns.lock().unwrap_or_else(PoisonError::into_inner);
        let n = conns.entry(node.clone()).or_insert(0);
        if *n >= shared.config.max_connections_per_node {
            return None;
        }
        *n += 1;
        Some(Slot {
            shared: Arc::clone(shared),
            node,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut conns = self
            .shared
            .conns
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = conns.get_mut(&self.node) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                conns.remove(&self.node);
            }
        }
    }
}

async fn accept_loop<T: Transport>(transport: T, shared: Arc<Shared>) {
    // Dropping the set (when the service stops) stops every connection's task.
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            conn = transport.accept() => {
                let Some(conn) = conn else { break };
                if tasks.len() >= shared.config.max_connections {
                    conn.close(close::LIMIT, "too many connections");
                    continue;
                }
                let Some(slot) = Slot::take(&shared, conn.peer()) else {
                    conn.close(close::LIMIT, "too many connections from this node");
                    continue;
                };
                tasks.spawn(serve_conn(conn, slot));
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

async fn serve_conn<C: Connection>(conn: C, slot: Slot) {
    let shared = Arc::clone(&slot.shared);
    let peer = conn.peer();
    let timeout = shared.config.request_timeout;
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let text = match tokio::time::timeout(timeout, read_frame(&mut recv)).await {
            Ok(Ok(Some(text))) => text,
            _ => {
                conn.close(close::PROTOCOL, "a request is one frame");
                break;
            }
        };
        let answer = Answer::of(handle(&shared, &peer, &text).await);
        // An answer of plain data always serializes.
        let text = serde_json::to_string(&answer).unwrap_or_default();
        let sent = tokio::time::timeout(timeout, async {
            write_frame(&mut send, &text).await?;
            send.finish().await
        })
        .await;
        if !matches!(sent, Ok(Ok(()))) {
            break;
        }
    }
    drop(slot);
}

async fn handle(shared: &Arc<Shared>, peer: &str, text: &str) -> Result<Reply, PayError> {
    admit(shared, peer)?;
    let env: Envelope = serde_json::from_str(text)
        .map_err(|e| PayError::invalid(format!("not a han-pay request: {e}")))?;
    let ledger = Arc::clone(&shared.ledger);
    let caller = peer.to_owned();
    tokio::task::spawn_blocking(move || run(&ledger, &caller, env.request))
        .await
        .map_err(|e| PayError::Storage {
            message: format!("the ledger task failed: {e}"),
        })?
}

/// Runs `request` as `caller`, the node the connection proved.
fn run(ledger: &CreditsLedger, caller: &str, request: Request) -> Result<Reply, PayError> {
    match request {
        Request::Hold {
            payee,
            amount_micros,
            currency,
            memo,
            key,
        } => ledger
            .hold(
                caller,
                &HoldRequest {
                    payer: caller,
                    payee: &payee,
                    amount_micros,
                    currency: &currency,
                    memo: &memo,
                    idempotency_key: &key,
                },
            )
            .map(Reply::Hold),
        Request::Capture { hold_id } => ledger.capture(caller, &hold_id).map(Reply::Receipt),
        Request::Release { hold_id } => ledger.release(caller, &hold_id).map(Reply::Hold),
        Request::Get { hold_id } => ledger.get_hold(caller, &hold_id).map(Reply::Hold),
        Request::Balance { account } => ledger.balance(caller, &account).map(Reply::Balance),
        Request::Grant {
            account,
            amount_micros,
            key,
        } => ledger
            .grant(caller, &account, amount_micros, &key)
            .map(Reply::Entry),
    }
}

/// Counts a request from `peer` against its window for this minute.
fn admit(shared: &Shared, peer: &str) -> Result<(), PayError> {
    let limit = shared.config.requests_per_minute;
    let minute = shared.ledger.clock().now_ms() / 60_000;
    let mut rates = shared.rates.lock().unwrap_or_else(PoisonError::into_inner);
    if !rates.contains_key(peer) && rates.len() >= MAX_RATE_ENTRIES {
        rates.retain(|_, (m, _)| *m == minute);
        if rates.len() >= MAX_RATE_ENTRIES {
            return Err(PayError::limit("too many callers this minute"));
        }
    }
    let window = rates.entry(peer.to_owned()).or_insert((minute, 0));
    if window.0 != minute {
        *window = (minute, 0);
    }
    if window.1 >= limit {
        return Err(PayError::limit(format!(
            "{limit} requests per minute per node"
        )));
    }
    window.1 += 1;
    Ok(())
}
