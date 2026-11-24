//! A node's side of `han-pay/1`: the issuer's credits ledger as a [`PaymentRail`], over a [`Transport`].

use std::time::Duration;
use tokio::sync::Mutex;

use han_net::frame::{read_frame, write_frame};
use han_net::transport::{SendStream as _, close};
use han_net::{Connection, NodeAddr, Transport};

use crate::wire::{Answer, Envelope, Reply, Request, VERSION};
use crate::{Balance, Hold, JournalEntry, PayError, PaymentRail, Receipt};

/// How long a request waits for its answer by default.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The issuer's credits ledger, reached from this node. It acts for this node's account: its transport's node id.
///
/// A request whose connection fails is sent once more on a fresh connection; every request is idempotent, so the
/// effect still happens at most once. When the outcome stays unknown the error is [`PayError::Unavailable`]: retry
/// with the same arguments.
pub struct CreditsClient<T: Transport> {
    transport: T,
    account: String,
    issuer: NodeAddr,
    /// The connection in use and its generation, which counts the dials.
    conn: Mutex<Option<(u64, T::Conn)>>,
    timeout: Duration,
}

fn unexpected() -> PayError {
    PayError::unavailable("the answer is not of the kind asked for")
}

impl<T: Transport> CreditsClient<T> {
    /// A client of the ledger served by the node at `issuer`, over `transport` (a `han-pay/1` transport).
    pub fn new(transport: T, issuer: NodeAddr) -> Self {
        CreditsClient {
            account: transport.node_id(),
            transport,
            issuer,
            conn: Mutex::new(None),
            timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }

    /// The same client, waiting `timeout` for each dial and each answer.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The node serving the ledger.
    pub fn issuer(&self) -> &NodeAddr {
        &self.issuer
    }

    /// Issues credits: see [`crate::CreditsLedger::grant`]. Only the issuer's own node may.
    pub async fn grant(
        &self,
        account: &str,
        amount_micros: u64,
        idempotency_key: &str,
    ) -> Result<JournalEntry, PayError> {
        match self
            .call(Request::Grant {
                account: account.to_owned(),
                amount_micros,
                key: idempotency_key.to_owned(),
            })
            .await?
        {
            Reply::Entry(e) => Ok(e),
            _ => Err(unexpected()),
        }
    }

    async fn call(&self, request: Request) -> Result<Reply, PayError> {
        let frame = serde_json::to_string(&Envelope {
            v: VERSION,
            request,
        })
        .map_err(|e| PayError::invalid(e.to_string()))?;
        let (generation, conn) = self.connection(None).await?;
        let answer = match self.exchange(&conn, &frame).await {
            Ok(a) => a,
            // The connection may have gone away; the request is idempotent, so sending it again is safe.
            Err(_) => {
                let (_, conn) = self.connection(Some(generation)).await?;
                self.exchange(&conn, &frame).await?
            }
        };
        match (answer.ok, answer.error) {
            (Some(reply), None) => Ok(reply),
            (None, Some(e)) => Err(e),
            _ => Err(PayError::unavailable("an answer is ok or error")),
        }
    }

    /// The connection to the issuer, dialled when there is none or when `stale` (a generation that failed) is the
    /// current one. Concurrent callers wait for one dial and share its connection.
    async fn connection(&self, stale: Option<u64>) -> Result<(u64, T::Conn), PayError> {
        let mut slot = self.conn.lock().await;
        if let Some((generation, conn)) = slot.as_ref()
            && Some(*generation) != stale
        {
            return Ok((*generation, conn.clone()));
        }
        let generation = slot.as_ref().map_or(0, |(g, _)| g + 1);
        let conn = tokio::time::timeout(self.timeout, self.transport.dial(&self.issuer))
            .await
            .map_err(|_| PayError::unavailable("the issuer did not answer the dial"))??;
        if conn.peer() != self.issuer.node {
            conn.close(close::PROTOCOL, "not the issuer");
            return Err(PayError::unavailable("reached another node"));
        }
        *slot = Some((generation, conn.clone()));
        Ok((generation, conn))
    }

    async fn exchange(&self, conn: &T::Conn, frame: &str) -> Result<Answer, PayError> {
        tokio::time::timeout(self.timeout, async {
            let (mut send, mut recv) = conn.open_bi().await?;
            write_frame(&mut send, frame).await?;
            send.finish().await?;
            let text = read_frame(&mut recv)
                .await?
                .ok_or_else(|| PayError::unavailable("no answer"))?;
            serde_json::from_str::<Answer>(&text)
                .map_err(|e| PayError::unavailable(format!("unreadable answer: {e}")))
        })
        .await
        .map_err(|_| PayError::unavailable("no answer in time"))?
    }
}

impl<T: Transport> PaymentRail for CreditsClient<T> {
    fn account(&self) -> &str {
        &self.account
    }

    async fn hold(
        &self,
        payer: &str,
        payee: &str,
        amount_micros: u64,
        currency: &str,
        memo: &str,
        idempotency_key: &str,
    ) -> Result<Hold, PayError> {
        if payer != self.account {
            return Err(PayError::forbidden("a node holds only its own funds"));
        }
        match self
            .call(Request::Hold {
                payee: payee.to_owned(),
                amount_micros,
                currency: currency.to_owned(),
                memo: memo.to_owned(),
                key: idempotency_key.to_owned(),
            })
            .await?
        {
            Reply::Hold(h) => Ok(h),
            _ => Err(unexpected()),
        }
    }

    async fn capture(&self, hold_id: &str) -> Result<Receipt, PayError> {
        match self
            .call(Request::Capture {
                hold_id: hold_id.to_owned(),
            })
            .await?
        {
            Reply::Receipt(r) => Ok(r),
            _ => Err(unexpected()),
        }
    }

    async fn release(&self, hold_id: &str) -> Result<Hold, PayError> {
        match self
            .call(Request::Release {
                hold_id: hold_id.to_owned(),
            })
            .await?
        {
            Reply::Hold(h) => Ok(h),
            _ => Err(unexpected()),
        }
    }

    async fn get_hold(&self, hold_id: &str) -> Result<Hold, PayError> {
        match self
            .call(Request::Get {
                hold_id: hold_id.to_owned(),
            })
            .await?
        {
            Reply::Hold(h) => Ok(h),
            _ => Err(unexpected()),
        }
    }

    async fn balance(&self, account: &str) -> Result<Balance, PayError> {
        match self
            .call(Request::Balance {
                account: account.to_owned(),
            })
            .await?
        {
            Reply::Balance(b) => Ok(b),
            _ => Err(unexpected()),
        }
    }
}
