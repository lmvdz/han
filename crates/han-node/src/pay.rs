//! The credits rail on the node (`docs/payments.md`): the node acts for its own account, its node id, on the rail
//! it was configured with (a [`han_pay::CreditsClient`] of the issuer's ledger over `han-pay/1`, or a ledger in
//! process). The `Pay*` commands, and the hold an accepted quote's price goes into (`TalkSend` with `terms`).
//!
//! The rail is the person's money: holding and capturing are face commands; checking and releasing a hold, which
//! a provider does before and instead of delivering, are agent commands. Nothing here ever captures for a payee.

use std::fmt;
use std::sync::Arc;

use han_net::Transport;
use han_pay::{Balance, Hold, HoldState, PayError, PaymentRail, Receipt};

use crate::api::{
    BalanceInfo, BoxFuture, CallResult, Command, HoldInfo, HoldStatus, NodeError, ReceiptInfo,
};
use crate::node::Inner;

/// [`PaymentRail`] as an object: the trait's methods return `impl Future`, so the node keeps its rail behind this.
trait Rail: Send + Sync {
    fn account(&self) -> &str;
    fn hold<'a>(
        &'a self,
        payee: &'a str,
        amount_micros: u64,
        currency: &'a str,
        memo: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Hold, PayError>>;
    fn capture<'a>(&'a self, hold_id: &'a str) -> BoxFuture<'a, Result<Receipt, PayError>>;
    fn release<'a>(&'a self, hold_id: &'a str) -> BoxFuture<'a, Result<Hold, PayError>>;
    fn get_hold<'a>(&'a self, hold_id: &'a str) -> BoxFuture<'a, Result<Hold, PayError>>;
    fn balance(&self) -> BoxFuture<'_, Result<Balance, PayError>>;
}

struct Dyn<R>(R);

impl<R: PaymentRail + 'static> Rail for Dyn<R> {
    fn account(&self) -> &str {
        self.0.account()
    }

    fn hold<'a>(
        &'a self,
        payee: &'a str,
        amount_micros: u64,
        currency: &'a str,
        memo: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Hold, PayError>> {
        Box::pin(
            self.0
                .hold(self.0.account(), payee, amount_micros, currency, memo, key),
        )
    }

    fn capture<'a>(&'a self, hold_id: &'a str) -> BoxFuture<'a, Result<Receipt, PayError>> {
        Box::pin(self.0.capture(hold_id))
    }

    fn release<'a>(&'a self, hold_id: &'a str) -> BoxFuture<'a, Result<Hold, PayError>> {
        Box::pin(self.0.release(hold_id))
    }

    fn get_hold<'a>(&'a self, hold_id: &'a str) -> BoxFuture<'a, Result<Hold, PayError>> {
        Box::pin(self.0.get_hold(hold_id))
    }

    fn balance(&self) -> BoxFuture<'_, Result<Balance, PayError>> {
        Box::pin(self.0.balance(self.0.account()))
    }
}

/// The node's credits rail ([`crate::NodeConfig::credits`]). Its account must be the node's id: the rail acts for
/// the account a `han-pay/1` connection proves, which is the node's key.
#[derive(Clone)]
pub struct Credits(Arc<dyn Rail>);

impl Credits {
    /// The node pays and is paid on `rail`.
    pub fn new<R: PaymentRail + 'static>(rail: R) -> Self {
        Credits(Arc::new(Dyn(rail)))
    }

    /// The account the rail acts for.
    pub fn account(&self) -> &str {
        self.0.account()
    }
}

impl fmt::Debug for Credits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Credits").field(&self.0.account()).finish()
    }
}

/// The verdict of the protocol a payment error stands for.
pub(crate) fn pay_error(e: PayError) -> NodeError {
    let message = e.to_string();
    match e {
        PayError::Invalid { .. } | PayError::Currency { .. } => NodeError::invalid(message),
        PayError::NotFound { .. } => NodeError::not_found(message),
        PayError::Forbidden { .. } => NodeError::denied(message),
        PayError::Insufficient { .. } | PayError::State { .. } | PayError::Conflict { .. } => {
            NodeError::conflict(message)
        }
        PayError::Limit { .. }
        | PayError::Unavailable { .. }
        | PayError::Storage { .. }
        | PayError::Tampered { .. } => NodeError::unavailable(message),
    }
}

/// A hold as the API shows it.
pub(crate) fn hold_info(h: Hold) -> HoldInfo {
    HoldInfo {
        id: h.id,
        payer: h.payer,
        payee: h.payee,
        amount_micros: h.amount_micros,
        currency: h.currency,
        memo: h.memo,
        state: match h.state {
            HoldState::Held => HoldStatus::Held,
            HoldState::Captured => HoldStatus::Captured,
            HoldState::Released => HoldStatus::Released,
            HoldState::Expired => HoldStatus::Expired,
        },
        created_at_ms: h.created_at_ms,
        expires_at_ms: h.expires_at_ms,
        closed_at_ms: h.closed_at_ms,
    }
}

fn receipt_info(r: Receipt) -> ReceiptInfo {
    ReceiptInfo {
        hold_id: r.hold_id,
        payer: r.payer,
        payee: r.payee,
        amount_micros: r.amount_micros,
        currency: r.currency,
        memo: r.memo,
        captured_at_ms: r.captured_at_ms,
        seq: r.seq,
        hash: r.hash,
    }
}

fn balance_info(b: Balance) -> BalanceInfo {
    BalanceInfo {
        account: b.account,
        currency: b.currency,
        balance_micros: b.balance_micros,
        held_micros: b.held_micros,
        available_micros: b.available_micros,
    }
}

/// The `config` key of what this node spent on `peer`'s quotes on `day` (days since the epoch), in micros.
fn spend_key(day: i64, peer: &str) -> String {
    format!("spend/{day}/{peer}")
}

impl<T: Transport> Inner<T> {
    /// The rail, or why there is none.
    pub(crate) fn credits(&self) -> Result<&Credits, NodeError> {
        self.cfg.credits.as_ref().ok_or_else(|| {
            NodeError::unavailable(
                "this node has no credits rail: start it with the issuer's node (`--credits-issuer`)",
            )
        })
    }

    /// What this node holds for `peer` today, in micros (the trust book's daily spend).
    pub(crate) fn spent_today(&self, peer: &str) -> Result<u64, NodeError> {
        let day = self.now_secs() / 86_400;
        let stored = self
            .db
            .config(&spend_key(day, peer))
            .map_err(|e| NodeError::unavailable(e.to_string()))?;
        Ok(stored.and_then(|s| s.parse().ok()).unwrap_or(0))
    }

    /// Counts `amount` more held for `peer` today.
    pub(crate) fn add_spent(&self, peer: &str, amount: u64) -> Result<(), NodeError> {
        let day = self.now_secs() / 86_400;
        let total = self.spent_today(peer)?.saturating_add(amount);
        self.db
            .set_config(&spend_key(day, peer), &total.to_string())
            .map_err(|e| NodeError::unavailable(e.to_string()))
    }

    /// Holds `amount_micros` for `payee`, keyed by `key`.
    pub(crate) async fn pay_hold(
        &self,
        payee: &str,
        amount_micros: u64,
        currency: &str,
        memo: &str,
        key: &str,
    ) -> Result<Hold, NodeError> {
        self.credits()?
            .0
            .hold(payee, amount_micros, currency, memo, key)
            .await
            .map_err(pay_error)
    }

    /// Gives up hold `id`.
    pub(crate) async fn pay_release(&self, id: &str) -> Result<Hold, NodeError> {
        self.credits()?.0.release(id).await.map_err(pay_error)
    }

    /// The `Pay*` commands.
    pub(crate) async fn pay_execute(&self, cmd: Command) -> Result<CallResult, NodeError> {
        let rail = &self.credits()?.0;
        match cmd {
            Command::PayHold {
                payee,
                amount_micros,
                currency,
                memo,
                key,
            } => {
                let hold = self
                    .pay_hold(&payee, amount_micros, &currency, &memo, &key)
                    .await?;
                Ok(CallResult::Hold {
                    hold: hold_info(hold),
                })
            }
            Command::PayCapture { hold_id } => {
                let receipt = rail.capture(&hold_id).await.map_err(pay_error)?;
                Ok(CallResult::PayReceipt {
                    receipt: receipt_info(receipt),
                })
            }
            Command::PayRelease { hold_id } => Ok(CallResult::Hold {
                hold: hold_info(self.pay_release(&hold_id).await?),
            }),
            Command::PayHoldGet { hold_id } => {
                let hold = rail.get_hold(&hold_id).await.map_err(pay_error)?;
                Ok(CallResult::Hold {
                    hold: hold_info(hold),
                })
            }
            Command::PayBalance => {
                let balance = rail.balance().await.map_err(pay_error)?;
                Ok(CallResult::Balance {
                    balance: balance_info(balance),
                })
            }
            other => Err(NodeError::invalid(format!(
                "not a payment command: {other:?}"
            ))),
        }
    }
}
