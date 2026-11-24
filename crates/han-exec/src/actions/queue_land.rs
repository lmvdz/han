//! `queue.land`: land an agent's approved change on a GitHub repository through HAN's merge queue
//! ([`han_queue`]), for a repository that cannot use GitHub's. The session that made the change has no
//! credential; this executor is the only holder of the repository's token.
//!
//! Plan: `{action: "queue.land", target: <repo name>, args: {branch, base, to, changeset, title, body?, into?,
//! source?}, argsBlob?}`:
//! * `branch`: the pull request's head branch, under a configured prefix (default `han/`); it must not exist
//!   or already be at `to` (nothing is forced);
//! * `base`, `to`, `changeset`, `argsBlob`, `source`: the change, exactly as `git_push` takes it: the commits
//!   `base..to` as a bundle the agent's host uploaded (or a `source` repository the executor can read), whose
//!   [`han_vcs::ChangeSet::digest`] must be `changeset`;
//! * `title`, `body`: the pull request's;
//! * `into`: the branch to land on; it must be the queue's base branch (default: that branch).
//!
//! `run` pushes `to` to `branch`, opens (or finds) the pull request, and enqueues it by its exact head `to`,
//! keyed by the attempt and grouped by the proposal, so a proposal lands at most once whatever its attempts.
//! It is [`Action::deferred`]: the attempt is then `accepted`, and [`Action::settle`] reads the queue's journal
//! until the entry is final: `landed` (succeeded, the detail names the landed commit), `failed` (with the
//! reason: CI red, the culprit of a bisection, a conflict), or `unknown`. The queue's record of the entry (its
//! batch, the checks, the events) becomes the outcome's evidence.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};

use super::{check_branch, is_hex};
use crate::queues::Queues;
use crate::{
    Action, ActionCtx, ExecConfig, IdempotencyKey, Outcome, PlanError, Settled, plan_args_with,
};

/// The action, over the executor's queues.
pub struct QueueLand {
    queues: Arc<Queues>,
}

impl QueueLand {
    /// The action for these queues.
    pub fn new(queues: Arc<Queues>) -> QueueLand {
        QueueLand { queues }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    branch: String,
    base: String,
    to: String,
    changeset: String,
    title: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    into: Option<String>,
    #[serde(default)]
    source: Option<String>,
}

fn args(plan: &Value) -> Result<Args, PlanError> {
    serde_json::from_value(plan_args_with(plan, "queue.land", true)?)
        .map_err(|e| PlanError::Schema(e.to_string()))
}

/// The queue's group of an attempt: its effect.
fn group(key: &IdempotencyKey) -> String {
    format!("{}|{}", key.space, key.proposal)
}

impl QueueLand {
    fn queue(&self, plan: &Value) -> Option<&Arc<han_queue::Queue>> {
        self.queues.get(crate::plan_target(plan))
    }

    /// The queue's entry of an attempt: its own, or the live (or landed, or unknown) entry of its effect that
    /// its enqueue found instead.
    fn entry(&self, plan: &Value, key: &IdempotencyKey) -> Option<(han_queue::Entry, Value)> {
        let q = self.queue(plan)?;
        let e = match q.entry(&key.as_string()).ok()? {
            Some(e) => e,
            None => q
                .group_entry(&group(key))
                .ok()?
                .filter(|e| e.state != han_queue::EntryState::Failed)?,
        };
        let record = q.record(&e.key).ok().flatten().unwrap_or(Value::Null);
        Some((e, record))
    }
}

#[async_trait::async_trait]
impl Action for QueueLand {
    fn kind(&self) -> &'static str {
        "queue.land"
    }

    fn plan_check(&self, plan: &Value, config: &ExecConfig) -> Result<(), PlanError> {
        let a = args(plan)?;
        let target = crate::plan_target(plan);
        let repo = config
            .repo(target)
            .ok_or_else(|| PlanError::OutOfScope(format!("repository {target}")))?;
        if repo.github.is_none() {
            return Err(PlanError::OutOfScope(format!("{target} is not on GitHub")));
        }
        let queue = self
            .queues
            .get(target)
            .ok_or_else(|| PlanError::OutOfScope(format!("{target} has no merge queue")))?;
        check_branch(&a.branch, &config.branch_prefixes)?;
        let base_branch = &queue.config().base;
        if a.into.as_ref().is_some_and(|i| i != base_branch) {
            return Err(PlanError::OutOfScope(format!(
                "the queue of {target} lands on {base_branch} only"
            )));
        }
        for (name, sha) in [("base", &a.base), ("to", &a.to)] {
            if !is_hex(sha, &[40, 64]) {
                return Err(PlanError::Schema(format!("{name} is not a commit id")));
            }
        }
        if !is_hex(&a.changeset, &[64]) {
            return Err(PlanError::Schema("changeset is not a digest".into()));
        }
        if a.title.trim().is_empty() || a.title.len() > 256 {
            return Err(PlanError::Schema("a title of 1 to 256 bytes".into()));
        }
        if a.body.as_ref().is_some_and(|b| b.len() > 65_536) {
            return Err(PlanError::Schema("the body is over 64 KiB".into()));
        }
        match (crate::args_blob(plan)?, &a.source) {
            (Some(b), None) if b.media_type == han_vcs::BUNDLE_MEDIA_TYPE => Ok(()),
            (Some(_), None) => Err(PlanError::Schema(format!(
                "argsBlob is not a {}",
                han_vcs::BUNDLE_MEDIA_TYPE
            ))),
            (None, Some(s)) if !s.is_empty() => Ok(()),
            (None, _) => Err(PlanError::Schema("no argsBlob and no source".into())),
            (Some(_), Some(_)) => Err(PlanError::Schema("both argsBlob and source".into())),
        }
    }

    async fn preflight(&self, plan: &Value, ctx: &ActionCtx) -> Result<(), PlanError> {
        let a = args(plan)?;
        let dir =
            super::git_push::changes_repository(plan, a.source.as_deref(), &a.base, &a.to, ctx)
                .await?;
        let cs = ctx
            .vcs
            .changeset_between(&dir, &a.base, &a.to)
            .map_err(|e| PlanError::Preflight(e.to_string()))?;
        if cs.digest != a.changeset {
            return Err(PlanError::Changeset(format!(
                "{}..{} is not the approved changeset",
                &a.base[..8],
                &a.to[..8]
            )));
        }
        Ok(())
    }

    fn deferred(&self) -> bool {
        true
    }

    async fn run(&self, plan: &Value, key: &IdempotencyKey, ctx: &ActionCtx) -> Outcome {
        let not_started = |detail: String| Outcome::Failed {
            started: false,
            detail,
        };
        let (Ok(a), Some(repo), Some(queue)) = (
            args(plan),
            ctx.config.repo(crate::plan_target(plan)),
            self.queue(plan),
        ) else {
            return not_started("plan".into());
        };
        let auth = match super::write_auth(plan, ctx).await {
            Ok(a) => a,
            Err(e) => return not_started(format!("credential: {e}")),
        };
        let dir = match super::git_push::changes_repository(
            plan,
            a.source.as_deref(),
            &a.base,
            &a.to,
            ctx,
        )
        .await
        {
            Ok(d) => d,
            Err(e) => return not_started(e.to_string()),
        };
        // 1. The pull request's branch: created at `to`, or found there; never forced.
        let refname = format!("refs/heads/{}", a.branch);
        let spec = han_vcs::LandSpec {
            remote: repo.remote.clone(),
            refname: refname.clone(),
            expected: None,
            new: a.to.clone(),
        };
        match ctx.vcs.land(&dir, &spec, auth.as_ref()) {
            Ok(han_vcs::LandOutcome::Landed | han_vcs::LandOutcome::AlreadyThere) => {}
            Ok(han_vcs::LandOutcome::Conflict { actual }) => {
                return not_started(format!(
                    "{refname} is at {}, not absent or {}; nothing forced",
                    actual.as_deref().unwrap_or("(absent)"),
                    a.to
                ));
            }
            // Nothing is queued, so nothing will land; the branch may or may not exist.
            Err(e) => {
                return Outcome::Failed {
                    started: true,
                    detail: format!("pushing {refname}: {e}"),
                };
            }
        }
        // 2. The pull request.
        let into = queue.config().base.clone();
        let pull = match queue
            .forge()
            .ensure_pull(&a.branch, &into, &a.title, a.body.as_deref().unwrap_or(""))
            .await
        {
            Ok(p) => p,
            Err(e) => {
                return Outcome::Failed {
                    started: true,
                    detail: format!("opening the pull request: {e}"),
                };
            }
        };
        // 3. The queue, by the exact approved head.
        let req = han_queue::Enqueue {
            key: key.as_string(),
            group: group(key),
            pr: pull.number,
            url: pull.url.clone(),
            branch: a.branch.clone(),
            head: a.to.clone(),
            title: a.title.clone(),
        };
        match queue.enqueue(&req) {
            Ok(e) => Outcome::Succeeded {
                detail: format!(
                    "pull request #{} {} queued at {} for {} (entry {})",
                    e.pr, e.url, e.head, into, e.id
                ),
            },
            Err(e) => Outcome::Failed {
                started: true,
                detail: format!("enqueueing pull request #{}: {e}", pull.number),
            },
        }
    }

    async fn settle(
        &self,
        plan: &Value,
        key: &IdempotencyKey,
        _ctx: &ActionCtx,
    ) -> Option<Settled> {
        let (e, record) = self.entry(plan, key)?;
        let base = self
            .queue(plan)
            .map(|q| q.config().base.clone())
            .unwrap_or_default();
        let record = Some(json!({"kind": "han.queue/1", "record": record}));
        Some(match e.state {
            han_queue::EntryState::Queued | han_queue::EntryState::Batched => Settled::Pending,
            han_queue::EntryState::Landed => Settled::Done {
                outcome: Outcome::Succeeded {
                    detail: format!(
                        "pull request #{} landed: {base} is at {} ({})",
                        e.pr,
                        e.landed.as_deref().unwrap_or("?"),
                        e.reason
                    ),
                },
                record,
            },
            han_queue::EntryState::Failed => Settled::Done {
                outcome: Outcome::Failed {
                    started: true,
                    detail: format!("pull request #{} not landed: {}", e.pr, e.reason),
                },
                record,
            },
            han_queue::EntryState::Unknown => Settled::Done {
                outcome: Outcome::Unknown {
                    detail: format!("pull request #{}: {}", e.pr, e.reason),
                },
                record,
            },
        })
    }

    async fn lookup(
        &self,
        plan: &Value,
        key: &IdempotencyKey,
        _ctx: &ActionCtx,
    ) -> Option<Outcome> {
        let (e, _) = self.entry(plan, key)?;
        (e.state == han_queue::EntryState::Landed).then(|| Outcome::Succeeded {
            detail: format!(
                "found pull request #{} landed at {}",
                e.pr,
                e.landed.as_deref().unwrap_or("?")
            ),
        })
    }
}
