//! Grouped approval and approve-and-remember (G4, `EffectApproveMany`): several proposals of one space approved
//! with one confirmation of the person, and optionally the `policy.set` that remembers each approval as an
//! `always` rule, so the person is not asked again for the same kind of landing.
//!
//! On a passkey node the entries are signed by one assertion over the batch of their own challenges
//! (`presence.batch`, P-18 as amended by G4); on a device node by one prompt. Either way every plan is shown
//! before the person confirms, each entry binds its own plan, and nothing is signed if a plan or the policy
//! changed in the meantime.

use han_core::grammar;
use han_core::json::{self, Value};
use han_core::limits::MAX_LIST;
use han_core::policy::presence::MAX_BATCH;
use han_core::policy::{ApprovalRule, Gate, PolicyDoc, matching_approval_rule};
use han_net::Transport;

use super::{Node, obj, passkey_flow, s};
use crate::api::{CallResult, NodeError};
use crate::presence;
use crate::views::ApprovalSubject;

/// The `always` rule an approval of `action` with the derived gate (`repo`, `tier`) is remembered as: the
/// proposal itself satisfies Policy for that action in that exact repository up to that tier (P-17). Policy lets
/// a proposer suffice only for a `vcs.land` bound to a repository and capped at tier 1, so nothing else can be
/// remembered; the reason says why.
pub(crate) fn remember_rule(
    action: &str,
    repo: Option<&str>,
    tier: Option<u8>,
) -> Result<ApprovalRule, &'static str> {
    if action != "vcs.land" {
        return Err(
            "only a landing (vcs.land) can be remembered: Policy cannot bound any other action by repository and risk tier",
        );
    }
    let Some(tier) = tier else {
        return Err(
            "the space has no risk tiers (policy gates), so the landing's risk is not known",
        );
    };
    if tier > 1 {
        return Err("a landing of tier 2 or more always needs a person (P-17)");
    }
    let Some(repo) = repo else {
        return Err("the landing names no repository");
    };
    Ok(ApprovalRule {
        action: action.to_owned(),
        repo: Some(repo.to_owned()),
        approvers: vec!["owner".to_owned()],
        min_tier: None,
        max_tier: Some(tier),
        humans: None,
        evidence: None,
        needs: None,
        revert: None,
        proposer: Some(true),
    })
}

/// `policy` with `rules` added ahead of its own, or `None` when every rule's landings already need nobody.
/// Rules for one repository merge into the widest tier asked.
pub(crate) fn remembered_policy(
    policy: &PolicyDoc,
    rules: Vec<ApprovalRule>,
) -> Result<Option<PolicyDoc>, NodeError> {
    let mut add: Vec<ApprovalRule> = Vec::new();
    for rule in rules {
        let gate = Gate {
            repo: rule.repo.clone(),
            tier: rule.max_tier.unwrap_or(0),
            delta_digest: None,
            change_digest: None,
            owners: Vec::new(),
            revert_of: None,
            reverted_digest: None,
        };
        let already = matching_approval_rule(&policy.approvals, &rule.action, Some(&gate))
            .is_some_and(|r| r.proposer == Some(true));
        if already {
            continue;
        }
        match add
            .iter_mut()
            .find(|r| r.action == rule.action && r.repo == rule.repo)
        {
            Some(r) => r.max_tier = r.max_tier.max(rule.max_tier),
            None => add.push(rule),
        }
    }
    if add.is_empty() {
        return Ok(None);
    }
    if policy.approvals.len() + add.len() > MAX_LIST {
        return Err(NodeError::invalid(format!(
            "the policy holds {} approval rules; remembering would pass the limit of {MAX_LIST}",
            policy.approvals.len()
        )));
    }
    let mut out = policy.clone();
    add.extend(out.approvals);
    out.approvals = add;
    Ok(Some(out))
}

/// What one prompt shows for several approvals: their actions, targets and proposers, and a digest over every
/// plan digest in order.
fn group_subject(subjects: &[(String, ApprovalSubject)]) -> ApprovalSubject {
    if let [(_, one)] = subjects {
        return one.clone();
    }
    let join = |f: fn(&ApprovalSubject) -> &str| {
        let mut v: Vec<&str> = subjects.iter().map(|(_, s)| f(s)).collect();
        v.dedup();
        v.join(", ")
    };
    let digests: String = subjects
        .iter()
        .map(|(_, s)| format!("{}\n", s.digest))
        .collect();
    ApprovalSubject {
        digest: han_core::ids::sha256_hex(digests.as_bytes()),
        open: true,
        action: format!("{} approvals: {}", subjects.len(), join(|s| &s.action)),
        target: join(|s| &s.target),
        requester: join(|s| &s.requester),
    }
}

impl<T: Transport> Node<T> {
    /// `EffectApproveMany`.
    pub(super) async fn approve_many(
        &self,
        space: String,
        proposals: Vec<String>,
        remember: bool,
        expires_at: Option<String>,
    ) -> Result<CallResult, NodeError> {
        let inner = &self.inner;
        if proposals.is_empty() || proposals.len() > MAX_LIST {
            return Err(NodeError::invalid(format!(
                "proposals: 1 to {MAX_LIST} at once"
            )));
        }
        let mut seen = std::collections::BTreeSet::new();
        if !proposals.iter().all(|p| seen.insert(p)) {
            return Err(NodeError::invalid("proposals: each at most once"));
        }
        if let Some(t) = &expires_at
            && !grammar::epoch_seconds(t).is_some_and(|at| at > inner.now_secs())
        {
            return Err(NodeError::invalid(
                "expires_at must be a HAN Time in the future",
            ));
        }
        let mut subjects = Vec::with_capacity(proposals.len());
        let mut rules = Vec::new();
        let mut gates = Vec::new();
        let mut base: Option<PolicyDoc> = None;
        {
            let engine = inner.engine();
            for p in &proposals {
                let subject = engine
                    .approval_subject(&space, p)
                    .ok_or_else(|| NodeError::not_found(format!("no such proposal {p}")))?;
                if !subject.open {
                    return Err(NodeError::conflict(format!(
                        "the proposal {p} no longer waits for approval"
                    )));
                }
                if remember {
                    let (policy, action, repo, tier) = engine
                        .remember_subject(&space, p)
                        .ok_or_else(|| NodeError::not_found(format!("no such proposal {p}")))?;
                    // What Policy cannot remember (tier 2 or more, no repository) is approved plainly in the
                    // same confirmation; the summary names only the rules remembered.
                    if let Ok(rule) = remember_rule(&action, repo.as_deref(), tier) {
                        rules.push(rule);
                    }
                    gates.push((action, repo, tier));
                    base = Some(policy);
                } else {
                    gates.push((String::new(), None, None));
                }
                subjects.push((p.clone(), subject));
            }
            if remember && !engine.role_is(&space, &inner.cfg.actor, "owner") {
                return Err(NodeError::invalid(
                    "only an owner changes the policy: approve without remember",
                ));
            }
        }
        let new_policy = match &base {
            Some(b) => remembered_policy(b, rules)?,
            None => None,
        };
        // Policy reads the rules in force when an effect is claimed (P-17), so a proposal the remembered rule
        // lets through needs no approval of its own: the signed `policy.set` approves it, and the person
        // reads its plan in the same summary.
        let covered = |i: usize| {
            new_policy.as_ref().is_some_and(|p| {
                // Without a gate, a tier-bounded rule never matches (Policy's `matching_approval_rule`).
                let (action, repo, Some(tier)) = &gates[i] else {
                    return false;
                };
                let gate = Gate {
                    repo: repo.clone(),
                    tier: *tier,
                    delta_digest: None,
                    change_digest: None,
                    owners: Vec::new(),
                    revert_of: None,
                    reverted_digest: None,
                };
                han_core::policy::proposer_suffices(&p.approvals, action, Some(&gate))
            })
        };
        let mut entries: Vec<(&str, Value, Option<Value>)> = Vec::with_capacity(subjects.len() + 1);
        for (i, (p, subject)) in subjects.iter().enumerate() {
            if covered(i) {
                continue;
            }
            let mut body = vec![("proposal", s(p)), ("planDigest", s(&subject.digest))];
            if let Some(t) = &expires_at {
                body.push(("expiresAt", s(t)));
            }
            let body = Value::Object(body.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
            entries.push(("effect.approve", body, None));
        }
        let signed = entries.len() + usize::from(new_policy.is_some());
        if signed > MAX_BATCH {
            return Err(NodeError::invalid(format!(
                "{signed} entries to sign; one confirmation signs at most {MAX_BATCH}: approve fewer at once"
            )));
        }
        let mut summary = subjects
            .iter()
            .map(|(_, n)| {
                format!(
                    "approve {} on {} (plan {}) proposed by {}",
                    n.action,
                    n.target,
                    &n.digest[..n.digest.len().min(12)],
                    n.requester
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        if let Some(p) = &new_policy {
            let remembered: Vec<String> = p
                .approvals
                .iter()
                .take(p.approvals.len() - base.as_ref().map_or(0, |b| b.approvals.len()))
                .map(|r| {
                    format!(
                        "{} in {} up to tier {}",
                        r.action,
                        r.repo.as_deref().unwrap_or_default(),
                        r.max_tier.unwrap_or(0)
                    )
                })
                .collect();
            summary.push_str(&format!(
                "; and from now on let {} through without asking anyone (this also lets the plans above through)",
                remembered.join(", ")
            ));
            let doc = json::to_value(p).map_err(|e| NodeError::invalid(e.to_string()))?;
            entries.push(("policy.set", obj([("policy", doc)]), None));
        }
        summary = format!("{summary} (in {space})");
        let checked_policy = new_policy.as_ref().and(base);

        // A passkey node: one assertion over every entry (G4).
        if self.passkey_backend() {
            return self
                .passkey_begin_batch(
                    &space,
                    entries,
                    passkey_flow::BatchAsk {
                        summary,
                        subjects: subjects
                            .iter()
                            .map(|(p, n)| (p.clone(), n.digest.clone()))
                            .collect(),
                        policy: checked_policy,
                    },
                )
                .await;
        }
        // A person confirms on this device, once for all of them, before anything is signed (SR-106).
        let mut shown = group_subject(&subjects);
        if new_policy.is_some() {
            shown.target = format!("{}; {}", shown.target, summary);
        }
        inner
            .prompter
            .confirm(
                &self.presence_now()?,
                inner.cfg.presence.as_ref(),
                inner.cfg.presence_timeout,
                presence::EFFECT_APPROVE,
                &space,
                &shown,
            )
            .await?;
        {
            let engine = inner.engine();
            for (p, n) in &subjects {
                let still = engine.approval_subject(&space, p);
                if !still.is_some_and(|x| x.open && x.digest == n.digest) {
                    return Err(NodeError::conflict(format!(
                        "the proposal {p} changed while you were confirming; nothing was signed"
                    )));
                }
            }
            if checked_policy.is_some() && engine.policy_of(&space) != checked_policy {
                return Err(NodeError::conflict(
                    "the space's policy changed while you were confirming; nothing was signed",
                ));
            }
        }
        let mut out = Vec::with_capacity(entries.len());
        for (kind, body, content) in entries {
            out.push(self.append(&space, kind, body, content).await?);
        }
        Ok(CallResult::Entries { entries: out })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(approvals: serde_json::Value) -> PolicyDoc {
        let mut v = crate::api::trusted_team_policy(&["acme/app".to_owned()]).unwrap();
        v["approvals"] = approvals;
        serde_json::from_value(v).unwrap()
    }

    /// The person's day with N agents (D13, rubric S6): every agent proposes 8 landings a day in its team's
    /// repository (5 repositories), of tier 0 (70%), 1 (20%), 2 (8%) and 3 (2%), from a fixed seed. The space
    /// starts asking the owner for everything. The person looks at the queue 4 times a day and approves what
    /// waits with grouped approvals (one passkey assertion signs up to 32 entries); a landing of tier 0 or 1 is approved
    /// with `remember`, so Policy (the real `matching_approval_rule`) lets the next one in that repository and
    /// tier through. Strangers' requests to the front door grow with the agents (10 a day per agent); the ask
    /// budget of the `public` level bounds the questions they cause. Asserted: passkey taps and front-door
    /// questions per day stay bounded from 10 to 100 agents, while the unbatched, unremembered baseline grows
    /// with them.
    #[test]
    fn approvals_per_person_per_day_stay_bounded_as_agents_grow() {
        const REPOS: usize = 5;
        const PER_AGENT: usize = 8;
        const REVIEWS: usize = 4;
        let start =
            policy(serde_json::json!([{"action": "*", "approvers": ["owner"], "humans": true}]));
        let book = han_trust::TrustBook::default();
        let mut rows = Vec::new();
        for agents in [10usize, 25, 50, 100] {
            let mut seed: u64 = 0x5eed;
            let mut next = || {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (seed >> 33) % 100
            };
            let mut pol = start.clone();
            let (mut taps, mut approvals, mut auto, mut asks, mut refused) = (0, 0, 0, 0, 0);
            let mut proposals: Vec<(String, u8)> = Vec::new();
            for a in 0..agents {
                for _ in 0..PER_AGENT {
                    let p = next();
                    let tier = if p < 70 {
                        0
                    } else if p < 90 {
                        1
                    } else if p < 98 {
                        2
                    } else {
                        3
                    };
                    proposals.push((format!("team/repo-{}", a % REPOS), tier));
                }
            }
            // the day's proposals arrive spread over the review windows
            for window in proposals.chunks(proposals.len().div_ceil(REVIEWS)) {
                let mut pending = Vec::new();
                for (repo, tier) in window {
                    let gate = Gate {
                        repo: Some(repo.clone()),
                        tier: *tier,
                        delta_digest: None,
                        change_digest: None,
                        owners: vec![],
                        revert_of: None,
                        reverted_digest: None,
                    };
                    if han_core::policy::proposer_suffices(&pol.approvals, "vcs.land", Some(&gate))
                    {
                        auto += 1;
                    } else {
                        pending.push((repo.clone(), *tier));
                    }
                }
                // one review: approve everything that waits, remembering the low tiers. The remembered rule
                // approves the landings it covers, so only the rest and the `policy.set` are signed, up to
                // MAX_BATCH entries per tap.
                let rules: Vec<ApprovalRule> = pending
                    .iter()
                    .filter_map(|(r, t)| remember_rule("vcs.land", Some(r), Some(*t)).ok())
                    .collect();
                let remembered = remembered_policy(&pol, rules).unwrap();
                let next_pol = remembered.as_ref().unwrap_or(&pol);
                let signed = pending
                    .iter()
                    .filter(|(repo, tier)| {
                        let gate = Gate {
                            repo: Some(repo.clone()),
                            tier: *tier,
                            delta_digest: None,
                            change_digest: None,
                            owners: vec![],
                            revert_of: None,
                            reverted_digest: None,
                        };
                        !han_core::policy::proposer_suffices(
                            &next_pol.approvals,
                            "vcs.land",
                            Some(&gate),
                        )
                    })
                    .count()
                    + usize::from(remembered.is_some());
                taps += signed.div_ceil(MAX_BATCH);
                approvals += pending.len();
                if let Some(p) = remembered {
                    pol = p;
                }
            }
            // strangers write to the front door: 10 requests a day per agent, each one a question to the person
            // if the gatekeeper asked about every request; the public level's budget answers how many may be
            let public = &book.levels[han_trust::PUBLIC];
            for _ in 0..agents * 10 {
                match public.judge(han_trust::Action::AskOwner { asked: asks }).0 {
                    han_trust::Verdict::Allow => asks += 1,
                    _ => refused += 1,
                }
            }
            let baseline = proposals.len();
            println!(
                "agents {agents:>3}: proposals {baseline:>4} (baseline taps {baseline:>4}) | auto {auto:>4} | approvals {approvals:>3} in {taps:>2} taps | rules {} | front-door asks {asks} (refused {refused})",
                pol.approvals.len() - 1
            );
            rows.push((
                agents,
                baseline,
                taps,
                approvals,
                asks,
                pol.approvals.len() - 1,
            ));
        }
        let (small, large) = (rows[0], rows[rows.len() - 1]);
        // the baseline (one tap per proposal) grows tenfold with the agents
        assert_eq!(large.1, 10 * small.1);
        for &(agents, _, taps, _, asks, rules) in &rows {
            assert!(taps <= 2 * REVIEWS, "{agents} agents: {taps} taps a day");
            assert!(
                asks <= book.levels[han_trust::PUBLIC].asks_per_day,
                "{agents} agents: {asks} asks"
            );
            assert!(
                rules <= 2 * REPOS,
                "{agents} agents: {rules} remembered rules, at most one per repository and tier"
            );
        }
        // tenfold agents, at most twice the taps: what grows is the tier 2 and 3 plans, read in the same taps
        assert!(
            large.2 <= 2 * small.2,
            "taps: {} with 10 agents, {} with 100",
            small.2,
            large.2
        );
    }

    #[test]
    fn only_a_low_tier_landing_in_a_known_repository_is_remembered() {
        let r = remember_rule("vcs.land", Some("acme/app"), Some(1)).unwrap();
        assert_eq!(
            (r.action.as_str(), r.repo.as_deref(), r.max_tier, r.proposer),
            ("vcs.land", Some("acme/app"), Some(1), Some(true))
        );
        assert!(remember_rule("vcs.land", Some("acme/app"), Some(2)).is_err());
        assert!(remember_rule("vcs.land", None, Some(0)).is_err());
        assert!(remember_rule("vcs.land", Some("acme/app"), None).is_err());
        assert!(remember_rule("queue.land", Some("acme/app"), Some(0)).is_err());
        assert!(remember_rule("git.push", None, None).is_err());
    }

    #[test]
    fn remembered_rules_go_first_merge_per_repository_and_skip_what_needs_nobody_already() {
        let base = policy(serde_json::json!([
            {"action": "vcs.land", "repo": "acme/app", "maxTier": 0, "approvers": ["owner"], "proposer": true},
            {"action": "*", "approvers": ["owner"], "humans": true}
        ]));
        // tier 0 in acme/app already needs nobody
        let none = remembered_policy(
            &base,
            vec![remember_rule("vcs.land", Some("acme/app"), Some(0)).unwrap()],
        )
        .unwrap();
        assert_eq!(none, None);
        let rules = vec![
            remember_rule("vcs.land", Some("acme/app"), Some(1)).unwrap(),
            remember_rule("vcs.land", Some("acme/lib"), Some(0)).unwrap(),
            remember_rule("vcs.land", Some("acme/lib"), Some(1)).unwrap(),
        ];
        let p = remembered_policy(&base, rules).unwrap().unwrap();
        assert_eq!(p.approvals.len(), 4);
        assert_eq!(p.approvals[0].repo.as_deref(), Some("acme/app"));
        assert_eq!(p.approvals[1].repo.as_deref(), Some("acme/lib"));
        assert_eq!(
            p.approvals[1].max_tier,
            Some(1),
            "two tiers of one repository merge to the wider"
        );
        assert_eq!(
            &p.approvals[2..],
            &base.approvals[..],
            "the rules in force follow, unchanged"
        );
        // and Policy now lets a tier-1 landing in acme/lib need nobody, while tier 2 still asks the owner
        let gate = |tier| Gate {
            repo: Some("acme/lib".into()),
            tier,
            delta_digest: None,
            change_digest: None,
            owners: vec![],
            revert_of: None,
            reverted_digest: None,
        };
        assert!(han_core::policy::proposer_suffices(
            &p.approvals,
            "vcs.land",
            Some(&gate(1))
        ));
        assert!(!han_core::policy::proposer_suffices(
            &p.approvals,
            "vcs.land",
            Some(&gate(2))
        ));
        // the result is a policy Policy accepts
        let body = obj([("policy", json::to_value(&p).unwrap())]);
        assert!(han_core::policy::Body::parse("policy.set", &body).is_ok());
    }
}
