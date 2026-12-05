//! The conformance suite of the [`CredentialSource`] contract. Every implementation in this crate passes it; another
//! implementation runs it from its own tests:
//!
//! ```ignore
//! han_exec::creds::conformance::run(|wall| Subject { source: Arc::new(MySource::new(wall)), .. }).await.unwrap();
//! ```
//!
//! `make(wall)` returns a fresh [`Subject`]: the source, reading its time from `wall` (the suite moves it), and what
//! it is expected to grant and to refuse. The checks:
//!
//! * a grant allows no more than asked, directly from the source and through [`Credentials`], also for a narrower
//!   request; a request outside what the source holds is refused;
//! * a grant expires: it is live when given, refused once its expiry (or the request's `ttl`) has passed, and the
//!   source then gives a new one rather than the expired one;
//! * no secret appears in `Debug` or `Display` of a grant, a refusal, a request, the source or [`Credentials`];
//! * a refused grant blocks the effect that needed it: the `http_request` fails before anything is sent, with a
//!   clear reason.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use han_core::PublicKey;
use serde_json::json;

use super::{CredentialSource, Credentials, Grant, GrantRequest, Scope};
use crate::clock::{SystemWall, Wall};
use crate::{Action, ActionCtx, ExecConfig, HttpCredential, IdempotencyKey, Outcome};

macro_rules! ensure {
    ($cond:expr, $($msg:tt)+) => {
        if !$cond {
            return Err(format!($($msg)+));
        }
    };
}

/// A source under test and what it is expected to do.
pub struct Subject {
    /// The source, reading its time from the `wall` it was made with.
    pub source: Arc<dyn CredentialSource>,
    /// The actor the source grants for.
    pub actor: PublicKey,
    /// A provider the source grants for.
    pub provider: String,
    /// A scope it grants on `provider`, with at least one action.
    pub scope: Scope,
    /// Whether requests say the effect can use a brokered handle.
    pub brokered: bool,
    /// A provider and scope the source must refuse (it holds nothing for them).
    pub refused: (String, Scope),
    /// The secrets the source holds besides its grants (an agent token, a key's text): never printed.
    pub canaries: Vec<String>,
}

/// The suite's clock: starts at the system time, moves only when the suite moves it.
pub struct ManualWall(AtomicI64);

impl ManualWall {
    /// A clock at the system time now.
    pub fn new() -> ManualWall {
        ManualWall(AtomicI64::new(SystemWall.now_secs()))
    }

    /// Sets it to `secs`.
    pub fn set(&self, secs: i64) {
        self.0.store(secs, Ordering::SeqCst);
    }
}

impl Default for ManualWall {
    fn default() -> Self {
        ManualWall::new()
    }
}

impl Wall for ManualWall {
    fn now_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Runs every check against fresh subjects from `make`.
pub async fn run<F>(make: F) -> Result<(), String>
where
    F: Fn(Arc<dyn Wall>) -> Subject,
{
    let fresh = || {
        let wall = Arc::new(ManualWall::new());
        let subject = make(wall.clone());
        let creds = Credentials::new(subject.source.clone(), subject.actor.clone(), wall.clone());
        (wall, subject, creds)
    };
    grants_stay_within_the_request(fresh()).await?;
    grants_expire(fresh()).await?;
    secrets_are_never_shown(fresh()).await?;
    a_refused_grant_blocks_the_effect(fresh()).await?;
    Ok(())
}

type Fresh = (Arc<ManualWall>, Subject, Credentials);

fn request(s: &Subject, scope: &Scope, ttl: u64) -> GrantRequest {
    GrantRequest {
        actor_key: s.actor.clone(),
        provider: s.provider.clone(),
        scope: scope.clone(),
        purpose: "conformance".into(),
        ttl: Duration::from_secs(ttl),
        brokered: s.brokered,
    }
}

fn check_kind(s: &Subject, g: &Grant) -> Result<(), String> {
    ensure!(
        s.brokered || matches!(g, Grant::Token { .. }),
        "a request that cannot use a brokered handle got {}",
        g.kind()
    );
    ensure!(
        !g.secret().expose().is_empty(),
        "the grant's secret is empty"
    );
    Ok(())
}

async fn grants_stay_within_the_request((wall, s, creds): Fresh) -> Result<(), String> {
    ensure!(
        !s.scope.actions.is_empty(),
        "the subject's scope has no action"
    );
    let now = wall.now_secs();
    let req = request(&s, &s.scope, 600);
    // the source itself
    let g = s
        .source
        .grant(&req)
        .await
        .map_err(|r| format!("the source refused its own scope {}: {r}", s.scope))?;
    ensure!(
        req.scope.covers(g.scope()),
        "the source granted {} for {}",
        g.scope(),
        req.scope
    );
    ensure!(
        g.expires() > now,
        "the source gave a grant that has already expired"
    );
    check_kind(&s, &g)?;
    // through the checked credentials: also no longer than the request's ttl
    let g = creds
        .grant(&req)
        .await
        .map_err(|r| format!("the checked grant was refused: {r}"))?;
    ensure!(
        req.scope.covers(g.scope()),
        "granted {} for {}",
        g.scope(),
        req.scope
    );
    ensure!(
        g.expires() > now && g.expires() <= now + 600,
        "the checked grant expires at {}, outside ({now}, {}]",
        g.expires(),
        now + 600
    );
    // a narrower request gets no more than the narrower scope
    let one = s.scope.actions.iter().next().cloned().unwrap_or_default();
    let narrow = Scope::new(s.scope.resource.clone(), [one]);
    let g = s
        .source
        .grant(&request(&s, &narrow, 600))
        .await
        .map_err(|r| format!("the source refused the narrower scope {narrow}: {r}"))?;
    ensure!(
        narrow.covers(g.scope()),
        "a request for {narrow} was granted {}",
        g.scope()
    );
    // what the source does not hold is refused
    let mut refused = request(&s, &s.refused.1, 600);
    refused.provider.clone_from(&s.refused.0);
    ensure!(
        s.source.grant(&refused).await.is_err(),
        "the source granted {} {}, which it must refuse",
        s.refused.0,
        s.refused.1
    );
    Ok(())
}

async fn grants_expire((wall, s, creds): Fresh) -> Result<(), String> {
    let req = request(&s, &s.scope, 120);
    let g = creds
        .grant(&req)
        .await
        .map_err(|r| format!("refused: {r}"))?;
    creds
        .live(&g)
        .map_err(|r| format!("a new grant is not live: {r}"))?;
    let reused = creds
        .reusable(&req)
        .await
        .map_err(|r| format!("reusable grant refused: {r}"))?;
    // past the grant's expiry (at most the ttl)
    let later = g.expires().max(reused.expires());
    wall.set(later);
    ensure!(
        creds.live(&g).is_err(),
        "a grant is still usable at its expiry"
    );
    ensure!(
        creds.live(&reused).is_err(),
        "a reusable grant is still usable at its expiry"
    );
    let again = creds
        .reusable(&req)
        .await
        .map_err(|r| format!("no new grant after expiry: {r}"))?;
    ensure!(
        again.expires() > later,
        "after expiry the expired grant was given again"
    );
    let direct = s
        .source
        .grant(&req)
        .await
        .map_err(|r| format!("the source gave no new grant after expiry: {r}"))?;
    ensure!(
        direct.expires() > later,
        "after expiry the source gave a grant expiring at {} (now {later})",
        direct.expires()
    );
    Ok(())
}

async fn secrets_are_never_shown((_wall, s, creds): Fresh) -> Result<(), String> {
    let req = request(&s, &s.scope, 600);
    let g = creds
        .grant(&req)
        .await
        .map_err(|r| format!("refused: {r}"))?;
    let mut refused = request(&s, &s.refused.1, 600);
    refused.provider.clone_from(&s.refused.0);
    let refusal = creds
        .grant(&refused)
        .await
        .err()
        .ok_or("the refused scope was granted")?;
    let shown = [
        format!("{g:?}"),
        format!("{g}"),
        format!("{:?}", g.secret()),
        format!("{refusal}"),
        format!("{refusal:?}"),
        format!("{req:?}"),
        format!("{:?}", s.source),
        format!("{creds:?}"),
    ];
    let mut secrets = s.canaries.clone();
    secrets.push(g.secret().expose().to_owned());
    for text in &shown {
        for secret in &secrets {
            ensure!(
                secret.is_empty() || !text.contains(secret.as_str()),
                "a secret is shown in {text:?}"
            );
        }
    }
    Ok(())
}

async fn a_refused_grant_blocks_the_effect((_wall, s, creds): Fresh) -> Result<(), String> {
    const HOST: &str = "credentials.conformance.invalid";
    let (provider, scope) = s.refused.clone();
    let config = ExecConfig {
        http_hosts: vec![HOST.into()],
        http_credentials: vec![HttpCredential {
            host: HOST.into(),
            provider,
            resource: Some(scope.resource.clone()),
            scope: scope.actions.iter().cloned().collect(),
        }],
        ..ExecConfig::default()
    };
    let plan = json!({"action": "http_request", "target": HOST, "args": {"method": "GET", "url": format!("https://{HOST}/")}});
    let action = crate::actions::HttpRequest;
    action
        .plan_check(&plan, &config)
        .map_err(|e| format!("the conformance plan is refused: {e}"))?;
    let ctx = ActionCtx {
        config: Arc::new(config),
        vcs: Arc::new(han_vcs::GitVcs::new("credentials-conformance-unused")),
        scratch: "credentials-conformance-unused".into(),
        github: None,
        credentials: Some(Arc::new(creds)),
        args_blob: None,
        lane: None,
    };
    let key = IdempotencyKey {
        space: "conformance".into(),
        proposal: "p".into(),
        attempt: 1,
    };
    match action.run(&plan, &key, &ctx).await {
        Outcome::Failed {
            started: false,
            detail,
        } => {
            let prefix = format!("credential: refused by the {} source: ", s.source.name());
            ensure!(
                detail.starts_with(&prefix) && detail.len() > prefix.len(),
                "the refusal does not say why: {detail:?}"
            );
            for secret in &s.canaries {
                ensure!(
                    secret.is_empty() || !detail.contains(secret.as_str()),
                    "the refusal shows a secret"
                );
            }
            Ok(())
        }
        other => Err(format!(
            "a refused credential did not block the request: {other:?}"
        )),
    }
}
