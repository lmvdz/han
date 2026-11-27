//! Live: brings a person's instance up (home, node with passkey presence, face) and down again, on the provider
//! `HAN_CLOUD_PROVIDER` names (default `agent37`, which needs `AGENT37_API_KEY` and the workspace template `han`
//! from `deploy/agent37/build.sh`; `ssh` needs `HAN_SSH_HOST` and an HTTPS front named by `HAN_SSH_PUBLIC_URL`,
//! since passkeys need HTTPS). Spends a few minutes of the smallest shape. `HAN_CLOUD_RELAY` overrides the team
//! relay.
//!
//! `AGENT37_API_KEY=… cargo test -p han-cloud --test live_person -- --ignored --nocapture`

use std::time::{SystemTime, UNIX_EPOCH};

use han_cloud::ComputeProvider;
use han_cloud::orchestrate::{person_down, person_up};
use han_cloud::provider::{PROVIDER_ENV, Provider};
use han_cloud::roles::PersonPlan;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "live: creates an instance on a provider; needs its credentials and the han template"]
async fn a_person_comes_up_and_goes_down() {
    let name = std::env::var(PROVIDER_ENV).unwrap_or_else(|_| "agent37".into());
    let provider = Provider::from_env(&name).expect("the provider's configuration");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let suffix = format!("{:08x}", nanos & 0xffff_ffff);
    let plan = PersonPlan {
        name: format!("live{suffix}"),
        server: format!("live-{suffix}.han.home.arpa"),
        relay: std::env::var("HAN_CLOUD_RELAY")
            .unwrap_or_else(|_| "https://relay.3-16-206-80.sslip.io/".into()),
        region: provider.platform().default_region,
        budget_micros: None,
        credits_issuer: std::env::var("HAN_CREDITS_ISSUER").ok(),
        team: false,
    };
    let code = format!("live-setup-{nanos:x}");
    let up = person_up(&provider, &plan, &code, None)
        .await
        .expect("the person comes up (a failed start deletes its instance)");
    println!("instance {}", up.instance);
    println!("actor {}", up.actor);
    println!("node {}", up.node_id);
    println!("face {}", up.face_url.split('#').next().unwrap_or_default());
    let down = person_down(&provider, &up.instance).await;
    assert!(!up.node_id.is_empty());
    assert!(up.face_url.starts_with("https://"));
    down.expect("the person's instance is deleted");
}
