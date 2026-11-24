//! Live: brings a person's instance up on Agent37 (home, node with passkey presence, face) and down again.
//! Needs `AGENT37_API_KEY` and the workspace template `han` (`deploy/agent37/build.sh`); spends a few minutes of
//! the smallest shape. `HAN_CLOUD_RELAY` overrides the team relay.
//!
//! `AGENT37_API_KEY=… cargo test -p han-cloud --test live_person -- --ignored --nocapture`

use std::time::{SystemTime, UNIX_EPOCH};

use han_cloud::agent37::Agent37;
use han_cloud::orchestrate::{person_down, person_up};
use han_cloud::roles::PersonPlan;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "live: creates an Agent37 instance; needs AGENT37_API_KEY and the han template"]
async fn a_person_comes_up_on_agent37_and_goes_down() {
    let provider = Agent37::from_env().expect("AGENT37_API_KEY");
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
        region: "us".into(),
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
