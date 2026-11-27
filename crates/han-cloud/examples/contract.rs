//! Runs the provider contract live: `cargo run -p han-cloud --example contract -- <agent37|ssh> [region]`.
//!
//! * `agent37` needs `AGENT37_API_KEY`;
//! * `ssh` needs `HAN_SSH_HOST` (a host prepared by `deploy/ssh-host/setup.sh`). Its own addresses are probed on
//!   port 22 (sshd) from inside the instance and must be unreachable whatever the egress says.
//!
//! Prints one line per step and exits non-zero if any step fails.

use han_cloud::ComputeProvider;
use han_cloud::contract::check;
use han_cloud::provider::Provider;

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let name = args.next().unwrap_or_else(|| "agent37".into());
    let provider = match Provider::from_env(&name) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let region = args
        .next()
        .unwrap_or_else(|| provider.platform().default_region);
    let forbidden = match &provider {
        Provider::SshHost(h) => match h.host_addresses().await {
            Ok(addrs) => addrs.iter().map(|a| format!("http://{a}:22/")).collect(),
            Err(e) => {
                eprintln!("the host's addresses: {e}");
                std::process::exit(2);
            }
        },
        Provider::Agent37(_) => Vec::new(),
    };
    println!(
        "provider {} region {region} ({})",
        provider.name(),
        provider.platform().isolation
    );
    match check(&provider, &region, &forbidden).await {
        Ok(report) => {
            for s in &report.steps {
                println!(
                    "{} {:>7.1}s  {}  {}",
                    if s.ok { "PASS" } else { "FAIL" },
                    s.took.as_secs_f64(),
                    s.name,
                    s.detail
                );
            }
            println!(
                "{}",
                if report.passed() {
                    "contract held"
                } else {
                    "contract FAILED"
                }
            );
            std::process::exit(if report.passed() { 0 } else { 1 });
        }
        Err(e) => {
            eprintln!("contract run failed: {e}");
            std::process::exit(1);
        }
    }
}
