//! Runs the provider contract live against Agent37: `AGENT37_API_KEY=… cargo run -p han-cloud --example contract [region]`.
//! Prints one line per step and exits non-zero if any step fails.

use han_cloud::agent37::Agent37;
use han_cloud::contract::check;

#[tokio::main]
async fn main() {
    let region = std::env::args().nth(1).unwrap_or_else(|| "us".into());
    let provider = match Agent37::from_env() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    match check(&provider, &region).await {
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
            std::process::exit(if report.passed() { 0 } else { 1 });
        }
        Err(e) => {
            eprintln!("contract run failed: {e}");
            std::process::exit(1);
        }
    }
}
