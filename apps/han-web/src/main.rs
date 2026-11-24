//! `han-web`: the web and phone face on its own (the same as `han web`).

use clap::Parser;

/// Serve the person's face to a browser, bridged to the running `han node`.
#[derive(Parser)]
#[command(name = "han-web", version)]
struct Cli {
    #[command(flatten)]
    web: han_web::WebArgs,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    if let Err(e) = han_web::run(Cli::parse().web).await {
        eprintln!("han-web: {e}");
        std::process::exit(1);
    }
}
