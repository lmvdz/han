//! Dial latency of the han/1 carrier over iroh, direct and through a relay (docs/relay.md "Measured").
//!
//! ```text
//! cargo run -p han-net --release --example dial_bench -- [--samples N] [--relay URL] [--out FILE]
//! ```
//!
//! One listening endpoint (with the relay as its home relay) and, per sample, a **fresh** dialling endpoint, so
//! no path, connection or relay session carries over from one sample to the next:
//!
//! * **direct**: the dialler has no relay and uses the listener's loopback address. This measures a
//!   same-host direct baseline, not WAN traversal or NAT hairpinning;
//! * **relayed**: the dialler is relay-only ([`IrohOptions::relay_only`]: no IP transport, so neither a direct
//!   path nor hole punching), connects to the relay first, and dials the listener by node id and relay URL alone.
//!
//! Each sample times `dial` (the QUIC handshake until the connection is up) and the first exchange on it (a
//! one-byte echo on a new stream), and records the path the connection took; a relayed sample on any other path
//! than the relay fails the run. Every sample is printed as one JSON line, then the percentiles.

use std::time::{Duration, Instant};

use han_net::transport::{Connection, SendStream, Transport};
use han_net::{IrohOptions, IrohTransport, NodeAddr, RelayChoice};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TEAM_RELAY: &str = "https://relay.3-16-206-80.sslip.io/";

fn seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    getrandom::fill(&mut s).expect("random seed");
    s
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// The `p`-th percentile (nearest rank) of sorted `v`.
fn pct(v: &[f64], p: f64) -> f64 {
    let rank = ((p / 100.0) * v.len() as f64).ceil() as usize;
    v[rank.clamp(1, v.len()) - 1]
}

struct Sample {
    /// From the dialler's bind to its relay being up (relayed only).
    online_ms: Option<f64>,
    dial_ms: f64,
    echo_ms: f64,
    path: String,
}

/// One sample: a fresh dialler, a dial, a one-byte echo.
async fn sample(target: &NodeAddr, relay: Option<&str>) -> Result<Sample, String> {
    let mut opts = IrohOptions::new(seed());
    match relay {
        Some(r) => {
            opts.relay = RelayChoice::Custom(vec![r.to_owned()]);
            opts.relay_only = true;
        }
        None => opts.relay = RelayChoice::Disabled,
    }
    let start = Instant::now();
    let dialer = IrohTransport::bind(opts).await.map_err(|e| e.to_string())?;
    let online_ms = if relay.is_some() {
        dialer.online(Duration::from_secs(30)).await;
        Some(ms(start.elapsed()))
    } else {
        None
    };
    let t0 = Instant::now();
    let conn = tokio::time::timeout(Duration::from_secs(30), dialer.dial(target))
        .await
        .map_err(|_| "dial timed out after 30 s".to_owned())?
        .map_err(|e| e.to_string())?;
    let dial_ms = ms(t0.elapsed());
    let t1 = Instant::now();
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    send.write_all(&[7]).await.map_err(|e| e.to_string())?;
    send.flush().await.map_err(|e| e.to_string())?;
    let mut b = [0u8; 1];
    recv.read_exact(&mut b).await.map_err(|e| e.to_string())?;
    let echo_ms = ms(t1.elapsed());
    let path = conn.network_path().unwrap_or_else(|| "none".into());
    let _ = send.finish().await;
    conn.close(0, "done");
    dialer.shutdown().await;
    Ok(Sample {
        online_ms,
        dial_ms,
        echo_ms,
        path,
    })
}

fn summary(kind: &str, samples: &[Sample]) -> serde_json::Value {
    let sorted = |f: &dyn Fn(&Sample) -> Option<f64>| {
        let mut v: Vec<f64> = samples.iter().filter_map(f).collect();
        v.sort_by(f64::total_cmp);
        v
    };
    let stats = |v: &[f64]| {
        if v.is_empty() {
            return json!(null);
        }
        json!({"p50": pct(v, 50.0), "p90": pct(v, 90.0), "p95": pct(v, 95.0), "min": v[0], "max": v[v.len() - 1]})
    };
    json!({
        "kind": kind,
        "samples": samples.len(),
        "dial_ms": stats(&sorted(&|s| Some(s.dial_ms))),
        "first_echo_ms": stats(&sorted(&|s| Some(s.echo_ms))),
        "dialler_online_ms": stats(&sorted(&|s| s.online_ms)),
    })
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let mut samples = 60usize;
    let mut relay = TEAM_RELAY.to_owned();
    let mut out: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--samples" => {
                samples = args
                    .next()
                    .and_then(|n| n.parse().ok())
                    .expect("--samples N")
            }
            "--relay" => relay = args.next().expect("--relay URL"),
            "--out" => out = args.next(),
            other => panic!("unknown argument {other}"),
        }
    }
    let mut lines: Vec<String> = Vec::new();
    let mut say = |l: String| {
        println!("{l}");
        lines.push(l);
    };

    // The listener: the relay is its home relay, and it echoes one byte on every stream.
    let mut opts = IrohOptions::new(seed());
    opts.relay = RelayChoice::Custom(vec![relay.clone()]);
    let listener = IrohTransport::bind(opts).await.expect("bind the listener");
    listener.online(Duration::from_secs(30)).await;
    let l = listener.clone();
    tokio::spawn(async move {
        while let Some(conn) = l.accept().await {
            tokio::spawn(async move {
                while let Ok((mut s, mut r)) = conn.accept_bi().await {
                    let mut b = [0u8; 1];
                    if r.read_exact(&mut b).await.is_ok() {
                        let _ = s.write_all(&b).await;
                        let _ = s.flush().await;
                        let _ = s.finish().await;
                    }
                }
            });
        }
    });
    let own = listener.addr();
    if !own
        .relays
        .iter()
        .any(|r| r.trim_end_matches('/') == relay.trim_end_matches('/'))
    {
        panic!("the listener is not on the relay {relay}: {own:?}");
    }
    // Advertised addresses may come from STUN and need NAT hairpinning even on the same host.
    let direct_target = listener.loopback_addr();
    let relayed_target = NodeAddr {
        node: own.node.clone(),
        addrs: Vec::new(),
        relays: vec![relay.clone()],
    };
    say(json!({"listener": own.node, "relay": relay, "direct_addr": direct_target.addrs,
        "samples_each": samples, "os": std::env::consts::OS,
        "at_unix": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)})
    .to_string());

    let mut results = Vec::new();
    for (kind, target, via) in [
        ("direct", &direct_target, None),
        ("relayed", &relayed_target, Some(relay.as_str())),
    ] {
        let mut got = Vec::new();
        for i in 0..samples {
            let s = sample(target, via)
                .await
                .unwrap_or_else(|e| panic!("{kind} sample {i}: {e}"));
            let on_path = match kind {
                "relayed" => s.path.starts_with("relay "),
                _ => s.path.starts_with("direct "),
            };
            say(
                json!({"kind": kind, "i": i, "dial_ms": s.dial_ms, "first_echo_ms": s.echo_ms,
                "dialler_online_ms": s.online_ms, "path": s.path})
                .to_string(),
            );
            assert!(on_path, "{kind} sample {i} took the path {}", s.path);
            got.push(s);
        }
        let sum = summary(kind, &got);
        say(sum.to_string());
        results.push(sum);
    }
    listener.shutdown().await;
    for r in &results {
        eprintln!(
            "{}: p50 dial {:.1} ms (p95 {:.1} ms) over {} samples",
            r["kind"].as_str().unwrap_or(""),
            r["dial_ms"]["p50"].as_f64().unwrap_or(f64::NAN),
            r["dial_ms"]["p95"].as_f64().unwrap_or(f64::NAN),
            r["samples"]
        );
    }
    if let Some(path) = out {
        std::fs::write(&path, lines.join("\n") + "\n").expect("write --out");
    }
}
