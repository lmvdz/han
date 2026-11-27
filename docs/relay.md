# A team's own relay

Every HAN node is dialled by its key (iroh). When two nodes can't reach each other directly, their traffic goes through a
relay until hole punching finds a direct path. n0's public relays work but rate-limit busy endpoints (seen on Agent37,
where instances on one host can only meet through a relay), so a team runs its own and keeps n0 as a fallback only.

A relay needs a host with a public address that accepts inbound **TCP 80** (the Let's Encrypt challenge), **TCP 443**
(the relay itself, over HTTPS) and **UDP 7842** (QUIC address discovery). Agent37 instances can't host one: they take no
inbound UDP. No trust decision depends on the relay: connections are authenticated end to end by node id.

## Install (Linux, systemd)

```sh
cargo install iroh-relay --version 1.3.0 --locked --features server   # the iroh version HAN uses
sudo install -m 755 ~/.cargo/bin/iroh-relay /usr/local/bin/iroh-relay
sudo useradd --system --no-create-home --shell /sbin/nologin iroh-relay
sudo install -d -m 755 /etc/iroh-relay
# deploy/relay/config.toml: set HOSTNAME, CONTACT and BIND
sudo install -m 644 deploy/relay/iroh-relay.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now iroh-relay
curl https://HOSTNAME/healthz      # {"status":"ok","version":"1.3.0",...}
```

- **HOSTNAME** with no DNS of your own: the sslip.io form of the public address, under any label, for example
  `relay.3-16-206-80.sslip.io`. Let's Encrypt allows only five failed validations per hostname per hour: open the ports
  before the first start, and if it was rate-limited, use another label.
- **BIND**: `[::]`, unless something else holds port 443 on another address of the host (`tailscale serve` binds it on
  the tailnet address); then the address of the public interface.
- The unit runs as an unprivileged user with only `CAP_NET_BIND_SERVICE`, and the config bounds what one endpoint may
  push (`[limits]`).

## Use it

Give every node of the team the relay with `--relay https://HOSTNAME/` (`han home init`, `han node`, `han dial`). A
relay list alone turns n0's relays and n0's discovery off; a key-only ticket then needs the relay in the ticket's node.

## Measured (2026-11-24)

The team relay `https://relay.3-16-206-80.sslip.io/` (AWS us-east-2, iroh-relay 1.3.0): a `han dial --home-ticket … hello`
from Windows to a home that advertised only that relay connected through it (`network_path=Relay(https://relay.3-16-206-80.sslip.io/)`)
in 0.55 s per process including endpoint start, and through a direct path once hole punching succeeded (0.08–0.1 s).

## Dial benchmark (Round 2)

`cargo run --release -p han-net --example dial_bench --locked -j 1 -- --samples 50`
uses fresh dialers for each sample. The direct leg uses same-host loopback; the
relayed leg disables direct IP transport and uses the team relay.

| Path | Dial p50 | Dial p95 | Relay readiness p50 |
|---|---:|---:|---:|
| Direct loopback | 1.3 ms | 2.5 ms | — |
| Forced team relay | 98.3 ms | 99.9 ms | 654.4 ms |

Dial timing excludes relay readiness. These results do not measure WAN-direct latency
or signup time. See [raw samples](reviews/round-2/p1-dial-loopback.txt).
