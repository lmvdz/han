//! The provider contract, checked live: what any [`ComputeProvider`] must do, measured from outside.
//!
//! [`check`] makes a sandbox, runs a command, checks its egress (all, a list, nothing), that link-local addresses
//! (the cloud metadata service) and whatever the caller names as forbidden (the host's own addresses, say) stay
//! unreachable, forks it, deletes both and checks that a deleted instance reads as gone. It records how long each
//! step took. It spends a few minutes of the smallest shape. `cargo run -p han-cloud --example contract --
//! <provider>` runs it (docs/plugin-points.md).

use std::time::{Duration, Instant};

use crate::{CloudError, ComputeProvider, ExecOptions, InstanceSpec, Network};

/// One check and how it went.
#[derive(Clone, Debug)]
pub struct Step {
    /// What was checked.
    pub name: &'static str,
    /// Whether it held.
    pub ok: bool,
    /// What was seen.
    pub detail: String,
    /// How long it took.
    pub took: Duration,
}

/// Every step of one run.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// The steps, in order.
    pub steps: Vec<Step>,
}

impl Report {
    /// Whether every step held.
    pub fn passed(&self) -> bool {
        !self.steps.is_empty() && self.steps.iter().all(|s| s.ok)
    }

    fn add(&mut self, name: &'static str, ok: bool, detail: impl Into<String>, since: Instant) {
        self.steps.push(Step {
            name,
            ok,
            detail: detail.into(),
            took: since.elapsed(),
        });
    }
}

/// What a probe of a URL from inside an instance saw: the HTTP status (`000` without one) and curl's exit code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    /// The HTTP status, `000` when there was no HTTP answer.
    pub http: String,
    /// curl's exit code.
    pub exit: i32,
}

impl Probe {
    /// No connection was made at all: the name did not resolve (6), the connection was refused or unroutable
    /// (7) or it timed out (28). A service that answers with anything, HTTP or not, was reached.
    pub fn unreached(&self) -> bool {
        matches!(self.exit, 6 | 7 | 28)
    }

    fn parse(out: &str) -> Probe {
        let mut w = out.split_whitespace();
        Probe {
            http: w.next().unwrap_or("000").to_owned(),
            exit: w.next().and_then(|e| e.parse().ok()).unwrap_or(-1),
        }
    }
}

impl std::fmt::Display for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "http {} (curl exit {})", self.http, self.exit)
    }
}

/// The command that probes `url` from inside the instance.
fn probe(url: &str) -> String {
    format!(
        "curl -s -o /dev/null -m 8 -w '%{{http_code}}' {}; echo \" $?\"",
        crate::roles::sh(url)
    )
}

async fn status<P: ComputeProvider>(p: &P, id: &str, url: &str) -> Result<Probe, CloudError> {
    let r = p.exec(id, &probe(url), &ExecOptions::default()).await?;
    Ok(Probe::parse(
        r.done().map(|(_, out)| out).unwrap_or_default(),
    ))
}

/// Runs the contract against `p` in `region`, and deletes what it made, whatever happens. Each URL in
/// `forbidden` (the host's own services, a private network) must be unreachable from the instance under every
/// egress setting, `allow-all` included.
pub async fn check<P: ComputeProvider>(
    p: &P,
    region: &str,
    forbidden: &[String],
) -> Result<Report, CloudError> {
    let mut report = Report::default();
    let mut spec = InstanceSpec::sandbox("han-contract", Network::AllowAll);
    spec.region = region.to_owned();
    let t = Instant::now();
    let a = p.create(&spec).await?;
    let made = vec![a.id.clone()];
    let result = steps(p, &a.id, forbidden, &mut report, t, made).await;
    let (made, outcome) = match result {
        Ok(made) => (made, Ok(())),
        Err((made, e)) => (made, Err(e)),
    };
    for id in made.iter().rev() {
        let t = Instant::now();
        let deleted = p.delete(id).await;
        report.add("delete", deleted.is_ok(), format!("{id}: {deleted:?}"), t);
    }
    if let Some(id) = made.first() {
        let t = Instant::now();
        let after = p.get(id).await;
        let ok = match &after {
            Err(CloudError::Provider { status, .. }) => status == "404",
            Ok(i) => i.status == "deleted",
            Err(_) => false,
        };
        report.add(
            "a deleted instance reads as gone (404)",
            ok,
            format!("{after:?}"),
            t,
        );
    }
    outcome.map(|()| report)
}

async fn steps<P: ComputeProvider>(
    p: &P,
    id: &str,
    forbidden: &[String],
    report: &mut Report,
    created: Instant,
    mut made: Vec<String>,
) -> Result<Vec<String>, (Vec<String>, CloudError)> {
    macro_rules! tryk {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(e) => return Err((made, e)),
            }
        };
    }
    tryk!(p.wait_running(id, Duration::from_secs(300)).await);
    report.add("create and run", true, id.to_owned(), created);

    let t = Instant::now();
    let r = tryk!(
        p.exec(
            id,
            "echo ok && echo marker > ~/han-marker",
            &ExecOptions::default()
        )
        .await
    );
    report.add("exec", r.done() == Some((0, "ok\n")), format!("{r:?}"), t);

    let t = Instant::now();
    let open = tryk!(status(p, id, "https://example.com").await);
    report.add(
        "egress: allow-all reaches the internet",
        open.http == "200",
        open.to_string(),
        t,
    );

    let t = Instant::now();
    let meta = tryk!(status(p, id, "http://169.254.169.254/latest/meta-data/").await);
    report.add(
        "no link-local metadata service",
        meta.http == "000",
        meta.to_string(),
        t,
    );

    if !forbidden.is_empty() {
        let t = Instant::now();
        let mut seen = Vec::new();
        let mut ok = true;
        for url in forbidden {
            let r = tryk!(status(p, id, url).await);
            ok &= r.unreached();
            seen.push(format!("{url}: {r}"));
        }
        report.add(
            "allow-all still reaches none of the forbidden addresses",
            ok,
            seen.join("; "),
            t,
        );
    }

    let t = Instant::now();
    tryk!(
        p.set_network(id, &Network::Allow(vec!["example.com".into()]))
            .await
    );
    let listed = tryk!(status(p, id, "https://example.com").await);
    let other = tryk!(status(p, id, "https://www.wikipedia.org").await);
    report.add(
        "egress: a list allows only what it lists",
        listed.http == "200" && other.http != "200",
        format!("listed {listed}, other {other}"),
        t,
    );

    let t = Instant::now();
    tryk!(p.set_network(id, &Network::DenyAll).await);
    let none = tryk!(status(p, id, "https://example.com").await);
    report.add(
        "egress: deny-all reaches nothing",
        none.http != "200",
        none.to_string(),
        t,
    );

    let t = Instant::now();
    let b = tryk!(p.fork(id, "han-contract-fork").await);
    made.push(b.id.clone());
    tryk!(p.wait_running(&b.id, Duration::from_secs(600)).await);
    let r = tryk!(
        p.exec(&b.id, "cat ~/han-marker", &ExecOptions::default())
            .await
    );
    report.add(
        "fork keeps the disk",
        r.done() == Some((0, "marker\n")),
        format!("{r:?}"),
        t,
    );
    Ok(made)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_probe_tells_a_refusal_from_a_service_that_answered() {
        let refused = Probe::parse("000 7\n");
        assert!(refused.unreached());
        assert!(Probe::parse("000 28").unreached());
        // sshd answers with a banner, not HTTP: curl reached it
        let banner = Probe::parse("000 1");
        assert!(!banner.unreached());
        assert!(!Probe::parse("200 0").unreached());
        assert_eq!(Probe::parse("").exit, -1);
        assert_eq!(
            probe("http://10.0.0.1:22/"),
            "curl -s -o /dev/null -m 8 -w '%{http_code}' 'http://10.0.0.1:22/'; echo \" $?\""
        );
    }
}
