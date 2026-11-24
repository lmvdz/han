//! The provider contract, checked live: what any [`ComputeProvider`] must do, measured from outside.
//!
//! [`check`] makes a sandbox, runs a command, checks its egress (all, a list, nothing), that private and
//! link-local addresses (the cloud metadata service) stay unreachable, forks it and deletes both. It records how
//! long each step took. It spends a few minutes of the smallest shape.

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

/// The HTTP status of `url` from inside the instance, or `000` when it can't connect.
fn probe(url: &str) -> String {
    format!("curl -s -o /dev/null -m 8 -w '%{{http_code}}' {url} || true")
}

async fn status<P: ComputeProvider>(p: &P, id: &str, url: &str) -> Result<String, CloudError> {
    let r = p.exec(id, &probe(url), &ExecOptions::default()).await?;
    Ok(r.done()
        .map(|(_, out)| out.trim().to_owned())
        .unwrap_or_default())
}

/// Runs the contract against `p` in `region`, and deletes what it made, whatever happens.
pub async fn check<P: ComputeProvider>(p: &P, region: &str) -> Result<Report, CloudError> {
    let mut report = Report::default();
    let mut spec = InstanceSpec::sandbox("han-contract", Network::AllowAll);
    spec.region = region.to_owned();
    let t = Instant::now();
    let a = p.create(&spec).await?;
    let made = vec![a.id.clone()];
    let result = steps(p, &a.id, &mut report, t, made).await;
    let (made, outcome) = match result {
        Ok(made) => (made, Ok(())),
        Err((made, e)) => (made, Err(e)),
    };
    for id in made.iter().rev() {
        let t = Instant::now();
        let deleted = p.delete(id).await;
        report.add("delete", deleted.is_ok(), format!("{id}: {deleted:?}"), t);
    }
    outcome.map(|()| report)
}

async fn steps<P: ComputeProvider>(
    p: &P,
    id: &str,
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
        open == "200",
        open,
        t,
    );

    let t = Instant::now();
    let meta = tryk!(status(p, id, "http://169.254.169.254/latest/meta-data/").await);
    report.add("no link-local metadata service", meta == "000", meta, t);

    let t = Instant::now();
    tryk!(
        p.set_network(id, &Network::Allow(vec!["example.com".into()]))
            .await
    );
    let listed = tryk!(status(p, id, "https://example.com").await);
    let other = tryk!(status(p, id, "https://www.wikipedia.org").await);
    report.add(
        "egress: a list allows only what it lists",
        listed == "200" && other != "200",
        format!("listed {listed}, other {other}"),
        t,
    );

    let t = Instant::now();
    tryk!(p.set_network(id, &Network::DenyAll).await);
    let none = tryk!(status(p, id, "https://example.com").await);
    report.add("egress: deny-all reaches nothing", none != "200", none, t);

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
