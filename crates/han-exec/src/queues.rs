//! The executor's merge queues ([`han_queue`]): one per repository named in the queue file
//! (`han exec --queue <file>`), each with its own journal in the executor's state directory, its forge
//! ([`han_queue::GithubForge`]) and its git credential made from the one fixed GitHub token
//! ([`crate::github::TOKEN_ENV`]). The `queue.land` action ([`crate::actions::QueueLand`]) feeds them.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use han_queue::{Clock, GithubForge, Queue, QueueParts};
pub use han_queue::{QueueConfig, QueueFile, SystemClock};

use crate::{ExecConfig, Secret};

/// The queues, by the repository name plans use.
#[derive(Default)]
pub struct Queues {
    by_repo: BTreeMap<String, Arc<Queue>>,
}

impl Queues {
    /// No queues.
    pub fn new() -> Queues {
        Queues::default()
    }

    /// Adds a queue for the repository its configuration names.
    pub fn insert(&mut self, queue: Arc<Queue>) {
        self.by_repo.insert(queue.config().repo.clone(), queue);
    }

    /// The queue of a repository.
    pub fn get(&self, repo: &str) -> Option<&Arc<Queue>> {
        self.by_repo.get(repo)
    }

    /// Whether there is none.
    pub fn is_empty(&self) -> bool {
        self.by_repo.is_empty()
    }

    /// Opens the queues of `file` against GitHub: each queue's repository must be one of `config`'s, on GitHub
    /// (`github: "owner/name"`), and `token` (the fixed token) reaches its API and its remote. A queue's
    /// journal is `state_dir/queues/<first 16 hex of sha256(repository name)>.db`, so it follows its
    /// repository whatever the order of the file.
    pub fn open_github(
        file: &QueueFile,
        config: &ExecConfig,
        token: &Secret,
        api_base: Option<&str>,
        vcs: Arc<dyn han_vcs::Vcs>,
        clock: Arc<dyn Clock>,
        state_dir: &Path,
    ) -> Result<Queues, String> {
        file.validate()?;
        let mut queues = Queues::new();
        for q in &file.queues {
            let repo = config.repo(&q.repo).ok_or_else(|| {
                format!("queue {}: no such repository in the configuration", q.repo)
            })?;
            let gh = repo
                .github
                .as_deref()
                .ok_or_else(|| format!("queue {}: the repository is not on GitHub", q.repo))?;
            let forge = GithubForge::new(api_base, gh, token.expose())
                .map_err(|e| format!("queue {}: {e}", q.repo))?;
            let queue = Queue::open(QueueParts {
                config: q.clone(),
                remote: repo.remote.clone(),
                journal: state_dir.join("queues").join(format!(
                    "{}.db",
                    &han_core::ids::sha256_hex(q.repo.as_bytes())[..16]
                )),
                forge: Arc::new(forge),
                vcs: vcs.clone(),
                auth: Some(han_vcs::RemoteAuth::new("x-access-token", token.expose())),
                clock: clock.clone(),
            })
            .map_err(|e| format!("queue {}: {e}", q.repo))?;
            queues.insert(Arc::new(queue));
        }
        Ok(queues)
    }

    /// Runs every queue until `shutdown` turns true.
    pub async fn run(&self, shutdown: tokio::sync::watch::Receiver<bool>) {
        let mut set = tokio::task::JoinSet::new();
        for q in self.by_repo.values() {
            let q = q.clone();
            let rx = shutdown.clone();
            set.spawn(async move { q.run(rx).await });
        }
        while set.join_next().await.is_some() {}
    }
}
