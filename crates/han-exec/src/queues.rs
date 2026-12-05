//! The executor's merge queues ([`han_queue`]): one per repository named in the queue file
//! (`han exec --queue <file>`), each with its own journal in the executor's state directory, its forge
//! ([`han_queue::GithubForge`]) and its git credential, both from the executor's credential source
//! ([`crate::github::GithubAccess`]): a token scoped to the queue's repository, renewed before it expires. The
//! `queue.land` action ([`crate::actions::QueueLand`]) feeds them.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use han_queue::{Clock, Credential, GithubForge, Queue, QueueParts};
pub use han_queue::{QueueConfig, QueueFile, SystemClock};

use crate::ExecConfig;
use crate::github::GithubAccess;

/// What a queue's token may do: push the queue's branches and the base branch, open, comment on and close pull
/// requests, and read CI from the commit's Actions runs and commit statuses. No `checks` permission: the forge
/// reads Actions jobs when check runs are forbidden (HAN's GitHub App has no `checks` permission).
pub const QUEUE_PERMISSIONS: &[(&str, &str)] = &[
    ("contents", "write"),
    ("pull_requests", "write"),
    ("actions", "read"),
    ("statuses", "read"),
];

/// A queue's credential: a token for the queue's repository, used again until shortly before it expires
/// ([`GithubAccess::cached_token`]).
struct Minted {
    github: Arc<GithubAccess>,
    repo: String,
}

#[async_trait::async_trait]
impl Credential for Minted {
    async fn get(&self) -> Result<han_vcs::RemoteAuth, String> {
        let token = self
            .github
            .cached_token(
                &self.repo,
                QUEUE_PERMISSIONS,
                &format!("merge queue {}", self.repo),
            )
            .await?;
        Ok(han_vcs::RemoteAuth::new("x-access-token", token.expose()))
    }
}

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
    /// (`github: "owner/name"`), and `github`'s tokens for it reach its API (at its API base) and its
    /// remote. A queue's journal is `state_dir/queues/<first 16 hex of sha256(repository name)>.db`, so it
    /// follows its repository whatever the order of the file.
    pub fn open_github(
        file: &QueueFile,
        config: &ExecConfig,
        github: &Arc<GithubAccess>,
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
            let credential: Arc<dyn Credential> = Arc::new(Minted {
                github: github.clone(),
                repo: gh.to_owned(),
            });
            let forge =
                GithubForge::with_credential(Some(github.api_base()), gh, credential.clone())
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
                auth: Some(credential),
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
