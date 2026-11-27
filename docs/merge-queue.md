# The HAN merge queue

HAN lands approved changes on a GitHub repository through a merge queue of its own (`crates/han-queue`), run by the
executor: the one instance that holds the repository's token. It exists because a personal repository has no GitHub
merge queue, and because an agent's session never holds a credential. Decisions: `spec/decisions/DECISIONS-g3.md`.

## The journey

1. An agent works in a session on a gVisor instance with no credentials. Its own `git push` fails.
2. The session proposes a `queue.land` effect: the commits `base..to` as a bundle blob, the branch, the pull request's
   title and body. The requester approves it with a passkey (P-18).
3. The executor claims the effect once (X-01…X-04), pushes `to` to the branch, opens the pull request and enqueues it.
   The attempt is journalled `accepted`; nothing is reported yet.
4. The queue batches it with other approved pull requests onto `main`, pushes the batch to `queue/<n>`, waits for CI's
   `full` job, and moves `main` to exactly the tested commit. GitHub marks the pull request merged.
5. The executor reports `effect.outcome` (`succeeded`, with the queue's record as evidence: the landed commit, the
   pull request, the batch and the checks). A red or conflicting change is reported `failed` with the reason, and its
   pull request gets a comment.

## The plan

```json
{
  "action": "queue.land",
  "target": "github:lmvdz/han-journey",
  "args": {
    "branch": "han/sub",
    "base": "<40-hex commit the session started from>",
    "to": "<40-hex commit with the agent's work>",
    "changeset": "<ChangeSet digest of base..to>",
    "title": "Add sub",
    "body": "optional",
    "into": "main"
  },
  "argsBlob": {"hash": "<sha256>", "size": 1234, "type": "application/x-git-bundle"}
}
```

`target` names a repository of the executor's `exec.json` with `github: "owner/name"`; the bundle and the changeset
are what `git_push` takes. `into` is optional and must be the queue's base branch. Policy treats `queue.land` as any
action that is not `vcs.land`: it needs the approvals of the rule for `queue.land` or `*`, never the proposer alone.

## Running it

`exec.json` (no GitHub App: the token comes from the environment):

```json
{
  "repos": [{"name": "github:lmvdz/han-journey", "remote": "https://github.com/lmvdz/han-journey.git",
             "github": "lmvdz/han-journey"}],
  "branch_prefixes": ["han/"]
}
```

`queue.json`:

```json
{"queues": [{"repo": "github:lmvdz/han-journey", "base": "main", "batchMax": 4, "required": ["full"]}]}
```

```text
HAN_GITHUB_TOKEN=github_pat_… han exec --actor @exec:… --space … --home … --data /var/lib/han-exec \
    --config exec.json --queue queue.json
```

The token is a fine-grained personal access token for the one repository: **contents** and **pull requests**
read/write, **checks**, **actions** and **commit statuses** read. It is read once at start, held in memory, given to
git only through its environment and to the API only in the `Authorization` header; it is never written to a file,
the journal, a log or an outcome. The executor reaches `github.com` (git) and `api.github.com` (REST) and nothing else
for the queue.

The queue works with any of the executor's GitHub credentials, in this order: a GitHub App in `exec.json` (`github`),
a minting service (`--mint-url https://…` or `HAN_GITHUB_MINT_URL`), or the fixed token above. With an App or a minting
service each queue asks for a token scoped to its repository (contents and pull requests write, actions and commit
statuses read: HAN's App has no `checks` permission, so CI is read from the Actions runs' jobs once check runs answer
403) and uses it until five minutes before it expires; a minting service holds the App's key itself and is
asked with the executor's own node key (`docs/cloud.md`, "The executor"), so no GitHub credential is on the executor's
machine at all. A token that cannot be had pauses the queue (the failure pause, doubling) and is not asked for again
for a minute.

| `queue.json` key | default | meaning |
|---|---|---|
| `repo` | (required) | the repository, by its name in `exec.json` |
| `base` | `main` | the branch the queue lands on |
| `batchMax` | 4 | the most pull requests one batch holds (1 to 32) |
| `required` | `["full"]` | checks that must pass on the batch's tip; `name (…)` matrix jobs count as `name`; `[]` = every check and status, at least one |
| `branchPrefix` | `queue/` | where batches are tested (`queue/<n>`) |
| `pollInitialSecs`, `pollMaxSecs` | 10, 60 | the first pause between two reads of the checks, doubling to the cap |
| `ciTimeoutSecs` | 2700 | a batch whose checks have not finished by then is red |
| `resolveSecs` | 900 | how long a batch approved to land may go without `main` being readable before its members are `unknown` |
| `mergedMarkSecs` | 120 | how long GitHub may take to mark a landed pull request merged before the queue closes it with a comment |
| `author` | `HAN merge queue <merge-queue@han.invalid>` | the author of the queue's merge commits |

CI: run the full suite on pushes to the queue's branches, for example

```yaml
on:
  pull_request:
  push:
    branches: ["queue/**"]
jobs:
  full:
    if: github.event_name == 'push'
    # ...
```

## How a batch goes

```text
queued ──build──▶ built ──push queue/<n>──▶ testing ──green──▶ landing ──CAS main base→tip──▶ landed
                                              │                    │
                                              │ red / timeout      │ main moved, tip not in it
                                              ▼                    ▼
                                    alone: failed            lost: members queued again
                                    more: bisect
```

* **Build.** The queue fetches `main` and merges each member's approved head onto it in order, one merge commit each
  (first parent the batch so far, second the pull request's head). A member whose head `main` already holds is landed
  at once; one that conflicts with `main` fails; one that conflicts only with members ahead of it waits for the next
  batch. The batch (base, tip, members) is journalled before anything is pushed.
* **Test.** The tip is pushed to `queue/<n>`. The queue reads the tip's check runs (or, if the token may not read them,
  the jobs of its Actions runs) and commit statuses, at `pollInitialSecs`, doubling to `pollMaxSecs`.
* **Land.** Green journals `landing`, then `git push --force-with-lease=refs/heads/main:<base> <tip>:refs/heads/main`.
  The commit `main` moves to is the commit CI tested. Then each pull request is merged in GitHub's eyes (its head is in
  `main`); the queue's branch is deleted.
* **Red.** A batch of one fails its pull request (the reason names the failing checks and their URLs). A larger batch
  is bisected: its first half is tested next; a green half lands, a red half is halved again, until the culprit is
  alone. New pull requests wait until the suspects are resolved.
* **Base moved.** If `main` moved while the batch was tested, the compare-and-swap moves nothing; the batch is `lost`,
  its members are queued again in order and rebuilt on the new `main`.

## Exactly once, and after a crash

* `main` moves only from a batch's journalled base to its journalled tip, by compare-and-swap, only in `landing`.
* An entry is in at most one live batch; it is `landed` only when `main` holds its batch's tip (or its own head), and
  goes back to the queue only when `main` provably does not.
* After a crash (or a lost reply), a batch in `landing` is resolved by reading `main`: at or past the tip → landed; at
  the base → the same move again (same lease, same tip); elsewhere → lost and rebuilt. When `main` cannot be read for
  `resolveSecs`, its members end `unknown`, never guessed.
* Batches in `built` or `testing` are simply carried on: nothing they did touched `main`.
* The executor's side follows X-06: a restart launches nothing; an attempt the queue holds stays `accepted` and is
  reported when the queue ends it; one the queue never received is reported `unknown` unless the queue records it
  landed.
* An effect lands at most once whatever its attempts: entries are grouped by the effect, and a second attempt while one
  is queued, landed or unknown gets that entry.

The journal is `<data>/state/queues/<sha256(repo)[..16]>.db` (SQLite, WAL, `synchronous=FULL`): entries, batches, the
events that become an outcome's evidence, and the bisection's state.

## Tests

* `cargo test -p han-queue`: batching, bisection, a lost reply after the push and a crash before it (each lands once
  after a restart), a `main` that moved under the batch (lease lost, rebuilt, landed once), `unknown` when `main` can't
  be read, CI timeouts, idempotent enqueue, conflicts and already-merged changes; the GitHub client against an
  in-process fake GitHub (wiremock).
* `cargo test -p han-exec --test queue_land`: the effect end to end in the executor (push, pull request, enqueue,
  `accepted`, landed, one outcome with evidence), a restart while queued, and an `unknown` launch.
* Live (ignored; lands a commit on the repository's `main`):
  `HAN_GITHUB_TOKEN=… cargo test -p han-queue --test live -- --ignored --nocapture`
  (`HAN_QUEUE_LIVE_REPO` overrides `lmvdz/han-journey`).

## Limits

One batch is in flight at a time (no pipelined speculative batches). A flaky red is not re-run: it fails its culprit
like a real one. Polling only: the executor has no public endpoint for webhooks.
