# Decisions G3: HAN's own merge queue and `queue.land` (round 33 track, cloud end state)

Input: step 4 and 5 of the cloud journey. An agent session on a fresh gVisor instance has no credentials; its change must
reach `main` of a GitHub repository only through the executor, the one instance holding the repository's token, and only
after the requester approved it with a passkey (P-18). The test repository (`lmvdz/han-journey`) is a personal repository:
GitHub's merge queue is not available to it. The existing landing lane (R33, `vcs.land`) lands one change at a time on
a pull request's fast checks; the journey wants batches tested by the full suite before `main` moves.

Goal: approved pull requests land on `main` **at most once each**, on **exactly the commit CI tested**, in batches, with a
red batch bisected to its culprit; the requester sees the landed commit (or why it did not land) in the effect's outcome;
a crash at any point is carried on after a restart, and an outcome that cannot be determined is reported `unknown`.

## The action (§4.5 Plans)

| # | Topic | Decision |
|---|---|---|
| G3.1 | **`queue.land`** | A new informative action of the reference executor: `target` = a repository of the executor's configuration (on GitHub), `args = {branch, base, to, changeset, title, body?, into?}`, `argsBlob` = the commits `base..to` as a git bundle (or `source` for an executor that can read the session's repository, as `git_push`). `changeset` is the `ChangeSet` digest of `base..to`, checked before claiming and again before launching (X-09). `branch` is under the executor's branch prefixes (default `han/`); `into` must be the queue's base branch. |
| G3.2 | **What a launch does** | Push `to` to `branch` (created, or found at `to`; never forced), open or find the pull request `branch` → base, enqueue it by its exact head `to`. The queue entry is keyed by the attempt (`space|proposal|attempt`) and grouped by the effect (`space|proposal`): while one entry of the effect is queued, in a batch, landed or unknown, a later attempt gets that entry, never a second one. |
| G3.3 | **Deferred result** | `queue.land` is a *deferred* action (`Action::deferred`): a launch that enqueued is journalled `accepted` (a new executor journal state after `launching`), and each executor pass asks the action to *settle* it from the queue's journal. When the entry is final the result is journalled with the queue's record of it and reported once: `succeeded`/`yes` (landed; the detail names the commit `main` holds), `failed`/`yes` (red alone, isolated by bisection, a conflict with `main`, an approved head that is gone, CI timed out), or `unknown`/`yes`. The claim stays `claimed` until then; that is the honest phase (the work is under way). |
| G3.4 | **Restart (X-06)** | After a restart the executor launches nothing. An attempt journalled `launching` without a result is settled from the queue's journal: the queue holds its entry → `accepted` (the queue carries on with it; nothing is re-sent); the entry is final → its result; the queue does not know it (the process died before the enqueue) → the ordinary X-06 lookup, i.e. `succeeded` only if the queue records it landed, otherwise `unknown`/`unknown`. This is X-06's "look the result up in the outside system", with the queue as the outside system. |
| G3.5 | **Evidence** | The outcome's `evidence` is a JSON blob `{"kind": "han.queue/1", "record": {queue, entry, batch, events}}`: the entry (pull request, approved head, landed commit or reason), its last batch (base, tip, members, state) and the queue's events for them in order. A member replaying the space reads it under G-01; the gatekeeper relays it into the requester's conversation. |

## Policy (P-17, P-18)

| # | Topic | Decision |
|---|---|---|
| G3.6 | **Approval needs: as `git_push`** | Policy has no special case for `queue.land`. It carries no `change`, so it has no gate and no tier (a `change` on any action but `vcs.land` is `invalid`, decide.rs); its approvals come from the first approval rule naming `queue.land` or `*`; `proposer: true` is valid only for `vcs.try` and repository-bound low-tier `vcs.land` rules (doc.rs `ApprovalRule::is_valid`), so a proposer never suffices for it. A passkey-bound requester's approval needs a passkey assertion (P-18, G2.5). The executor's gate (`NeedsApproval`) waits for an approval as for every action. Test: `crates/han-exec/tests/queue_land.rs::policy_treats_queue_land_like_git_push`. |
| G3.7 | **Replay** | Nothing the queue does is a Policy input: Policy decisions over the log (proposal, approval with its passkey, claim, outcome) replay identically for any member. The queue's own state is executor-private (X-01, like the launch journal) and appears in the space only as the outcome and its evidence. |

## The queue (`crates/han-queue`, `docs/merge-queue.md`)

| # | Topic | Decision |
|---|---|---|
| G3.8 | **Batch = merge commits** | A batch is `main`'s tip plus one merge commit per member, in queue order (`Vcs::merge_commit`: first parent the batch so far, second parent the member's approved head, deterministic author and date). Once `main` holds the batch, each member's own head is in `main`'s history, so GitHub marks the pull request merged by itself; one it has not marked within `mergedMarkSecs` is closed with a comment naming the commit. A member that conflicts with `main` alone fails (`conflicts with main at …: paths`); one that conflicts only with members ahead of it waits for the next batch. A member whose head `main` already holds is `landed` without a batch. |
| G3.9 | **Test, then land the tested commit** | The batch's tip is pushed to `queue/<n>` (CI's `full` runs on `queue/**`). Check runs (or Actions jobs, when the token may not read check runs) and commit statuses of the tip are read with a doubling back-off (`pollInitialSecs` → `pollMaxSecs`) until `ciTimeoutSecs`. Green journals `landing` and moves `main` from the batch's base to its tip by compare-and-swap (`--force-with-lease=refs/heads/main:<base>`). Polling, not webhooks: the executor instance has no public endpoint. |
| G3.10 | **Bisection** | A red batch of one fails its member. A red batch of `k > 1` makes its members *suspects*; the next batch takes the first `⌊k/2⌋` suspects; a green suspect batch lands and the next takes half of the remaining suspects; a red one halves again; a red single suspect is the culprit (`…, isolated by bisecting a red batch`) and the rest go back to ordinary batching. New entries wait while suspects remain. A culprit is isolated in about `log2 k` rounds while the innocent halves land. |
| G3.11 | **Exactly once** | `main` moves only by compare-and-swap from a journalled batch's base to its journalled tip, only from `landing`. An entry is in at most one live batch (the journal refuses to batch an entry that is not `queued`). An entry becomes `landed` only when `main` holds its batch's tip (or its own head); it goes back to `queued` only when `main` provably does not hold the tip (red, or `main` moved elsewhere: the batch is `lost` and rebuilt on the new tip). A batch in `landing` after a crash or a lost reply is resolved by reading `main`: at the tip or past it → landed; at the base → the same move again (same lease, same tip: it cannot land anything twice); elsewhere without the tip → lost. When `main` cannot be read or moved for `resolveSecs`, the members end `unknown`. |
| G3.12 | **Journal** | One SQLite file per queue (WAL, `synchronous=FULL`) in the executor's state directory, keyed by the repository: entries, batches, events and the bisection's state, each step written in one transaction before the outside world can see it. Private to the executor instance, like the launch journal (X-01, X-07). |
| G3.13 | **Credential** | Without a GitHub App the executor reads one fine-grained token from `HAN_GITHUB_TOKEN` at start (contents and pull requests read/write; checks, actions and commit statuses read), holds it in memory only, sends git credentials only in the environment of git (SR-50) and the API token only in the `Authorization` header. SR-67's per-action narrowing is then the token's own scoping on GitHub. Only the executor instance's environment has it; the session instance has none (its push fails). |

## Status

Implemented: `crates/han-queue` (engine, journal, GitHub REST forge), `crates/han-vcs` (`Vcs::merge_commit`),
`crates/han-exec` (`queue.land`, deferred results and the `accepted` journal state, `HAN_GITHUB_TOKEN`), `han exec --queue`.
Tests: `crates/han-queue/tests/{queue,github_forge}.rs`, `crates/han-exec/tests/queue_land.rs`; live (ignored):
`crates/han-queue/tests/live.rs` against `lmvdz/han-journey`. Not done: pipelining several batches at once (one batch is
in flight at a time), re-running a red check to tell a flake (a flaky red fails its culprit), a webhook receiver.
