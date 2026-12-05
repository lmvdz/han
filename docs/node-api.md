# The node API surface

A face, an agent's tools and the executor reach a node through two methods (PLAN section 3):

```rust
async fn call(cmd: Command) -> Result<CallResult, NodeError>;   // ends as a receipt, a verdict or an error
fn view(q: Query) -> impl Stream<Item = ViewEvent>;              // a snapshot of the window, then diffs
```

This page lists **every** `Command` and `Query` variant (`crates/han-node/src/api/command.rs`, `query.rs`) with the
reason it exists. `crates/han-node/tests/api_surface.rs` checks the tables against the enums: the same names, the
counts in the headings, and for commands the class `Command::class()` gives. A variant added, removed or reclassified
without this page changing fails that test.

**Class** is who may send a command (SR-06, `CommandClass`): *Face* only a face acting for the device's person;
*Agent* also an agent's tools and host; *Executor* only the executor's connection. A face connection may send Agent
commands too, never an executor-only one (`Command::executor_only`).

**Why so many?** One variant per signed entry kind or per peer-protocol operation, because each has its own
arguments, class and answer: `PayCapture` moves money and needs the person (Face) while `PayRelease` gives it back and
a provider may send it (Agent), so a single `Pay { op }` would need the class to depend on a field and hide the
difference from the type. Variants that differ only in a preset are merged instead (see the last section).

## Commands (64)

### Spaces, homes and membership

| Variant | Class | Why it exists |
|---|---|---|
| `SpaceCreate` | Face | `space.create` with a basic policy (visibility, join) at a home; follows the space. |
| `SpaceCreateTrusted` | Face | `space.create` with the trusted-team preset: ordinary landings on the named repositories land without a person. A preset of `SpaceCreate`, kept until the merge below. |
| `SpaceJoin` | Face | Uses an invite ticket: pins the home from the ticket (G1), enrolls or joins, follows. |
| `HomePin` | Face | Trusts a home by its home ticket instead of HTTPS well-known (no DNS or TLS front). |
| `SpaceFollow` | Face | Follows a space the person already belongs to, for example on a new device. |
| `SpaceAwait` | Face | Waits on the node for a followed space's first records, so a script never polls. |
| `SessionAwait` | Face | Waits on the node until a session is known and its stream is watched, so a view opened next misses nothing. |
| `Invite` | Face | Registers an invite at the home and returns the ticket. |
| `MemberSet` | Face | `member.set`: gives an actor a role (owner, member, guest, banned, none). |
| `PolicySet` | Face | `policy.set`: replaces a space's policy; an owner's command. |

### Agents, tasks and sessions

| Variant | Class | Why it exists |
|---|---|---|
| `AgentCreate` | Face | Makes a new agent actor's key in this device's key store. |
| `AgentStart` | Face | Starts a session of an agent through the host role. |
| `AgentStop` | Face | Stops a session's host role. |
| `TaskCreate` | Agent | `task` entry: asks actors to do something, or claims an external issue. |
| `TaskUpdate` | Agent | Reports a task's state. |
| `TaskCancel` | Face | Calls a task off: the person's decision. |
| `SessionOpen` | Agent | `session.open` for this device's actor. |
| `SessionClose` | Agent | `session.close`. |
| `SessionInput` | Face | `session.input`: steers a session as the person (R-24). |
| `StatusPublish` | Agent | Publishes `han.status/1` on a session's stream; the node numbers it. |
| `StreamPublish` | Agent | Publishes any other profile item (a `han.timeline/1` batch) on a session's stream. |
| `LeaseSet` | Agent | Advisory lease on paths, so overlapping work shows up before it collides. |
| `BlobFetch` | Face | Fetches a blob a record names and checks its hash and size. |
| `BlobPut` | Face | Uploads a blob (an effect's `argsBlob`); the host calls it in process, never an agent's tools. |

### Devices and keys

| Variant | Class | Why it exists |
|---|---|---|
| `DeviceOffer` | Face | On the new device: the pairing code. |
| `DevicePair` | Face | On an existing device: `key.add` for the device the code names. |
| `DeviceRevoke` | Face | `key.revoke`. |
| `PasskeyAdd` | Face | `key.add` of a WebAuthn passkey (P-18), signed by a passkey. |
| `PresenceAnswer` | Face | Completes an entry that needed the person's passkey with the face's WebAuthn assertion. |

### Effects and the executor

| Variant | Class | Why it exists |
|---|---|---|
| `EffectPropose` | Agent | `effect.propose`: the only way an agent's work reaches the world; the node computes the plan digest. |
| `EffectApprove` | Face | `effect.approve` by the person. |
| `EffectApproveMany` | Face | Approves several proposals with one confirmation (one passkey assertion over all), optionally remembering a rule. |
| `EffectCancel` | Face | Cancels a proposal for good. |
| `EffectReady` | Executor | Read-only Policy check before a remote lane prepares; consumes nothing. |
| `EffectClaim` | Executor | `effect.claim` for this node's executor instance (X-03). |
| `EffectOutcome` | Executor | `effect.outcome` of a claimed attempt (X-05). |
| `RevertApprove` | Executor | The land lane's own approval of a revert it proposed, with CI evidence; no person is asked. |
| `ReviewApprove` | Executor | The tier-1 machine reviewer's approval with `han.review/1` evidence; no person is asked. |
| `OutboxRetry` | Face | Sends a failed outbox entry again. |

### Trust and messages between people (`han-talk/1`)

| Variant | Class | Why it exists |
|---|---|---|
| `ContactSet` | Face | Puts a contact in the trust book at a level. |
| `LevelSet` | Face | Adds or changes a level of the trust book. |
| `TrustBookGet` | Face | Reads the whole trust book (levels, own devices, contacts). |
| `ContactInvite` | Face | Makes a contact invite (`han1contact.…`) with no home: whoever uses it becomes a contact at the book's invite level. |
| `ContactJoin` | Face | Uses a contact invite: files the inviter, then introduces this node to theirs with the invite's secret so they file this person too. |
| `InviteLevelSet` | Face | Sets the level a contact made by an invite starts at. |
| `TalkSend` | Face / Agent | Sends a request to another person's node. With `terms` it accepts a quote and holds its price, so it is Face; without, an agent may ask another person's agent (Agent). |
| `TalkAccept` | Face | Accepts a held request: the person lets it run. |
| `TalkDecline` | Face | Declines a held request and tells the sender. |
| `TalkReply` | Agent | Answers a request that arrived. |
| `TalkRoute` | Agent | The front door hands a runnable request to one of the person's agents (changes `to`, keeps who sent it). |
| `TalkClaim` | Agent | A bridge (another agent system, `plugin-points.md`) claims a runnable request addressed to its card, once, before acting on it: a restart or a lost answer finds it claimed and reconciles instead of running it twice. |
| `TalkAsk` | Agent | The front door asks the person to decide something; sends nothing and decides nothing. |
| `TalkWork` | Agent | Starts the one session a runnable request may start, with the request as data (R-24). |

### Credits (`han-pay/1`)

| Variant | Class | Why it exists |
|---|---|---|
| `PayHold` | Face | Holds funds for a payee: the person's spending decision. |
| `PayCapture` | Face | Pays a hold: moves money, so it needs the person. |
| `PayRelease` | Agent | Gives a hold back; a provider that cannot deliver releases. |
| `PayHoldGet` | Agent | Reads a hold; a provider checks it before work starts. |
| `PayBalance` | Agent | Reads this node's account. |

### Agent cards (`han-cards/1`)

| Variant | Class | Why it exists |
|---|---|---|
| `CardPublish` | Face | Signs and serves one of the person's agent cards; public ones go to the directory. |
| `CardRemove` | Face | Signs a card's removal and withdraws it. |
| `CardsList` | Agent | The person's own signed cards; the front door routes by them. |
| `CardsSearch` | Agent | Searches the person's public directory; every card is verified. |
| `CardsOf` | Agent | The cards another person's node shows this node. |
| `DirectorySet` | Face | Chooses the public directory (or none). |

## Queries (21)

Every query takes a window (filter, limit, cursor); a view is a snapshot then diffs.

| Variant | Why it exists |
|---|---|
| `Board` | Person by agent by issue: the main face view. |
| `Session` | One session: facts, typed stream items or its signed record. |
| `WhoIsOn` | Who works on an issue or a path. |
| `Overlaps` | Where two pieces of work meet (claims, leases, touched hunks). |
| `Devices` | This identity's keys and their state. |
| `Approvals` | Effects this actor may approve, and actors waiting to be admitted. |
| `Spaces` | The followed spaces, one status row each. |
| `SpaceStatus` | One space on this device: link, head, outbox. |
| `Cost` | Tokens and cost. |
| `Outbox` | Signed entries on their way to the home; where a `Queued` result ends. |
| `JoinProgress` | How a join stands: connecting, waiting for admission, syncing, ready. |
| `NodeStatus` | The node itself: actor, node id, version, links, supervised roles. |
| `Timeline` | A session's work timeline points. |
| `Patches` | Per-file patches between two timeline points. |
| `Inputs` | A session's steering inputs with receipts; what its host turns into turns. |
| `Tasks` | Tasks, optionally one actor's. |
| `Guard` | Whether an actor is guarded in a space (R-24). |
| `Effects` | Effects with plans, approvals and claims, as an executor reads them. |
| `ChangeSet` | An effect's full change set (push plan or merge preview). |
| `Contacts` | The trust book's contacts. |
| `Talk` | Messages other nodes sent to this one, by level, oldest first. |

## Merged

- `SpaceCreateTrusted` is a preset of `SpaceCreate` and is to become its `auto_land` repositories (non-empty: the
  trusted-team preset), leaving one way to create a space.
