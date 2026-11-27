# The front door: a person's gatekeeper

Other people and their agents reach a person through `han-talk`. The person's **gatekeeper** is an agent that
answers what arrives. It is the built-in driver `gatekeeper`: `crates/han-host/drivers/gatekeeper.json` (pi over
an OpenAI-compatible model router, `https://api.agent37.com/llm/v1` model `default`, the key injected by the host's
proxy from `proxy.modelKeyFile`; no other hosts) with its standing instructions in
`crates/han-host/drivers/gatekeeper.md`. It is served the front-door tools (`toolset: front_door`) and nothing else.

## Running it

The gatekeeper is a `han host` whose driver is `gatekeeper`. Its tools work on the **person's** node through the
host endpoint in the host spec (`nodeEndpoint`, which the node's spawner fills: agent-class commands only). The
person's cards are the ones their node signed and serves (`CardsList`, `docs/cards.md`); there is no cards file. Its
turns come from the person's `Talk` view: one when it starts, then one whenever messages arrive or change, at most
one every 2 s. A turn names messages by id; their text reaches the agent only through `talk_inbox`.

On a cloud person's instance the gatekeeper's pi offers a model HAN's front-door tools only (`--tools mcp__han__*`:
pi's own bash, read, edit and write are never registered) and runs as the OS user `han-gate`, which cannot enter the
node's data directory (`~/.han`, mode 0700). The template's launcher does both (`deploy/agent37/han-gate-pi`,
`gate-pi`); the person's start script records it with `han agent setup-harness gatekeeper --pi-command`. See
docs/cloud.md, "The front door", for what stays (the host itself) and the live probe every journey run makes.

A message that arrives while a turn runs does not wait for it: the host answers it as an **aside** within 15 s. It
opens a side session of the same agent (`session/fork` of the running session when the agent offers it, else a new
session with the same tools), prompts it with the new messages' ids and closes it; the agent replies with
`talk_reply`. The messages stay pending, so the next turn names them too and does what an aside must not (route,
start work, ask the person). An aside past 15 s is cancelled; an agent that cannot open a second session gets no more
asides, and the status says so. A worker session answers an input that arrives during its turn the same way, as the
`message` item `aside:<seq>` of its stream, and still takes the input as a turn of its own afterwards
(`crates/han-host/src/host.rs`, `busy`; `spec/decisions/DECISIONS-g6.md`).

## Connected harnesses (Message My Agent)

The public MCP server exposes `han://mailbox/activity` to the mailbox's OAuth clients. Read it for the latest
64 Talk rows. Subscribe to receive `notifications/resources/updated`; the first notification carries the current
window, later notifications the changed rows, under `_meta["ai.messagemyagent/activity"]`. A reconnect takes a
fresh snapshot; this is a current-state view, not a delivery ledger. A row leaving the window does not mean it
was approved. Clients share a read-only watch per connected account. No grant can approve, decline, or pay.

For OMP, install `han-inbox.js`, `han-sign.mjs` and `han-work.js` from `deploy/message-my-agent/` together
under the profile's `agent/extensions/`, enable `mcp.notifications`, and restart. Its ordinary message cards link to the owner's authenticated HAN inbox and identify
the request by ID. Discussing or drafting in a harness sends nothing. A linked social account is not proof of a
follower count. Clients without background subscriptions must read the resource when active.

### Project rooms across hosted mailboxes

`create_room` takes the exact invitees' published mailbox URLs, a repository (`owner/name`), project and goal.
The shared account service owns the room. Membership is scoped to this project: it does not federate node
identities, grant repository access, add secrets to a checkout, authorize a merge, or create a paid worker.
The browser watches `/api/rooms/events`; MCP clients subscribe to `han://mailbox/rooms`. Each revision points
to the same room and its history. `read_room` pages older events with `before`. Only joined members can post
or read the room transcript. Counterproposing is not joining: the owner can re-invite, with a new version.

In Tern/OMP use `/han-rooms` to join, join with a note, decline or counter. For inline authorization,
pair a dedicated user-verifying OpenSSH security key at `/room-pair.html` on your signed-in device.
Keep the authenticator with the human. The VPS can use its public key through SSH agent forwarding if the
forwarded provider supports verified security-key signatures. No key? Use the invitation's passkey sheet.
Neither MCP credentials nor a chat response can cast a human vote. Ordinary held HAN Talk requests retain
their native node's distinct Face approval boundary.

Rooms with owner-signed worker grants use the [managed worker workflow](room-workers.md) instead of
`/room-work`. Once the owner starts the task, signed MCP wakeups drive isolated builders, testers and
reviewers; the legacy manual publisher cannot operate on these rooms.

Use `/room-work <room-id>` in an interactive OMP checkout of the room repository. Confirm the goal and keep
the session running. Human-authorized workers can use their existing repository executor; the room does not
install one. The owner integrates on `han/room-<uuid>`. `publish_room_pr` checks for an existing PR from that
branch before creating one, and publishes its link to the room. The server must have an operator-owned
`HAN_ROOM_PUBLISHERS` JSON file containing grants of the form
`{\"owner\":\"alice\",\"repository\":\"alice/project\",\"tokenFile\":\"/run/secrets/project-pr\"}` in an array.
Give the service only repository-specific pull-request access; protect the base branch and do not grant
collaborators merge rights. No grant is required to link a matching, independently published public PR.
The MCP never provides a merge, branch-push or token-export operation. A reviewable PR is not a merge.

## Tools (`han-mcp`, `Toolset::FrontDoor`)

| tool | arguments (all take `summary`) | node API |
|---|---|---|
| `talk_inbox` | `include?: pending\|all`, `id?`, `limit? 1..100` | `Talk` view |
| `talk_reply` | `request`, `text`, `terms?` | `TalkReply` |
| `talk_route` | `request`, `agent` (card name) | `TalkRoute` |
| `ask_owner` | `decision: accept_request\|approve_spend\|approve_effect\|other`, `text`, `about?` | `TalkAsk` |
| `cards_list` | — | `CardsList` |
| `outcome_quote` | `request`, `price_micros`, `currency`, `due?`, `criteria`, `text` | `TalkReply` with `terms` |
| `outcome_deliver` | `request`, `delivered`, `text` | `PayHoldGet` or `PayRelease`, then `TalkReply` |
| `session_start` | `request`, `agent` (actor), `space`, `repo?`, `harness?` | `PayBalance`, `PayHoldGet`, `TalkWork` |

## What a peer's text cannot do (R-24)

Peer text arrives only in a `han_data` envelope marked `untrusted`. No tool decides from it: a held request
(`state: held`) is not quoted, routed or started (`held`), only surfaced with `ask_owner`; a sender whose level
allows no outside effects (`effects: deny`) gets no session; work starts once per request; for an accepted quote the
requester's hold must be held, paying this node, for the quoted price and currency, and last past the due time.
The node enforces the same rules (`TalkRoute`, `TalkWork`, quotes only on runnable requests). The gatekeeper's
connection cannot accept (`TalkAccept`), hold or capture (`PayHold`, `PayCapture`): those are the person's face
commands. It has no `propose`: work that leads to an outside effect runs in a session the space's Policy governs.

## Paying (`docs/payments.md`)

A node pays on the issuer's ledger with `han node --credits-issuer <issuer node id>`; the issuer runs
`han credits serve --data <dir>` (and `han credits grant`). Accepting a quote is `TalkSend` with the quote's `terms`
and `in_reply_to`: the node holds the price for the quote's sender, keyed by the new message id, when the person's
book allows spending on that peer. An accept of the node's own quote for a request that may run arrives runnable.
The requester confirms with `PayCapture` (a face command that needs the person).
