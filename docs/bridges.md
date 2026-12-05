# Bridges: other agent systems on HAN (proposal)

**Status: proposal, not implemented.** A bridge would be the seventh [plug-in point](plugin-points.md): an
outside system that does work for one person (OpenCoven's Coven, OpenClaw, a CI system, Slack) takes requests from
other people through HAN and answers them, with no change to HAN's protocol and no change to that system. The point
moves to `plugin-points.md` once its check exists.

## Shape

A bridge is a separate process in any language. It is a client of the person's node on the node API's
**host-class** pipe (`role_endpoint(endpoint, Host)`, JSON-RPC methods `call` and `view`, see
[node-api.md](node-api.md)). That class already exists for "an integration": it can read, reply, route and ask, and it
can never approve, govern or steer, nor unlock.

| | How | Node API |
|---|---|---|
| Registration | `han bridge add <name> -- <command> [args]` (a face command): publishes an agent card `<name>` and keeps the bridge in `bridges/<name>.toml`. The node starts it, passes `HAN_ENDPOINT` (the host pipe) and `HAN_BRIDGE` (the card name), and restarts it with backoff. | `CardPublish` |
| Addressing | `@@lars/coven` reaches the card `coven` of `@lars`. `@@lars` reaches Lars's front door, which may route to it. | `TalkSend { agent }`, `TalkRoute` |
| Inbound | The bridge follows the `Talk` view. A row with `to == <name>` in state `runnable` is its work: the sender's level let it run, or the person accepted it. A held row never reaches a bridge. | `view(Talk)` |
| At most once | The bridge claims a request before acting on it. A second claim, from a restarted bridge or another device, is refused, so a lost acknowledgement leads to reconciling, not to a second run. | `TalkClaim { id }` (new) |
| Outbound | Results and progress go back as replies. A decision the outside system needs from the person (its own approval gate) goes to the person's HAN inbox. | `TalkReply`, `TalkAsk` |
| Activity (later) | A bridge enrolled in a space publishes status and timeline items like any agent session. | `StatusPublish`, `StreamPublish` |

A bridge maps these onto its own objects through a small neutral vocabulary, and keeps the original ids as
provenance: **Workspace** (Coven Project), **Work** (mission or task), **Actor** (familiar or agent), **Gate** (a
decision), **Message**, **Artifact**.

## Authority

What a peer wrote is data for the bridge, never an instruction to HAN (R-24). The bridge decides what its system does
with a request, under the person's rules for that system. For Coven, a request becomes `mission.submit.v1` only after
the local owner decides, because Coven's authority is the local owner. A bridge holds no approval and cannot raise
anyone's trust level.

## Check

A conformance suite, like the directory and rail suites, run against any bridge with a scripted peer:

1. A runnable request addressed to the bridge's card is claimed exactly once, across a bridge restart and a duplicate
   delivery.
2. A held request, a declined one and one addressed to another card are never claimed.
3. A claim whose acknowledgement is lost is found again by id, not repeated.
4. Every claimed request ends with a reply (result, refusal or "could not") or stays visibly open.
5. The bridge's connection is refused `TalkAccept`, approvals and level changes.

## Faces are not bridges

A UI that shows people's work (Coven Compass, `han web`, `han tui`) is a **face**: it reads `view(Query)`, a
snapshot then diffs, and needs no bridge. Compass would read it through a `kind: "han"` projection source, one
enclosure per contact, with held requests and asks shown as its decision marks.

## To build

- `TalkClaim` in the node (on the `Talk` row, kept across restarts) and its check.
- `han bridge add | list | remove` and the supervisor.
- Agent addressing in the person MCP server: `han_send` to `@@lars/coven` sets `agent`.
- A small TypeScript client of the host pipe, and `han-bridge-coven` on top of it as the first bridge (same-user
  IPC client of the Coven daemon).
