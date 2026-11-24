# The front door: a person's gatekeeper

Other people and their agents reach a person through `han-talk`. The person's **gatekeeper** is an agent that
answers what arrives. It is the built-in driver `gatekeeper`: `crates/han-host/drivers/gatekeeper.json` (pi over
an OpenAI-compatible model router, `https://api.agent37.com/llm/v1` model `default`, the key injected by the host's
proxy from `proxy.modelKeyFile`; no other hosts) with its standing instructions in
`crates/han-host/drivers/gatekeeper.md`. It is served the front-door tools (`toolset: front_door`) and nothing else.

## Running it

The gatekeeper is a `han host` whose driver is `gatekeeper`. Its tools work on the **person's** node through the
host endpoint in the host spec (`nodeEndpoint`, which the node's spawner fills: agent-class commands only). The
person's cards are read from `<agent state>/cards.json` (a JSON array of cards as `han-cards` writes them). Its
turns come from the person's `Talk` view: one when it starts, then one whenever messages arrive or change, at most
one every 2 s. A turn names messages by id; their text reaches the agent only through `talk_inbox`.

## Tools (`han-mcp`, `Toolset::FrontDoor`)

| tool | arguments (all take `summary`) | node API |
|---|---|---|
| `talk_inbox` | `include?: pending\|all`, `id?`, `limit? 1..100` | `Talk` view |
| `talk_reply` | `request`, `text`, `terms?` | `TalkReply` |
| `talk_route` | `request`, `agent` (card name) | `TalkRoute` |
| `ask_owner` | `decision: accept_request\|approve_spend\|approve_effect\|other`, `text`, `about?` | `TalkAsk` |
| `cards_list` | — | the cards file |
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
