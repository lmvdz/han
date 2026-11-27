# Decisions G6: a busy session answers as an aside (round 2, P2)

Input: round-1 review D9. A session ran one turn at a time, and its select loop awaited the turn inline: a message to a
person's front door, or a person's input to a worker, waited for the running turn to end (minutes, for a real model),
where a Tern Talk block that is busy answers as an aside. There was no measured delivery latency either.

Goal: what arrives while a turn runs gets an answer within a fixed bound, without stopping or disturbing the turn, and
without weakening R-24; the request-to-recipient path is measured and bounded.

| # | Topic | Decision |
|---|---|---|
| G6.1 | **Side session** | An aside runs in a side session of the same ACP agent: `session/fork` of the running session when the agent advertises `agentCapabilities.sessionCapabilities.fork` (ACP's unstable fork: the turn's context, not its history), else `session/new` with the session's working directory, MCP servers and `_meta`. It is closed with `session/close` when the agent offers it. Several sessions on one ACP connection are plain ACP; no agent process is added. |
| G6.2 | **Bound** | 15 s (`ASIDE_BOUND`), the side session's opening included. Past it the aside's prompt is cancelled (`session/cancel` on the side session) and what it was about waits for the turn, as before. One aside runs at a time per session; what arrives meanwhile is answered by the next. |
| G6.3 | **Separation** | The side session's updates go to the aside, never to the session's event stream (the client routes ACP notifications by `sessionId`); its permission refusals do not reach the session's next prompt; its tool calls are not the turn's. |
| G6.4 | **An aside does not act (R-24)** | The side session is switched to the agent's ask-first (strict) mode when it has one, and its permission requests are answered by read-only rules: reads, searches and thinking inside the worktree as a strict turn allows them; everything else is refused (`ASIDE_REJECT`). On a prompt-only harness (pi: no permission prompts) the sandbox is the gate, as in a strict turn there. |
| G6.5 | **Nothing is taken from the turns** | An aside answers early; it does not consume. A front door's new messages stay pending, so the next turn names them (it is the turn that routes, starts work or asks the person). A worker's input still drives a turn of its own after the running one, where R-24 decides its mode and records taint. |
| G6.6 | **Front door** | An aside is about messages *new* to the `Talk` view since the front door started (the backlog the first turn handles, and changes to known messages, are not). Its prompt names them by id only, like a turn's (R-24): their text reaches the agent through `talk_inbox`; the agent answers with `talk_reply`. |
| G6.7 | **Worker** | An aside is about each input after the one the running turn took. The input's signed text is the aside's instruction, as it is a turn's; the answer is published as the `han.item/1` `message` item `aside:<seq>` (role `agent`, `done`), so a client shows it beside the input it answers. |
| G6.8 | **Agents that cannot** | An agent that fails to open a side session (anything but a timeout) gets no more asides in that session; the status summary says that what arrives waits for the turn. |
| G6.9 | **Measured** | `crates/han-node/tests/talk_latency.rs`: request to recipient (from `TalkSend` to the row in the recipient's `Talk` view) p95 under 500 ms over the in-memory transport and over iroh QUIC on localhost, 40 samples each. `crates/han-host/tests/busy_aside.rs`: a front door busy in a turn replies to three requests through asides, each under 15 s from send to the reply in the sender's view; a busy worker answers an input as `aside:<seq>` under 15 s and still takes it as a turn. Raw numbers: `docs/reviews/round-2/`. |
