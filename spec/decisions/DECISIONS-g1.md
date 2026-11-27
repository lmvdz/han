# Decisions G1: joining with one link (round 33 track, cloud end state)

Input: the 2026-11-24 Agent37 spike. Joining another person's home took five hand-offs (key copy, `han home register` by the
home's operator, a home ticket, `han node`, `han space follow`), and an invite ticket could not be used at all on a home
without DNS and a TLS front: `join` fetched `https://<server>/.well-known/han` (Z4), and `invite` made tickets whose key-only
node `join` then refused (X10: "no address and no relay").

Goal: one invite link (`han invite` → `han join <link>`), key only, no DNS, no TLS, no operator step.

## Network (§8, N-rules)

| # | Topic | Decision |
|---|---|---|
| G1.1 | **Tickets pin the home** | An invite ticket becomes `{server, node, space, secret, keys}`: `keys` are the home's receipt keys, as its well-known lists them. Whoever holds a ticket trusts its `node` and `keys` as it trusts the person who sent it (ticket-pinned trust, already used by home tickets) and fetches no well-known. This replaces Z4 for tickets; Z4 stays for every other hint (Matrix, `--node`). |
| G1.2 | **Key-only nodes in tickets** | A ticket's `NodeAddr` may have no address and no relay: the dialer finds the node by its id through its own discovery (iroh's DNS/pkarr lookup in this implementation). A well-known's `sequencer` keeps X10's "at least one of the two", since every implementation must dial from it. Home tickets follow the same rule. |
| G1.3 | **`enroll`** | A `han/1` call admitted open **before** `hello` only: `enroll {space, secret, actor}`. The home checks the actor is its user (`invalid` otherwise) and free, or already has `d1` equal to the connection's node id (`denied` otherwise, secret untouched). The home consumes the invite secret as `join` does. If there is no profile, it registers a human profile with `d1` equal to the connection's node id; otherwise it leaves the existing profile unchanged. It signals the owners `{type: "join", actor}`. The connection may then `hello`. A failed `enroll` closes the connection. |
| G1.4 | **Admission unchanged** | Enrolling or joining admits no one: an owner's `member.set` does (P-03), or the issuing device's per-ticket opt-in (SR-17). |

## Security

- **Identity from the transport key (safety floor 1).** `enroll` takes no key argument: the profile's key is the QUIC peer's
  node id, which the TLS handshake proved. A ticket cannot register a key its holder does not hold.
- **Crafted tickets (K1, round 32).** Z4 refused a ticket naming an attacker's node for a real server's name. Under G1.1 such a
  ticket makes its holder trust the attacker's node and keys *for that ticket*. What the attacker gains is what a forged
  invitation gains anywhere: the holder talks to the attacker's home believing it is the named one. Accepted, because:
  the ticket comes from the person you are connecting with, over a channel you already trust; a ticket naming a real home's
  addresses with another node still fails at the challenge (G-08: the node reached must be the pinned one, `live.rs`); and
  a holder's entries are signed for the attacker's home's chain only. Faces SHOULD show who sent a ticket and the home's
  node id before joining.
- **Profile squatting.** Only an unused, unexpired secret of a space on that home enrolls, and an actor already held by
  another key is `denied` without using the secret.
- **Rate.** `enroll` is an open-tier call: per-node rate limits (N-02, SR-12) apply.

## Changes

- `ref/carrier.py` (admit, `node_addr_verdict(key_only)`, `keys_verdict`, `parse_ticket`), `ref/wire.py` (`CALLS`),
  `ref/make_carrier_vectors.py` (admit: enroll before and after hello; frames: enroll is a call; tickets: keys, key-only
  node, missing keys, bad key), `ref/run_carrier_vectors.py` (8 new or updated mutations, all caught).
- `crates/han-core` (`admit`, `frame::CALLS`), `crates/han-net` (`ticket_node_verdict`, `keys_verdict`, `InviteTicket.keys`,
  `InviteTicket::home`, pinned `trusted_nodes_for_ticket`), `crates/han-seq` (`enroll`, shared `use_invite` and
  `signal_join`), `crates/han-node` (`space join` pins the ticket and enrolls a same-server actor; `invite` carries keys),
  `apps/han` (`han dial --home-ticket`; `dial join` enrolls a same-server actor).
- Tests: carrier vectors (Rust and Python), `crates/han-net/tests/live.rs` (Carol enrolls; wrong server, server actor,
  taken actor, reuse, hello from another device, enroll after hello).
- Spec: `architecture.md` N-02 (2), N-03; `han.ts` `BindingCalls.enroll`, `InviteTicket`, `NodeAddr`.

The TypeScript and Python witnesses implement the legacy WebSocket carrier frozen at round 29 and are not changed.
