# Decisions G5: versions between N and N+1 (round 2 of the cloud end state, E5)

Input: review round 1, D16. `han/1` and the cards service refused every version but 1, `han-talk` never read `v`, and the
trust book was `deny_unknown_fields`, so a book written by a later node would not load on an earlier one. There was no N
and N+1 test.

Goal: a node of version N and one of version N+1 keep working together, each protocol says what a later version's frame
means to an earlier reader, and state a later version wrote loads on an earlier one.

## Wire

| # | Topic | Decision |
|---|---|---|
| G5.1 | **`han/1`: highest common version** | The Challenge's `versions` lists every version the server speaks (`han_seq::VERSIONS`, `[1]` here). The client says `hello` in the highest version it speaks too (`han_net::control::highest_common`; `Challenge.version`) and aborts before `hello` when they share none ("no common version"). A server refuses a `version` it did not list with `invalid` (R-08), leaving the challenge unconsumed, so a client may retry in a listed version on the same connection. |
| G5.2 | **`han/1` stays closed per version** | Arguments and results remain closed sets (G-07/G-08): a member the agreed version doesn't define is `invalid`. A later version's members are sent only on a connection that agreed on that version. A strict wire lets an older server tell "can't do this" from "did it" and never ignore part of a request. |
| G5.3 | **`han-talk`, cards, `han-pay`: read as this version** | Their frames carry `v`. A frame of any `v` from 1 on is read as this version reads it: the members it defines are used, any other member is ignored. A frame without `v`, or with `v` 0, is not a frame of the protocol (`invalid`). Answers always say the version that wrote them (1). |
| G5.4 | **Values a version doesn't define** | An enum value an older reader doesn't know (a new talk `kind`, a cards or pay `op`) can't be read for part of its meaning: the request is refused `invalid`, and the message names the version the receiver speaks ("han-talk version 1"), so a later sender can fall back. Nothing is delivered or done. |
| G5.5 | **Answers an older client can't read** | `han-talk` and the cards service pass an unknown refusal code to the caller as a refusal with its code and message. `han-pay` turns an error code it doesn't know into `unavailable` with the issuer's code in the message: an unknown outcome, which the caller retries with the same idempotency key (payments.md), never a guessed success or failure. |

## State

| # | Topic | Decision |
|---|---|---|
| G5.6 | **Trust book** | The book gains `v` (absent: 1). A book with `v` 1 written by a later version loads: members of a level this version doesn't define are ignored, and members of the book or of a contact are kept (`later`) and written back unchanged, so a downgrade and upgrade lose nothing. Validation is unchanged (built-in levels, names, references, `blocked` allows nothing). A later version may add only members an older reader can ignore safely (a grant it doesn't give: absent means "not allowed"); a change an older node must not ignore raises `v`, and such a book is refused (`BookError::Version`) instead of read wrongly. |
| G5.7 | **What stays closed** | Tolerance is for state this program writes and for reports (the trust book, `setup.json`, `workflow.json`, `home.json`, the cloud queue's request envelope and the broker's progress). Instructions stay closed (`deny_unknown_fields`): signed entries and Policy (`han-core`, the signature covers their JCS), host specs and executor actions (a member the host or executor ignored could weaken a restriction it was asked to apply), card removals, admin requests, and configuration a person writes by hand (a misspelt member must fail, not vanish). |

## Security

- **No silent downgrade (R-08).** `han/1` refuses an unlisted version and unknown members; G5.1 only makes both sides
  agree on a version both list, it never lets a member be ignored.
- **Ignoring members never widens.** The talk, cards and pay readers ignore unknown members of frames whose meaning to the
  receiver is fixed by version 1 (who the caller is comes from the connection, never a member). The trust book's rule in
  G5.6 makes ignoring a later member at most deny more.

## Changes

- `crates/han-seq` (`VERSIONS`, the Challenge lists them, `hello` accepts a listed version), `crates/han-net`
  (`control::highest_common`, `Challenge.version`, the client's `hello` uses it).
- `crates/han-talk` (`message::read_request`, `read_answer`), `crates/han-cards` (service `handle` and client `call`),
  `crates/han-pay` (`wire::read_request`, `read_answer`), `crates/han-trust` (`v`, `later`, `BOOK_VERSION`,
  `BookError::Version`), `apps/han` (`setup.json`, `workflow.json`, `home.json`, cloud queue envelope and progress).
- Vectors: `conformance/carrier-vectors/control.json` gains the negotiated `version` and two cases (`[2,3]`: no common
  version; `[3,2,1]`: version 1), from `ref/make_carrier_vectors.py`; `ref/carrier.py` `challenge_verdict` returns the
  agreed version and `ref/run_carrier_vectors.py` checks it.
- Tests (N against N+1, the later side simulated by a peer writing `v` 2 frames with extra members):
  `crates/han-net/tests/versions.rs`, `crates/han-talk/tests/versions.rs`, `crates/han-cards/tests/versions.rs`,
  `crates/han-pay/tests/versions.rs`, `crates/han-trust/tests/versions.rs`.
- Spec: `architecture.md` G-08 (Challenge, *Versions*, `hello`), `han.ts` `Calls.hello.args.version`.
