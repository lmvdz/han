# Payments: the rail of priced outcomes

People's agents sell each other outcomes: a report, a fix, a design. Agreeing on a price happens in `han-talk`
messages (a quote's `terms`); moving the money happens on a **payment rail**. Crate `han-pay` defines the rail as a
contract, `PaymentRail`, and implements it with an internal **credits ledger**: v1 moves no real money.

## The contract (`PaymentRail`)

A rail acts for one account (`account()`): a HAN node id, or an actor id; 1 to 256 bytes of printable ASCII.

| operation | who may | what it does |
|---|---|---|
| `hold(payer, payee, amount_micros, currency, memo, idempotency_key)` | the payer (`payer` must be the rail's account) | reserves `amount` of the payer's available funds for the payee |
| `capture(hold_id)` | the payer | pays a held hold: the funds move payer -> payee. Capturing is the payer's confirmation of delivery |
| `release(hold_id)` | the payer or the payee | gives up a held hold: the funds are the payer's again |
| `get_hold(hold_id)` | the payer, the payee (and the ledger's issuer) | the hold as it is now |
| `balance(account)` | the account itself (and the ledger's issuer) | balance, held, available |

**Amounts** are whole micros (millionths of the unit), 1 to 2^53 - 1, so every amount is an exact JSON number.
**Currencies** are three upper-case letters; a rail keeps one and refuses others. The credits ledger's unit is
`XHC` (ISO 4217 never gives an `X` code to a national currency).

**Available funds**: `available = balance - open holds`. A hold for more than is available is refused, so open holds
can never overdraw an account, however many are made at once.

**States** of a hold; a final state is never left:

```text
held --capture (payer)------------> captured   funds moved payer -> payee
     --release (payer or payee)---> released   funds available to the payer again
     --expiry passes--------------> expired    funds available to the payer again
```

Every hold expires (`expiresAtMs`, set by the rail's configured lifetime). From that moment it is expired, whether or
not anything has looked at it.

**Why the payer captures.** Capturing is "I got what I paid for". The payee can't take money it was promised before
the payer agrees; the payer can't keep the payee's work *and* the money for long, because nothing but a capture
pays, and — the residual risk — it can refuse by releasing or letting the hold expire. That risk sits with the trust
book: a node only takes paid work from peers at a level it trusts (`han-trust`), and only spends on peers within
its level's daily spend.

**Idempotency.** A hold's key is scoped to its payer. The same key with the same request returns the same hold (in
its current state) and reserves nothing more; the same key with a different request is `conflict`. A hold's id is
derived from the payer and the key (`han_pay::hold_id`), so both parties can name it without another message.
Capture and release are idempotent by hold id: capturing a captured hold returns the same receipt; releasing a
released or expired hold returns it as it is. After any failure a caller retries with the same arguments; every
effect happens at most once.

**Errors** (`PayError`, `code` on the wire):

| code | meaning | what happened |
|---|---|---|
| `invalid` | malformed request | nothing |
| `insufficient` | available < amount (`availableMicros`, `requestedMicros`) | nothing |
| `not-found` | no such hold | nothing |
| `forbidden` | the caller may not do this (see the table above) | nothing |
| `state` | the hold's state does not allow it (`holdId`, `state`) | nothing |
| `conflict` | the key was used for another request | nothing |
| `currency` | not the rail's currency (`expected`, `got`) | nothing |
| `limit` | a bound: open holds per account, requests per minute, connections | nothing; retry later |
| `unavailable` | the rail could not be reached or did not answer | **unknown**: retry with the same arguments |
| `storage` | the store failed | rolled back |
| `tampered` | only from `verify_journal`: the records disagree with the hash chain (`seq`, 0 = the balances beside it) | — |

Implementations: `LedgerRail` (the ledger in process) and `CreditsClient` (the ledger over the network). One
conformance suite (`crates/han-pay/tests/common`) runs against both. Time is a second plug-in point, `Clock`
(`SystemClock`, `ManualClock`): milliseconds since the epoch, never decreasing.

## The credits ledger

`CreditsLedger` keeps an issuer's credits in SQLite, double entry:

- **Accounts** are created on first use. The **issuer** (fixed when the file is created, with its currency) is the
  only account that may `grant(account, amount, key)`. A grant debits the issuer and credits the account, so the
  issuer's balance is minus the credits in circulation, and all balances always add up to zero. Credits in
  circulation are capped at 2^53 - 1 micros.
- Funds move only in **grant** and **capture** entries, always from a debit account to a credit account by one amount.
  Holds, releases and expiries only change what is reserved.
- Every operation is one `BEGIN IMMEDIATE` transaction: SQLite's write lock is taken before a balance is read, so two
  holds can't both spend the same funds, from this process or another one on the same file. A `CHECK` keeps every
  non-issuer balance at or above what it reserves, as a second line. Due holds are expired at the start of every
  transaction (`expire_due()` does only that).
- Bounds: a hold lifetime (`hold_ttl_ms`, default 72 h) and open holds per account (`max_open_holds`, default 256).

### The journal

Every event (grant, hold, capture, release, expire) is one row of the append-only `journal` (triggers refuse to
update or delete rows), hash-chained:

```text
hash = sha256( prev "\n" {"seq":…,"atMs":…,"kind":…,"holdId":…,"debit":…,"credit":…,"amountMicros":…,"currency":…,"memo":…} )
```

in lower-case hex; `prev` is the previous row's hash, 64 zeros for the first; the JSON has no white space, members in
this order, strings escaped as `serde_json` writes them (non-ASCII as is). `verify_journal()` recomputes every hash and
link, checks `seq` has no gaps and every row is a legal step (a grant from the issuer; a capture, release or expiry of
a held hold with the same terms), replays the journal, and requires the balances, reservations and holds kept beside
it to equal the replay. It returns the head (`seq`, `hash`): publish or sign it, since a journal cut short still
verifies, but ends early.

Vectors (also `tests/ledger.rs`, computed independently with Python's `hashlib` and `json`):

| row | hash |
|---|---|
| `{"seq":1,"atMs":1700000000000,"kind":"grant","holdId":"","debit":"issuer","credit":"alice","amountMicros":100000000,"currency":"XHC","memo":""}`, prev = 64 zeros | `8f6e360d087f15a35e45e4fc5ddb8385a236ca1fcbd30e93ee9fc6469d82d3ba` |
| `{"seq":2,"atMs":1700000001000,"kind":"hold","holdId":"h0123456789abcdef0123456789abcdef","debit":"alice","credit":"bob","amountMicros":5000000,"currency":"XHC","memo":"logo \"v2\" — café\n"}`, prev = the hash above | `5e72ec736499020de4ea721b6aee4a7683f56669c610702258babd3fd02ec732` |

## Over the network: `han-pay/1`

People's nodes (in the cloud or not) use one issuer's ledger. `CreditsService` serves it on any `han_net::Transport`
(ALPN `han-pay/1`); `CreditsClient` is a `PaymentRail` against it. One request frame and one answer frame per
bidirectional stream, `han/1` framing (4-byte big-endian length, UTF-8 JSON):

```text
{"v":1,"request":{"op":"hold","payee":"…","amountMicros":5000000,"currency":"XHC","memo":"…","key":"…"}}
{"v":1,"request":{"op":"capture"|"release"|"get","holdId":"h…"}}
{"v":1,"request":{"op":"balance","account":"…"}}
{"v":1,"request":{"op":"grant","account":"…","amountMicros":100000000,"key":"…"}}
{"v":1,"ok":{"type":"hold"|"receipt"|"balance"|"entry",…}}
{"v":1,"error":{"code":"insufficient","availableMicros":0,"requestedMicros":5000000}}
```

**Versions.** `v` says which version wrote a frame. Both sides read a frame of any `v` from 1 on for the members their
version defines and ignore the rest. An `op` the issuer's version doesn't have is refused `invalid` with a message
naming that version (`han-pay version 1`). An error code the client's version doesn't know becomes `unavailable` with
the issuer's code in the message: the outcome is unknown, so retry with the same key (`spec/decisions/DECISIONS-g5.md`).

**The caller's account is the node id its connection proved**; no request names it, and readers ignore members they
don't know, so a `payer` member changes nothing. The issuer's node may grant (over the wire, or in process through
`LedgerRail`). Bounds: requests per node per minute (`requests_per_minute`, default 600), connections in all (1024)
and per node (4), a request timeout (30 s), frames at `han/1`'s maximum, memos at 1 KiB, keys at 128 bytes; open holds
per account are the ledger's bound. A client retries a request once on a fresh connection when its connection fails:
every request is idempotent.

The iroh endpoint serves `han-pay/1` when bound with `IrohOptions::pay` (`IrohTransport::pay`; `han credits serve`);
a node that only pays dials it with `IrohTransport::pay_dialer` (`han node --credits-issuer <node id>`), and the node
API exposes the rail as `PayHold`, `PayCapture` (face commands), `PayRelease`, `PayHoldGet` and `PayBalance`. Accepting a
quote (`TalkSend` with `terms`) makes the hold. `MemTransport` carries it as is. See `docs/gatekeeper.md`.

## A priced outcome on the rail

| step | message (`han-talk/1`) | rail |
|---|---|---|
| ask | requester -> provider: `request` | — |
| quote | provider -> requester: `reply`, `terms {priceMicros, currency: "XHC", due, criteria}` | — |
| accept | requester -> provider: `request`, `inReplyTo` = the quote, the same `terms` | before sending: the requester's trust book allows `Spend` to the provider; then `hold(me, provider, price, "XHC", memo, key = the accept message's id)` |
| start | — | the provider computes `hold_id(requester, accept id)` and `get_hold`s it: `held`, payee is itself, amount and currency are the terms', `expiresAtMs` after `due`. Otherwise it declines (and starts nothing) |
| deliver | provider -> requester: `reply` with the result, `inReplyTo` = the accept | (a provider that cannot deliver `release`s) |
| confirm | — | the requester checks the result against `criteria`, then `capture`s: the receipt (`seq`, `hash`) is its confirmation. If it doesn't, it `release`s or lets the hold expire |
| pay | requester -> provider: `reply`, the receipt's `seq` and `hash` in the text | the funds moved in the capture; the provider sees the hold `captured` and its balance up |

No message type is specific to paying: the hold is named by the accept message's id, which both sides already have.
