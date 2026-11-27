# Agent cards and directories

A person's agents are found through **agent cards**. A card says what an agent is called, what it does, who may
see it and what it costs. The node that serves the agent signs the card. People find **public** cards in a
**directory**: in memory, in a SQLite file, or on another node over the network. Contacts and group members ask
the owner's node, which shows each peer only what the owner's trust book allows. Lookups go by key to a directory
someone chose. Nothing is gossiped across the network.

Crate: `han-cards`.

## The card

```json
{
  "v": 1,
  "owner": "@sam:example.org",
  "node": "<the serving node's id: Ed25519 public key, base64url, 43 characters>",
  "name": "reviewer",
  "title": "Rust code reviewer",
  "skills": ["rust", "code-review"],
  "visibility": "public",
  "pricing": {"model": "fixed", "priceMicros": 2500000, "currency": "USD"},
  "updated": "2026-11-24T09:00:00Z",
  "sig": "<Ed25519 signature, base64url>"
}
```

| member       | grammar                                                                                   |
|--------------|-------------------------------------------------------------------------------------------|
| `v`          | `1`. Additive changes keep `v`. A reader refuses any other value.                         |
| `owner`      | an actor id, `@name:server`. This is a claim; see [Trust](#trust).                        |
| `node`       | a node id: the key that signs the card and serves the agent.                              |
| `name`       | `[A-Za-z0-9_.-]{0,64}`: the `to` of the agent's `han-talk` messages. Empty means the person's front door. |
| `title`      | 1 to 128 bytes, not blank, no control characters.                                         |
| `skills`     | at most 16 distinct `[a-z0-9][a-z0-9._+#-]{0,31}`.                                        |
| `visibility` | `private`, `contacts`, `group` or `public`.                                               |
| `pricing`    | optional `{model, priceMicros?, currency?}`; `model` is `free`, `quoted` or `fixed`. `free` has no price. `fixed` has one. A price always comes with an ISO 4217 `currency`. Prices are in millionths of the currency, at most 2^53 - 1. |
| `updated`    | a HAN Time, `YYYY-MM-DDTHH:MM:SSZ`. When two copies differ, the later one wins.            |
| `sig`        | Ed25519 by `node` over `"han-card-v1\n"` + the JCS (RFC 8785) bytes of the object without `sig`. |

A signed card is at most **4096 bytes** of canonical JSON. A reader checks the size, then strict I-JSON, then every
known member's grammar, then the signature. A reader **ignores members it does not know but keeps them**: the
signature covers them, and directories store and serve the exact canonical bytes they were given. A later writer
can therefore add members that older readers pass on intact. Unknown enum values, such as a new visibility, are
refused, because a reader can't honor rules it doesn't know.

A **removal** `{v, node, name, at, sig}` withdraws a card. It is signed by `node` over `"han-card-remove-v1\n"`
and the JCS bytes of the other members. It has no unknown members.

## Visibility

The owner's node decides, for the node id the peer's connection proved, by its `han-trust` book
(`TrustBook::decide(peer, Action::Find, in_group)`):

| visibility | who sees it                                                                         |
|------------|--------------------------------------------------------------------------------------|
| `private`  | the owner's own devices (level `own`)                                                |
| `contacts` | own devices, and contacts whose level allows `find`                                  |
| `group`    | own devices, and peers the owner's group predicate admits, if their level allows `find` |
| `public`   | own devices, and anyone whose level allows `find`; strangers are at level `public`   |

A blocked peer sees nothing. An owner who turns off `find` for the `public` level hides even public cards from
strangers. The group predicate `in_group(node)` is the owner node's knowledge of its spaces and their members
([Groups](#groups)). It is passed in as a function (`may_see`, `visible_cards`, `OwnerGate`), the same one the
book's `group` level is derived from.

## The directory contract

`Directory` is the plug-in point (`han_cards::directory`). It is async and has four operations. Each
implementation keeps at most one entry per key `(node, name)`: a card or a tombstone. Entries are ordered by key,
comparing the bytes of `node`, then of `name`.

* **publish(card)** stores the card if its key is new, or if its `updated` is later than the entry held (a card
  or a tombstone). Publishing the identical card again is a no-op (`false`). Any other card at the same or an
  earlier time is `stale`.
* **remove(removal)** replaces the card with a tombstone if `at` is at or after the card's `updated` (`true`).
  Otherwise the result is `stale`. Removing a tombstone or an unknown key is `false`; it records a tombstone at
  the later time when there is room. While the tombstone stays, older copies of the card can't be replayed.
* **lookup(node | owner)** returns, in key order, every card of a node or the first 200 cards claiming an owner.
* **search(query, limit, cursor)** returns, in key order and strictly after the cursor, the cards whose tokens
  include every token of the query. A card's tokens are the maximal runs of letters, digits, `+` and `#` in its
  title and skills, lowercased: `code-review` gives `code` and `review`, `C++` gives `c++`. A query has at most 8
  tokens of at most 32 bytes, in at most 256 bytes. A query with no tokens matches every card. A page holds at
  most `min(limit, 100)` cards, and `limit` 0 is invalid. `next` is the cursor of the following page (the last
  key: node then name) and is absent on the last page.

Bounds keep any one publisher or reader small:

* A node holds at most **64 entries**, cards and tombstones together. A new key past that evicts the node's
  oldest tombstone (earliest time, then smallest name). With no tombstone to evict, the result is `limit`.
* A directory holds at most its configured capacity, 1 000 000 by default. A new key past that is `full`, but
  updates still go through.
* An owner lookup returns at most 200 cards, and a page at most 100.

Errors are `invalid`, `stale`, `denied`, `limit`, `full` and `unavailable`.

A directory stores what it is given. Holding a `SignedCard` or a `Removal` means it was verified, and checking
who publishes is the service's job.

**Conformance.** `han_cards::conformance::run(make)` checks every rule above against fresh directories from
`make(capacity)`. It uses deterministic keys and times. Both implementations pass it:

* `MemoryDirectory` indexes in memory: a key-ordered map, an owner index, and a posting set per token. A search
  walks the smallest posting set from the cursor.
* `SqliteDirectory` keeps everything in one SQLite file, with `cards(node, name, …)` keyed by `(node, name)`, an
  index on `(owner, node, name)`, and `tokens(token, node, name)` keyed by all three (`WITHOUT ROWID`). A node
  lookup is a primary-key range, and an owner lookup is a range of the owner index. A search walks the rarest
  token's range from the cursor and probes the other tokens by primary key. A test asserts with
  `EXPLAIN QUERY PLAN` that none of these scans or sorts.

## Serving a directory

`DirectoryService::start(transport, directory, audience)` serves any `Directory` on a `han_net::Transport`.
Each request takes one bidirectional stream: one `han/1` frame (4-byte length, then JSON) in, one frame out.

```text
{"v":1,"op":"publish","card":Card}                      -> {"v":1,"ok":{"changed":bool}}
{"v":1,"op":"remove","removal":Removal}                 -> {"v":1,"ok":{"removed":bool}}
{"v":1,"op":"lookup","node":NodeId}                     -> {"v":1,"ok":{"cards":[Card]}}
{"v":1,"op":"lookup","owner":ActorId}                   -> {"v":1,"ok":{"cards":[Card]}}
{"v":1,"op":"search","query":s,"limit":n,"cursor"?:s}   -> {"v":1,"ok":{"cards":[Card],"next"?:s}}
                                                        -> {"v":1,"error":{"code":s,"message":s}}
```

**Versions.** `v` says which version wrote a frame. A service or client reads a frame of any `v` from 1 on for the
members its version defines and ignores the rest, so a later version can add members and an earlier node still
serves it. An `op` the reader's version doesn't have is refused `invalid` with a message naming that version
(`han-cards version 1`); a frame without `v` from 1 on is refused. Answers always carry the writer's own `v`
(`spec/decisions/DECISIONS-g5.md`).

The publisher is the node id the connection proved, never a member of the message. A card or removal is accepted
only from its own `node`. Everything else depends on the **audience**, which is configuration. Both audiences
use the same wire:

* `Audience::Public` is a public directory, anyone can host one (S4). Any node publishes and removes its own
  **public** cards, and anyone reads them.
* `Audience::Owner(OwnerGate)` is a person's own node serving its agents. Only the owner's own devices publish
  and remove, and cards may have any visibility. Each reader gets the cards `may_see` allows it by the owner's
  current book, which `OwnerGate::set_book` can replace. A filtered page may hold fewer cards than `limit`. Follow
  `next` until it is absent.

The service holds at most 1024 connections. It handles one request at a time per connection and refuses request
frames over 8 KiB.

`DirectoryClient` is itself a `Directory`, reached over one connection. It verifies every card it receives and
checks that the cards match the lookup, are in key order, stay within the page bound, and come after the cursor.
It trusts a remote directory only for what that directory holds, never for what a card says.

## Trust

* A card's `node` is authenticated by its signature, and publish and remove are authenticated by the connection.
  Nobody but the node can change or withdraw its cards.
* `owner` is a claim. A directory indexes it, but anyone can claim any owner. A reader who relies on it checks
  that the owner's profile chain vouches for `node` (`han_net::verify_profile_chain`). A lookup by node is
  authoritative. A lookup by owner is a hint, bounded to 200 cards so that squatters can't flood an answer.
* A directory can withhold cards or serve stale ones. It can't forge or alter them.

## On the person's node

`han-node` keeps the person's cards and serves them (`crates/han-node/src/cards.rs`):

* `CardPublish { name, title, skills, visibility, pricing }` (a face command) signs the card with the node's
  device key, as the node's actor (`owner`), stamped now, and keeps it in `<data>/cards.db` (a `SqliteDirectory`;
  in memory for a node with no data directory). Two changes of the node's cards never share a second
  (`cards.clock` in `node.db`), so each is later than the last, as the directory contract needs. A `public` card
  also goes to the person's public directory; a card that was public there and no longer is gets a removal
  there. The answer says what became of it at the directory (`listed`, `unlisted`, `failed`).
* `CardRemove { name }` signs a removal, keeps the tombstone, and tells the directory.
* `CardsList` (agent class) returns the node's own cards and its directory. The person's front door reads its
  cards here (`cards_list`, and the names `talk_route` takes): there is no cards file.
* `CardsSearch { query, limit?, cursor? }` (agent class) searches the person's directory.
* `CardsOf { peer }` (agent class) asks another person's node for its cards. That node answers with the cards its
  book lets this node see.
* `DirectorySet { directory? }` (a face command) sets the public directory: its node id, and addresses and relays
  when the network cannot find it by id. The node publishes its public cards there first and changes nothing if
  the directory does not take them.

The node serves its cards on the same endpoint as `han/1` and `han-talk/1`, under ALPN `han-cards/1`
(`IrohOptions::cards`, `IrohTransport::cards`), as an `Audience::Owner` directory whose gate holds the person's
current book (`change_book` hands every new book to it) and the node's group predicate.

With no node running, `han node card --data DIR [--file-keys] --actor A --name … --title … [--skill …]
[--visibility …] [--price-model … --price-micros … --currency …] [--if-absent]` signs and keeps a card the same
way, for a setup script (the cloud person's instance publishes its worker's card this way). `han cards
list|publish|remove|search|of|directory` does the same through the running node.

### Groups

A group is a space (profiles aside) in which the person holds an owner or member role; its **fellow members** are
the other owners and members, people and agents. The node keeps the set of their devices: the valid keys of each
fellow's profile, read from the space's home, read again after ten minutes so a revoked key stops counting
(`crates/han-node/src/groups.rs`). A background task updates it as the spaces' records change, and the judging
side (han-talk, the cards service) reads it without waiting for the views engine. `TrustBookGet` lists them as
`fellows`.

`TrustBook::level_of(node, in_group)` puts a fellow member's node at `group` at least: a peer the book does not
know is at `group`; a contact at a level that allows less (`contact`, `trusted`) is raised to it; a contact at a
level that allows as much or more keeps it; and a peer at a level that allows nothing (`blocked`) stays there.
At the built-in `group` level a request starts work on its own (`auto_run`), the space's Policy gates effects,
and `group` cards are visible. Members of a space work together freely; the space's Policy still decides what
reaches the outside (`spec/decisions/DECISIONS-g7.md`).

## Hosting a public directory

`han directory serve [--data DIR] [--bind ADDR] [--relay …] [--capacity N]` serves a `SqliteDirectory`
(`DIR/directory.db`, key `DIR/directory.key`) on `han-cards/1` as `Audience::Public`, and prints its node id and
the `han cards directory …` line people point their node at it with.

## Scale

The ignored test `sqlite::tests::hundred_thousand_public_cards` loads 100 000 public cards: 25 000 nodes with 4
agents each, 40 skills and a 16-word title vocabulary. It then prints p50/p99 for lookups and searches. Run it
with:

```sh
cargo test -p han-cards --release -- --ignored --nocapture hundred_thousand
```

One run on a Windows 11 desktop (release build, WAL file on local disk, 2 000 calls each, every call through
tokio's blocking pool):

| operation                                   | p50     | p99     |
|---------------------------------------------|---------|---------|
| lookup by node                              | 76 µs   | 179 µs  |
| lookup by owner                             | 86 µs   | 168 µs  |
| search, 1 token, 20 per page                | 288 µs  | 472 µs  |
| search, next page                           | 278 µs  | 444 µs  |
| search, 2 tokens, 20 per page               | 1.07 ms | 1.82 ms |

Publishing one card at a time, each in its own transaction, took 560 µs per card (56 s for 100 000). Signing the
cards took 2.8 s.

## Local identity pilot

Run `cargo test -p han-node --test cards --locked -j 1 an_attested_public_agent_is_reachable_after_one_directory_stops`.
The test uses two independent in-memory directory services, manually switches to the survivor, verifies
fictional GitHub and DNS claims against a test issuer, and sends a held request to the discovered agent.
It checks forged and expired claims and card removal from the survivor. Claims are test fixtures, not
directory records or zero-knowledge proofs; withdrawing a card is not revoking an identity attestation.
