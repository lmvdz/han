# Decisions G7: agent cards on the person's node, public directories, and the group level (round 2, E1)

Input: round-1 review D8. `han-cards` was linked by no other crate: no node published or searched cards, there was
no public directory in the system, and the gatekeeper read its cards from an unsigned file. The trust book's
`group` level was never assigned, so groups of freely cooperating agents did not exist at the talk layer.

Goal: a person's node publishes its agents' cards signed by its key and serves each peer what its book allows; a
public directory anyone can host takes public cards and answers searches; fellow members of a space are at the
`group` level, so their agents work together without the person accepting each request.

| # | Topic | Decision |
|---|---|---|
| G7.1 | **Cards live on the node** | The node signs every card with its device key as its actor, and keeps cards and tombstones in `<data>/cards.db`, a `SqliteDirectory`. Node API: `CardPublish`, `CardRemove`, `DirectorySet` (face class); `CardsList`, `CardsSearch`, `CardsOf` (agent class: agents find each other). `CardsList` is what the front door reads; the gatekeeper's `cards.json` is gone, and the cloud person's start script publishes the worker's card with `han node card` before the node starts. |
| G7.2 | **Stamps** | A card's `updated` and a removal's `at` come from one per-node clock in `node.db` (`cards.clock`): now, or a second after the last stamp. Two changes in one second are never `stale` at a directory. |
| G7.3 | **Wire** | The node serves its cards on its one endpoint under the ALPN `han-cards/1`, with the frames of `docs/cards.md`, as an `Audience::Owner` directory. A public directory speaks the same ALPN as `Audience::Public`. No new frame; `v` stays 1. |
| G7.4 | **Directory** | One public directory per person, set with `DirectorySet` and kept in `node.db`. Setting one publishes the node's public cards there first and is refused if it does not take them. A card that leaves `public` gets a signed removal at the directory. A directory that cannot be reached when a card changes is reported (`DirectoryNote::Failed`); the node keeps the card. `han directory serve` hosts one (S4). |
| G7.5 | **Groups** | A group is a followed space other than a profile in which the person's actor is owner or member. Its fellow members are the other owners and members (people and agents). Their devices are the valid Ed25519 keys of their profiles at the space's home, read again after 10 minutes and whenever membership changes, so a revoked key stops counting. Guests and banned actors are no fellows. |
| G7.6 | **Group level** | `TrustBook::level_of(node, in_group)` and `decide(node, action, in_group)` take the node's membership predicate. A fellow's node is at `group` at least: unknown → `group`; a contact whose level ranks below `group` → `group` (keeping its actor); a level ranking at or above `group` is kept; a level that allows nothing (`blocked`) stays — blocking wins over membership. The book on disk is unchanged: membership is derived, never written. |
| G7.7 | **One predicate** | han-talk (`Talk::set_groups`), the cards gate and the node's spend check judge by the same predicate, which reads a snapshot the node keeps; nothing on the messaging path waits for the views engine. `TrustBookGet` lists the fellow nodes (`fellows`). |
| G7.8 | **Tests** | `crates/han-node/tests/cards.rs`: a public card published through a directory over `MemTransport` and found by another node, checked against its signature, unlisted when it stops being public, gone when removed; a `contacts` card seen by a contact and not a stranger (blocked sees nothing); a fellow space member's request runs on its own at `group` while a stranger's is held, `group` cards are for members only, and blocking a member refuses them. `han-trust` unit tests cover the derivation. |
