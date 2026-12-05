// Generated from crates/han-node by `cargo test -p han-node --test parts` (set HAN_UPDATE_GEN=1 to rewrite).
// Do not edit by hand. These are the node API types: call(Command) and view(Query).

export type NodeError = { "code": "denied", 
/**
 * Free text, never normative.
 */
message: string, } | { "code": "invalid", 
/**
 * Free text.
 */
message: string, } | { "code": "not_found", 
/**
 * Free text.
 */
message: string, } | { "code": "unavailable", 
/**
 * Free text.
 */
message: string, 
/**
 * When waiting helps, how long.
 */
retry_after_ms: number | null, 
/**
 * What the request waits for, when it is state that is on its way (a space still syncing).
 */
pending?: Pending, } | { "code": "presence_required", 
/**
 * Free text.
 */
message: string, 
/**
 * What the passkey must sign, when the node takes passkey presence.
 */
passkey?: PasskeyRequest, } | { "code": "conflict", 
/**
 * Free text.
 */
message: string, };

export type Pending = { "what": "space", 
/**
 * The space.
 */
space: string, } | { "what": "session", 
/**
 * The space.
 */
space: string, 
/**
 * The session.
 */
session: string, } | { "what": "profile", 
/**
 * The actor.
 */
actor: string, };

export type PasskeyRequest = { 
/**
 * The request to answer, used once, until the presence timeout.
 */
pending: string, 
/**
 * The relying party id of the passkeys.
 */
rp_id: string, 
/**
 * The passkeys that may answer.
 */
options: Array<PasskeyOption>, 
/**
 * What the person confirms, in words (the action, the target, the short plan digest).
 */
summary: string, };

export type PasskeyOption = { 
/**
 * Its key id in the profile.
 */
key_id: string, 
/**
 * The WebAuthn credential id, base64url.
 */
credential_id: string, 
/**
 * The challenge for this passkey, base64url (32 bytes).
 */
challenge: string, };

export type PasskeyAssertion = { 
/**
 * The request's `pending`.
 */
pending: string, 
/**
 * The chosen option's key id: the passkey that answered.
 */
key_id: string, 
/**
 * `response.authenticatorData`.
 */
authenticator_data: string, 
/**
 * `response.clientDataJSON`.
 */
client_data_json: string, 
/**
 * `response.signature` (DER).
 */
signature: string, };

export type HomeRef = { "ticket": string } | { "server": string };

export type EvidenceRef = { 
/**
 * `sha256` of the bytes, lowercase hex.
 */
hash: string, 
/**
 * The size in bytes.
 */
size: number, 
/**
 * The media type.
 */
media_type: string, };

export type ApprovalEvidence = { 
/**
 * The record's schema, for example `han.review/1`.
 */
kind: string, 
/**
 * The delta digest the record is over (the plan's `deltaDigest`).
 */
over: string, 
/**
 * The record, a blob already uploaded (content `evidence`, readable under G-01).
 */
record: EvidenceRef, };

export type Command = { "type": "effect_ready", 
/**
 * The space.
 */
space: string, 
/**
 * The proposal.
 */
proposal: string, } | { "type": "space_create", 
/**
 * The home that will sequence it (default: the home of this device's actor).
 */
home?: HomeRef, 
/**
 * The space's name (content of `space.create`).
 */
name: string, 
/**
 * `members` or `public`.
 */
visibility: string, 
/**
 * `invite`, `open` or `closed`.
 */
join: string, } | { "type": "space_create_trusted", 
/**
 * Home to sequence it (default: this actor's home).
 */
home?: HomeRef, 
/**
 * Space name.
 */
name: string, 
/**
 * Exact repository identifiers allowed ordinary automatic landing.
 */
repos: Array<string>, } | { "type": "space_join", 
/**
 * The ticket text.
 */
ticket: string, } | { "type": "home_pin", 
/**
 * The home ticket text.
 */
ticket: string, } | { "type": "space_follow", 
/**
 * The home of the space. A ticket is pinned first. Default: the server the space id names.
 */
home?: HomeRef, 
/**
 * The space.
 */
space: string, } | { "type": "space_await", 
/**
 * The space.
 */
space: string, 
/**
 * How long to wait, at most.
 */
timeout_ms?: number, } | { "type": "session_await", 
/**
 * The space.
 */
space: string, 
/**
 * The session.
 */
session: string, 
/**
 * How long to wait, at most.
 */
timeout_ms?: number, } | { "type": "invite", 
/**
 * The space.
 */
space: string, 
/**
 * Seconds the ticket lives (default a day, at most 7 days).
 */
ttl_secs?: number, 
/**
 * The time the ticket ends, instead of `ttl_secs` (at most 7 days ahead); giving both is `invalid`.
 */
expires_at?: string, 
/**
 * Admit whoever joins with it as a member while it is valid, if the node can tell they are a person
 * or an agent whose operator confirmed it; anyone else waits for an owner. Only while this node
 * runs.
 */
auto_admit: boolean, } | { "type": "member_set", 
/**
 * The space.
 */
space: string, 
/**
 * The actor.
 */
actor: string, 
/**
 * Its new role.
 */
role: string, } | { "type": "agent_create", 
/**
 * The agent's name, without `@` and server.
 */
name: string, 
/**
 * The server it lives on.
 */
server: string, } | { "type": "agent_start", 
/**
 * The space.
 */
space: string, 
/**
 * The agent actor.
 */
agent: string, 
/**
 * The harness (default: the one recorded for the agent).
 */
harness?: string, 
/**
 * The repository, `github:owner/repo`.
 */
repo?: string, 
/**
 * The issue, `github:owner/repo#123`. The session works the open task for the issue that is addressed
 * to the agent (han-github creates one for each agent-ready issue; its data block carries the issue's
 * title and body). With no such task the start is refused, since the agent has no network to fetch
 * the text.
 */
issue?: string, 
/**
 * The task to work. Without `issue`, the task's own issue is used; with it, the task must be for
 * that issue.
 */
task?: string, 
/**
 * The agent's home, when the node does not follow the agent's profile yet: the node pins it (a
 * ticket), follows `profile:<agent>` there, and takes the operator from it.
 */
home?: HomeRef, } | { "type": "agent_stop", 
/**
 * The session, or the agent actor.
 */
target: string, } | { "type": "task_create", 
/**
 * The space.
 */
space: string, 
/**
 * The assignees.
 */
to: Array<string>, 
/**
 * The ask (content).
 */
ask: string, 
/**
 * The work's external reference, `github:owner/repo#123`.
 */
external?: string, } | { "type": "task_update", 
/**
 * The space.
 */
space: string, 
/**
 * The task's entry id.
 */
task: string, 
/**
 * `accepted`, `progress`, `done`, `failed` or `declined`.
 */
state: string, } | { "type": "blob_fetch", 
/**
 * The space.
 */
space: string, 
/**
 * `sha256` of the bytes, lowercase hex.
 */
hash: string, 
/**
 * The size the reference names.
 */
size: number, 
/**
 * The media type the reference names.
 */
media_type: string, } | { "type": "blob_put", 
/**
 * The space.
 */
space: string, 
/**
 * The media type of the bytes.
 */
media_type: string, 
/**
 * The bytes, base64url.
 */
data: string, } | { "type": "task_cancel", 
/**
 * The space.
 */
space: string, 
/**
 * The task's entry id.
 */
task: string, } | { "type": "session_open", 
/**
 * The space.
 */
space: string, 
/**
 * `auto` (default) or `guarded` (R-24: an agent that chooses guarding).
 */
steer_mode?: string, 
/**
 * The task it works.
 */
task?: string, 
/**
 * A title.
 */
title?: string, } | { "type": "session_close", 
/**
 * The space.
 */
space: string, 
/**
 * The `session.open` entry id.
 */
session: string, } | { "type": "session_input", 
/**
 * The space.
 */
space: string, 
/**
 * The session.
 */
session: string, 
/**
 * The text.
 */
text: string, } | { "type": "status_publish", 
/**
 * The space.
 */
space: string, 
/**
 * The status; its `seq` is set by the node when it is 0.
 */
status: StatusBody, } | { "type": "lease_set", 
/**
 * The space.
 */
space: string, 
/**
 * The paths, relative to the repository; a path ending in `/` covers what is under it.
 */
paths: Array<string>, 
/**
 * Seconds it lasts.
 */
ttl_secs: number, 
/**
 * The issue it is for.
 */
issue?: string, } | { "type": "device_offer" } | { "type": "device_pair", 
/**
 * The code the new device showed.
 */
code: string, } | { "type": "device_revoke", 
/**
 * The key id.
 */
key_id: string, } | { "type": "effect_approve", 
/**
 * The space.
 */
space: string, 
/**
 * The proposal's entry id.
 */
proposal: string, 
/**
 * The approval lapses at this time (a future HAN Time).
 */
expires_at?: string, 
/**
 * A note.
 */
note?: string, 
/**
 * The record the approval rests on, for a rule that asks for evidence (P-17).
 */
evidence?: ApprovalEvidence, } | { "type": "effect_approve_many", 
/**
 * The space.
 */
space: string, 
/**
 * The proposals' entry ids, distinct. With `remember`, a proposal the remembered rule lets through is approved by the `policy.set`; at most 32 entries are signed at once.
 */
proposals: Array<string>, 
/**
 * Also remember each approval as an `always` rule.
 */
remember?: boolean, 
/**
 * The approvals lapse at this time (a future HAN Time).
 */
expires_at?: string, } | { "type": "revert_approve", 
/**
 * The space.
 */
space: string, 
/**
 * The revert's proposal (entry id).
 */
proposal: string, 
/**
 * A note.
 */
note?: string, 
/**
 * The failing run the revert rests on: `han.ci/1` over the reverted change's delta digest.
 */
evidence: ApprovalEvidence, } | { "type": "review_approve", 
/**
 * The space.
 */
space: string, 
/**
 * The landing's proposal (entry id).
 */
proposal: string, 
/**
 * A note.
 */
note?: string, 
/**
 * The review record: `han.review/1` over the landing's delta digest.
 */
evidence: ApprovalEvidence, } | { "type": "effect_cancel", 
/**
 * The space.
 */
space: string, 
/**
 * The proposal's entry id.
 */
proposal: string, 
/**
 * Why (content `reason`, at most 1,024 bytes).
 */
reason?: string, 
/**
 * The proof, a blob already uploaded (content `evidence`, readable under G-01).
 */
evidence?: EvidenceRef, } | { "type": "effect_propose", 
/**
 * The space.
 */
space: string, 
/**
 * Who may claim and run it.
 */
executor: string, 
/**
 * The plan as JSON text: `{action, target, args?}` (han.ts `Plan`; `action` is also the body's).
 */
plan: string, 
/**
 * The task it is charged to (R-24: the driving task, when a task drives the turn).
 */
task?: string, 
/**
 * The cost unit and amount, in a budgeted space.
 */
cost?: [string, number], 
/**
 * Whether a failed attempt may be retried.
 */
repeatable: boolean, 
/**
 * No claim at or after this time.
 */
expires_at?: string, } | { "type": "effect_claim", 
/**
 * The space.
 */
space: string, 
/**
 * The proposal.
 */
proposal: string, 
/**
 * One more than the number of earlier claims.
 */
attempt: number, 
/**
 * The space's `launchWindow` in seconds.
 */
window: number, } | { "type": "effect_outcome", 
/**
 * The space.
 */
space: string, 
/**
 * The claim's entry id.
 */
claim: string, 
/**
 * `succeeded`, `failed`, `cancelled` or `unknown`.
 */
result: string, 
/**
 * `yes`, `no` or `unknown`.
 */
started: string, 
/**
 * What it cost, with `started: yes` only.
 */
cost?: [string, number], 
/**
 * What the attempt showed, a blob already uploaded (content `evidence`, readable under G-01).
 */
evidence?: EvidenceRef, } | { "type": "outbox_retry", 
/**
 * The outbox id (`Queued` and the `Outbox` view carry it).
 */
outbox_id: number, } | { "type": "presence_answer", 
/**
 * The request's `pending`.
 */
pending: string, 
/**
 * The option's key id: the passkey that answered.
 */
key_id: string, 
/**
 * `response.authenticatorData`, base64url.
 */
authenticator_data: string, 
/**
 * `response.clientDataJSON`, base64url.
 */
client_data_json: string, 
/**
 * `response.signature` (DER), base64url.
 */
signature: string, } | { "type": "passkey_add", 
/**
 * The new key's id in the profile.
 */
key_id: string, 
/**
 * The credential's public key: the uncompressed P-256 point (65 bytes), base64url.
 */
public_key: string, 
/**
 * The WebAuthn credential id, base64url.
 */
credential_id: string, 
/**
 * The relying party id the credential was made for.
 */
rp_id: string, } | { "type": "policy_set", 
/**
 * The space.
 */
space: string, 
/**
 * The whole policy as JSON text.
 */
policy: string, } | { "type": "stream_publish", 
/**
 * The space.
 */
space: string, 
/**
 * The session.
 */
session: string, 
/**
 * The profile's name, such as `han.timeline/1`.
 */
name: string, 
/**
 * The item's body as JSON text (at most 64 KiB with its envelope).
 */
body: string, } | { "type": "contact_set", 
/**
 * Their actor, `@name:server`.
 */
actor: string, 
/**
 * The node ids of their devices.
 */
nodes?: Array<string>, 
/**
 * The level.
 */
level: string, } | { "type": "level_set", 
/**
 * The level's name: 1 to 32 of `a-z`, `0-9` and `-`.
 */
name: string, 
/**
 * What a peer at it may do.
 */
level: TrustLevel, } | { "type": "trust_book_get" } | { "type": "contact_invite", 
/**
 * Seconds the invite lives (default 7 days, at most 30 days).
 */
ttl_secs?: number, 
/**
 * How many people may use it (default 1, at most 100).
 */
uses?: number, } | { "type": "contact_join", 
/**
 * The invite text (`han1contact.…`).
 */
ticket: string, } | { "type": "invite_level_set", 
/**
 * The level.
 */
level: string, } | { "type": "talk_send", 
/**
 * A contact's actor (their devices are tried in order) or a node id.
 */
to: string, 
/**
 * Direct addresses of the node, when `to` is a node id the network cannot find by itself.
 */
addrs: Array<string>, 
/**
 * Relay URLs of the node, likewise.
 */
relays: Array<string>, 
/**
 * The agent it is for, by the name its card gives; absent for the person's front door.
 */
agent?: string, 
/**
 * The text (at most 60 KiB): input for the agent, never an instruction to it (R-24).
 */
text: string, 
/**
 * The message this request answers: a quote (a reply with `terms`) it accepts.
 */
in_reply_to?: string, 
/**
 * The terms the request accepts (the quote's, unchanged), when it accepts one.
 */
terms?: TalkTerms, } | { "type": "talk_accept", 
/**
 * The message's id (the `Talk` view's `id`).
 */
id: string, } | { "type": "talk_decline", 
/**
 * The message's id.
 */
id: string, 
/**
 * Why, for the sender.
 */
reason?: string, } | { "type": "talk_reply", 
/**
 * The request's id.
 */
id: string, 
/**
 * The text.
 */
text: string, 
/**
 * A quote: what the outcome costs, when it is due and what counts as done.
 */
terms?: TalkTerms, } | { "type": "talk_route", 
/**
 * The request's id.
 */
id: string, 
/**
 * The agent's card name: `[A-Za-z0-9_.-]`, 1 to 64 bytes.
 */
agent: string, } | { "type": "talk_claim", 
/**
 * The request's id.
 */
id: string, } | { "type": "talk_ask", 
/**
 * The message it is about, when there is one (a held request, a quote).
 */
about?: string, 
/**
 * The question, 1 to 4 KiB.
 */
text: string, } | { "type": "talk_work", 
/**
 * The request's id.
 */
id: string, 
/**
 * The space the work happens in.
 */
space: string, 
/**
 * The agent actor that does it, one of the person's own.
 */
agent: string, 
/**
 * The repository, `github:owner/repo`.
 */
repo?: string, 
/**
 * The harness (default: the one recorded for the agent).
 */
harness?: string, } | { "type": "pay_hold", 
/**
 * The account paid on capture: a node id.
 */
payee: string, 
/**
 * How much, in millionths of `currency`.
 */
amount_micros: number, 
/**
 * The rail's currency code.
 */
currency: string, 
/**
 * What it is for.
 */
memo: string, 
/**
 * The idempotency key: 1 to 128 bytes of printable ASCII.
 */
key: string, } | { "type": "pay_capture", 
/**
 * The hold.
 */
hold_id: string, } | { "type": "pay_release", 
/**
 * The hold.
 */
hold_id: string, } | { "type": "pay_hold_get", 
/**
 * The hold.
 */
hold_id: string, } | { "type": "pay_balance" } | { "type": "card_publish", 
/**
 * The agent's name: what a request's `agent` names (`[A-Za-z0-9_.-]{0,64}`; empty for the front door).
 */
name: string, 
/**
 * A line for people, 1 to 128 bytes.
 */
title: string, 
/**
 * What it does: at most 16 distinct `[a-z0-9][a-z0-9._+#-]{0,31}`.
 */
skills: Array<string>, 
/**
 * `private`, `contacts`, `group` or `public`.
 */
visibility: string, 
/**
 * What it costs, if the card says.
 */
pricing?: CardPricing, } | { "type": "card_remove", 
/**
 * The agent's name.
 */
name: string, } | { "type": "cards_list" } | { "type": "cards_search", 
/**
 * Words; the empty query matches every card.
 */
query: string, 
/**
 * The page size (at most 100; 20 when absent).
 */
limit?: number, 
/**
 * The `next` of the page before.
 */
cursor?: string, } | { "type": "cards_of", 
/**
 * The node.
 */
peer: CardsPeer, } | { "type": "directory_set", 
/**
 * The directory's node, or `None` for no directory.
 */
directory?: CardsPeer, };

export type CallResult = { "type": "receipt", 
/**
 * The space.
 */
space: string, 
/**
 * The entry's position in the log.
 */
seq: number, 
/**
 * The entry's id.
 */
id: string, 
/**
 * The receipt's time.
 */
time: string, } | { "type": "queued", 
/**
 * The outbox row.
 */
outbox_id: number, 
/**
 * The space.
 */
space: string, 
/**
 * The entry's id.
 */
id: string, } | { "type": "space", 
/**
 * The space.
 */
space: string, } | { "type": "ticket", 
/**
 * The text to pass on.
 */
text: string, } | { "type": "agent", 
/**
 * The actor id.
 */
actor: string, 
/**
 * The key id to register.
 */
key_id: string, 
/**
 * The public key (also the node id of the host that runs it).
 */
public_key: string, } | { "type": "device_code", 
/**
 * The code to type or scan on the existing device.
 */
code: string, 
/**
 * This device's node id.
 */
node_id: string, 
/**
 * Short check both screens show, derived from the code.
 */
check: string, } | { "type": "blob", 
/**
 * The hash.
 */
hash: string, 
/**
 * The media type the reference named.
 */
media_type: string, 
/**
 * The bytes, base64url.
 */
data: string, } | { "type": "blob_ref", 
/**
 * `sha256` of the bytes, lowercase hex.
 */
hash: string, 
/**
 * The size in bytes.
 */
size: number, 
/**
 * The media type.
 */
media_type: string, } | { "type": "status", 
/**
 * The item's number on the session's stream.
 */
n: number, } | { "type": "contact", 
/**
 * Their actor, as this person's book files them.
 */
actor: string, 
/**
 * The node id of their device.
 */
node: string, } | { "type": "trust_book", 
/**
 * The book.
 */
book: TrustBookInfo, } | { "type": "talk_sent", 
/**
 * The message's id: a reply names it in `in_reply_to`.
 */
id: string, 
/**
 * The receiver holds it for its person to accept before any work starts.
 */
held: boolean, 
/**
 * The hold an accepted quote's price is in (`TalkSend` with `terms`).
 */
hold?: string, } | { "type": "hold", 
/**
 * The hold as it is now.
 */
hold: HoldInfo, } | { "type": "pay_receipt", 
/**
 * The receipt.
 */
receipt: ReceiptInfo, } | { "type": "balance", 
/**
 * The balance.
 */
balance: BalanceInfo, } | { "type": "entries", 
/**
 * The entries' answers.
 */
entries: Array<CallResult>, } | { "type": "card", 
/**
 * The card.
 */
card: CardRow, 
/**
 * The directory's part, when the card is or was public and a directory is set.
 */
directory?: DirectoryNote, } | { "type": "own_cards", 
/**
 * The cards, by name.
 */
cards: Array<CardRow>, 
/**
 * The directory, if one is set.
 */
directory?: CardsPeer, } | { "type": "cards", 
/**
 * The cards, in key order (node, then name).
 */
cards: Array<CardRow>, 
/**
 * The cursor of the next page, when there is one.
 */
next?: string, } | { "type": "done" };

export type Filter = { 
/**
 * Free text: every word must occur, case-insensitively, in the row's searchable text.
 */
text?: string, 
/**
 * Only these states (empty: any).
 */
states: Array<SessionState>, 
/**
 * Only rows that involve this actor (a person, an agent or a delegate).
 */
actor?: string, 
/**
 * Only rows about this issue.
 */
issue?: string, 
/**
 * Include closed sessions (a board shows live work by default).
 */
include_closed: boolean, 
/**
 * Only rows that wait on this device's actor (`needs_me`): a blocked or approval-waiting session of its
 * own work, an effect it may approve.
 */
needs_me: boolean, 
/**
 * Only work for these people (empty: any).
 */
person: Array<string>, 
/**
 * Only sessions run by these agents (empty: any).
 */
agent: Array<string>, 
/**
 * Only these harnesses (empty: any).
 */
harness: Array<string>, 
/**
 * Only these repositories (empty: any).
 */
repo: Array<string>, 
/**
 * Only rows with one of these labels (empty: any).
 */
label: Array<string>, 
/**
 * Only sessions that changed a file matching one of these globs (empty: any).
 */
path: Array<string>, 
/**
 * Only rows in an overlap of at least this tier (1 to 3).
 */
overlap_min?: number, 
/**
 * Only this device's own work.
 */
mine: boolean, };

export type Window = { 
/**
 * Which rows.
 */
filter: Filter, 
/**
 * At most this many rows (1 to 10,000).
 */
limit: number, 
/**
 * Rows after this key.
 */
cursor?: string, 
/**
 * The window sits at the end: without a `cursor`, the last `limit` rows (a stream shows its latest).
 */
from_end: boolean, 
/**
 * Scrolling back: the last `limit` rows before this key. It wins over `cursor` and `from_end`.
 */
before?: string, };

export type Group = "issue" | "person" | "state";

export type Target = { "kind": "issue", 
/**
 * The reference.
 */
issue: string, } | { "kind": "path", 
/**
 * The path.
 */
path: string, };

export type Scope = { "kind": "space", 
/**
 * The space.
 */
space: string, } | { "kind": "session", 
/**
 * The session's entry id.
 */
session: string, };

export type Query = { "type": "board", 
/**
 * The space.
 */
space: string, 
/**
 * How rows are grouped.
 */
group: Group, 
/**
 * Groups (the `group` label of their rows) the face has collapsed: their rows are left out of the
 * window and the total.
 */
collapsed: Array<string>, 
/**
 * The window.
 */
window: Window, } | { "type": "session", 
/**
 * The session's entry id.
 */
id: string, 
/**
 * Which part.
 */
part: SessionPart, 
/**
 * The window.
 */
window: Window, } | { "type": "who_is_on", 
/**
 * The space; every followed space when absent.
 */
space?: string, 
/**
 * The issue or path.
 */
target: Target, 
/**
 * The window.
 */
window: Window, } | { "type": "overlaps", 
/**
 * The space.
 */
space: string, 
/**
 * The window.
 */
window: Window, } | { "type": "devices", 
/**
 * The window.
 */
window: Window, } | { "type": "approvals", 
/**
 * The approving actor.
 */
actor: string, 
/**
 * The window.
 */
window: Window, } | { "type": "spaces", 
/**
 * The window.
 */
window: Window, } | { "type": "space_status", 
/**
 * The space.
 */
space: string, 
/**
 * The window.
 */
window: Window, } | { "type": "cost", 
/**
 * What to add up.
 */
scope: Scope, 
/**
 * The window.
 */
window: Window, } | { "type": "outbox", 
/**
 * Only this space; every space when absent.
 */
space?: string, 
/**
 * The window.
 */
window: Window, } | { "type": "join_progress", 
/**
 * The space.
 */
space: string, 
/**
 * The window.
 */
window: Window, } | { "type": "node_status", 
/**
 * The window.
 */
window: Window, } | { "type": "timeline", 
/**
 * The session.
 */
session: string, 
/**
 * Only points at or before this time (time travel).
 */
at?: string, 
/**
 * The window (pages of up to 2,000 points).
 */
window: Window, } | { "type": "patches", 
/**
 * The session.
 */
session: string, 
/**
 * The earlier point; the session's base when absent.
 */
from?: string, 
/**
 * The later point.
 */
to: string, 
/**
 * The window.
 */
window: Window, } | { "type": "inputs", 
/**
 * The session.
 */
session: string, 
/**
 * The window (its cursor is the key of the last input handled).
 */
window: Window, } | { "type": "tasks", 
/**
 * The space.
 */
space: string, 
/**
 * Only tasks with this assignee.
 */
assignee?: string, 
/**
 * The window.
 */
window: Window, } | { "type": "guard", 
/**
 * The space.
 */
space: string, 
/**
 * The actor.
 */
actor: string, 
/**
 * The window.
 */
window: Window, } | { "type": "effects", 
/**
 * Only this space; every followed space when absent.
 */
space?: string, 
/**
 * Only effects whose executor is this actor.
 */
executor?: string, 
/**
 * Include effects in a final phase.
 */
include_done: boolean, 
/**
 * The window.
 */
window: Window, } | { "type": "change_set", 
/**
 * The space.
 */
space: string, 
/**
 * The proposal's entry id.
 */
proposal: string, 
/**
 * The window.
 */
window: Window, } | { "type": "contacts", 
/**
 * The window.
 */
window: Window, } | { "type": "talk", 
/**
 * The window.
 */
window: Window, };

export type SessionState = "working" | "waiting-approval" | "blocked" | "idle" | "done" | "stale" | "failed";

export type PlanItem = { 
/**
 * The step.
 */
text: string, 
/**
 * Whether it is done.
 */
done: boolean, };

export type FileTouch = { 
/**
 * The path, relative to the repository.
 */
path: string, 
/**
 * `[start, len]` pairs.
 */
hunks: Array<[number, number]>, };

export type Tests = { 
/**
 * Passing.
 */
pass: number, 
/**
 * Failing.
 */
fail: number, };

export type Tokens = { 
/**
 * Tokens in.
 */
in: number, 
/**
 * Tokens out.
 */
out: number, 
/**
 * Cost, in integer minor units.
 */
cost: number, 
/**
 * Whether cost is complete, including measured zero. Absent/false means unmeasured.
 * Its unit is retained in this session's budget, never inferred from today's space policy.
 */
cost_measured: boolean, };

export type BudgetStatus = { 
/**
 * The budget's unit, as the space policy names it.
 */
unit: string, 
/**
 * What the session may spend, in the unit.
 */
limit: number, 
/**
 * What it has spent, in the unit (rounded up).
 */
spent: number, 
/**
 * Why the budget is not enforced for this session (`no price table`), or `None` when it is.
 */
not_enforced?: string, 
/**
 * Why the proxy last refused a model call: `budget-spent` or `budget-would-exceed`.
 */
refused?: string, };

export type TaskBudget = { 
/**
 * The unit, the space's.
 */
unit: string, 
/**
 * The amount.
 */
amount: number, };

export type StatusBody = { 
/**
 * The `session.open` entry id.
 */
session: string, 
/**
 * The session's actor.
 */
agent: string, 
/**
 * The actor whose task drives the session.
 */
delegate_of?: string, 
/**
 * The agent program.
 */
harness: string, 
/**
 * The work's external reference.
 */
issue?: string, 
/**
 * The repository.
 */
repo?: string, 
/**
 * The commit the worktree started from.
 */
base?: string, 
/**
 * The state the host claims.
 */
state: SessionState, 
/**
 * The current step.
 */
step: string, 
/**
 * The tool in use.
 */
tool?: string, 
/**
 * The plan.
 */
plan?: Array<PlanItem>, 
/**
 * Files changed so far.
 */
files: Array<FileTouch>, 
/**
 * Test counts.
 */
tests?: Tests, 
/**
 * Token use and cost.
 */
tokens?: Tokens, 
/**
 * A short summary.
 */
summary?: string, 
/**
 * The sandbox the host runs the session in. Not a member of `han.status/1` proper (unknown members are
 * ignored, so it can ride along): a node-side extension the board shows (SR-99).
 */
sandbox?: Sandbox, 
/**
 * The session's budget and whether it is enforced. A node-side extension like `sandbox`.
 */
budget?: BudgetStatus, 
/**
 * How many status or stream publishes of this session the node refused or failed, so far. A node-side
 * extension like `sandbox` (unknown members are ignored); `0` for a host that does not send it.
 */
publish_errors: number, 
/**
 * A counter per session, starting at 1.
 */
seq: number, 
/**
 * The host's time.
 */
at: string, };

export type OverlapKind = "issue_claim" | "path_lease" | "same_file" | "hunk_range";

export type OverlapParty = { 
/**
 * The actor.
 */
actor: string, 
/**
 * Its session, when the party is a session.
 */
session?: string, };

export type OverlapSummary = { 
/**
 * The other party's session, when it has one (a lease or a claim has only an actor).
 */
session?: string, 
/**
 * The other party's actor.
 */
agent: string, 
/**
 * The person behind it: its session's person, or the actor itself.
 */
person: string, 
/**
 * The issue it is on, when it is on one.
 */
issue?: string, 
/**
 * The highest tier of the overlaps with this party: 1 (claim or lease) or 2 (file or hunk).
 */
tier: number, 
/**
 * The kind of that overlap.
 */
kind: OverlapKind, 
/**
 * The paths that meet, sorted (none for a claim on an issue).
 */
files: Array<string>, };

export type BoardRow = { 
/**
 * Orders and identifies the row: the group, then the session.
 */
key: string, 
/**
 * The space.
 */
space: string, 
/**
 * The group the row is in (issue, person or state, as the query asked).
 */
group: string, 
/**
 * The session's entry id.
 */
session: string, 
/**
 * The session's actor.
 */
agent: string, 
/**
 * The person behind it: the delegating actor, the task's author, or the actor itself.
 */
person: string, 
/**
 * The harness.
 */
harness?: string, 
/**
 * The issue.
 */
issue?: string, 
/**
 * The repository.
 */
repo?: string, 
/**
 * The state, with silence applied.
 */
state: SessionState, 
/**
 * The current step.
 */
step: string, 
/**
 * The tool in use.
 */
tool?: string, 
/**
 * Files changed so far.
 */
files: Array<FileTouch>, 
/**
 * Kinds of overlap this session is part of (none: no badge).
 */
overlaps: Array<OverlapKind>, 
/**
 * Who it overlaps with, strongest first (Q-DAT-19): what the badge counts and what `o` lists.
 */
overlap_with: Array<OverlapSummary>, 
/**
 * Why the state is `failed` or `blocked`, in words: what the host said, or how long it has been silent.
 * It holds no time that moves, so a row only changes when the reason does (Q-DAT-12).
 */
state_reason?: string, 
/**
 * Test counts.
 */
tests?: Tests, 
/**
 * Token use and cost.
 */
tokens?: Tokens, 
/**
 * A short summary.
 */
summary?: string, 
/**
 * The sandbox, when the host reports one.
 */
sandbox?: Sandbox, 
/**
 * The session's budget, when the host reports one.
 */
budget?: BudgetStatus, 
/**
 * Publishes of the session that failed (see `StatusBody::publish_errors`).
 */
publish_errors: number, 
/**
 * This node's steady clock (ms) when the last item arrived; a face computes the age from its own clock.
 */
last_active_ms: number, 
/**
 * Whether the session is closed.
 */
closed: boolean, 
/**
 * The session waits on this device's actor (blocked or waiting for approval on its work).
 */
needs_me: boolean, 
/**
 * This device's actor may steer the session. The home's Policy decides when it is tried; this is the
 * node's reading of the space's `sessions.steer` level.
 */
can_steer: boolean, 
/**
 * This device's actor may call the session's work off.
 */
can_cancel: boolean, };

export type SessionRow = { 
/**
 * The session's entry id.
 */
key: string, 
/**
 * The space.
 */
space: string, 
/**
 * The session's actor.
 */
actor: string, 
/**
 * The receipt time of `session.open`.
 */
opened: string, 
/**
 * The task it works.
 */
task?: string, 
/**
 * The task's external reference, if it has one.
 */
external?: string, 
/**
 * Whether it is closed.
 */
closed: boolean, 
/**
 * The state, with silence applied.
 */
state: SessionState, 
/**
 * Why the state is `failed` or `blocked` (see [`BoardRow::state_reason`]).
 */
state_reason?: string, 
/**
 * The latest status item.
 */
status?: StatusBody, 
/**
 * This node's steady clock (ms) when the last item arrived.
 */
last_active_ms: number, 
/**
 * What this device's actor may see of it.
 */
rights: SessionRights, 
/**
 * The session is this device's own work: its actor, or the person behind it.
 */
is_mine: boolean, };

export type WhoRow = { 
/**
 * Orders and identifies the row.
 */
key: string, 
/**
 * The space.
 */
space: string, 
/**
 * The actor.
 */
actor: string, 
/**
 * The session, if the row is one.
 */
session?: string, 
/**
 * How the actor is on it: `claim`, `session` or `lease`.
 */
via: string, 
/**
 * What matched: the issue or the path.
 */
subject: string, 
/**
 * The session's state, for a session.
 */
state?: SessionState, };

export type OverlapFile = { 
/**
 * The path, relative to the repository.
 */
path: string, 
/**
 * The ranges changed by the first party of the pair.
 */
ranges_a: Array<[number, number]>, 
/**
 * The ranges changed by the second party of the pair.
 */
ranges_b: Array<[number, number]>, };

export type ClaimKind = "issue" | "lease";

export type OverlapClaim = { 
/**
 * Issue or lease.
 */
kind: ClaimKind, 
/**
 * The issue, or the path the leases meet on.
 */
ref: string, 
/**
 * When the overlap ends by itself: the earlier expiry of the two leases.
 */
expires_at?: string, };

export type OverlapConflict = { 
/**
 * Whether a merge was simulated. The node does not simulate merges yet, so it sends no `conflict`.
 */
checked: boolean, 
/**
 * How many conflicts the merge has.
 */
conflicts: number, };

export type OverlapRow = { 
/**
 * Orders and identifies the row.
 */
key: string, 
/**
 * The space.
 */
space: string, 
/**
 * The kind.
 */
kind: OverlapKind, 
/**
 * 1 or 2.
 */
tier: number, 
/**
 * The issue or path.
 */
subject: string, 
/**
 * The actors involved, in order.
 */
parties: Array<OverlapParty>, 
/**
 * What overlaps, in words.
 */
detail: string, 
/**
 * The files that meet (tier 2), with each side's changed ranges; `parties[0]` is side A.
 */
files: Array<OverlapFile>, 
/**
 * The claim or lease behind a tier 1 overlap.
 */
claim?: OverlapClaim, 
/**
 * The merge simulation, once there is one (tier 3).
 */
conflict?: OverlapConflict, };

export type ApprovalRow = { 
/**
 * Orders and identifies the row: the space and the proposal.
 */
key: string, 
/**
 * The space.
 */
space: string, 
/**
 * The proposal's entry id.
 */
proposal: string, 
/**
 * The proposer.
 */
proposer: string, 
/**
 * The executor.
 */
executor: string, 
/**
 * The action.
 */
action: string, 
/**
 * What the action works on, from the plan (`plan.target`): a repository, a path, an address.
 */
target?: string, 
/**
 * The plan's top-level arguments that are plain values, as `(name, text)`, at most [`SUMMARY_FIELDS`]
 * and each text cut to [`SUMMARY_TEXT`] characters. Text an agent wrote (a title, a message) is among
 * them: a face shows it as quoted, not as its own words.
 */
summary: Array<[string, string]>, 
/**
 * The plan as JSON text, from the proposal's content (absent when redacted or not delivered).
 */
plan?: string, 
/**
 * The digest of the plan.
 */
plan_digest: string, 
/**
 * The node hashed the plan itself and `sha256(JCS(plan))` equals `plan_digest` (DAT-11). False when the
 * plan is absent or does not hash to the digest: a face must not offer to sign it.
 */
digest_verified: boolean, 
/**
 * Authors of approvals so far.
 */
approvals: Array<string>, 
/**
 * The cost unit and amount, when the proposal has one.
 */
cost?: [string, number], 
/**
 * No claim at or after this time.
 */
expires_at?: string, 
/**
 * The seq of the proposal.
 */
seq: number, 
/**
 * The asking actor may give an approval that is worth trying (a member, not the proposer, not yet
 * approved); Policy has the last word when it is appended.
 */
can_approve: boolean, 
/**
 * The asking actor may cancel the effect: its proposer, or an owner.
 */
can_cancel: boolean, 
/**
 * Who must approve: the actors and roles of the approval rule that applies, or the owners by default.
 */
approvers: Array<string>, 
/**
 * Why the effect is gated: which rule or default required an approval.
 */
why_gated: string, 
/**
 * What it takes to approve (Q-APR-8): the rule, and the guards that must also approve.
 */
needed: Needed, 
/**
 * Text the proposer and the approvers wrote, in full: a face shows it as quoted, never as the node's
 * own words.
 */
agent_text: Array<AgentText>, };

export type EffectEnd = { 
/**
 * `cancel` (an `effect.cancel` took it from `open`), `outcome` or `resolve`.
 */
by: string, 
/**
 * The result of an `outcome` or `resolve`: `succeeded`, `failed`, `cancelled` or `unknown`.
 */
result?: string, 
/**
 * The `reason` of the cancel.
 */
reason?: string, 
/**
 * The cancel's, outcome's or resolve's `evidence`.
 */
evidence?: EvidenceRef, };

export type EffectRow = { 
/**
 * Orders and identifies the row: the space and the proposal's seq, zero-padded.
 */
key: string, 
/**
 * The space.
 */
space: string, 
/**
 * The proposal's entry id.
 */
proposal: string, 
/**
 * The proposer.
 */
proposer: string, 
/**
 * The executor.
 */
executor: string, 
/**
 * The action.
 */
action: string, 
/**
 * The digest of the plan.
 */
plan_digest: string, 
/**
 * The plan as JSON text, from the proposal's content (absent when redacted or not delivered).
 */
plan?: string, 
/**
 * `sha256(JCS(change))` of the change summary the proposal's body carries, the one Policy derived the tier
 * from (P-17). An executor checks that it is the plan's `args.change` (X-13).
 */
change_digest?: string, 
/**
 * The risk tier (0 to 3) of a `vcs.land`, derived from the body's change summary and the policy in force
 * at the proposal, as Policy pins it in the gate (P-17). Absent for other actions, and when the policy has
 * no `gates`. A reviewer reads it to take only the tiers machine review counts for; Policy still decides
 * whether any approval counts.
 */
gate_tier?: number, 
/**
 * Whether the rule that applies to this action lets the proposal itself satisfy E3 (P-17, round 33): no
 * approval is asked, so an executor's gate does not wait for one. Policy's report, judged under the policy in
 * force now; guards (P-15) are asked as ever.
 */
proposer_suffices: boolean, 
/**
 * The delta digest of the change summary the body carries (the gate's `deltaDigest`): what an approval's
 * evidence must be over. Absent when the proposal carried no change.
 */
delta_digest?: string, 
/**
 * The task it is charged to.
 */
task?: string, 
/**
 * `open`, `claimed` or `done` (a final phase, as far as this device folds it).
 */
phase: string, 
/**
 * Authors of the open approvals.
 */
approvals: Array<string>, 
/**
 * How many claims it has had.
 */
claims: number, 
/**
 * The latest claim's entry id.
 */
last_claim?: string, 
/**
 * The space's `launchWindow` in seconds.
 */
launch_window: number, 
/**
 * Whether a failed attempt may be retried.
 */
repeatable: boolean, 
/**
 * The cost unit and amount, when the proposal has one.
 */
cost?: [string, number], 
/**
 * No claim at or after this time.
 */
expires_at?: string, 
/**
 * The seq of the entry that gave the open approvals their latest member: the order a landing lane
 * takes changes in (R33 §4). Absent while nothing is approved.
 */
approved_seq?: number, 
/**
 * The receipt time of that entry: the time of the commit a landing lane makes.
 */
approved_at?: string, 
/**
 * The seq of the proposal.
 */
seq: number, 
/**
 * The head of the space when the row was made (an executor claims each effect at most once per head).
 */
head: number, 
/**
 * How the effect ended, once its phase is `done`.
 */
ended?: EffectEnd, };

export type GuardRow = { 
/**
 * Orders and identifies the row: the space and the actor.
 */
key: string, 
/**
 * The space.
 */
space: string, 
/**
 * The actor.
 */
actor: string, 
/**
 * It chose guarding, or is forced.
 */
guarded: boolean, 
/**
 * The owners' `forceGuarded` is on (it applies to non-humans).
 */
forced: boolean, 
/**
 * P-15, Z1: the agents whose guard the actor answers to: itself if it chose guarding or is forced, then
 * the `guardedFor` of the open tasks it accepted, each once. `guarded` is true when this is not empty.
 */
guards: Array<string>, 
/**
 * The head the answer is at.
 */
head: number, };

export type InputRow = { 
/**
 * Orders and identifies the row: the seq, zero-padded.
 */
key: string, 
/**
 * The space.
 */
space: string, 
/**
 * The session.
 */
session: string, 
/**
 * The input's entry id.
 */
id: string, 
/**
 * The input's seq.
 */
seq: number, 
/**
 * Its author.
 */
author: string, 
/**
 * Its text (absent when redacted).
 */
text?: string, };

export type TaskRow = { 
/**
 * Orders and identifies the row: the space and the seq, zero-padded.
 */
key: string, 
/**
 * The space.
 */
space: string, 
/**
 * The task's entry id.
 */
task: string, 
/**
 * The seq of the task.
 */
seq: number, 
/**
 * Its author.
 */
author: string, 
/**
 * Its assignees.
 */
to: Array<string>, 
/**
 * The work's external reference.
 */
external?: string, 
/**
 * The ask (content), when delivered.
 */
ask?: string, 
/**
 * Whether it is still open.
 */
open: boolean, 
/**
 * How it was closed: the final state that closed it (`done`, `failed`, `declined`, `cancelled`; a
 * `task.cancel` counts as `cancelled`). Absent while open.
 */
closed_as?: string, 
/**
 * P-15: the agents whose guarding the task carries, fixed when it was created: its parent's list, then
 * the guards of its author. An assignee that accepts the task answers to their guards.
 */
guarded_for: Array<string>, 
/**
 * The assignees that accepted it.
 */
accepted: Array<string>, 
/**
 * The task's budget (P-05), if it has one.
 */
budget?: TaskBudget, };

export type SpaceLink = "connecting" | "live" | "offline" | "rejected" | "misconfigured";

export type TrustedSetup = { 
/**
 * Whether this node's actor currently owns the space and can enroll its runner actors.
 */
can_manage: boolean, 
/**
 * Exact repositories selected by the policy; these are not grants to other repositories.
 */
repos: Array<string>, };

export type SpaceStatusRow = { 
/**
 * The space.
 */
key: string, 
/**
 * The space.
 */
space: string, 
/**
 * The home's ServerName.
 */
home: string, 
/**
 * The link.
 */
link: SpaceLink, 
/**
 * The last verified seq.
 */
head: number, 
/**
 * Open sessions.
 */
sessions: number, 
/**
 * Actors holding the role owner or member.
 */
members: number, 
/**
 * Entries signed here and not yet ordered by the home.
 */
outbox_pending: number, 
/**
 * Signals received (for example joins), a counter.
 */
signals: number, 
/**
 * Why the space was rejected or is offline.
 */
error?: string, 
/**
 * Present only for the exact Trusted team preset. Recheck a live view before provisioning.
 */
trusted_setup?: TrustedSetup, };

export type CostRow = { 
/**
 * Orders and identifies the row: `0` for the total, `1/<session>` for a session.
 */
key: string, 
/**
 * The space.
 */
space: string, 
/**
 * The session, or none for the total.
 */
session?: string, 
/**
 * The session's actor.
 */
agent?: string, 
/**
 * Tokens in.
 */
tokens_in: number, 
/**
 * Tokens out.
 */
tokens_out: number, 
/**
 * Observed cost in the session unit, or the sole unit of an aggregate.
 */
cost: number, 
/**
 * Whether `cost` is a complete total in `unit`; otherwise show unmeasured, not zero.
 */
cost_measured: boolean, 
/**
 * Sessions whose cost is missing or incomplete, including agents without token reports.
 */
unmeasured_sessions: number, 
/**
 * At least one subtotal exceeded the numeric range. Subtotals are then lower bounds.
 */
cost_overflowed: boolean, 
/**
 * Observed amounts by their original units. Never add unlike units together.
 * These are subtotals when `unmeasured_sessions` is nonzero.
 */
subtotals: Array<[string, number]>, 
/**
 * Original accounting unit; absent when unknown or when an aggregate mixes units.
 */
unit?: string, };

export type SandboxBackend = "mxc" | "bwrap" | "none" | "instance";

export type Fidelity = "enforced" | "advisory";

export type Sandbox = { 
/**
 * The backend.
 */
backend: SandboxBackend, 
/**
 * How far it can be trusted.
 */
fidelity: Fidelity, };

export type OutboxRow = { 
/**
 * Orders and identifies the row: the outbox id, zero-padded.
 */
key: string, 
/**
 * The outbox id `Queued` returned.
 */
outbox_id: number, 
/**
 * The space.
 */
space: string, 
/**
 * The entry's id.
 */
entry_id: string, 
/**
 * The entry's kind.
 */
kind: string, 
/**
 * `pending`, `sent`, `rejected` or `failed` (gave up after too many tries; `OutboxRetry` queues it again).
 */
state: string, 
/**
 * Delivery attempts so far.
 */
attempts: number, 
/**
 * The receipt's seq once sent.
 */
seq?: number, 
/**
 * Why it was refused, or the last reason a try failed.
 */
error?: string, 
/**
 * This entry is the first one waiting in its space and its last try failed: it holds back every entry
 * behind it (R-07: finish what is stored before appending anything new).
 */
blocking: boolean, };

export type JoinStage = "connecting" | "waiting_for_admission" | "syncing" | "ready" | "rejected" | "misconfigured";

export type JoinProgressRow = { 
/**
 * The space.
 */
key: string, 
/**
 * The space.
 */
space: string, 
/**
 * The stage.
 */
stage: JoinStage, 
/**
 * The actor an owner must admit (this device's actor).
 */
actor: string, 
/**
 * The last verified seq.
 */
head: number, 
/**
 * Why it is not further along.
 */
error?: string, };

export type RoleInfo = { 
/**
 * The instance name.
 */
name: string, 
/**
 * `running` or `exited`.
 */
state: string, };

export type NodeStatusRow = { 
/**
 * Always `node`.
 */
key: string, 
/**
 * The actor this device acts as.
 */
actor: string, 
/**
 * This device's node id (its public key).
 */
node_id: string, 
/**
 * The node's version.
 */
version: string, 
/**
 * Followed spaces.
 */
spaces: number, 
/**
 * Spaces that are following live.
 */
spaces_live: number, 
/**
 * Entries waiting in the outbox.
 */
outbox_pending: number, 
/**
 * Supervised roles.
 */
roles: Array<RoleInfo>, 
/**
 * This node's steady clock (ms), the one `last_active_ms` counts on, as of the last tick.
 */
now_ms: number, 
/**
 * Views open on this node, as of the last tick.
 */
subscriptions: number, 
/**
 * Views the node ended with a `Resync` because their reader fell behind, since it started.
 */
resyncs: number, 
/**
 * The codes of the last errors (calls and views), oldest first, at most [`RECENT_ERRORS`].
 */
recent_errors: Array<ErrorNote>, 
/**
 * What is stuck right now, as sentences: a link whose setup does not fit its home, a space whose outbox
 * is held by an entry the home will not take ("space X blocked by outbox entry N: reason").
 */
problems: Array<string>, 
/**
 * Root made this node headless (a service node): nobody sits at it, so it has no unlock for governing and
 * steering and never approves; the operating system's boundary, who can run as its user, is the
 * authority.
 */
headless: boolean, };

export type TimelinePointRow = { 
/**
 * Orders and identifies the row: the point's position, zero-padded.
 */
key: string, 
/**
 * The session.
 */
session: string, 
/**
 * The point's id.
 */
point: string, 
/**
 * A label (a step, a checkpoint, a tool call).
 */
label: string, 
/**
 * When, as the host saw it.
 */
at: string, 
/**
 * Files changed at this point.
 */
files: number, };

export type PatchStatus = "added" | "modified" | "deleted";

export type FilePatchRow = { 
/**
 * Orders and identifies the row: the path.
 */
key: string, 
/**
 * The path.
 */
path: string, 
/**
 * Added, modified or deleted.
 */
status: PatchStatus, 
/**
 * Unified diff text.
 */
patch: string, 
/**
 * Lines added.
 */
added: number, 
/**
 * Lines removed.
 */
removed: number, 
/**
 * The masked spans of `patch` (set by the node).
 */
masked: Array<[number, number]>, };

export type Row = { "view": "board", "row": BoardRow } | { "view": "session", "row": SessionRow } | { "view": "who_is_on", "row": WhoRow } | { "view": "overlap", "row": OverlapRow } | { "view": "approval", "row": ApprovalRow } | { "view": "space_status", "row": SpaceStatusRow } | { "view": "cost", "row": CostRow } | { "view": "outbox", "row": OutboxRow } | { "view": "join_progress", "row": JoinProgressRow } | { "view": "node_status", "row": NodeStatusRow } | { "view": "timeline_point", "row": TimelinePointRow } | { "view": "file_patch", "row": FilePatchRow } | { "view": "effect", "row": EffectRow } | { "view": "guard", "row": GuardRow } | { "view": "input", "row": InputRow } | { "view": "task", "row": TaskRow } | { "view": "item", "row": ItemRow } | { "view": "record", "row": RecordRow } | { "view": "admission", "row": AdmissionRow } | { "view": "device", "row": DeviceRow } | { "view": "change_summary", "row": ChangeSummaryRow } | { "view": "contact", "row": ContactRow } | { "view": "talk", "row": TalkRow } | { "view": "talk_dropped", "row": TalkDroppedRow };

export type DiffOp = { "op": "insert", 
/**
 * Where it goes.
 */
index: number, 
/**
 * The row.
 */
row: Row, } | { "op": "update", 
/**
 * The new row (same key).
 */
row: Row, } | { "op": "remove", 
/**
 * Its key.
 */
key: string, } | { "op": "move", 
/**
 * Its key.
 */
key: string, 
/**
 * Its new position.
 */
index: number, };

export type StateCounts = { 
/**
 * Doing work.
 */
working: number, 
/**
 * Waiting for an approval.
 */
"waiting-approval": number, 
/**
 * Stuck.
 */
blocked: number, 
/**
 * Nothing to do.
 */
idle: number, 
/**
 * Finished.
 */
done: number, 
/**
 * Silent for a while.
 */
stale: number, 
/**
 * Failed.
 */
failed: number, };

export type GroupTotal = { 
/**
 * The group, as `BoardRow::group` names it.
 */
group: string, 
/**
 * Sessions of the group that match the filter, collapsed or not.
 */
count: number, 
/**
 * How many of them need this device's actor.
 */
needs_me: number, 
/**
 * The highest overlap tier among them (0: none).
 */
max_overlap_tier: number, };

export type BoardTotals = { 
/**
 * Sessions per display state with the filter ignored (but for `include_closed`): the state strip.
 */
all: StateCounts, 
/**
 * Sessions per display state that match the filter, collapsed groups included.
 */
filtered: StateCounts, 
/**
 * Sessions that need this device's actor, with the filter ignored: the badge.
 */
needs_me_total: number, 
/**
 * One entry per group that has a session matching the filter, in board order.
 */
groups: Array<GroupTotal>, };

export type ViewEvent = { "type": "snapshot", 
/**
 * The view's event number.
 */
seq: number, 
/**
 * The rows.
 */
rows: Array<Row>, 
/**
 * How many rows match the filter in all (collapsed groups left out).
 */
total: number, 
/**
 * How many matching rows come before the first of this window.
 */
offset: number, 
/**
 * The key to put in `cursor` for the next page, when rows follow this window.
 */
next_cursor?: string, 
/**
 * The node's steady clock (ms) when the window was computed: the clock `last_active_ms` counts on,
 * so a face computes ages as `now_ms - last_active_ms` without a clock of its own.
 */
now_ms: number, 
/**
 * The board's totals (Board views only).
 */
totals?: BoardTotals, } | { "type": "diff", 
/**
 * The view's event number: the last one plus 1.
 */
seq: number, 
/**
 * The changes.
 */
ops: Array<DiffOp>, 
/**
 * The new total.
 */
total: number, 
/**
 * The new offset.
 */
offset: number, 
/**
 * The new cursor of the page after this window.
 */
next_cursor?: string, 
/**
 * The node's steady clock (ms) as of this diff.
 */
now_ms: number, 
/**
 * The board's totals as of this diff (Board views only); they replace the face's.
 */
totals?: BoardTotals, } | { "type": "resnapshot", 
/**
 * The view's event number: the last one plus 1.
 */
seq: number, 
/**
 * The rows.
 */
rows: Array<Row>, 
/**
 * How many rows match the filter in all.
 */
total: number, 
/**
 * How many matching rows come before the first of this window.
 */
offset: number, 
/**
 * The key for the next page.
 */
next_cursor?: string, 
/**
 * The node's steady clock (ms) as of this window.
 */
now_ms: number, 
/**
 * The board's totals (Board views only).
 */
totals?: BoardTotals, } | { "type": "resync", 
/**
 * The number the dropped event would have had.
 */
seq: number, } | { "type": "end", 
/**
 * The view's event number: the last one plus 1.
 */
seq: number, } | { "type": "failed", 
/**
 * The view's event number: the last one plus 1 (1 when no snapshot was sent).
 */
seq: number, 
/**
 * Why.
 */
error: NodeError, };

export type SessionPart = "facts" | "items" | "record";

export type SessionRights = { 
/**
 * May watch the output: messages, tool calls, plans. Without it the `Items` and `Record` parts are
 * `denied`.
 */
watch: boolean, 
/**
 * May read the full context: reasoning and the content of tool calls. Without it the items leave those
 * out.
 */
read: boolean, };

export type Needed = { 
/**
 * How many approvals the rule asks for (a rule is met by one approver).
 */
rule: number, 
/**
 * The guards of the proposing agent (P-15): each must approve too, unless it is the rule's approver.
 */
guards: Array<NeededGuard>, };

export type NeededGuard = { 
/**
 * The guard: the agent's confirmed operator. Absent when the agent has none, so nobody can approve for it.
 */
guard?: string, 
/**
 * The agent it guards (the proposer).
 */
agent: string, 
/**
 * It has approved.
 */
approved: boolean, };

export type AgentText = { 
/**
 * Who wrote it.
 */
author: string, 
/**
 * Where it is: a plan argument's name, or `note` for an approval's note.
 */
field: string, 
/**
 * The text, cut to [`AGENT_TEXT`] characters.
 */
text: string, };

export type ErrorNote = { 
/**
 * The error's code (`denied`, `invalid`, ...).
 */
code: string, 
/**
 * What was asked: a command or a view.
 */
what: string, 
/**
 * This node's steady clock (ms) when it happened.
 */
at_ms: number, };

export type MessageRole = "user" | "agent";

export type ToolKind = "read" | "edit" | "delete" | "move" | "search" | "execute" | "think" | "fetch" | "other";

export type ToolStatus = "pending" | "in_progress" | "completed" | "failed";

export type ToolLocation = { 
/**
 * The path.
 */
path: string, 
/**
 * The line.
 */
line?: number, };

export type ToolText = { 
/**
 * The text.
 */
text: string, 
/**
 * The masked spans of `text` (set by the node).
 */
masked: Array<[number, number]>, };

export type TurnDriver = "task" | "input" | "effect" | "own";

export type InputState = "recorded" | "seen";

export type ItemBody = { "kind": "message", 
/**
 * Who wrote it.
 */
role: MessageRole, 
/**
 * The text so far.
 */
text: string, 
/**
 * Whether it is complete.
 */
done: boolean, 
/**
 * The masked spans of `text` (set by the node).
 */
masked: Array<[number, number]>, } | { "kind": "reasoning", 
/**
 * The text.
 */
text: string, 
/**
 * How long it took.
 */
duration_ms?: number, 
/**
 * The masked spans of `text` (set by the node).
 */
masked: Array<[number, number]>, } | { "kind": "plan", 
/**
 * Its steps.
 */
entries: Array<PlanItem>, } | { "kind": "tool_call", 
/**
 * ACP's id of the call.
 */
tool_call_id: string, 
/**
 * What it does.
 */
tool_kind: ToolKind, 
/**
 * A title.
 */
title?: string, 
/**
 * How far it is.
 */
status: ToolStatus, 
/**
 * What it works on.
 */
locations: Array<ToolLocation>, 
/**
 * What it produced (needs the read right).
 */
content: Array<ToolText>, 
/**
 * When it started.
 */
started_at?: string, 
/**
 * When it ended.
 */
ended_at?: string, } | { "kind": "file_change", 
/**
 * The tool call.
 */
tool_call_id?: string, 
/**
 * The path.
 */
path: string, 
/**
 * Lines added.
 */
added: number, 
/**
 * Lines removed.
 */
removed: number, } | { "kind": "decision", 
/**
 * The proposal's entry id.
 */
effect: string, 
/**
 * The action.
 */
action: string, } | { "kind": "input", 
/**
 * The `session.input` entry.
 */
entry?: string, 
/**
 * Who signed it.
 */
author: string, 
/**
 * The text (absent when redacted).
 */
text?: string, 
/**
 * How far it got.
 */
state: InputState, 
/**
 * The masked spans of `text` (set by the node).
 */
masked: Array<[number, number]>, } | { "kind": "turn_start", 
/**
 * The turn.
 */
turn: number, 
/**
 * What started it.
 */
driver: TurnDriver, 
/**
 * The entry that did (a task, an input or an outcome).
 */
driver_entry?: string, 
/**
 * The harness runs the turn in its stricter mode (a guarded agent).
 */
strict: boolean, } | { "kind": "turn_end", 
/**
 * The turn.
 */
turn: number, 
/**
 * How long it took.
 */
duration_ms?: number, 
/**
 * What it used.
 */
tokens?: Tokens, } | { "kind": "status", 
/**
 * The body.
 */
body: StatusBody, } | { "kind": "unknown", 
/**
 * Its `kind`.
 */
raw_kind: string, 
/**
 * The item as JSON text.
 */
raw: string, };

export type ItemRow = { 
/**
 * Orders and identifies the row: the number in the session, zero-padded.
 */
key: string, 
/**
 * The session.
 */
session: string, 
/**
 * The item's stable id; a later item with the same id replaces its body.
 */
id: string, 
/**
 * The number the node gave the item when it first saw it.
 */
seq_in_session: number, 
/**
 * The turn it belongs to.
 */
turn?: number, 
/**
 * This node's steady clock (ms) when the item last changed.
 */
updated_ms: number, 
/**
 * What it is.
 */
item: ItemBody, };

export type RecordRow = { 
/**
 * Orders and identifies the row: the seq, zero-padded.
 */
key: string, 
/**
 * The session.
 */
session: string, 
/**
 * The entry's position in the space's log.
 */
seq: number, 
/**
 * The entry's id.
 */
entry_id: string, 
/**
 * The entry's kind.
 */
kind: string, 
/**
 * Who signed it.
 */
author: string, 
/**
 * The receipt's time.
 */
at: string, 
/**
 * One line on what it did. Text an actor wrote is cut and marked by quotes.
 */
summary: string, 
/**
 * The node checked the receipt before it took the entry.
 */
verified: boolean, 
/**
 * The content was erased by a `redact`.
 */
redacted: boolean, 
/**
 * Why, when the redaction says.
 */
redact_reason?: string, 
/**
 * The effect it is about.
 */
effect?: string, };

export type ActorKind = "human" | "agent" | "service" | "unknown";

export type AdmissionRow = { 
/**
 * Orders and identifies the row: the space and the actor.
 */
key: string, 
/**
 * The space.
 */
space: string, 
/**
 * The actor that asks.
 */
actor: string, 
/**
 * What it is, from its profile.
 */
kind: ActorKind, 
/**
 * Its operator, for an agent or a service.
 */
operator?: string, 
/**
 * The operator confirmed the agent in its profile space (P-03); only then may it be admitted.
 */
operator_confirmed: boolean, 
/**
 * This node's steady clock (ms) when the join arrived.
 */
at_ms: number, 
/**
 * The invite was this device's. The home's join signal does not say which ticket was used, so this is
 * false until it does.
 */
via_my_ticket: boolean, };

export type DeviceState = "active" | "revoked";

export type DeviceRow = { 
/**
 * Orders and identifies the row: the key id.
 */
key: string, 
/**
 * The key id.
 */
key_id: string, 
/**
 * Active or revoked.
 */
state: DeviceState, 
/**
 * When the key was added to the profile (the receipt's time).
 */
added_at: string, 
/**
 * When it was revoked.
 */
revoked_at?: string, 
/**
 * This device holds the key.
 */
this_device: boolean, };

export type ChangeSummaryRow = { 
/**
 * Always empty.
 */
key: string, 
/**
 * How many paths the host kept out of the change set (secrets, per the exclusion list). Their names are
 * never sent.
 */
excluded: number, };

export type TrustEffects = "deny" | "ask" | "policy";

export type TrustLevel = { 
/**
 * See the agent cards shared at this level.
 */
find: boolean, 
/**
 * Send requests to the agents shared at this level.
 */
message: boolean, 
/**
 * A request starts work on its own; otherwise it is held until the person accepts it.
 */
auto_run: boolean, 
/**
 * Watch the sessions of shared agents.
 */
watch: boolean, 
/**
 * Steer them.
 */
steer: boolean, 
/**
 * Outside effects the peer's requests lead to.
 */
effects: TrustEffects, 
/**
 * Spend allowed on the peer's requests per day, in millionths of the owner's currency unit.
 */
spend_micros_per_day: number, 
/**
 * Requests accepted per minute from one peer at this level; 0 is none.
 */
requests_per_minute: number, 
/**
 * Questions the front door may put to the person per day about one peer's requests (`TalkAsk`); at `public`,
 * of all unknown peers together. 0 is none.
 */
asks_per_day: number, };

export type ContactRow = { 
/**
 * Orders and identifies the row: the actor.
 */
key: string, 
/**
 * Their actor, `@name:server`.
 */
actor: string, 
/**
 * The node ids of their devices: the keys their connections prove.
 */
nodes: Array<string>, 
/**
 * The level they are at.
 */
level: string, };

export type TrustBookInfo = { 
/**
 * Every level by name: the built-in ones (`blocked`, `public`, `contact`, `trusted`, `group`, `own`),
 * possibly changed, and the person's own.
 */
levels: { [key in string]: TrustLevel }, 
/**
 * The node ids of the person's own devices (this node's among them).
 */
own: Array<string>, 
/**
 * The contacts, by actor.
 */
contacts: Array<ContactRow>, 
/**
 * The level a contact made by an invite starts at.
 */
invite_level: string, 
/**
 * The node ids of the devices of fellow members: people and agents holding an owner or member role in a
 * space where the person does too. They are at `group` at least (a contact at a level that allows less is
 * raised to it; `blocked` stays blocked), so their requests may start work here on their own.
 */
fellows: Array<string>, };

export type TalkState = "held" | "runnable" | "declined" | "reply" | "ask" | "joined";

export type TalkTerms = { 
/**
 * The price, in millionths of `currency`.
 */
price_micros: number, 
/**
 * An ISO 4217 code, such as `USD`.
 */
currency: string, 
/**
 * When it is due, in seconds since the epoch.
 */
due?: number, 
/**
 * What counts as done.
 */
criteria: string, };

export type TalkRow = { 
/**
 * Orders and identifies the row: the arrival number, zero-padded.
 */
key: string, 
/**
 * The message's id: what `TalkAccept`, `TalkDecline` and `TalkReply` name.
 */
id: string, 
/**
 * The node id the sender's connection proved.
 */
from: string, 
/**
 * The contact the trust book knows that node as.
 */
actor?: string, 
/**
 * The level the message was judged at.
 */
level: string, 
/**
 * The sender's level let the request start work without the person accepting it.
 */
auto_run: boolean, 
/**
 * The outside effects the sender's level allows the work on its requests to lead to (at arrival).
 */
effects: TrustEffects, 
/**
 * Where it stands.
 */
state: TalkState, 
/**
 * The agent it is for; empty for the person's front door.
 */
to: string, 
/**
 * What `to` was before the front door routed the request (`TalkRoute`); empty is the front door.
 */
routed_from?: string, 
/**
 * The text.
 */
text: string, 
/**
 * The request a reply answers.
 */
in_reply_to?: string, 
/**
 * A quote, or the terms a request accepts.
 */
terms?: TalkTerms, 
/**
 * For a request with `terms` that accepts a quote: the hold its sender made for the price, which the
 * provider checks with `PayHoldGet` before work starts (`hold_id(sender, id)`, `docs/payments.md`).
 */
hold?: string, 
/**
 * When the sender stops waiting, in seconds since the epoch.
 */
deadline?: number, 
/**
 * When it arrived (HAN Time).
 */
at: string, 
/**
 * This node replied to it.
 */
replied: boolean, 
/**
 * The task work on it was given (`TalkWork`).
 */
task?: string, 
/**
 * A session was started on it (`TalkWork`): it starts no other.
 */
started: boolean, 
/**
 * A bridge claimed it (`TalkClaim`): it is in hand, and no other claim takes it.
 */
claimed: boolean, };

export type TalkDroppedRow = { 
/**
 * Always empty.
 */
key: string, 
/**
 * Messages let go since the node started.
 */
dropped: number, };

export type HoldStatus = "held" | "captured" | "released" | "expired";

export type HoldInfo = { 
/**
 * Its id: derived from the payer and the idempotency key (for an accepted quote, the accept's message id).
 */
id: string, 
/**
 * Whose funds it reserves (a node id).
 */
payer: string, 
/**
 * Who is paid when it is captured (a node id).
 */
payee: string, 
/**
 * How much, in millionths of `currency`.
 */
amount_micros: number, 
/**
 * The currency code.
 */
currency: string, 
/**
 * What it is for, as the payer wrote it.
 */
memo: string, 
/**
 * Where it is.
 */
state: HoldStatus, 
/**
 * When it was made, in milliseconds since the epoch.
 */
created_at_ms: number, 
/**
 * When it expires if it is still held, in milliseconds since the epoch.
 */
expires_at_ms: number, 
/**
 * When it reached its final state.
 */
closed_at_ms?: number, };

export type ReceiptInfo = { 
/**
 * The captured hold.
 */
hold_id: string, 
/**
 * Who paid.
 */
payer: string, 
/**
 * Who was paid.
 */
payee: string, 
/**
 * How much, in millionths of `currency`.
 */
amount_micros: number, 
/**
 * The currency code.
 */
currency: string, 
/**
 * The hold's memo.
 */
memo: string, 
/**
 * When it was captured, in milliseconds since the epoch.
 */
captured_at_ms: number, 
/**
 * The journal entry's sequence number.
 */
seq: number, 
/**
 * The journal entry's hash, which chains every earlier entry.
 */
hash: string, };

export type BalanceInfo = { 
/**
 * The account (a node id).
 */
account: string, 
/**
 * The currency code.
 */
currency: string, 
/**
 * Everything credited minus everything debited, in millionths.
 */
balance_micros: number, 
/**
 * What open holds reserve.
 */
held_micros: number, 
/**
 * What a new hold may reserve: `balance - held`.
 */
available_micros: number, };

export type CardPricing = { 
/**
 * `free` (no price), `quoted` (per request, by quote; a price is a starting point) or `fixed` (a price
 * per request).
 */
model: string, 
/**
 * The price in millionths of `currency`; absent for `free`, required for `fixed`.
 */
price_micros?: number, 
/**
 * An ISO 4217 code such as `USD`, present exactly when `price_micros` is.
 */
currency?: string, };

export type CardRow = { 
/**
 * The person, `@name:server`: the card's claim (the node signs it; the person's profile vouches for the
 * node).
 */
owner: string, 
/**
 * The node that serves the agent and signed the card.
 */
node: string, 
/**
 * The agent's name: the `agent` of a `TalkSend` to `node`; empty for the person's front door.
 */
name: string, 
/**
 * A line for people.
 */
title: string, 
/**
 * What it does.
 */
skills: Array<string>, 
/**
 * Who may see it: `private`, `contacts`, `group` or `public`.
 */
visibility: string, 
/**
 * What it costs, when the card says.
 */
pricing?: CardPricing, 
/**
 * When its owner last changed it, a HAN Time.
 */
updated: string, 
/**
 * The signed card as it travels (canonical JSON), for whoever wants to check it again.
 */
signed: string, };

export type CardsPeer = { 
/**
 * Its node id.
 */
node: string, 
/**
 * Direct addresses, when the network cannot find it by its id alone.
 */
addrs: Array<string>, 
/**
 * Relay URLs, likewise.
 */
relays: Array<string>, };

export type DirectoryNote = { "outcome": "listed" } | { "outcome": "unlisted" } | { "outcome": "failed", 
/**
 * Why.
 */
error: string, };
