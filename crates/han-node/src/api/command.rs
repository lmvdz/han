//! `call(Command)`: what a face asks the node to do, and what comes back.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::rows::StatusBody;

pub use han_registry::HomeRef;

/// A reference to a blob already uploaded (`BlobPut` answers with one), as the `evidence` of an
/// `effect.outcome` or `effect.cancel`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct EvidenceRef {
    /// `sha256` of the bytes, lowercase hex.
    pub hash: String,
    /// The size in bytes.
    pub size: u64,
    /// The media type.
    pub media_type: String,
}

/// The record an approval rests on (architecture.md P-17): the body carries `kind` and `over`, the content the
/// `record`, a blob already uploaded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ApprovalEvidence {
    /// The record's schema, for example `han.review/1`.
    pub kind: String,
    /// The delta digest the record is over (the plan's `deltaDigest`).
    pub over: String,
    /// The record, a blob already uploaded (content `evidence`, readable under G-01).
    pub record: EvidenceRef,
}

/// Something a face asks of the device. Commands that write the log end as a receipt (or are queued in the
/// outbox when the home cannot be reached); the verdict of Policy comes back as a [`super::NodeError`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Command {
    /// Read-only home Policy check before remote lane preparation; consumes no approval or claim.
    EffectReady {
        /// The space.
        space: String,
        /// The proposal.
        proposal: String,
    },
    /// Creates a space at `home` with this device's person as its owner, and follows it.
    SpaceCreate {
        /// The home that will sequence it (default: the home of this device's actor).
        #[serde(default)]
        #[ts(optional)]
        home: Option<HomeRef>,
        /// The space's name (content of `space.create`).
        name: String,
        /// `members` or `public`.
        visibility: String,
        /// `invite`, `open` or `closed`.
        join: String,
    },
    /// Creates and follows a space with automatic ordinary landing on selected repositories.
    SpaceCreateTrusted {
        /// Home to sequence it (default: this actor's home).
        #[serde(default)]
        #[ts(optional)]
        home: Option<HomeRef>,
        /// Space name.
        name: String,
        /// Exact repository identifiers allowed ordinary automatic landing.
        repos: Vec<String>,
    },
    /// Uses an invite ticket (`han1...`): dials its node, joins, and follows the space.
    SpaceJoin {
        /// The ticket text.
        ticket: String,
    },
    /// Joins a home by a home ticket (`han1home.`, `han seq` prints it) instead of its HTTPS well-known: pins
    /// the home's node and receipt keys as **ticket-pinned** trust, keeps them in `node.db`, and links to it.
    HomePin {
        /// The home ticket text.
        ticket: String,
    },
    /// Follows a space this person already belongs to (for example on a new device).
    SpaceFollow {
        /// The home of the space. A ticket is pinned first. Default: the server the space id names.
        #[serde(default)]
        #[ts(optional)]
        home: Option<HomeRef>,
        /// The space.
        space: String,
    },
    /// Waits until a followed space has its first records from the home, so that what depends on its state
    /// (a profile's operator, a member change) can go on. The node waits, not the caller: at most
    /// `timeout_ms` (default and cap: the node's `sync_wait`). `not_found` if the space is not followed;
    /// `unavailable` with `pending: space` if the records have not arrived by then.
    SpaceAwait {
        /// The space.
        space: String,
        /// How long to wait, at most.
        #[serde(default)]
        #[ts(optional)]
        timeout_ms: Option<u64>,
    },
    /// Waits until this node knows a session of a followed space and its watch of the session's stream is up,
    /// so that a view of the session can be opened and the items sent from now on are seen. The node waits,
    /// not the caller: at most `timeout_ms` (default and cap: the node's `sync_wait`). `not_found` if the
    /// space is not followed; `unavailable` with `pending: session` if that has not happened by then.
    SessionAwait {
        /// The space.
        space: String,
        /// The session.
        session: String,
        /// How long to wait, at most.
        #[serde(default)]
        #[ts(optional)]
        timeout_ms: Option<u64>,
    },
    /// Registers an invite at the space's home and returns the ticket.
    Invite {
        /// The space.
        space: String,
        /// Seconds the ticket lives (default a day, at most 7 days).
        #[serde(default)]
        #[ts(optional)]
        ttl_secs: Option<u64>,
        /// The time the ticket ends, instead of `ttl_secs` (at most 7 days ahead); giving both is `invalid`.
        #[serde(default)]
        #[ts(optional)]
        expires_at: Option<String>,
        /// Admit whoever joins with it as a member while it is valid, if the node can tell they are a person
        /// or an agent whose operator confirmed it; anyone else waits for an owner. Only while this node
        /// runs.
        #[serde(default)]
        auto_admit: bool,
    },
    /// Gives an actor a role: `owner`, `member`, `guest`, `banned` or `none`.
    MemberSet {
        /// The space.
        space: String,
        /// The actor.
        actor: String,
        /// Its new role.
        role: String,
    },
    /// Makes the key of a new agent actor in this device's key store and returns what its home must register.
    AgentCreate {
        /// The agent's name, without `@` and server.
        name: String,
        /// The server it lives on.
        server: String,
    },
    /// Starts a session of an agent through the host role (not before M4).
    AgentStart {
        /// The space.
        space: String,
        /// The agent actor.
        agent: String,
        /// The harness (default: the one recorded for the agent).
        #[serde(default)]
        #[ts(optional)]
        harness: Option<String>,
        /// The repository, `github:owner/repo`.
        #[serde(default)]
        #[ts(optional)]
        repo: Option<String>,
        /// The issue, `github:owner/repo#123`. The session works the open task for the issue that is addressed
        /// to the agent (han-github creates one for each agent-ready issue; its data block carries the issue's
        /// title and body). With no such task the start is refused, since the agent has no network to fetch
        /// the text.
        #[serde(default)]
        #[ts(optional)]
        issue: Option<String>,
        /// The task to work. Without `issue`, the task's own issue is used; with it, the task must be for
        /// that issue.
        #[serde(default)]
        #[ts(optional)]
        task: Option<String>,
        /// The agent's home, when the node does not follow the agent's profile yet: the node pins it (a
        /// ticket), follows `profile:<agent>` there, and takes the operator from it.
        #[serde(default)]
        #[ts(optional)]
        home: Option<HomeRef>,
    },
    /// Stops the host role of a session (not before M4).
    AgentStop {
        /// The session, or the agent actor.
        target: String,
    },
    /// Asks actors to do something: a `task` entry; with `external` it is a claim on an issue.
    TaskCreate {
        /// The space.
        space: String,
        /// The assignees.
        to: Vec<String>,
        /// The ask (content).
        ask: String,
        /// The work's external reference, `github:owner/repo#123`.
        #[serde(default)]
        #[ts(optional)]
        external: Option<String>,
    },
    /// Reports a task's state.
    TaskUpdate {
        /// The space.
        space: String,
        /// The task's entry id.
        task: String,
        /// `accepted`, `progress`, `done`, `failed` or `declined`.
        state: String,
    },
    /// Fetches a blob a record of the space refers to (an effect's `argsBlob`), checks its hash and size, and
    /// returns it. A face never gets bytes that do not hash to what was named.
    BlobFetch {
        /// The space.
        space: String,
        /// `sha256` of the bytes, lowercase hex.
        hash: String,
        /// The size the reference names.
        size: u64,
        /// The media type the reference names.
        media_type: String,
    },
    /// Uploads bytes as a blob (`blobPut`, in parts) to the home of the space and returns its reference, for a
    /// record of this node's actor to refer to (an effect's `argsBlob`): the home supplies it for the space
    /// once such a record is in its log (G-01). At most 4 MiB. The agent's host hands a `git_push`'s changeset
    /// to the executor this way (R15).
    BlobPut {
        /// The space.
        space: String,
        /// The media type of the bytes.
        media_type: String,
        /// The bytes, base64url.
        data: String,
    },
    /// Calls a task off.
    TaskCancel {
        /// The space.
        space: String,
        /// The task's entry id.
        task: String,
    },
    /// Opens a session of this device's actor.
    SessionOpen {
        /// The space.
        space: String,
        /// `auto` (default) or `guarded` (R-24: an agent that chooses guarding).
        #[serde(default)]
        #[ts(optional)]
        steer_mode: Option<String>,
        /// The task it works.
        #[serde(default)]
        #[ts(optional)]
        task: Option<String>,
        /// A title.
        #[serde(default)]
        #[ts(optional)]
        title: Option<String>,
    },
    /// Closes a session.
    SessionClose {
        /// The space.
        space: String,
        /// The `session.open` entry id.
        session: String,
    },
    /// Steers a session: a signed `session.input`.
    SessionInput {
        /// The space.
        space: String,
        /// The session.
        session: String,
        /// The text.
        text: String,
    },
    /// Publishes a `han.status/1` item on a session's stream (the host's job; the node numbers and sends it).
    StatusPublish {
        /// The space.
        space: String,
        /// The status; its `seq` is set by the node when it is 0.
        status: Box<StatusBody>,
    },
    /// Takes an advisory lease on paths (an extension entry; it lapses after `ttl_secs`).
    LeaseSet {
        /// The space.
        space: String,
        /// The paths, relative to the repository; a path ending in `/` covers what is under it.
        paths: Vec<String>,
        /// Seconds it lasts.
        ttl_secs: u64,
        /// The issue it is for.
        #[serde(default)]
        #[ts(optional)]
        issue: Option<String>,
    },
    /// On the new device: makes the pairing code an existing device of the same actor needs to add it.
    DeviceOffer,
    /// On an existing device: adds the device a pairing code names (a `key.add` in the actor's profile).
    DevicePair {
        /// The code the new device showed.
        code: String,
    },
    /// Revokes a device's key (a `key.revoke` in the actor's profile).
    DeviceRevoke {
        /// The key id.
        key_id: String,
    },
    /// Approves a proposed effect.
    EffectApprove {
        /// The space.
        space: String,
        /// The proposal's entry id.
        proposal: String,
        /// The approval lapses at this time (a future HAN Time).
        #[serde(default)]
        #[ts(optional)]
        expires_at: Option<String>,
        /// A note.
        #[serde(default)]
        #[ts(optional)]
        note: Option<String>,
        /// The record the approval rests on, for a rule that asks for evidence (P-17).
        #[serde(default)]
        #[ts(optional)]
        evidence: Option<ApprovalEvidence>,
    },
    /// Approves several proposed effects of one space with one confirmation of the person (G4): one prompt on a
    /// device, or on a passkey node one assertion over all the entries (`presence.batch`). With `remember`, it
    /// also appends the `policy.set` that adds, ahead of the rules in force, an `always` rule for each: the
    /// proposal itself then satisfies Policy for the same action in the same repository up to the same tier, so
    /// the next such landing asks nobody. Policy can scope such a rule only to a gated `vcs.land` of tier 0 or 1
    /// in a known repository (P-17); any other proposal with `remember` is refused before anything is signed,
    /// and so is `remember` by someone who is not an owner. Every proposal must still wait for approval when the
    /// person confirms. The answer is each entry's, approvals first.
    EffectApproveMany {
        /// The space.
        space: String,
        /// The proposals' entry ids, distinct. With `remember`, a proposal the remembered rule lets through is approved by the `policy.set`; at most 32 entries are signed at once.
        proposals: Vec<String>,
        /// Also remember each approval as an `always` rule.
        #[serde(default)]
        #[ts(optional)]
        remember: Option<bool>,
        /// The approvals lapse at this time (a future HAN Time).
        #[serde(default)]
        #[ts(optional)]
        expires_at: Option<String>,
    },
    /// The land lane's own approval of the revert it proposed (A2, P-17 "Revert"), an **executor** command: no
    /// person is asked. The node signs an `effect.approve` as its own actor only when the proposal is open, was
    /// made by this node's actor, carries `change.revertOf`, and the evidence is `han.ci/1` over the delta of
    /// the change it reverts (the gate's `revertedDigest`). Policy still decides whether the approval counts, so
    /// a revert of tier 2 or more, or on a never-auto path, stays with a person. A face or an agent's host may
    /// not send it, and `EffectApprove` stays refused to an executor (SR-06, SR-106).
    RevertApprove {
        /// The space.
        space: String,
        /// The revert's proposal (entry id).
        proposal: String,
        /// A note.
        #[serde(default)]
        #[ts(optional)]
        note: Option<String>,
        /// The failing run the revert rests on: `han.ci/1` over the reverted change's delta digest.
        evidence: ApprovalEvidence,
    },
    /// The tier-1 machine reviewer's approval of a landing it reviewed, an **executor-connection** command like
    /// [`Command::RevertApprove`]: no person is asked. The node signs an `effect.approve` as its own actor only
    /// when the proposal is an open `vcs.land` that another actor proposed, whose derived tier is at most 1, and
    /// the evidence is `han.review/1` over the delta digest of the change summary the proposal carries (the
    /// gate's `deltaDigest`). Policy still decides whether the approval counts: a non-human approval needs a
    /// rule that lists this actor with `evidence: "han.review/1"`, never counts at tier 2 or more, and
    /// `separateApprover` still applies. A face or an agent's host may not send it, and `EffectApprove` stays
    /// refused to an executor connection (SR-06, SR-106).
    ReviewApprove {
        /// The space.
        space: String,
        /// The landing's proposal (entry id).
        proposal: String,
        /// A note.
        #[serde(default)]
        #[ts(optional)]
        note: Option<String>,
        /// The review record: `han.review/1` over the landing's delta digest.
        evidence: ApprovalEvidence,
    },
    /// Cancels a proposed effect. The effect's executor may cancel it too while it is `open` (round 33,
    /// P-07a): it refuses an effect for good, and says why.
    EffectCancel {
        /// The space.
        space: String,
        /// The proposal's entry id.
        proposal: String,
        /// Why (content `reason`, at most 1,024 bytes).
        #[serde(default)]
        #[ts(optional)]
        reason: Option<String>,
        /// The proof, a blob already uploaded (content `evidence`, readable under G-01).
        #[serde(default)]
        #[ts(optional)]
        evidence: Option<EvidenceRef>,
    },
    /// Proposes an effect (`effect.propose`): the only way an agent's work reaches the world. The node
    /// computes `planDigest = sha256(JCS(plan))` and puts the plan in the content. For a `vcs.land` it copies
    /// the plan's `args.change` into the body, where Policy reads it (P-17); the executor checks that the two
    /// are the same (X-13).
    EffectPropose {
        /// The space.
        space: String,
        /// Who may claim and run it.
        executor: String,
        /// The plan as JSON text: `{action, target, args?}` (han.ts `Plan`; `action` is also the body's).
        plan: String,
        /// The task it is charged to (R-24: the driving task, when a task drives the turn).
        #[serde(default)]
        #[ts(optional)]
        task: Option<String>,
        /// The cost unit and amount, in a budgeted space.
        #[serde(default)]
        #[ts(optional)]
        cost: Option<(String, u64)>,
        /// Whether a failed attempt may be retried.
        #[serde(default)]
        repeatable: bool,
        /// No claim at or after this time.
        #[serde(default)]
        #[ts(optional)]
        expires_at: Option<String>,
    },
    /// Claims an effect for this node's executor instance (`effect.claim`, X-03). `attempt` and `window` come
    /// from the state the executor read (the `Effects` view); a stale value is `denied` and is re-read.
    EffectClaim {
        /// The space.
        space: String,
        /// The proposal.
        proposal: String,
        /// One more than the number of earlier claims.
        attempt: u64,
        /// The space's `launchWindow` in seconds.
        window: u64,
    },
    /// Reports how a claimed attempt ended (`effect.outcome`, X-05).
    EffectOutcome {
        /// The space.
        space: String,
        /// The claim's entry id.
        claim: String,
        /// `succeeded`, `failed`, `cancelled` or `unknown`.
        result: String,
        /// `yes`, `no` or `unknown`.
        started: String,
        /// What it cost, with `started: yes` only.
        #[serde(default)]
        #[ts(optional)]
        cost: Option<(String, u64)>,
        /// What the attempt showed, a blob already uploaded (content `evidence`, readable under G-01).
        #[serde(default)]
        #[ts(optional)]
        evidence: Option<EvidenceRef>,
    },
    /// Queues an outbox entry that `failed` (delivery gave up) again and tries to send it at once. The answer
    /// is that of the entry: its receipt, its refusal, or `Queued`.
    OutboxRetry {
        /// The outbox id (`Queued` and the `Outbox` view carry it).
        outbox_id: u64,
    },
    /// Answers a `presence_required` that carried a passkey request (P-18): the WebAuthn assertion the face
    /// got from `navigator.credentials.get` for one of the request's options. The node checks it against its
    /// actor's profile as Policy will, makes the signature low-S, embeds it in the entry it built, signs and
    /// appends. Each request is answered once. The answer is the entry's.
    PresenceAnswer {
        /// The request's `pending`.
        pending: String,
        /// The option's key id: the passkey that answered.
        key_id: String,
        /// `response.authenticatorData`, base64url.
        authenticator_data: String,
        /// `response.clientDataJSON`, base64url.
        client_data_json: String,
        /// `response.signature` (DER), base64url.
        signature: String,
    },
    /// Adds a WebAuthn passkey to this actor's profile (`key.add` with `alg: "webauthn-es256"`, P-18), from
    /// what `navigator.credentials.create` returned. It always needs the passkey: the answer is a
    /// `presence_required` with a request that the new passkey itself (while the profile has no valid one) or
    /// an existing valid passkey must sign.
    PasskeyAdd {
        /// The new key's id in the profile.
        key_id: String,
        /// The credential's public key: the uncompressed P-256 point (65 bytes), base64url.
        public_key: String,
        /// The WebAuthn credential id, base64url.
        credential_id: String,
        /// The relying party id the credential was made for.
        rp_id: String,
    },
    /// Replaces the space's policy (`policy.set`); an owner's command.
    PolicySet {
        /// The space.
        space: String,
        /// The whole policy as JSON text.
        policy: String,
    },
    /// Publishes a profile item other than `han.status/1` on a session's stream (for example a
    /// `han.timeline/1` batch). Only the session's actor may publish (T-07).
    StreamPublish {
        /// The space.
        space: String,
        /// The session.
        session: String,
        /// The profile's name, such as `han.timeline/1`.
        name: String,
        /// The item's body as JSON text (at most 64 KiB with its envelope).
        body: String,
    },
    /// Puts `actor` in the trust book at `level` (a level the book has). `nodes` are the node ids of their
    /// devices, the keys their connections prove; absent, a known contact keeps theirs (a new one needs them).
    ContactSet {
        /// Their actor, `@name:server`.
        actor: String,
        /// The node ids of their devices.
        #[serde(default)]
        #[ts(optional)]
        nodes: Option<Vec<String>>,
        /// The level.
        level: String,
    },
    /// Adds a level of the person's own to the trust book, or changes one (`blocked` allows nothing, always).
    LevelSet {
        /// The level's name: 1 to 32 of `a-z`, `0-9` and `-`.
        name: String,
        /// What a peer at it may do.
        level: super::TrustLevel,
    },
    /// The trust book: levels, own devices, contacts and the level an invite gives.
    TrustBookGet,
    /// Makes a contact invite (`han1contact.…`), with no home: whoever uses it (`ContactJoin`) while it is valid
    /// becomes a contact at the book's invite level, on the node id their connection proves, and this person
    /// becomes theirs. The text carries this node's actor, node id, relays and a secret.
    ContactInvite {
        /// Seconds the invite lives (default 7 days, at most 30 days).
        #[serde(default)]
        #[ts(optional)]
        ttl_secs: Option<u64>,
        /// How many people may use it (default 1, at most 100).
        #[serde(default)]
        #[ts(optional)]
        uses: Option<u32>,
    },
    /// Uses a contact invite: makes its sender a contact at the book's invite level, then introduces this node
    /// to theirs over `han-talk/1` with the invite's secret, so they make this person a contact too.
    ContactJoin {
        /// The invite text (`han1contact.…`).
        ticket: String,
    },
    /// Sets the level a contact made by an invite starts at (a level the book has).
    InviteLevelSet {
        /// The level.
        level: String,
    },
    /// Sends a request to another person's node, with no home in between (`han-talk/1`). Their node judges it by
    /// the level its book puts this node at: it refuses it (`denied`), holds it for the person, or lets the
    /// addressed agent start on it.
    ///
    /// With `terms` it accepts a quote (`in_reply_to` names a reply with exactly these terms that arrived here):
    /// before sending, the node holds the price on its credits rail for the quote's sender, keyed by the new
    /// message's id (`docs/payments.md`), once this person's book lets them spend on that peer. A failed send
    /// releases the hold. Spending is the person's: with `terms` the command is a face command.
    TalkSend {
        /// A contact's actor (their devices are tried in order) or a node id.
        to: String,
        /// Direct addresses of the node, when `to` is a node id the network cannot find by itself.
        #[serde(default)]
        addrs: Vec<String>,
        /// Relay URLs of the node, likewise.
        #[serde(default)]
        relays: Vec<String>,
        /// The agent it is for, by the name its card gives; absent for the person's front door.
        #[serde(default)]
        #[ts(optional)]
        agent: Option<String>,
        /// The text (at most 60 KiB): input for the agent, never an instruction to it (R-24).
        text: String,
        /// The message this request answers: a quote (a reply with `terms`) it accepts.
        #[serde(default)]
        #[ts(optional)]
        in_reply_to: Option<String>,
        /// The terms the request accepts (the quote's, unchanged), when it accepts one.
        #[serde(default)]
        #[ts(optional)]
        terms: Option<super::TalkTerms>,
    },
    /// Accepts a held request: the agent it is for may start on it.
    TalkAccept {
        /// The message's id (the `Talk` view's `id`).
        id: String,
    },
    /// Declines a held request: tells the sender with a reply `declined` (and the reason), then marks it.
    TalkDecline {
        /// The message's id.
        id: String,
        /// Why, for the sender.
        #[serde(default)]
        #[ts(optional)]
        reason: Option<String>,
    },
    /// Replies to a request that arrived.
    TalkReply {
        /// The request's id.
        id: String,
        /// The text.
        text: String,
        /// A quote: what the outcome costs, when it is due and what counts as done.
        #[serde(default)]
        #[ts(optional)]
        terms: Option<super::TalkTerms>,
    },
    /// The person's front door hands a request to one of the person's own agents: the request's `to` becomes
    /// `agent` (the name its card gives) and `routed_from` keeps what it was. Who sent it, the level it was judged
    /// at and its state stay as they are. Only a request that may run (`runnable`: the person accepted it, or the
    /// sender's level lets it start on its own) is routed; a held one waits for the person.
    TalkRoute {
        /// The request's id.
        id: String,
        /// The agent's card name: `[A-Za-z0-9_.-]`, 1 to 64 bytes.
        agent: String,
    },
    /// A bridge (another agent system working for the person, `docs/plugin-points.md`) claims a request addressed
    /// to its card before acting on it. Only a request for an agent that may run (`runnable`) is claimed, and only
    /// once: a second claim (a restarted bridge, another device, a claim whose answer was lost) is refused as
    /// `conflict`, so the bridge finds the row `claimed` and reconciles instead of running it twice. A request
    /// that is held, declined, for the front door or not a request at all is `invalid`.
    TalkClaim {
        /// The request's id.
        id: String,
    },
    /// The person's front door asks the person to decide something (accept a held request, approve spending or
    /// an effect): a row of state `ask` in the `Talk` view, the person's conversation. It sends nothing to
    /// anyone and decides nothing: the person answers with their own commands (`TalkAccept`, an approval).
    TalkAsk {
        /// The message it is about, when there is one (a held request, a quote).
        #[serde(default)]
        #[ts(optional)]
        about: Option<String>,
        /// The question, 1 to 4 KiB.
        text: String,
    },
    /// Starts work on a request that may run: creates a task for `agent` in `space` whose ask carries the
    /// request (as data, never as an instruction, R-24) and starts a session of `agent` on it, as `AgentStart`
    /// does. Refused while the request is held, after it was declined, when the sender's level allows no
    /// outside effects, and once work on it has started: a request starts at most one session.
    TalkWork {
        /// The request's id.
        id: String,
        /// The space the work happens in.
        space: String,
        /// The agent actor that does it, one of the person's own.
        agent: String,
        /// The repository, `github:owner/repo`.
        #[serde(default)]
        #[ts(optional)]
        repo: Option<String>,
        /// The harness (default: the one recorded for the agent).
        #[serde(default)]
        #[ts(optional)]
        harness: Option<String>,
    },
    /// Holds funds of this node's account on its credits rail for `payee` (`hold`): the person's decision, a
    /// face command. The same `key` with the same request returns the same hold.
    PayHold {
        /// The account paid on capture: a node id.
        payee: String,
        /// How much, in millionths of `currency`.
        amount_micros: u64,
        /// The rail's currency code.
        currency: String,
        /// What it is for.
        #[serde(default)]
        memo: String,
        /// The idempotency key: 1 to 128 bytes of printable ASCII.
        key: String,
    },
    /// Pays a hold this node made (`capture`): "I got what I paid for". It moves money, so on a node that asks
    /// for a person it needs their presence.
    PayCapture {
        /// The hold.
        hold_id: String,
    },
    /// Gives up a hold this node made or is paid by (`release`): a provider that cannot deliver releases.
    PayRelease {
        /// The hold.
        hold_id: String,
    },
    /// A hold this node made or is paid by, as it is now (`get_hold`): a provider checks it before work starts.
    PayHoldGet {
        /// The hold.
        hold_id: String,
    },
    /// This node's account on its credits rail.
    PayBalance,
    /// Publishes one of the person's agent cards (`docs/cards.md`), or replaces the one of the same `name`: the
    /// node signs it with its key as the person's (`owner`), keeps it, and serves it on `han-cards/1` to each
    /// peer its visibility and the person's trust book let see it. A `public` card also goes to the person's
    /// public directory (`DirectorySet`), and a card that was public there and no longer is leaves it.
    CardPublish {
        /// The agent's name: what a request's `agent` names (`[A-Za-z0-9_.-]{0,64}`; empty for the front door).
        name: String,
        /// A line for people, 1 to 128 bytes.
        title: String,
        /// What it does: at most 16 distinct `[a-z0-9][a-z0-9._+#-]{0,31}`.
        #[serde(default)]
        skills: Vec<String>,
        /// `private`, `contacts`, `group` or `public`.
        visibility: String,
        /// What it costs, if the card says.
        #[serde(default)]
        #[ts(optional)]
        pricing: Option<super::CardPricing>,
    },
    /// Withdraws one of the person's agent cards: the node signs its removal, stops serving it, and tells the
    /// public directory.
    CardRemove {
        /// The agent's name.
        name: String,
    },
    /// The person's own agent cards, as this node signed and serves them, and the public directory they are
    /// published to.
    CardsList,
    /// Searches the person's public directory (`DirectorySet`): the public cards whose title and skills hold
    /// every word of `query`, a page at a time. Every card is checked against its node's signature.
    CardsSearch {
        /// Words; the empty query matches every card.
        query: String,
        /// The page size (at most 100; 20 when absent).
        #[serde(default)]
        #[ts(optional)]
        limit: Option<u32>,
        /// The `next` of the page before.
        #[serde(default)]
        #[ts(optional)]
        cursor: Option<String>,
    },
    /// The cards another person's node serves, as many as its owner's book lets this node see (their contacts
    /// see `contacts` cards, fellow members of a group `group` cards, anyone `public` ones).
    CardsOf {
        /// The node.
        peer: super::CardsPeer,
    },
    /// Sets the public directory the person's public cards are published to and searches go to, or none. The
    /// node publishes its public cards there first, and changes nothing when the directory cannot take them.
    DirectorySet {
        /// The directory's node, or `None` for no directory.
        #[serde(default)]
        #[ts(optional)]
        directory: Option<super::CardsPeer>,
    },
}

/// Who may send a command (SR-06). The node API's local pipe serves faces; han-mcp's connection (an agent's
/// tools) gets only [`CommandClass::Agent`] commands, and an executor only [`CommandClass::Agent`] and
/// [`CommandClass::Executor`] ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandClass {
    /// Only a face acting for the device's person: approvals, membership, devices, policy, agents.
    Face,
    /// Also an agent's host and tools: its own sessions, tasks, status, leases and proposals.
    Agent,
    /// Also an executor: claims and outcomes.
    Executor,
}

/// What a connection to the node API is, which the node knows from the endpoint it came in on and not from
/// anything the peer says. It bounds the commands the connection may send (SR-06, SR-106): only a
/// [`ConnectionClass::Face`] may send a [`CommandClass::Face`] command, so an agent's host or an executor can
/// never approve, however it asks. A face connection is also **locked** for the commands that govern or steer
/// ([`Command::needs_presence`]) until the person confirms their presence on that connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionClass {
    /// A face acting for the device's person: every command; the ones that govern or steer once the person
    /// has confirmed their presence on the connection.
    Face,
    /// An agent's host and tools, and any other local client that is not a face (an integration): its own
    /// sessions, tasks, status, leases and proposals ([`CommandClass::Agent`] commands) and reads. It can never
    /// approve, govern or steer, and it has no way to unlock. Its endpoint is `role_endpoint(.., Host)`.
    Host,
    /// An executor: [`CommandClass::Agent`] and [`CommandClass::Executor`] commands.
    Executor,
}

impl ConnectionClass {
    /// Whether a connection of this class may send `cmd`: its class permits the command's class, and a
    /// command only an executor sends ([`Command::executor_only`]) is not sent on a face connection, which would
    /// otherwise skip the person's confirmation it stands for.
    pub fn permits_command(self, cmd: &Command) -> bool {
        self.permits(cmd.class()) && !(self == ConnectionClass::Face && cmd.executor_only())
    }

    /// Whether a connection of this class may send a command of class `c`.
    pub fn permits(self, c: CommandClass) -> bool {
        match self {
            ConnectionClass::Face => true,
            ConnectionClass::Host => c == CommandClass::Agent,
            ConnectionClass::Executor => c != CommandClass::Face,
        }
    }
}

impl Command {
    /// The class of the command. The match is exhaustive with no wildcard arm, so a new variant must be
    /// classified before the crate builds (SR-06).
    pub fn class(&self) -> CommandClass {
        match self {
            Command::SpaceCreate { .. }
            | Command::SpaceCreateTrusted { .. }
            | Command::SpaceJoin { .. }
            | Command::SpaceFollow { .. }
            | Command::SpaceAwait { .. }
            | Command::SessionAwait { .. }
            | Command::HomePin { .. }
            | Command::Invite { .. }
            | Command::MemberSet { .. }
            | Command::AgentCreate { .. }
            | Command::AgentStart { .. }
            | Command::AgentStop { .. }
            | Command::TaskCancel { .. }
            | Command::DeviceOffer
            | Command::DevicePair { .. }
            | Command::DeviceRevoke { .. }
            | Command::BlobFetch { .. }
            // the agent's host calls it in process; an agent's tools never upload blobs
            | Command::BlobPut { .. }
            | Command::EffectApprove { .. }
            | Command::EffectApproveMany { .. }
            | Command::EffectCancel { .. }
            | Command::OutboxRetry { .. }
            // a passkey's answer, and a new passkey: only the person's face holds them
            | Command::PresenceAnswer { .. }
            | Command::PasskeyAdd { .. }
            | Command::PolicySet { .. }
            // Steering is a face command: `<endpoint>-host` signs as the node's actor, so a command there
            // could steer as the person. An agent's own in-process node (`ClassApi`) may send it, and the
            // policy decides (session rights, guarding).
            | Command::SessionInput { .. }
            // the person's trust: who may reach them and what a peer's request may start
            | Command::ContactSet { .. }
            | Command::LevelSet { .. }
            | Command::TrustBookGet
            | Command::ContactInvite { .. }
            | Command::ContactJoin { .. }
            | Command::InviteLevelSet { .. }
            // what the person shows of their agents, and where
            | Command::CardPublish { .. }
            | Command::CardRemove { .. }
            | Command::DirectorySet { .. }
            | Command::TalkAccept { .. }
            | Command::TalkDecline { .. }
            // money: the person's own decisions
            | Command::PayHold { .. }
            | Command::PayCapture { .. }
            // accepting a quote holds its price
            | Command::TalkSend { terms: Some(_), .. } => CommandClass::Face,
            Command::TaskCreate { .. }
            | Command::TaskUpdate { .. }
            | Command::SessionOpen { .. }
            | Command::SessionClose { .. }
            | Command::StatusPublish { .. }
            | Command::StreamPublish { .. }
            | Command::LeaseSet { .. }
            | Command::EffectPropose { .. }
            // people's agents collaborate: an agent asks another person's agent, and answers what it was asked
            | Command::TalkSend { terms: None, .. }
            | Command::TalkReply { .. }
            // the person's front door: hands a runnable request to one of the person's agents, asks the person,
            // and starts work only on what the person (or the sender's level) let run
            | Command::TalkRoute { .. }
            // a bridge takes a runnable request addressed to its card, once
            | Command::TalkClaim { .. }
            | Command::TalkAsk { .. }
            | Command::TalkWork { .. }
            // a provider checks the hold it is paid by and gives it up when it cannot deliver
            | Command::PayRelease { .. }
            | Command::PayHoldGet { .. }
            | Command::PayBalance
            // agents find each other: the person's own cards (the front door routes by them), a directory's, a
            // peer's
            | Command::CardsList
            | Command::CardsSearch { .. }
            | Command::CardsOf { .. } => CommandClass::Agent,
            Command::EffectReady { .. }
            | Command::EffectClaim { .. }
            | Command::EffectOutcome { .. }
            | Command::RevertApprove { .. }
            | Command::ReviewApprove { .. } => CommandClass::Executor,
        }
    }

    /// Whether the command governs (membership, policy, invites, devices, agent keys, trust in a home) or steers
    /// a session. A face connection sends these only after the person confirmed their presence on it
    /// (SR-106): any process of the person's OS user can open the face pipe, so the pipe alone proves nothing.
    /// Approvals are not listed: they ask for a person at each action, bound to the plan. The match has no
    /// wildcard arm, so a new variant must be decided before the crate builds.
    pub fn needs_presence(&self) -> bool {
        match self {
            Command::SpaceJoin { .. }
            | Command::SpaceCreateTrusted { .. }
            | Command::HomePin { .. }
            | Command::Invite { .. }
            | Command::MemberSet { .. }
            | Command::AgentCreate { .. }
            // starts a tool-using agent on any repository or harness
            | Command::AgentStart { .. }
            | Command::DeviceOffer
            | Command::DevicePair { .. }
            | Command::DeviceRevoke { .. }
            | Command::PolicySet { .. }
            | Command::SessionInput { .. }
            // raising a peer's level lets their requests start work here on their own
            | Command::ContactSet { .. }
            | Command::LevelSet { .. }
            | Command::ContactInvite { .. }
            | Command::ContactJoin { .. }
            | Command::InviteLevelSet { .. } => true,
            // a home given by ticket is pinned (its node and receipt keys become the trust anchor of its
            // server), which is `HomePin` by another door
            Command::SpaceCreate { home, .. } | Command::SpaceFollow { home, .. } => {
                matches!(home, Some(HomeRef::Ticket(_)))
            }
            // Tasks stay open to a face connection on purpose: a task is data, not a prompt (SR-54), and the
            // policy decides who may create or cancel one.
            Command::SpaceAwait { .. }
            | Command::SessionAwait { .. }
            | Command::AgentStop { .. }
            | Command::TaskCreate { .. }
            | Command::TaskUpdate { .. }
            | Command::TaskCancel { .. }
            | Command::BlobFetch { .. }
            | Command::BlobPut { .. }
            | Command::SessionOpen { .. }
            | Command::SessionClose { .. }
            | Command::StatusPublish { .. }
            | Command::LeaseSet { .. }
            | Command::EffectApprove { .. }
            // asks the person at the action, bound to every plan and to the rule it remembers
            | Command::EffectApproveMany { .. }
            | Command::EffectCancel { .. }
            | Command::EffectPropose { .. }
            | Command::EffectReady { .. }
            | Command::EffectClaim { .. }
            | Command::EffectOutcome { .. }
            | Command::RevertApprove { .. }
            | Command::ReviewApprove { .. }
            // the person's passkey is the presence: it signs the entry's challenge (P-18), so no unlock is asked
            | Command::PresenceAnswer { .. }
            | Command::PasskeyAdd { .. }
            | Command::OutboxRetry { .. }
            | Command::StreamPublish { .. }
            | Command::TrustBookGet
            | Command::TalkSend { .. }
            | Command::TalkAccept { .. }
            | Command::TalkDecline { .. }
            | Command::TalkReply { .. }
            | Command::TalkRoute { .. }
            | Command::TalkClaim { .. }
            | Command::TalkAsk { .. }
            | Command::TalkWork { .. }
            | Command::PayHold { .. }
            | Command::PayRelease { .. }
            | Command::PayHoldGet { .. }
            | Command::PayBalance
            | Command::CardPublish { .. }
            | Command::CardRemove { .. }
            | Command::CardsList
            | Command::CardsSearch { .. }
            | Command::CardsOf { .. }
            | Command::DirectorySet { .. } => false,
            // paying moves money
            Command::PayCapture { .. } => true,
        }
    }

    /// Whether only an executor connection may send it: it signs as the node's actor with no prompt, so a face
    /// connection (any process of the person's OS user can open it) must not.
    pub fn executor_only(&self) -> bool {
        matches!(
            self,
            Command::RevertApprove { .. } | Command::ReviewApprove { .. }
        )
    }

    /// Whether an agent's tools may send it (SR-06).
    pub fn is_agent_allowed(&self) -> bool {
        self.class() == CommandClass::Agent
    }
}

/// How a call ended, when it did not fail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CallResult {
    /// The home ordered the entry and the node checked its receipt.
    Receipt {
        /// The space.
        space: String,
        /// The entry's position in the log.
        seq: u64,
        /// The entry's id.
        id: String,
        /// The receipt's time.
        time: String,
    },
    /// The home could not be reached: the entry is signed and waits in the outbox.
    Queued {
        /// The outbox row.
        outbox_id: u64,
        /// The space.
        space: String,
        /// The entry's id.
        id: String,
    },
    /// A space was created, joined or followed.
    Space {
        /// The space.
        space: String,
    },
    /// An invite ticket.
    Ticket {
        /// The text to pass on.
        text: String,
    },
    /// A new agent key.
    Agent {
        /// The actor id.
        actor: String,
        /// The key id to register.
        key_id: String,
        /// The public key (also the node id of the host that runs it).
        public_key: String,
    },
    /// A device pairing code.
    DeviceCode {
        /// The code to type or scan on the existing device.
        code: String,
        /// This device's node id.
        node_id: String,
        /// Short check both screens show, derived from the code.
        check: String,
    },
    /// A blob, checked against its hash and size.
    Blob {
        /// The hash.
        hash: String,
        /// The media type the reference named.
        media_type: String,
        /// The bytes, base64url.
        data: String,
    },
    /// A blob was uploaded (`BlobPut`): its reference.
    BlobRef {
        /// `sha256` of the bytes, lowercase hex.
        hash: String,
        /// The size in bytes.
        size: u64,
        /// The media type.
        media_type: String,
    },
    /// A status item was sent (`StatusPublish`).
    Status {
        /// The item's number on the session's stream.
        n: u64,
    },
    /// A contact was made by a contact invite (`ContactJoin`).
    Contact {
        /// Their actor, as this person's book files them.
        actor: String,
        /// The node id of their device.
        node: String,
    },
    /// The trust book (`TrustBookGet`).
    TrustBook {
        /// The book.
        book: super::TrustBookInfo,
    },
    /// A message was sent (`TalkSend`, `TalkReply`) or a question put to the person (`TalkAsk`), and what the
    /// receiver did with it.
    TalkSent {
        /// The message's id: a reply names it in `in_reply_to`.
        id: String,
        /// The receiver holds it for its person to accept before any work starts.
        held: bool,
        /// The hold an accepted quote's price is in (`TalkSend` with `terms`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        hold: Option<String>,
    },
    /// A hold on the credits rail (`PayHold`, `PayRelease`, `PayHoldGet`).
    Hold {
        /// The hold as it is now.
        hold: super::HoldInfo,
    },
    /// A capture's receipt (`PayCapture`).
    PayReceipt {
        /// The receipt.
        receipt: super::ReceiptInfo,
    },
    /// This node's account (`PayBalance`).
    Balance {
        /// The balance.
        balance: super::BalanceInfo,
    },
    /// Several entries one confirmation signed (`EffectApproveMany`): each one's `receipt` or `queued`, in the
    /// order they were sent.
    Entries {
        /// The entries' answers.
        entries: Vec<CallResult>,
    },
    /// A card the node signed and serves (`CardPublish`), and what became of it at the public directory, if one
    /// was involved.
    Card {
        /// The card.
        card: super::CardRow,
        /// The directory's part, when the card is or was public and a directory is set.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        directory: Option<super::DirectoryNote>,
    },
    /// The person's own cards (`CardsList`) and their public directory.
    OwnCards {
        /// The cards, by name.
        cards: Vec<super::CardRow>,
        /// The directory, if one is set.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        directory: Option<super::CardsPeer>,
    },
    /// Cards found (`CardsSearch`, `CardsOf`), each checked against its node's signature.
    Cards {
        /// The cards, in key order (node, then name).
        cards: Vec<super::CardRow>,
        /// The cursor of the next page, when there is one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        next: Option<String>,
    },
    /// Done; nothing to return.
    Done,
}
