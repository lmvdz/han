//! The home: the section 4.1 pipeline over a [`Store`], a [`Clock`] and the fan-out.
//!
//! Each space has its own lock, held by its one writer for steps 2–10 of an append: that is the "one serial
//! transaction per space" of section 4.1, and appends to different spaces run side by side (their durable
//! writes too, as each space file has its own connection). Locks are taken in one order only:
//!
//! 1. a space's log ([`SpaceSlot::log`]), at most one at a time;
//! 2. the home's [`Inner`] (subscriptions, blobs, streams, keys, configuration), never held across a durable
//!    write of a record;
//! 3. leaves, held only to copy an `Arc` out or swap one in: the map of spaces and a space's head
//!    ([`SpaceSlot::head`]), which is how a space reads another's state (a pinned profile, a role).
//!
//! A space's log keeps the records in memory; its state is folded at open from the latest snapshot that
//! verifies (decision G4), or from seq 1.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use han_core::admit::{AdmitSpace, AdmitSpaces};
use han_core::json::{self, Value};
use han_core::policy::{
    Body, Ctx, Effect, NewRole, PolicyEntry, ProfileView, Record, SpaceState, Verdict,
    abandon_after, can_read, decide, fold, fold_into, relevant_actors,
};
use han_core::types::{ActorId, Durability};
use han_core::{Entry, LogRecord, PublicKey, Receipt, SigningKey, grammar};

use crate::clock::Clock;
#[cfg(feature = "conformance")]
use crate::clock::TestClock;
use crate::error::{Result, WireError};
use crate::fanout::{Hooks, NoHooks, Subs};
use crate::identity::{PinKey, PinView, ServerKey};
use crate::jv;
use crate::paging::{self, MapOrder};
use crate::services::{BlobState, StreamState};
use crate::snapshot::{Checkpoint, Snapshot};
use crate::store::{Store, StoreError, Stored};
use crate::time::{format_time, parse_time};

/// The first instant of every server key window.
pub const EPOCH: &str = "1970-01-01T00:00:00Z";

/// Why a home could not be opened.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A stored chain does not verify; the home refuses to serve a corrupt log.
    #[error("the stored chain of {space} is corrupt at seq {seq}")]
    Corrupt {
        /// The space.
        space: String,
        /// The seq.
        seq: u64,
    },
    /// The server key does not match the one the store was created with.
    #[error("{0}")]
    Key(String),
}

/// How a home is set up.
pub struct HomeConfig {
    /// The ServerName this home answers to.
    pub server: String,
    /// The key that signs receipts (and entries authored by the server actor).
    pub key: SigningKey,
    /// Its id in `/.well-known/han`.
    pub key_id: String,
    /// The durability the store provides (R-03): `Local` for a single machine.
    pub durability: Durability,
    /// Whose `space.create` for a space of this server the home accepts. `KnownActors` for a real home;
    /// the conformance homes (G-11) say `Open` here, as the wire vectors' strangers create spaces.
    pub hosting: HostingPolicy,
}

/// Where other servers' keys and nodes come from (`/.well-known/han`). The network layer fills it.
pub trait Directory: Send + Sync + 'static {
    /// The nodes and keys of `server`, if known.
    fn server(&self, server: &str) -> Option<ServerInfo>;

    /// The profile of `actor` of another server as last read and verified (section 4.1 step 4), if any.
    /// It never blocks: a carrier that can reach the actor's home reads it in the background.
    fn profile(&self, _actor: &str) -> Option<RemoteProfile> {
        None
    }

    /// A hint that the home needs a fresh profile of `actor` of another server: start reading it and
    /// return at once (the home answers `unavailable` until [`Directory::profile`] has it). Called with the
    /// home's lock held, so it must not call back into the home. `requester` is the authenticated author
    /// of the entry that needs the profile, if one does (it is what the fetch gate weighs, with the actor).
    fn want_profile(&self, _actor: &str, _requester: Option<&str>) {}
}

/// The profile of an actor of another server, as the directory holds it.
#[derive(Clone, Debug)]
pub struct RemoteProfile {
    /// The view, pinned at the head of the profile space as read.
    pub view: PinView,
    /// Whether it was read within 300 s (R-10). Only a fresh view is pinned or authenticates a `hello`; a
    /// stale one is the last thing known, enough to keep a connection open until it is re-read (X14).
    pub fresh: bool,
}

/// What a home knows of another server.
#[derive(Clone, Debug)]
pub struct ServerInfo {
    /// Node ids of its `sequencer` list.
    pub nodes: Vec<String>,
    /// Its published keys.
    pub keys: Vec<ServerKey>,
}

/// A directory that knows no other server.
pub struct NoDirectory;

impl Directory for NoDirectory {
    fn server(&self, _server: &str) -> Option<ServerInfo> {
        None
    }
}

/// Whose `space.create` for a space id naming this server the home accepts (section 4.1 step 2: "the
/// server's own hosting rules").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum HostingPolicy {
    /// Only known actors: those whose profile space this home serves (its own users, agents and server
    /// actor) and those holding a role, not banned, in any space it hosts. The default.
    #[default]
    KnownActors,
    /// Anyone who can authenticate.
    Open,
    /// Known actors, and also the listed ones: each entry is an ActorId or a bare ServerName (every actor
    /// of that server).
    AllowList(Vec<String>),
}

/// The reason of the hosting rule's `denied`.
pub const HOSTING_DENIED: &str =
    "this home creates spaces only for its own actors; ask an owner for an invite";

/// Remote profile fetches a stranger's request may trigger: at most this many per window.
const FETCH_CALLS: u32 = 20;
const FETCH_WINDOW_MS: u64 = 60_000;

/// What a client is told to wait while a remote profile is read.
pub(crate) const PROFILE_RETRY_MS: u64 = 1000;

/// A per-author rate limit (section 4.1 step 6): the `retryAfterMs` to answer with, or `None` when under it.
pub trait RateLimit: Send + Sync + 'static {
    /// Checks one append by `author`.
    fn check(&self, author: &str) -> Option<u64>;
}

/// The log of one space, behind the space's own lock.
pub(crate) struct Space {
    pub records: Vec<LogRecord>,
    pub pins: Vec<BTreeMap<ActorId, PinView>>,
    pub order: MapOrder,
    pub ids: HashMap<String, u64>,
    /// The seq of the latest snapshot written or tried (0: none): the next is due an interval later.
    pub snapshot_at: u64,
}

/// The head of a space: the state after its last record, and that record's receipt. Replaced whole.
pub(crate) struct Head {
    pub state: Arc<SpaceState>,
    pub receipt: Receipt,
}

/// A space this home holds (or is creating: a slot whose log is empty has no head and counts as absent).
pub(crate) struct SpaceSlot {
    log: Mutex<Space>,
    head: RwLock<Option<Arc<Head>>>,
}

impl SpaceSlot {
    fn new(log: Space, head: Option<Head>) -> Self {
        SpaceSlot {
            log: Mutex::new(log),
            head: RwLock::new(head.map(Arc::new)),
        }
    }

    /// Locks the log: the space's one writer, or a reader that needs the records.
    pub(crate) fn log(&self) -> MutexGuard<'_, Space> {
        self.log.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The head, if the space has a record (a leaf lock).
    pub(crate) fn head(&self) -> Option<Arc<Head>> {
        self.head.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn set_head(&self, head: Arc<Head>) {
        *self.head.write().unwrap_or_else(|p| p.into_inner()) = Some(head);
    }
}

/// Records between snapshots: a sixteenth of the head, within these bounds (decision G4.4).
const SNAPSHOT_MIN: u64 = 256;
const SNAPSHOT_MAX: u64 = 65_536;

/// Whether a snapshot is due at `head` when the latest one is at `last`.
fn snapshot_due(head: u64, last: u64) -> bool {
    head.saturating_sub(last) >= (head / 16).clamp(SNAPSHOT_MIN, SNAPSHOT_MAX)
}

/// Below this many records a log is checked on one thread at open.
const PARALLEL_CHECK_MIN: usize = 4096;

/// Everything a home mutates outside the spaces' logs.
pub(crate) struct Inner {
    pub moved: HashMap<String, String>,
    pub admit: Arc<AdmitSpaces>,
    pub subs: Subs,
    pub blobs: BlobState,
    pub streams: StreamState,
    /// Steady reading (ms) when this run ordered a claim, by claim id (R-16).
    pub claim_steady: HashMap<String, u64>,
    /// Steady reading (ms) when this run began: claims ordered earlier count from here (R-16).
    pub run_start: u64,
    pub broken: bool,
    pub max_frame_bytes: usize,
    /// Open-tier calls per node: window start (steady ms) and count (N-02).
    pub open_rate: HashMap<String, (u64, u32)>,
    pub own_nodes: Vec<String>,
    pub server_keys: Vec<ServerKey>,
    pub hooks: Arc<dyn Hooks>,
    pub directory: Arc<dyn Directory>,
    pub limiter: Option<Arc<dyn RateLimit>>,
    pub hosting: HostingPolicy,
    /// Remote profile fetches triggered by hosting-rule requests: window start (steady ms) and count.
    pub fetch_rate: (u64, u32),
}

/// The sequencer of a server: the engine behind every call.
pub struct Home {
    pub(crate) server: String,
    key: SigningKey,
    key_id: String,
    pub(crate) durability: Durability,
    pub(crate) clock: Arc<dyn Clock>,
    #[cfg(feature = "conformance")]
    pub(crate) test_clock: Option<Arc<TestClock>>,
    pub(crate) store: Arc<dyn Store>,
    /// The spaces, each behind its own lock (a leaf: held only to find or add a slot).
    spaces: RwLock<HashMap<String, Arc<SpaceSlot>>>,
    pub(crate) inner: Mutex<Inner>,
    /// Counts the records that can change who a node vouches for or what it may do (X14).
    changes: tokio::sync::watch::Sender<u64>,
}

/// The defaults of a profile space's policy (section 4.3): a sequencer SHOULD write exactly this one.
pub fn profile_policy() -> Value {
    use jv::{int, obj, s};
    obj([
        ("visibility", s("public")),
        ("join", s("closed")),
        ("membersMayInvite", Value::Bool(false)),
        ("allowAgents", s("any")),
        ("approvals", Value::Array(vec![])),
        ("separateApprover", Value::Bool(false)),
        ("budget", Value::Null),
        ("maxDelegationDepth", int(0)),
        ("minDurability", s("local")),
        ("launchWindow", int(30)),
        ("extensionsMinRole", s("owner")),
        (
            "sessions",
            obj([
                ("watch", s("nobody")),
                ("read", s("nobody")),
                ("steer", s("nobody")),
                ("modes", Value::Array(vec![s("auto")])),
            ]),
        ),
        ("servers", obj([("deny", Value::Array(vec![]))])),
    ])
}

fn policy_profiles(pins: &BTreeMap<ActorId, PinView>) -> BTreeMap<ActorId, ProfileView> {
    pins.iter()
        .map(|(a, v)| (a.clone(), v.for_policy()))
        .collect()
}

impl WireError {
    pub(crate) fn from_json(e: json::JsonError) -> Self {
        WireError::invalid(e.to_string())
    }
}

/// Whether `reader` may read some seq of the space (section 3: otherwise `not_found`, as for a missing space).
pub(crate) fn readable_any(state: &SpaceState, reader: &str) -> bool {
    let mut candidates: HashSet<u64> = HashSet::from([state.head]);
    let server = reader.strip_prefix("@:");
    for (actor, intervals) in &state.role_history {
        let relevant = match server {
            Some(s) => grammar::server_of(actor) == Some(s),
            None => actor == reader,
        };
        if relevant {
            candidates.extend(intervals.iter().map(|i| i.from));
        }
    }
    candidates.into_iter().any(|q| can_read(state, reader, q))
}

impl Home {
    /// Opens a home over `store`: loads and checks every stored chain (a corrupt one is refused) and
    /// rebuilds the states.
    pub fn open(
        cfg: HomeConfig,
        clock: Arc<dyn Clock>,
        store: Arc<dyn Store>,
    ) -> std::result::Result<Home, OpenError> {
        Self::build(
            cfg,
            clock,
            #[cfg(feature = "conformance")]
            None,
            store,
        )
    }

    /// Opens a home in test mode (G-11): a clock that moves only by `test.clock`, the peer filter admitting
    /// every node, and the control calls `test.clock` and `test.limits`. Only in builds with the
    /// `conformance` feature; the hosting policy is the config's, not implied by the mode.
    #[cfg(feature = "conformance")]
    pub fn open_test(
        cfg: HomeConfig,
        clock: Arc<TestClock>,
        store: Arc<dyn Store>,
    ) -> std::result::Result<Home, OpenError> {
        Self::build(cfg, clock.clone(), Some(clock), store)
    }

    fn build(
        cfg: HomeConfig,
        clock: Arc<dyn Clock>,
        #[cfg(feature = "conformance")] test_clock: Option<Arc<TestClock>>,
        store: Arc<dyn Store>,
    ) -> std::result::Result<Home, OpenError> {
        let public_key = cfg.key.public_key().to_base64url();
        let mut keys: Vec<ServerKey> = match store.get("meta", "own_keys")? {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(StoreError::from)?,
            None => Vec::new(),
        };
        match keys.iter().find(|k| k.key_id == cfg.key_id) {
            Some(k)
                if k.public_key != public_key || k.until.is_some() || k.compromised.is_some() =>
            {
                return Err(OpenError::Key(format!(
                    "server key {} is retired or belongs to another key",
                    cfg.key_id
                )));
            }
            Some(_) => {}
            None => {
                keys.push(ServerKey {
                    key_id: cfg.key_id.clone(),
                    public_key,
                    from: EPOCH.to_owned(),
                    until: None,
                    compromised: None,
                });
                store.put(
                    "meta",
                    "own_keys",
                    &serde_json::to_vec(&keys).map_err(StoreError::from)?,
                )?;
            }
        }
        let run_start = clock.steady_ms();
        let home = Home {
            server: cfg.server,
            key: cfg.key,
            key_id: cfg.key_id,
            durability: cfg.durability,
            clock,
            #[cfg(feature = "conformance")]
            test_clock,
            store: store.clone(),
            spaces: RwLock::new(HashMap::new()),
            changes: tokio::sync::watch::channel(0).0,
            inner: Mutex::new(Inner {
                moved: HashMap::new(),
                admit: Arc::new(BTreeMap::new()),
                subs: Subs::default(),
                blobs: BlobState::default(),
                streams: StreamState::default(),
                claim_steady: HashMap::new(),
                run_start,
                broken: false,
                max_frame_bytes: han_core::limits::MAX_FRAME_BYTES,
                open_rate: HashMap::new(),
                own_nodes: Vec::new(),
                server_keys: keys,
                hooks: Arc::new(NoHooks),
                directory: Arc::new(NoDirectory),
                limiter: None,
                hosting: cfg.hosting,
                fetch_rate: (run_start, 0),
            }),
        };
        {
            let mut g = home.lock();
            for space in store.spaces()? {
                home.load_space(&mut g, &space)?;
            }
            g.blobs.load(&*store)?;
            g.streams.load(&*store)?;
        }
        Ok(home)
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Loads a stored space: every record's own checks, the hash chain, and the fold, from the latest snapshot
    /// that verifies and sits on the stored chain (decision G4.5), or from seq 1. A snapshot that does not
    /// hold is ignored, not trusted: the log is the authority. A corrupt log is refused.
    fn load_space(&self, g: &mut Inner, space: &str) -> std::result::Result<(), OpenError> {
        let stored = self.store.load(space)?;
        if stored.is_empty() {
            return Ok(());
        }
        let corrupt = |seq: u64| OpenError::Corrupt {
            space: space.to_owned(),
            seq,
        };
        let mut snapshot = self.stored_snapshot(g, space, stored.len());
        let sign_from = snapshot.as_ref().map_or(0, |(cp, _)| cp.seq());
        let hashes =
            check_records(&self.server, &g.server_keys, &stored, sign_from).map_err(corrupt)?;
        for (i, st) in stored.iter().enumerate() {
            let want = if i == 0 { "" } else { hashes[i - 1].as_str() };
            if st.record.receipt.prev != want {
                return Err(corrupt(i as u64 + 1));
            }
        }
        if let Some((cp, _)) = &snapshot {
            // the record at the snapshot's seq is at index `seq − 1`; stored_snapshot kept 1 ≤ seq ≤ len
            let covered = usize::try_from(cp.seq())
                .unwrap_or(usize::MAX)
                .min(stored.len());
            let on_chain = covered > 0
                && hashes[covered - 1] == cp.head
                && stored[covered - 1].record.receipt.time == cp.time;
            if !on_chain {
                tracing::warn!(
                    "the snapshot of {space} at {} is not on its chain; folding from seq 1",
                    cp.seq()
                );
                // the receipts it covered were not checked above: check them now
                check_records(&self.server, &g.server_keys, &stored[..covered], 0)
                    .map_err(corrupt)?;
                snapshot = None;
            }
        }
        let (mut state, mut order, from) = match snapshot {
            Some((cp, order)) => {
                let from = cp.seq();
                (Some(cp.state), order, from)
            }
            None => (None, MapOrder::default(), 0),
        };
        let mut log = Space {
            records: Vec::with_capacity(stored.len()),
            pins: Vec::with_capacity(stored.len()),
            order: MapOrder::default(),
            ids: HashMap::with_capacity(stored.len()),
            snapshot_at: from,
        };
        for st in stored {
            let rec = st.record;
            let seq = rec.receipt.seq;
            if seq > from {
                let ctx = Ctx::new(&rec.receipt.time, policy_profiles(&st.pins))
                    .map_err(|_| corrupt(seq))?;
                let record = Record::from_log_record(&rec).map_err(|_| corrupt(seq))?;
                let before = paging::sizes(state.as_ref());
                let now = match state.as_mut() {
                    Some(s) => {
                        fold_into(s, &record, &ctx).map_err(|_| corrupt(seq))?;
                        s
                    }
                    None => state.insert(fold(None, &record, &ctx).map_err(|_| corrupt(seq))?),
                };
                order.advance(before, now);
            }
            if let Body::SpaceMove(m) = &rec.entry.body {
                if m.to == self.server {
                    g.moved.remove(space);
                } else {
                    g.moved.insert(space.to_owned(), m.to.clone());
                }
            }
            log.ids.insert(rec.receipt.id.clone(), seq);
            log.pins.push(st.pins);
            log.records.push(rec);
        }
        log.order = order;
        let (Some(state), Some(last)) = (state, log.records.last()) else {
            return Err(corrupt(1));
        };
        let head = Head {
            state: Arc::new(state),
            receipt: last.receipt.clone(),
        };
        g.admit_update(space, &head.state);
        if snapshot_due(head.state.head, log.snapshot_at) {
            self.write_snapshot(space, &mut log, &head);
        }
        self.spaces
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(space.to_owned(), Arc::new(SpaceSlot::new(log, Some(head))));
        Ok(())
    }

    /// The latest stored snapshot of `space` as a checkpoint and the paging order, if it verifies under this
    /// server's keys (decision G4.3) and is within the `len` stored records. Whether it sits on the stored
    /// chain is checked by the caller.
    fn stored_snapshot(
        &self,
        g: &Inner,
        space: &str,
        len: usize,
    ) -> Option<(Checkpoint, MapOrder)> {
        let (seq, bytes) = match self.store.snapshot(space) {
            Ok(found) => found?,
            Err(e) => {
                tracing::warn!("the snapshot of {space} cannot be read: {e}");
                return None;
            }
        };
        let checked = (|| {
            if seq == 0 || seq > len as u64 {
                return Err(format!("seq {seq} is not within the {len} stored records"));
            }
            let cut = bytes
                .iter()
                .position(|b| *b == b'\n')
                .ok_or("no paging order")?;
            let order: MapOrder =
                serde_json::from_slice(&bytes[..cut]).map_err(|e| format!("paging order: {e}"))?;
            let cp = Snapshot::decode_verified(&bytes[cut + 1..], &g.server_keys)?;
            if cp.state.space != space || cp.seq() != seq || !order.matches(&cp.state) {
                return Err("it is not this space's at its seq".to_owned());
            }
            Ok((cp, order))
        })();
        checked
            .inspect_err(|e| tracing::warn!("the snapshot of {space} at {seq} is ignored: {e}"))
            .ok()
    }

    /// Stores a signed snapshot of `space` at `head` with the paging order (decision G4.4). A failure is
    /// logged and tried again a snapshot interval later: a snapshot is a cache of the log.
    fn write_snapshot(&self, space: &str, log: &mut Space, head: &Head) {
        let seq = head.state.head;
        let written = (|| {
            let hash = head.receipt.hash().map_err(|e| e.to_string())?;
            let mut bytes = serde_json::to_vec(&log.order).map_err(|e| e.to_string())?;
            bytes.push(b'\n');
            bytes.extend(Snapshot::sign_encoded(
                &head.state,
                &hash,
                &head.receipt.time,
                &self.server,
                &self.key_id,
                &self.key,
            )?);
            self.store
                .put_snapshot(space, seq, &bytes)
                .map_err(|e| e.to_string())
        })();
        if let Err(e) = written {
            tracing::warn!("the snapshot of {space} at {seq} was not stored: {e}");
        }
        log.snapshot_at = seq;
    }

    // ───────────────────────── spaces ─────────────────────────

    fn slots(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, Arc<SpaceSlot>>> {
        self.spaces.read().unwrap_or_else(|p| p.into_inner())
    }

    /// The slot of `space`, if there is one (it may still be empty: a `space.create` in progress).
    pub(crate) fn slot(&self, space: &str) -> Option<Arc<SpaceSlot>> {
        self.slots().get(space).cloned()
    }

    /// The head of `space`, if this home holds a record of it.
    pub(crate) fn head_of(&self, space: &str) -> Option<Arc<Head>> {
        self.slot(space)?.head()
    }

    /// Whether this home holds a record of `space`.
    pub(crate) fn hosts(&self, space: &str) -> bool {
        self.head_of(space).is_some()
    }

    /// The heads of every space held.
    fn heads(&self) -> Vec<Arc<Head>> {
        self.slots().values().filter_map(|s| s.head()).collect()
    }

    /// Routes `space` (section 4.1 step 2) and gives its head: what a call that needs only the state reads.
    pub(crate) fn held_head(&self, g: &Inner, space: &str) -> Result<Arc<Head>> {
        self.route(g, space)?;
        self.head_of(space)
            .ok_or_else(|| WireError::not_found("no such space"))
    }

    /// Runs `f` on the log and head of `space` with the home's lock, after routing it: for a call that
    /// reads records, or registers a live call that must not miss one. `missing` is the answer for a space
    /// this home does not hold.
    pub(crate) fn with_log<T>(
        &self,
        space: &str,
        missing: impl FnOnce() -> WireError,
        f: impl FnOnce(&Space, &Head, &mut Inner) -> Result<T>,
    ) -> Result<T> {
        let slot = self.slot(space);
        let log = slot.as_ref().map(|s| s.log());
        let mut g = self.lock();
        self.route(&g, space)?;
        match (log.as_deref(), slot.as_ref().and_then(|s| s.head())) {
            (Some(log), Some(head)) => f(log, &head, &mut g),
            _ => Err(missing()),
        }
    }

    // ───────────────────────── configuration ─────────────────────────

    /// The ServerName.
    pub fn server(&self) -> &str {
        &self.server
    }

    /// The node ids of this server's sequencer nodes: they vouch for `@:S` (N-02) and are what
    /// `/.well-known/han` lists.
    pub fn set_nodes(&self, nodes: Vec<String>) {
        self.lock().own_nodes = nodes;
    }

    /// Installs the hooks that see every ordered record and the notices for other servers.
    pub fn set_hooks(&self, hooks: Arc<dyn Hooks>) {
        self.lock().hooks = hooks;
    }

    /// Installs the source of other servers' nodes and keys.
    pub fn set_directory(&self, directory: Arc<dyn Directory>) {
        self.lock().directory = directory;
    }

    /// Installs a per-author rate limit (section 4.1 step 6).
    pub fn set_rate_limit(&self, limit: Arc<dyn RateLimit>) {
        self.lock().limiter = Some(limit);
    }

    /// Sets the hosting policy: whose `space.create` for a space of this server is accepted.
    pub fn set_hosting(&self, policy: HostingPolicy) {
        self.lock().hosting = policy;
    }

    /// The hosting policy (what the config gave at open, then [`Home::set_hosting`]).
    pub fn hosting(&self) -> HostingPolicy {
        self.lock().hosting.clone()
    }

    /// For a carrier, before it fetches the profile or well-known document of `actor`'s server on behalf of
    /// a request: `Ok` only if a `space.create` by `actor` could pass the hosting rule, or `requester` (the
    /// authenticated author of the entry that needs the profile) could, and the fetch is within the budget
    /// (`limit` otherwise). Strangers get `denied` without a fetch; a fetch caused only by a stranger's own
    /// request has no `requester`.
    pub fn may_fetch_profile(&self, actor: &str, requester: Option<&str>) -> Result<()> {
        let mut g = self.lock();
        if !self.fetch_allowed(&g, actor, requester) {
            return Err(WireError::denied(HOSTING_DENIED));
        }
        self.charge_fetch(&mut g)
    }

    /// Whether this home serves the profile space of `actor` (or `actor` is its server actor), or `actor`
    /// holds a role, not banned, in a space it hosts.
    fn is_known_actor(&self, actor: &str) -> bool {
        if actor == format!("@:{}", self.server) {
            return true;
        }
        if grammar::server_of(actor) == Some(self.server.as_str())
            && self.hosts(&format!("profile:{actor}"))
        {
            return true;
        }
        self.heads()
            .iter()
            .any(|h| h.state.roles.get(actor).is_some_and(|r| r.reads()))
    }

    /// Whether a profile of `actor` may be fetched: the hosting rule holds for `actor`, or for the known
    /// author of the entry that needs it (a local owner inviting a foreign actor).
    fn fetch_allowed(&self, g: &Inner, actor: &str, requester: Option<&str>) -> bool {
        self.hosting_allows(g, actor) || requester.is_some_and(|r| self.hosting_allows(g, r))
    }

    /// The hosting rule for `actor` under the current policy.
    fn hosting_allows(&self, g: &Inner, actor: &str) -> bool {
        match &g.hosting {
            HostingPolicy::Open => true,
            HostingPolicy::KnownActors => self.is_known_actor(actor),
            HostingPolicy::AllowList(list) => {
                self.is_known_actor(actor)
                    || list
                        .iter()
                        .any(|e| e == actor || grammar::server_of(actor) == Some(e.as_str()))
            }
        }
    }

    /// Whether `actor` is a person or agent of this home's own server (not the server actor), whose profile
    /// is served here or nowhere.
    fn is_local_actor(&self, actor: &str) -> bool {
        !actor.starts_with("@:") && grammar::server_of(actor) == Some(self.server.as_str())
    }

    /// The answer when the profile of `actor` cannot be had now. One of another server is being read in the
    /// background if the hosting rule lets this home fetch it (the carrier calls
    /// [`Home::may_fetch_profile`] before it does); a stranger gets `denied` and nothing is fetched.
    pub(crate) fn profile_missing(
        &self,
        g: &Inner,
        actor: &str,
        requester: Option<&str>,
    ) -> WireError {
        let foreign =
            !actor.starts_with("@:") && grammar::server_of(actor).is_some_and(|s| s != self.server);
        if foreign && !self.fetch_allowed(g, actor, requester) {
            return WireError::denied(HOSTING_DENIED);
        }
        WireError::unavailable("the profile cannot be fetched now").retry_after(PROFILE_RETRY_MS)
    }

    /// G-08: a server's `hello` proof as `@:S` to `dialed`, which `node` answers (`han/1`): the id of the
    /// server key that signed it and the proof. A home dialling another to read a profile says `hello` with it.
    pub fn hello_proof(&self, challenge: &str, dialed: &str, node: &str) -> (String, String) {
        (
            self.key_id.clone(),
            crate::auth::make_proof(&self.key, challenge, dialed, Some(node)),
        )
    }

    fn charge_fetch(&self, g: &mut Inner) -> Result<()> {
        let now = self.steady_ms();
        let slot = &mut g.fetch_rate;
        if now.saturating_sub(slot.0) >= FETCH_WINDOW_MS {
            *slot = (now, 0);
        }
        slot.1 += 1;
        if slot.1 > FETCH_CALLS {
            let wait = FETCH_WINDOW_MS - now.saturating_sub(slot.0);
            return Err(WireError::limit(
                "too many profile fetches for strangers",
                wait.max(1),
            ));
        }
        Ok(())
    }

    /// Changes whenever a record that can revoke a key or remove a role is ordered: a carrier re-checks the
    /// nodes behind its connections then (X14), not only every 300 s.
    pub fn watch_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// The spaces this home holds records of.
    pub fn spaces(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .slots()
            .iter()
            .filter(|(_, s)| s.head().is_some())
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }

    /// The current state of a space this home holds (a view of the log, for views and tools).
    pub fn state_of(&self, space: &str) -> Option<Arc<SpaceState>> {
        self.head_of(space).map(|h| Arc::clone(&h.state))
    }

    /// The keys this server publishes at `/.well-known/han`.
    pub fn server_keys(&self) -> Vec<ServerKey> {
        self.lock().server_keys.clone()
    }

    /// Whether this home is in test mode (G-11).
    #[cfg(feature = "conformance")]
    pub fn is_test_mode(&self) -> bool {
        self.test_clock.is_some()
    }

    /// The home's clock, as receipts see it.
    pub fn now_secs(&self) -> i64 {
        i64::try_from(self.clock.now_ms() / 1000).unwrap_or(i64::MAX)
    }

    /// The current time as a HAN Time.
    pub fn now_str(&self) -> String {
        format_time(self.now_secs())
    }

    /// The steady reading in milliseconds.
    pub(crate) fn steady_ms(&self) -> u64 {
        self.clock.steady_ms()
    }

    /// The spaces served, for the peer filter (N-02).
    pub fn admit_spaces(&self) -> Arc<AdmitSpaces> {
        Arc::clone(&self.lock().admit)
    }

    /// The node ids that vouch for `actor` (N-01): its valid keys, or for a server actor the
    /// `sequencer` nodes of its server.
    pub fn nodes_for(&self, actor: &str) -> Vec<String> {
        let g = self.lock();
        self.nodes_for_locked(&g, actor)
    }

    pub(crate) fn nodes_for_locked(&self, g: &Inner, actor: &str) -> Vec<String> {
        match actor.strip_prefix("@:") {
            Some(s) if s == self.server => g.own_nodes.clone(),
            Some(s) => g.directory.server(s).map(|i| i.nodes).unwrap_or_default(),
            None => self
                .profile_view_in(g, actor, &self.now_str(), false, None)
                .map(|v| v.valid_nodes())
                .unwrap_or_default(),
        }
    }

    // ───────────────────────── identity ─────────────────────────

    /// Identity.profile: the view of `actor` now, or `None` if this home cannot produce it.
    pub(crate) fn profile_view(&self, g: &Inner, actor: &str, now: &str) -> Option<PinView> {
        self.profile_view_in(g, actor, now, true, None)
    }

    /// Like [`Home::profile_view`], for a profile that the entry of `requester` needs: a fetch it causes
    /// is weighed with the requester too.
    fn profile_view_for(
        &self,
        g: &Inner,
        actor: &str,
        now: &str,
        requester: &str,
    ) -> Option<PinView> {
        self.profile_view_in(g, actor, now, true, Some(requester))
    }

    /// Like [`Home::profile_view`]; with `fresh_only` false, the last view read of an actor of another
    /// server counts even when it is older than 300 s (it asks for a new one).
    fn profile_view_in(
        &self,
        g: &Inner,
        actor: &str,
        now: &str,
        fresh_only: bool,
        requester: Option<&str>,
    ) -> Option<PinView> {
        if let Some(server) = actor.strip_prefix("@:") {
            let keys = if server == self.server {
                g.server_keys.clone()
            } else {
                g.directory.server(server)?.keys
            };
            return Some(PinView {
                seq: 0,
                actor_kind: han_core::policy::ActorKind::Service,
                operator: None,
                operator_confirmed: false,
                keys: keys
                    .into_iter()
                    .filter(|k| k.covers(now) && k.compromised != Some(true))
                    .map(|k| {
                        (
                            k.key_id,
                            PinKey {
                                public_key: k.public_key,
                                status: han_core::policy::KeyStatus::Valid,
                                alg: None,
                                credential_id: None,
                                rp_id: None,
                            },
                        )
                    })
                    .collect(),
            });
        }
        if grammar::server_of(actor) != Some(self.server.as_str()) {
            // an actor of another server: its profile is read from its home (section 4.1 step 4)
            let known = g.directory.profile(actor);
            if known.as_ref().is_none_or(|p| !p.fresh) {
                g.directory.want_profile(actor, requester);
            }
            return known.filter(|p| p.fresh || !fresh_only).map(|p| p.view);
        }
        let head = self.head_of(&format!("profile:{actor}"))?;
        let profile = head.state.profile.as_ref()?;
        Some(PinView::from_profile(head.state.head, profile))
    }

    /// P-01: calls `relevantActors` with the views fetched so far, fetches what it names that was not tried,
    /// and calls again until it names nothing new (three calls at most). The last list is what the receipt
    /// pins; `Err(actor)` (inside the `Ok`) names a profile on it that cannot be had now.
    fn pin(
        &self,
        g: &Inner,
        state: Option<&SpaceState>,
        pe: &PolicyEntry,
        now: &str,
    ) -> Result<std::result::Result<BTreeMap<ActorId, PinView>, ActorId>> {
        let author = pe.author.as_str();
        let mut fetched: BTreeMap<ActorId, PinView> = BTreeMap::new();
        let mut tried: HashSet<ActorId> = HashSet::new();
        let mut need = Vec::new();
        for _ in 0..3 {
            let ctx = Ctx::new(now, policy_profiles(&fetched))?;
            need = relevant_actors(state, pe, &ctx);
            let new: Vec<ActorId> = need
                .iter()
                .filter(|a| !tried.contains(*a))
                .cloned()
                .collect();
            if new.is_empty() {
                break;
            }
            for a in new {
                if let Some(v) = self.profile_view_for(g, &a, now, author) {
                    fetched.insert(a.clone(), v);
                }
                tried.insert(a);
            }
        }
        let mut pinned = BTreeMap::new();
        for a in need {
            match fetched.remove(&a) {
                Some(v) => {
                    pinned.insert(a, v);
                }
                None => return Ok(Err(a)),
            }
        }
        Ok(Ok(pinned))
    }

    /// Read-only preflight for lane preparation. Uses the exact claim decision, including current
    /// profiles, inherited guards, approval expiry and budget; it reserves and consumes nothing.
    pub fn effect_ready(
        &self,
        who: &str,
        space: &str,
        proposal: &str,
        instance: &str,
    ) -> Result<Value> {
        if !grammar::is_hex(proposal) || !grammar::is_key_id(instance) {
            return Err(WireError::invalid("effectReady args"));
        }
        let g = self.lock();
        let head = self.held_head(&g, space)?;
        let state = &*head.state;
        if !can_read(state, who, state.head) {
            return Err(WireError::not_found("no such space"));
        }
        let eff = state
            .effects
            .get(proposal)
            .ok_or_else(|| WireError::not_found("no such effect"))?;
        let pe = PolicyEntry {
            space: space.to_owned(),
            kind: "effect.claim".into(),
            author: who.to_owned(),
            key_id: instance.to_owned(),
            refs: vec![],
            seen: state.head,
            body: Body::Claim(han_core::policy::Claim {
                proposal: proposal.to_owned(),
                instance: instance.to_owned(),
                attempt: eff.claims.len() as u64 + 1,
                window: state.policy.launch_window,
            }),
            presence_challenge: None, // a claim carries no presence (P-18)
        };
        let now = self.now_str();
        let pinned = self
            .pin(&g, Some(state), &pe, &now)?
            .map_err(|_| WireError::unavailable("profile").retry_after(PROFILE_RETRY_MS))?;
        let ctx = Ctx::new(&now, policy_profiles(&pinned))?;
        match decide(Some(state), &pe, &ctx) {
            Verdict::Allow => Ok(Value::Null),
            Verdict::Denied(reason) => Err(WireError::denied(reason)),
            Verdict::Invalid(reason) => Err(WireError::invalid(reason)),
        }
    }

    // ───────────────────────── routing ─────────────────────────

    /// Section 4.1 step 2: `moved` for a space this server does not host.
    pub(crate) fn route(&self, g: &Inner, space: &str) -> Result<()> {
        if !grammar::is_space_id(space) {
            return Ok(());
        }
        if let Some(to) = g.moved.get(space) {
            return Err(WireError::moved(to.clone()));
        }
        let named = grammar::server_of(space).unwrap_or_default();
        if self.hosts(space) || named == self.server {
            return Ok(());
        }
        Err(WireError::moved(named))
    }

    // ───────────────────────── append (section 4.1) ─────────────────────────

    /// `append`: the pipeline, in the one order of verdicts. `content` absent and `null` are the same. The
    /// space's lock is held throughout; the home's is let go for the durable write (step 9).
    pub fn append(&self, entry: &Value, content: Option<&Value>) -> Result<Receipt> {
        let Some(space) = entry.get("space").and_then(Value::as_str) else {
            let mut g = self.lock();
            return match self.order(&mut g, None, entry, content)? {
                Ordered::Known(receipt) => Ok(receipt),
                Ordered::New(..) => Err(WireError::invalid("space")),
            };
        };
        loop {
            let slot = match self.slot(space) {
                Some(slot) => slot,
                None => Arc::clone(
                    self.spaces
                        .write()
                        .unwrap_or_else(|p| p.into_inner())
                        .entry(space.to_owned())
                        .or_insert_with(|| Arc::new(SpaceSlot::new(Space::empty(), None))),
                ),
            };
            let mut log = slot.log();
            if !self.slot(space).is_some_and(|s| Arc::ptr_eq(&s, &slot)) {
                continue; // dropped empty by a failed create while this call waited for it
            }
            let result = self.append_to(&slot, &mut log, entry, content);
            if log.records.is_empty() {
                // a failed `space.create` leaves nothing behind
                let mut slots = self.spaces.write().unwrap_or_else(|p| p.into_inner());
                if slots.get(space).is_some_and(|s| Arc::ptr_eq(s, &slot)) {
                    slots.remove(space);
                }
            }
            return result;
        }
    }

    /// Steps 1–10 for an entry of the space whose log is `log`, held by the caller.
    fn append_to(
        &self,
        slot: &SpaceSlot,
        log: &mut Space,
        entry: &Value,
        content: Option<&Value>,
    ) -> Result<Receipt> {
        let mut g = self.lock();
        let (record, pins, state) = match self.order(&mut g, Some((slot, &*log)), entry, content)? {
            Ordered::Known(receipt) => return Ok(receipt),
            Ordered::New(record, pins, state) => (record, pins, state),
        };
        drop(g);
        // 9 durable at the stated level, then the state; other spaces carry on meanwhile
        let stored = Stored { record, pins };
        if let Err(e) = self.store.append(&stored.record.entry.space, &stored) {
            self.lock().broken = true; // memory must not run ahead of disk
            tracing::error!("storage failure: {e}");
            return Err(WireError::unavailable("storage failure; restart"));
        }
        let receipt = stored.record.receipt.clone();
        let space = stored.record.entry.space.clone();
        let head = self.install(&mut self.lock(), slot, log, stored, state);
        if snapshot_due(head.state.head, log.snapshot_at) {
            self.write_snapshot(&space, log, &head);
        }
        Ok(receipt)
    }

    /// Steps 1–8 and the fold: the receipt of a known entry, or the new record, its pins and the state after
    /// it. `at` is the space's slot and log, absent only for an entry without a space (which is refused).
    fn order(
        &self,
        g: &mut Inner,
        at: Option<(&SpaceSlot, &Space)>,
        entry_v: &Value,
        content: Option<&Value>,
    ) -> Result<Ordered> {
        if g.broken {
            return Err(WireError::unavailable("storage failure; restart"));
        }
        let content = content.filter(|c| **c != Value::Null);
        let eid = crate::build::entry_id(entry_v)?;
        // 1 dedupe (R-01), before any other check
        if let Some((_, log)) = at
            && let Some(seq) = log.ids.get(&eid)
        {
            return Ok(Ordered::Known(
                log.records[usize::try_from(seq - 1).unwrap_or(0)]
                    .receipt
                    .clone(),
            ));
        }
        // 2 not home
        if let Some(sp) = entry_v.get("space").and_then(Value::as_str) {
            self.route(g, sp)?;
        }
        // 3 shape
        let entry: Entry = json::from_value(entry_v).map_err(WireError::from_json)?;
        entry.validate()?;
        entry.validate_content(content)?;
        let Some((slot, log)) = at else {
            return Err(WireError::invalid("space"));
        };
        let last = log.records.last();
        if entry.kind == "space.move" {
            self.check_acceptance(g, last, &entry)?;
        }
        let pe = PolicyEntry::from_entry(&entry)?;
        // 4 hosting rule (step 2's "the server's own hosting rules"), before any profile is looked up or
        // fetched, so a stranger costs nothing; then profile and signature
        let hosted_create = entry.kind == "space.create"
            && !entry.space.starts_with("profile:")
            && grammar::server_of(&entry.space) == Some(self.server.as_str())
            && last.is_none();
        if hosted_create && !self.hosting_allows(g, &entry.author) {
            return Err(WireError::denied(HOSTING_DENIED));
        }
        let now_secs = self.now_secs();
        let now = format_time(now_secs); // read once: the pin loop, Policy's ctx.time and the receipt time
        let Some(author) = self.profile_view(g, &entry.author, &now) else {
            if self.is_local_actor(&entry.author) {
                return Err(WireError::denied(format!(
                    "{} has no profile at this home",
                    entry.author
                )));
            }
            return Err(self.profile_missing(g, &entry.author, None));
        };
        if author
            .keys
            .get(&entry.key_id)
            .is_none_or(|k| k.alg.is_some())
        {
            return Err(WireError::denied("no valid key")); // R-12, P-18: nothing to verify against; a passkey signs no entry
        }
        let public = author
            .public_key(&entry.key_id)
            .ok_or_else(|| WireError::invalid("signature"))?;
        entry
            .verify(&public)
            .map_err(|_| WireError::invalid("signature"))?;
        let head = slot.head();
        let state = head.as_ref().map(|h| &*h.state);
        let pinned = match self.pin(g, state, &pe, &now)? {
            Ok(p) => p,
            // an actor of this very server with no profile here will not get one by waiting: a definite
            // refusal, as Policy gives for an actor without a pinned profile
            Err(a) if self.is_local_actor(&a) => {
                return Err(WireError::invalid(format!(
                    "{a} has no profile at this home"
                )));
            }
            Err(_) => {
                return Err(WireError::unavailable("profile").retry_after(PROFILE_RETRY_MS));
            }
        };
        let ctx = Ctx::new(&now, policy_profiles(&pinned))?;
        // 5 Policy; an owner's early abandon counts as allowed here and is refused in step 7 (R-16)
        let wait_ms = self.abandon_wait_ms(g, state, &pe, &entry, &pinned, now_secs)?;
        if wait_ms == 0 {
            match decide(state, &pe, &ctx) {
                Verdict::Allow => {}
                Verdict::Denied(r) => return Err(WireError::denied(r)),
                Verdict::Invalid(r) => return Err(WireError::invalid(r)),
            }
        }
        // 6 rate limits
        if let Some(limit) = &g.limiter
            && let Some(ms) = limit.check(&entry.author)
        {
            return Err(WireError::limit("rate limit", ms));
        }
        // 7 the moment-dependent `unavailable`
        if wait_ms > 0 {
            return Err(
                WireError::unavailable("abandon before the launch window closed (R-16)")
                    .retry_after(wait_ms),
            );
        }
        // the head's receipt time, which this receipt's may not precede (R-03a)
        if let Some(prev) = last {
            let last_secs = parse_time(&prev.receipt.time).unwrap_or(0);
            if now_secs < last_secs {
                let ms = u64::try_from((last_secs - now_secs + 1) * 1000).unwrap_or(1000);
                return Err(
                    WireError::unavailable("clock behind the chain; wait (R-03a)")
                        .retry_after(ms.max(1000)),
                );
            }
        }
        let wanted = match state {
            Some(s) => s.policy.min_durability,
            None => match &pe.body {
                Body::SpaceCreate(b) => b.policy.min_durability,
                _ => Durability::Local,
            },
        };
        let rescue = matches!(pe.body, Body::PolicySet(_) | Body::SpaceMove(_));
        if wanted == Durability::Replicated && self.durability != Durability::Replicated && !rescue
        {
            return Err(WireError::unavailable("minDurability not reachable"));
        }
        let requested = match &pe.body {
            Body::PolicySet(b) => Some(b.policy.min_durability),
            Body::SpaceCreate(b) => Some(b.policy.min_durability),
            _ => None,
        };
        if requested == Some(Durability::Replicated) && self.durability != Durability::Replicated {
            return Err(WireError::unavailable(
                "this home can't meet the requested minDurability",
            ));
        }
        // 8 assign seq, prev, time, durability, profiles; sign
        let seq = last.map_or(1, |p| p.receipt.seq + 1);
        let mut receipt = Receipt {
            space: entry.space.clone(),
            seq,
            id: eid.clone(),
            prev: match last {
                Some(p) => p.receipt.hash()?,
                None => String::new(),
            },
            home: self.server.clone(),
            home_key: self.key_id.clone(),
            time: now.clone(),
            durability: self.durability,
            profiles: pinned.iter().map(|(a, v)| (a.clone(), v.seq)).collect(),
            home_sig: String::new(),
        };
        receipt.sign(&self.key)?;
        let record = LogRecord {
            redacted: false,
            redacted_by: None,
            entry: entry.clone(),
            content: content.cloned(),
            receipt: receipt.clone(),
        };
        let folded = fold(state, &Record::from_log_record(&record)?, &ctx)?;
        Ok(Ordered::New(record, pinned, Arc::new(folded)))
    }

    /// Installs an ordered record: state, indexes, fan-out, notices, hooks (section 4.1 steps 9 and 10).
    fn install(
        &self,
        g: &mut Inner,
        slot: &SpaceSlot,
        log: &mut Space,
        stored: Stored,
        state_now: Arc<SpaceState>,
    ) -> Arc<Head> {
        let Stored { record, pins } = stored;
        let space_id = record.entry.space.clone();
        let seq = record.receipt.seq;
        let entry = record.entry.clone();
        let before = paging::sizes(slot.head().as_ref().map(|h| &*h.state));
        log.order.advance(before, &state_now);
        log.ids.insert(record.receipt.id.clone(), seq);
        log.pins.push(pins);
        log.records.push(record.clone());
        let head = Arc::new(Head {
            state: Arc::clone(&state_now),
            receipt: record.receipt.clone(),
        });
        slot.set_head(Arc::clone(&head));
        g.admit_update(&space_id, &state_now);
        if entry.kind == "effect.claim" {
            let steady = self.steady_ms();
            g.claim_steady.insert(record.receipt.id.clone(), steady);
        }
        if let Body::SpaceMove(m) = &entry.body {
            g.moved.insert(space_id.clone(), m.to.clone());
        }
        self.supply_from_record(g, &record);
        if let Body::Redact(r) = &entry.body {
            self.redact(g, log, &space_id, &r.target, &record);
        }
        let item = json::to_value(&record)
            .map(|rec| jv::obj([("type", jv::s("record")), ("record", rec)]))
            .ok();
        if let Some(item) = item {
            let subs = g.subs.by_space.entry(space_id.clone()).or_default();
            subs.retain(|sub| {
                if seq <= sub.cutoff || !can_read(&state_now, &sub.actor, seq) {
                    return true;
                }
                sub.push(item.clone())
            });
        }
        self.notify(g, &record.entry, &space_id, seq, &state_now);
        g.hooks.ordered(&record, &state_now);
        if matches!(
            entry.kind.as_str(),
            "key.add" | "key.revoke" | "member.set" | "policy.set" | "space.move"
        ) {
            self.changes.send_modify(|n| *n += 1);
        }
        head
    }

    /// R-04: the content of a redacted record is erased, and the record carries the `redact` entry as proof.
    fn redact(&self, g: &mut Inner, sp: &mut Space, space: &str, target: &str, by: &LogRecord) {
        let Some(seq) = sp.ids.get(target).copied() else {
            return;
        };
        let idx = usize::try_from(seq - 1).unwrap_or(0);
        let proof = han_core::types::RedactedBy {
            entry: by.entry.clone(),
            receipt: by.receipt.clone(),
        };
        let rec = &mut sp.records[idx];
        rec.content = None;
        rec.redacted = true;
        rec.redacted_by = Some(proof);
        let stored = Stored {
            record: rec.clone(),
            pins: sp.pins[idx].clone(),
        };
        if let Err(e) = self.store.replace(space, &stored) {
            g.broken = true;
            tracing::error!("storage failure: {e}");
        }
    }

    /// G-03: tells the server of every actor given a role, or named in `to` while holding one.
    fn notify(&self, g: &mut Inner, entry: &Entry, space: &str, seq: u64, state: &SpaceState) {
        let reads = |a: &str| state.roles.get(a).is_some_and(|r| r.reads());
        let mut named: Vec<String> = Vec::new();
        let to = match &entry.body {
            Body::MemberSet(b) => {
                if matches!(b.role, NewRole::Owner | NewRole::Member | NewRole::Guest) {
                    named.push(b.actor.clone());
                }
                None
            }
            Body::Message(b) => b.to.as_deref(),
            Body::Task(b) => Some(b.to.as_slice()),
            _ => None,
        };
        if let Some(to) = to {
            named.extend(to.iter().filter(|a| reads(a)).cloned());
        }
        let mut seen = HashSet::new();
        for actor in named {
            if !seen.insert(actor.clone()) {
                continue;
            }
            let Some(server) = grammar::server_of(&actor) else {
                continue;
            };
            if server == self.server {
                let item = jv::obj([
                    ("type", jv::s("signal")),
                    ("from", jv::s(&format!("@:{}", self.server))),
                    (
                        "body",
                        jv::obj([
                            ("type", jv::s("notice")),
                            ("space", jv::s(space)),
                            ("seq", jv::int(seq)),
                        ]),
                    ),
                ]);
                if let Some(subs) = g.subs.notices.get_mut(&actor) {
                    subs.retain(|sub| sub.push(item.clone()));
                }
            } else {
                g.hooks.notice(server, &actor, space, seq);
            }
        }
    }

    /// §7.3: a `space.move`'s acceptance must verify under the target's published keys.
    fn check_acceptance(&self, g: &Inner, last: Option<&LogRecord>, entry: &Entry) -> Result<()> {
        let bad = || WireError::invalid("no valid acceptance from the target server");
        let Body::SpaceMove(m) = &entry.body else {
            return Err(bad());
        };
        let (to, key_id, sig) = (&m.to, &m.accept.key_id, &m.accept.sig);
        let head = last.ok_or_else(bad)?;
        let info = g.directory.server(to).ok_or_else(bad)?;
        let now = self.now_str();
        let key = info
            .keys
            .iter()
            .find(|k| k.key_id == *key_id && k.covers(&now) && k.compromised != Some(true))
            .and_then(|k| PublicKey::from_base64url(&k.public_key).ok())
            .ok_or_else(bad)?;
        han_core::sign::verify_accept_move(&key, sig, &entry.space, &head.receipt)
            .map_err(|_| bad())
    }

    /// R-16, P-09: the milliseconds an owner's abandon must still wait. Non-zero only if Policy would allow
    /// the entry at claim time + `A` (the latest claim, phase `claimed`, the right key and author): then it
    /// is early, by this home's steady clock (`A` since it ordered the claim, or since this run began) or by
    /// the receipt time it would get. Anything else gets Policy's own verdict now.
    fn abandon_wait_ms(
        &self,
        g: &Inner,
        state: Option<&SpaceState>,
        pe: &PolicyEntry,
        entry: &Entry,
        pinned: &BTreeMap<ActorId, PinView>,
        now_secs: i64,
    ) -> Result<u64> {
        let (Some(state), Body::Outcome(b)) = (state, &pe.body) else {
            return Ok(0);
        };
        let Some((eff, claim)) = find_claim(state, &b.claim) else {
            return Ok(0);
        };
        if entry.author == eff.executor && entry.key_id == claim.instance {
            return Ok(0); // the executor's own report
        }
        let a = abandon_after(claim.window);
        let due = parse_time(&claim.time).unwrap_or(0) + i64::try_from(a).unwrap_or(0);
        let ctx = Ctx::new(&format_time(due), policy_profiles(pinned))?;
        if !decide(Some(state), pe, &ctx).is_allow() {
            return Ok(0);
        }
        let started = g
            .claim_steady
            .get(&claim.id)
            .copied()
            .unwrap_or(g.run_start);
        let elapsed = self.steady_ms().saturating_sub(started);
        let steady_wait = (a * 1000).saturating_sub(elapsed);
        let time_wait = u64::try_from((due - now_secs) * 1000).unwrap_or(0);
        Ok(steady_wait.max(time_wait))
    }

    /// Creates `profile:<actor>` (the server actor appends it, section 4.3). Idempotent: an existing profile
    /// returns the receipt of its first record. An agent's or service's profile names its operator.
    pub fn register(
        &self,
        actor: &str,
        kind: &str,
        key_id: &str,
        public_key: &str,
        operator: Option<&str>,
    ) -> Result<Receipt> {
        let space = format!("profile:{actor}");
        if kind != "human" && operator.is_none() {
            return Err(WireError::invalid(format!(
                "a {kind} profile names its operator: {actor}"
            )));
        }
        if let Some(slot) = self.slot(&space) {
            let log = slot.log();
            if let Some(head) = slot.head() {
                // the same registration again changes nothing; another key, kind or operator for a taken actor
                // is refused, never taken as done
                let same = head.state.profile.as_ref().is_some_and(|p| {
                    p.operator.as_deref() == operator
                        && serde_json::to_value(p.actor_kind).ok() == Some(serde_json::json!(kind))
                        && p.keys
                            .get(key_id)
                            .is_some_and(|k| k.public_key == public_key)
                });
                if !same {
                    return Err(WireError::denied(format!(
                        "{actor} is registered already, with another key, kind or operator"
                    )));
                }
                return log
                    .records
                    .first()
                    .map(|r| r.receipt.clone())
                    .ok_or_else(|| WireError::unavailable("the profile has no record"));
            }
        }
        let mut key = std::collections::BTreeMap::new();
        key.insert("keyId".to_owned(), jv::s(key_id));
        key.insert("publicKey".to_owned(), jv::s(public_key));
        let mut profile = std::collections::BTreeMap::new();
        profile.insert("actorKind".to_owned(), jv::s(kind));
        profile.insert("key".to_owned(), Value::Object(key));
        if let Some(op) = operator {
            profile.insert("operator".to_owned(), jv::s(op));
        }
        let body = jv::obj([
            ("policy", profile_policy()),
            ("profile", Value::Object(profile)),
        ]);
        let (entry, content) = crate::build::sign_entry(
            crate::build::EntrySpec {
                space,
                kind: "space.create".into(),
                author: format!("@:{}", self.server),
                key_id: self.key_id.clone(),
                body,
                content: Some(jv::obj([("name", jv::s(actor))])),
                refs: vec![],
                seen: 0,
                time_secs: self.now_secs(),
            },
            &self.key,
        )?;
        self.append(&entry, content.as_ref())
    }
}

/// What steps 1–8 decided: an entry already ordered, or a new record with its pins and the state after it.
#[expect(
    clippy::large_enum_variant,
    reason = "new records are moved directly into storage without boxing on the append path"
)]
enum Ordered {
    Known(Receipt),
    New(LogRecord, BTreeMap<ActorId, PinView>, Arc<SpaceState>),
}

impl Space {
    fn empty() -> Self {
        Space {
            records: Vec::new(),
            pins: Vec::new(),
            order: MapOrder::default(),
            ids: HashMap::new(),
            snapshot_at: 0,
        }
    }
}

/// A receipt of `server` must verify under the key set it published; receipts of another home (after a
/// move) are the verifier's business and are not checked here.
fn own_receipt_ok(server: &str, keys: &[ServerKey], r: &Receipt) -> bool {
    if r.home != server {
        return true;
    }
    keys.iter()
        .find(|k| k.key_id == r.home_key && k.covers(&r.time))
        .and_then(|k| PublicKey::from_base64url(&k.public_key).ok())
        .is_some_and(|pk| r.verify(&pk).is_ok())
}

/// Each stored record's own checks at open: its seq is its place, its receipt is for its entry, and, past
/// `sign_from`, a receipt of `server` verifies under `keys`. Yields the receipt hashes, which the caller
/// links; a long log is checked on every core. `Err` is the first bad seq.
fn check_records(
    server: &str,
    keys: &[ServerKey],
    stored: &[Stored],
    sign_from: u64,
) -> std::result::Result<Vec<String>, u64> {
    let one = |i: usize, st: &Stored| {
        let (rec, seq) = (&st.record, i as u64 + 1);
        let sound = rec.receipt.seq == seq
            && rec.entry.id().ok().as_deref() == Some(rec.receipt.id.as_str())
            && (seq <= sign_from || own_receipt_ok(server, keys, &rec.receipt));
        match rec.receipt.hash() {
            Ok(h) if sound => Ok(h),
            _ => Err(seq),
        }
    };
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    if stored.len() < PARALLEL_CHECK_MIN || threads == 1 {
        return stored
            .iter()
            .enumerate()
            .map(|(i, st)| one(i, st))
            .collect();
    }
    let chunk = stored.len().div_ceil(threads);
    std::thread::scope(|s| {
        let parts: Vec<_> = stored
            .chunks(chunk)
            .enumerate()
            .map(|(c, part)| {
                let one = &one;
                s.spawn(move || {
                    part.iter()
                        .enumerate()
                        .map(|(j, st)| one(c * chunk + j, st))
                        .collect::<std::result::Result<Vec<_>, _>>()
                })
            })
            .collect();
        let mut out = Vec::with_capacity(stored.len());
        for part in parts {
            out.extend(
                part.join()
                    .unwrap_or_else(|p| std::panic::resume_unwind(p))?,
            );
        }
        Ok(out)
    })
}

/// The claim with id `claim` and the effect it belongs to.
fn find_claim<'a>(
    state: &'a SpaceState,
    claim: &str,
) -> Option<(&'a Effect, &'a han_core::policy::ClaimState)> {
    state
        .effects
        .values()
        .find_map(|e| e.claims.iter().find(|c| c.id == claim).map(|c| (e, c)))
}

impl Inner {
    pub(crate) fn admit_update(&mut self, space: &str, state: &SpaceState) {
        Arc::make_mut(&mut self.admit).insert(space.to_owned(), AdmitSpace::from(state));
    }
}
