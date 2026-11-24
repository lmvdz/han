//! Who may use the face: sessions made by the node's passkey unlock, pending sign-ins, and the one-time setup
//! code that admits the first passkey.
//!
//! Tokens are 32 random bytes; the server keeps only their SHA-256, so a map lookup reveals nothing about a
//! token by its timing and a memory dump holds no usable cookie.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use axum::http::header::COOKIE;
use han_node::rpc::RpcClient;
use sha2::{Digest, Sha256};
use tokio::sync::watch;

/// The session cookie. `__Host-` makes the browser insist on `Secure`, `Path=/` and no `Domain`.
pub(crate) const COOKIE_NAME: &str = "__Host-han_session";

/// How long a started sign-in or enrollment step waits for the passkey.
pub(crate) const STEP_TTL: Duration = Duration::from_secs(120);

/// How long an enrollment admitted by the setup code may take, all steps.
pub(crate) const SETUP_TTL: Duration = Duration::from_secs(600);

/// The most sessions at once; a new one past it ends the oldest.
pub(crate) const MAX_SESSIONS: usize = 32;

/// The most sign-ins waiting for a passkey at once; each holds a connection to the node.
pub(crate) const MAX_LOGINS: usize = 16;

/// Wrong setup codes before the code stops working.
pub(crate) const MAX_SETUP_FAILURES: u32 = 10;

type Key = [u8; 32];

fn digest(token: &str) -> Key {
    Sha256::digest(token.as_bytes()).into()
}

/// A fresh random token: 32 bytes, lowercase hex.
pub(crate) fn new_token() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the system's random source");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A fresh setup code: 20 characters of an unambiguous alphabet (about 100 bits).
pub(crate) fn new_setup_code() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut b = [0u8; 20];
    getrandom::fill(&mut b).expect("the system's random source");
    b.iter()
        .map(|x| ALPHABET[usize::from(*x) % ALPHABET.len()] as char)
        .collect()
}

/// Whether `code` may be a setup code: 16 to 128 of `A-Za-z0-9-_`.
pub(crate) fn setup_code_ok(code: &str) -> bool {
    (16..=128).contains(&code.len())
        && code
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// Equal without an early exit, for digests of secrets.
fn same(a: &Key, b: &Key) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A signed-in browser: the node connection its passkey unlocked, until `expires`.
pub(crate) struct Session {
    /// The face connection to the node, unlocked at sign-in.
    pub client: Arc<RpcClient>,
    /// When the sign-in ends.
    pub expires: Instant,
    created: Instant,
    /// A WebSocket is attached (one at a time).
    attached: AtomicBool,
    /// Set when the session ends early (sign-out, a newer sign-in): its WebSocket closes.
    ended: watch::Sender<bool>,
}

impl Session {
    /// Takes the session's one WebSocket slot; `None` while another socket holds it.
    pub fn attach(self: &Arc<Self>) -> Option<Attached> {
        (!self.attached.swap(true, Ordering::SeqCst)).then(|| Attached(Arc::clone(self)))
    }

    /// Fires when the session ends early.
    pub fn ended(&self) -> watch::Receiver<bool> {
        self.ended.subscribe()
    }

    fn end(&self) {
        let _ = self.ended.send(true);
    }
}

/// The WebSocket slot of a session; dropping it frees the slot.
pub(crate) struct Attached(Arc<Session>);

impl Attached {
    /// The session.
    pub fn session(&self) -> &Arc<Session> {
        &self.0
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        self.0.attached.store(false, Ordering::SeqCst);
    }
}

/// A sign-in that waits for the passkey: the connection that was asked to unlock.
struct Login {
    client: RpcClient,
    expires: Instant,
}

/// Where enrollment stands.
enum Setup {
    /// No code, or it was used or burnt.
    Closed,
    /// The code admits one enrollment.
    Open { code: Key, failures: u32 },
    /// The code was used: this ticket's holder may add a passkey until `expires`.
    Running {
        ticket: Key,
        client: Arc<RpcClient>,
        expires: Instant,
    },
}

/// What [`Auth::setup_check`] found.
pub(crate) enum SetupCheck {
    /// The code is right and is used up now: the caller connects and calls [`Auth::setup_started`].
    Admitted,
    /// Wrong code.
    Wrong,
    /// No enrollment is open.
    Closed,
}

#[derive(Default)]
struct State {
    sessions: HashMap<Key, Arc<Session>>,
    logins: HashMap<Key, Login>,
    setup: Option<Setup>,
}

/// The face's sessions, sign-ins and enrollment.
pub(crate) struct Auth {
    state: Mutex<State>,
    session_ttl: Duration,
}

impl Auth {
    /// No sessions yet; enrollment open when `setup_code` is given.
    pub fn new(setup_code: Option<&str>, session_ttl: Duration) -> Auth {
        let setup = match setup_code {
            Some(code) => Setup::Open {
                code: digest(code),
                failures: 0,
            },
            None => Setup::Closed,
        };
        Auth {
            state: Mutex::new(State {
                setup: Some(setup),
                ..State::default()
            }),
            session_ttl,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Every visit sweeps what ran out: the maps stay bounded by time as well as by size.
        let now = Instant::now();
        st.sessions.retain(|_, s| {
            let live = s.expires > now;
            if !live {
                s.end();
            }
            live
        });
        st.logins.retain(|_, l| l.expires > now);
        if matches!(&st.setup, Some(Setup::Running { expires, .. }) if *expires <= now) {
            st.setup = Some(Setup::Closed);
        }
        st
    }

    /// The live session the request's cookie names.
    pub fn session(&self, headers: &HeaderMap) -> Option<Arc<Session>> {
        let token = cookie(headers)?;
        self.lock().sessions.get(&digest(token)).cloned()
    }

    /// Keeps a sign-in that waits for the passkey; its token.
    pub fn login_started(&self, client: RpcClient) -> Result<String, ()> {
        let mut st = self.lock();
        if st.logins.len() >= MAX_LOGINS {
            return Err(());
        }
        let token = new_token();
        st.logins.insert(
            digest(&token),
            Login {
                client,
                expires: Instant::now() + STEP_TTL,
            },
        );
        Ok(token)
    }

    /// Takes the sign-in `token` names, once.
    pub fn login_take(&self, token: &str) -> Option<RpcClient> {
        self.lock().logins.remove(&digest(token)).map(|l| l.client)
    }

    /// Makes a session of an unlocked connection; its cookie token. The session the request came with (a
    /// browser that signs in again) ends, and past [`MAX_SESSIONS`] so does the oldest.
    pub fn session_start(&self, client: RpcClient, previous: Option<&str>) -> String {
        let mut st = self.lock();
        if let Some(old) = previous.and_then(|t| st.sessions.remove(&digest(t))) {
            old.end();
        }
        while st.sessions.len() >= MAX_SESSIONS {
            let oldest = st
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.created)
                .map(|(k, _)| *k);
            match oldest.and_then(|k| st.sessions.remove(&k)) {
                Some(s) => s.end(),
                None => break,
            }
        }
        let token = new_token();
        let now = Instant::now();
        st.sessions.insert(
            digest(&token),
            Arc::new(Session {
                client: Arc::new(client),
                expires: now + self.session_ttl,
                created: now,
                attached: AtomicBool::new(false),
                ended: watch::channel(false).0,
            }),
        );
        token
    }

    /// Ends the session the request's cookie names.
    pub fn session_end(&self, headers: &HeaderMap) {
        if let Some(token) = cookie(headers)
            && let Some(s) = self.lock().sessions.remove(&digest(token))
        {
            s.end();
        }
    }

    /// How long a session lasts.
    pub fn session_ttl(&self) -> Duration {
        self.session_ttl
    }

    /// Whether enrollment is open (a setup code works now).
    pub fn setup_open(&self) -> bool {
        matches!(self.lock().setup, Some(Setup::Open { .. }))
    }

    /// Checks a setup code. A right one is used up here: it admits exactly one enrollment. Too many wrong ones
    /// burn the code.
    pub fn setup_check(&self, code: &str) -> SetupCheck {
        let mut st = self.lock();
        let Some(Setup::Open {
            code: want,
            failures,
        }) = &mut st.setup
        else {
            return SetupCheck::Closed;
        };
        if same(want, &digest(code)) {
            st.setup = Some(Setup::Closed);
            return SetupCheck::Admitted;
        }
        *failures += 1;
        if *failures >= MAX_SETUP_FAILURES {
            tracing::warn!("han web: {MAX_SETUP_FAILURES} wrong setup codes: enrollment is closed");
            st.setup = Some(Setup::Closed);
        }
        SetupCheck::Wrong
    }

    /// Starts the enrollment a right code admitted, on `client`; its ticket.
    pub fn setup_started(&self, client: RpcClient) -> String {
        let ticket = new_token();
        self.lock().setup = Some(Setup::Running {
            ticket: digest(&ticket),
            client: Arc::new(client),
            expires: Instant::now() + SETUP_TTL,
        });
        ticket
    }

    /// The enrollment's connection, if `ticket` is its ticket.
    pub fn setup_client(&self, ticket: &str) -> Option<Arc<RpcClient>> {
        match &self.lock().setup {
            Some(Setup::Running {
                ticket: t, client, ..
            }) if same(t, &digest(ticket)) => Some(Arc::clone(client)),
            _ => None,
        }
    }

    /// Ends the enrollment `ticket` names: the passkey was added.
    pub fn setup_done(&self, ticket: &str) {
        let mut st = self.lock();
        if matches!(&st.setup, Some(Setup::Running { ticket: t, .. }) if same(t, &digest(ticket))) {
            st.setup = Some(Setup::Closed);
        }
    }
}

/// The session token the request's cookie carries.
pub(crate) fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE_NAME)
        .map(|(_, value)| value)
        .filter(|v| v.len() == 64)
}

/// The `Set-Cookie` value that gives the browser `token` for `ttl`.
pub(crate) fn set_cookie(token: &str, ttl: Duration) -> String {
    format!(
        "{COOKIE_NAME}={token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
        ttl.as_secs()
    )
}

/// The `Set-Cookie` value that removes the cookie.
pub(crate) fn clear_cookie() -> String {
    format!("{COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setup_code_is_used_once_and_burns_after_wrong_tries() {
        let a = Auth::new(Some("CODE-0123456789AB"), Duration::from_secs(60));
        assert!(a.setup_open());
        assert!(matches!(
            a.setup_check("nope-nope-nope-no"),
            SetupCheck::Wrong
        ));
        assert!(matches!(
            a.setup_check("CODE-0123456789AB"),
            SetupCheck::Admitted
        ));
        assert!(matches!(
            a.setup_check("CODE-0123456789AB"),
            SetupCheck::Closed
        ));
        assert!(!a.setup_open());

        let b = Auth::new(Some("CODE-0123456789AB"), Duration::from_secs(60));
        for _ in 0..MAX_SETUP_FAILURES {
            assert!(matches!(
                b.setup_check("wrong-wrong-wrong"),
                SetupCheck::Wrong
            ));
        }
        assert!(matches!(
            b.setup_check("CODE-0123456789AB"),
            SetupCheck::Closed
        ));
    }

    #[test]
    fn the_cookie_is_read_by_name_only() {
        let token = new_token();
        let mut h = HeaderMap::new();
        h.insert(
            COOKIE,
            format!("other=1; {COOKIE_NAME}={token}; x=y")
                .parse()
                .unwrap(),
        );
        assert_eq!(cookie(&h), Some(token.as_str()));
        let mut h = HeaderMap::new();
        h.insert(COOKIE, "han_session=abc".parse().unwrap());
        assert_eq!(cookie(&h), None);
    }

    #[test]
    fn generated_codes_are_valid() {
        assert!(setup_code_ok(&new_setup_code()));
        assert!(!setup_code_ok("short"));
        assert!(!setup_code_ok("has space in it ok"));
    }
}
