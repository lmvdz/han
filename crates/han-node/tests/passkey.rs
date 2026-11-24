//! Passkey presence on a node nobody sits at (P-18, DECISIONS-g2): `presence.backend = passkey`, a real
//! in-process home and a software P-256 authenticator standing in for the person's phone.
//!
//! * The round trip: `PasskeyAdd` and every approval or governance command answer `presence_required` with a
//!   passkey request; the face signs a challenge with the passkey and sends `PresenceAnswer`; the home's
//!   Policy accepts the entry. The face unlock (SR-108) is the same exchange.
//! * The node alone, or a passkey of its own making, gets nothing signed; an assertion over one plan does not
//!   approve another; a request is answered once.

mod common;

use common::{World, id_of, space_of, until};
use han_core::base64url;
use han_core::policy::presence::{FLAG_UP, FLAG_UV, client_data_prefix, encode_der};
use han_node::api::{
    APPROVAL_NOT_SIGNED, CallResult, Command, NodeApi, NodeError, PasskeyAssertion, PasskeyRequest,
    PasskeyUnlock, Query, Row, ViewEvent, Window,
};
use han_node::{Node, presence};
use p256::ecdsa::signature::Signer as _;
use sha2::{Digest, Sha256};

const ALICE: &str = "@alice:a.localhost";
const CODER: &str = "@coder:a.localhost";
const EXEC: &str = "@exec:a.localhost";
const RP: &str = "han.example";

type N = Node<han_net::MemTransport>;

/// A software WebAuthn authenticator: one P-256 credential for `RP`, user verification on.
struct Authenticator {
    key: p256::ecdsa::SigningKey,
    key_id: &'static str,
}

impl Authenticator {
    fn new(n: u8, key_id: &'static str) -> Self {
        Authenticator {
            key: p256::ecdsa::SigningKey::from_slice(&[n; 32]).unwrap(),
            key_id,
        }
    }

    fn public_key(&self) -> String {
        base64url::encode(self.key.verifying_key().to_sec1_point(false).as_bytes())
    }

    fn credential_id(&self) -> String {
        base64url::encode(self.key_id.as_bytes())
    }

    /// What `navigator.credentials.get` returns for `request` (the option of this credential).
    fn get(&self, request: &PasskeyRequest) -> PasskeyAssertion {
        let option = request
            .options
            .iter()
            .find(|o| o.key_id == self.key_id)
            .unwrap_or(&request.options[0]);
        assert_eq!(request.rp_id, RP);
        let challenge: [u8; 32] = base64url::decode(&option.challenge)
            .unwrap()
            .try_into()
            .unwrap();
        let mut ad = Sha256::digest(RP.as_bytes()).to_vec();
        ad.extend_from_slice(&[FLAG_UP | FLAG_UV, 0, 0, 0, 0]);
        let cd = format!(
            "{},\"origin\":\"https://{RP}\",\"crossOrigin\":false}}",
            client_data_prefix(&challenge)
        );
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(cd.as_bytes()));
        let sig: p256::ecdsa::Signature = self.key.sign(&msg);
        let (r, s) = sig.split_bytes();
        PasskeyAssertion {
            pending: request.pending.clone(),
            key_id: self.key_id.into(),
            authenticator_data: base64url::encode(&ad),
            client_data_json: base64url::encode(cd.as_bytes()),
            signature: base64url::encode(&encode_der(&r.into(), &s.into())),
        }
    }
}

fn answer(a: PasskeyAssertion) -> Command {
    Command::PresenceAnswer {
        pending: a.pending,
        key_id: a.key_id,
        authenticator_data: a.authenticator_data,
        client_data_json: a.client_data_json,
        signature: a.signature,
    }
}

/// The passkey request a command answers with.
async fn request(node: &N, cmd: Command) -> PasskeyRequest {
    match node.call(cmd).await {
        Err(NodeError::PresenceRequired {
            passkey: Some(r), ..
        }) => r,
        other => panic!("expected a passkey request, got {other:?}"),
    }
}

/// Sends `cmd` and answers its passkey request with `auth`, as a face does.
async fn act(node: &N, auth: &Authenticator, cmd: Command) -> CallResult {
    let r = request(node, cmd).await;
    node.call(answer(auth.get(&r))).await.unwrap()
}

fn gated_policy() -> String {
    let mut p = han_seq::build::space_policy("members", "invite");
    if let han_core::Value::Object(m) = &mut p {
        m.insert(
            "approvals".into(),
            han_core::json::parse(br#"[{"action":"*","approvers":["owner"]}]"#).unwrap(),
        );
    }
    String::from_utf8(han_core::json::canonicalize(&p).unwrap()).unwrap()
}

fn approvals(node: &N, space: &str) -> usize {
    let mut v = node.view(Query::Effects {
        space: Some(space.into()),
        executor: None,
        include_done: true,
        window: Window::default(),
    });
    let mut n = 0;
    while let Some(ev) = v.try_next() {
        if let ViewEvent::Snapshot { rows, .. } = ev {
            n = rows
                .iter()
                .map(|r| match r {
                    Row::Effect(e) => e.approvals.len(),
                    _ => 0,
                })
                .sum();
        }
    }
    n
}

struct Stage {
    _world: World,
    alice: N,
    coder: N,
    passkey: Authenticator,
    space: String,
    dir: std::path::PathBuf,
}

/// Alice's cloud node on the passkey backend, her passkey added, a gated space with the coder in it.
async fn stage(tag: &str) -> Stage {
    let world = World::new(&[(ALICE, 41)]);
    for (who, n) in [(CODER, 42), (EXEC, 43)] {
        world
            .home
            .register(who, "agent", "d1", &common::pubkey(n), Some(ALICE))
            .unwrap();
    }
    let dir = std::env::temp_dir().join(format!("han-passkey-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = han_node::db::NodeDb::open(&dir.join("node.db")).unwrap();
    db.set_config(presence::BACKEND_KEY, "passkey").unwrap();
    drop(db);
    let d = dir.clone();
    let alice = world.node_with(ALICE, 41, move |c| {
        c.data_dir = Some(d);
        c.presence = None;
    });
    let passkey = Authenticator::new(7, "pk1");

    // Creating a space needs no person (P-18, G2.8); governing it needs the passkey.
    let space = space_of(
        &alice
            .call(Command::SpaceCreate {
                home: world.home_ref.clone(),
                name: "team".into(),
                visibility: "members".into(),
                join: "invite".into(),
            })
            .await
            .unwrap(),
    );
    // The passkey proves itself: Alice's profile has none yet.
    let add = Command::PasskeyAdd {
        key_id: passkey.key_id.into(),
        public_key: passkey.public_key(),
        credential_id: passkey.credential_id(),
        rp_id: RP.into(),
    };
    let r = request(&alice, add).await;
    assert_eq!(r.options.len(), 1);
    assert_eq!(r.options[0].credential_id, passkey.credential_id());
    assert!(matches!(
        alice.call(answer(passkey.get(&r))).await,
        Ok(CallResult::Receipt { .. })
    ));

    let profile = format!("profile:{CODER}");
    let _ = alice
        .call(Command::SpaceFollow {
            home: world.home_ref.clone(),
            space: profile.clone(),
        })
        .await;
    alice
        .call(Command::SpaceAwait {
            space: profile.clone(),
            timeout_ms: Some(30_000),
        })
        .await
        .unwrap();
    for cmd in [
        Command::MemberSet {
            space: profile,
            actor: ALICE.into(),
            role: "owner".into(),
        },
        Command::PolicySet {
            space: space.clone(),
            policy: gated_policy(),
        },
        Command::MemberSet {
            space: space.clone(),
            actor: CODER.into(),
            role: "member".into(),
        },
    ] {
        assert!(matches!(
            act(&alice, &passkey, cmd).await,
            CallResult::Receipt { .. }
        ));
    }
    let coder = world.node(CODER, 42);
    coder
        .call(Command::SpaceFollow {
            home: world.home_ref.clone(),
            space: space.clone(),
        })
        .await
        .unwrap();
    Stage {
        _world: world,
        alice,
        coder,
        passkey,
        space,
        dir,
    }
}

impl Stage {
    async fn propose(&self, to: &str) -> String {
        let plan =
            format!(r#"{{"action":"git_push","target":"github:o/r","args":{{"to":"{to}"}}}}"#);
        let id = id_of(
            &self
                .coder
                .call(Command::EffectPropose {
                    space: self.space.clone(),
                    executor: EXEC.into(),
                    plan,
                    task: None,
                    cost: None,
                    repeatable: false,
                    expires_at: None,
                })
                .await
                .unwrap(),
        );
        let (alice, space, want) = (&self.alice, self.space.clone(), id.clone());
        until("alice sees the proposal", || {
            alice
                .call_blocking_effects(&space)
                .iter()
                .any(|e| e == &want)
        })
        .await;
        id
    }

    fn approve(&self, proposal: &str) -> Command {
        Command::EffectApprove {
            space: self.space.clone(),
            proposal: proposal.into(),
            expires_at: None,
            note: None,
            evidence: None,
        }
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

trait Effects {
    fn call_blocking_effects(&self, space: &str) -> Vec<String>;
}

impl Effects for N {
    fn call_blocking_effects(&self, space: &str) -> Vec<String> {
        let mut v = self.view(Query::Effects {
            space: Some(space.into()),
            executor: None,
            include_done: true,
            window: Window::default(),
        });
        let mut out = Vec::new();
        while let Some(ev) = v.try_next() {
            if let ViewEvent::Snapshot { rows, .. } = ev {
                out = rows
                    .into_iter()
                    .filter_map(|r| match r {
                        Row::Effect(e) => Some(e.proposal),
                        _ => None,
                    })
                    .collect();
            }
        }
        out
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_approves_the_exact_plan_over_the_node_api() {
    let s = stage("approve").await;
    let p1 = s.propose("abc").await;
    let r1 = request(&s.alice, s.approve(&p1)).await;
    assert_eq!(r1.options.len(), 1, "one option per valid passkey");
    assert!(r1.summary.contains("git_push"), "{}", r1.summary);
    assert_eq!(
        base64url::decode(&r1.options[0].challenge).unwrap().len(),
        32
    );
    let got = s.alice.call(answer(s.passkey.get(&r1))).await;
    assert!(matches!(got, Ok(CallResult::Receipt { .. })), "{got:?}");
    let (alice, space) = (&s.alice, s.space.clone());
    until("the approval is in the log", || {
        approvals(alice, &space) == 1
    })
    .await;

    // A request is answered once.
    let again = s.alice.call(answer(s.passkey.get(&r1))).await.unwrap_err();
    assert!(matches!(again, NodeError::NotFound { .. }), "{again:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_alone_cannot_approve_and_an_assertion_fits_one_plan() {
    let s = stage("alone").await;
    let p1 = s.propose("abc").await;
    let p2 = s.propose("def").await;

    // The node's own P-256 key under the passkey's key id: refused before anything is signed.
    let forged = Authenticator::new(9, "pk1");
    let r = request(&s.alice, s.approve(&p1)).await;
    let e = s.alice.call(answer(forged.get(&r))).await.unwrap_err();
    assert!(
        matches!(&e, NodeError::Denied { message } if message.starts_with(APPROVAL_NOT_SIGNED)),
        "{e:?}"
    );

    // The person's real assertion for plan 1, sent as the answer to plan 2's request.
    let r1 = request(&s.alice, s.approve(&p1)).await;
    let r2 = request(&s.alice, s.approve(&p2)).await;
    let mut moved = s.passkey.get(&r1);
    moved.pending = r2.pending.clone();
    let e = s.alice.call(answer(moved)).await.unwrap_err();
    assert!(matches!(e, NodeError::Denied { .. }), "{e:?}");
    assert_eq!(approvals(&s.alice, &s.space), 0, "nothing was signed");

    // The right one for plan 1 still goes through.
    let got = s.alice.call(answer(s.passkey.get(&r1))).await;
    assert!(matches!(got, Ok(CallResult::Receipt { .. })), "{got:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_face_unlocks_with_the_passkey() {
    let s = stage("unlock").await;
    let PasskeyUnlock::Request(r) = s.alice.passkey_unlock(None).await.unwrap() else {
        panic!("a passkey node asks for the passkey");
    };
    let forged = Authenticator::new(9, "pk1").get(&r);
    assert!(s.alice.passkey_unlock(Some(forged)).await.is_err());
    // the refused answer used the request up
    let PasskeyUnlock::Request(r) = s.alice.passkey_unlock(None).await.unwrap() else {
        panic!("a new request");
    };
    let window = s
        .alice
        .passkey_unlock(Some(s.passkey.get(&r)))
        .await
        .unwrap();
    assert!(matches!(window, PasskeyUnlock::Unlocked(w) if !w.is_zero()));
}
