//! The web face against a real in-process node on the passkey backend (the han-node test world), over real
//! HTTP and a real WebSocket, with a software WebAuthn authenticator standing in for the person's phone.
//!
//! * The gate: no cookie, a made-up cookie or another origin gets nothing; a setup code works once.
//! * The journey: enroll the first passkey with the setup code, sign in by the node's passkey unlock, and use
//!   the node through the socket (a read, a view, a governing command the sign-in unlocked).
//! * A wrong passkey gets no cookie; a node that does not take passkeys lets nobody in.

#[path = "../../../crates/han-node/tests/common/mod.rs"]
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::World;
use futures_util::{SinkExt as _, StreamExt as _};
use han_core::base64url;
use han_core::policy::presence::{FLAG_UP, FLAG_UV, client_data_prefix, encode_der};
use han_node::NodeApi;
use han_node::api::{PasskeyAssertion, PasskeyRequest};
use han_node::presence;
use han_node::rpc::RpcServer;
use han_web::{WebConfig, WebServer};
use p256::ecdsa::signature::Signer as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::{self, Message};

const ALICE: &str = "@alice:a.localhost";
const RP: &str = "han.example";
const ORIGIN: &str = "https://han.example";
const CODE: &str = "SETUP-CODE-0123456789";

/// A software WebAuthn authenticator: one P-256 credential for a relying party, user verification on.
struct Authenticator {
    key: p256::ecdsa::SigningKey,
    key_id: &'static str,
    rp: &'static str,
}

impl Authenticator {
    fn new(n: u8, key_id: &'static str) -> Self {
        Self::for_rp(n, key_id, RP)
    }

    fn for_rp(n: u8, key_id: &'static str, rp: &'static str) -> Self {
        Authenticator {
            key: p256::ecdsa::SigningKey::from_slice(&[n; 32]).unwrap(),
            key_id,
            rp,
        }
    }

    fn public_key(&self) -> String {
        base64url::encode(self.key.verifying_key().to_sec1_point(false).as_bytes())
    }

    fn credential_id(&self) -> String {
        base64url::encode(self.key_id.as_bytes())
    }

    /// What `navigator.credentials.get` returns for `request` on a page of the relying party.
    fn get(&self, request: &PasskeyRequest) -> PasskeyAssertion {
        let option = request
            .options
            .iter()
            .find(|o| o.key_id == self.key_id)
            .unwrap_or(&request.options[0]);
        assert_eq!(request.rp_id, self.rp);
        let challenge: [u8; 32] = base64url::decode(&option.challenge)
            .unwrap()
            .try_into()
            .unwrap();
        let mut ad = Sha256::digest(self.rp.as_bytes()).to_vec();
        ad.extend_from_slice(&[FLAG_UP | FLAG_UV, 0, 0, 0, 0]);
        let cd = format!(
            "{},\"origin\":\"https://{}\",\"crossOrigin\":false}}",
            client_data_prefix(&challenge),
            self.rp
        );
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(cd.as_bytes()));
        let sig: p256::ecdsa::Signature = self.key.sign(&msg);
        let (r, s) = sig.split_bytes();
        PasskeyAssertion {
            pending: request.pending.clone(),
            key_id: option.key_id.clone(),
            authenticator_data: base64url::encode(&ad),
            client_data_json: base64url::encode(cd.as_bytes()),
            signature: base64url::encode(&encode_der(&r.into(), &s.into())),
        }
    }
}

/// A node, its face endpoint and the web face in front of it.
struct Rig {
    world: World,
    _rpc: Option<RpcServer>,
    web: WebServer,
    dir: std::path::PathBuf,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Alice's node (on the passkey backend unless `passkey` is false) behind a web face; `serve: false` leaves the
/// node's endpoint unserved (the gate's checks come before any node call).
async fn rig(tag: &str, passkey: bool, serve: bool) -> Rig {
    let web = WebConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        endpoint: String::new(),
        rp_id: RP.into(),
        origin: ORIGIN.into(),
        setup_code: Some(CODE.into()),
        session_ttl: Duration::from_secs(3600),
    };
    rig_with(tag, passkey, serve, web).await
}

/// Like `rig`, with the web face's configuration (its endpoint is the node's).
async fn rig_with(tag: &str, passkey: bool, serve: bool, mut web: WebConfig) -> Rig {
    let world = World::new(&[(ALICE, 41)]);
    let dir = std::env::temp_dir().join(format!("han-web-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    if passkey {
        let db = han_node::db::NodeDb::open(&dir.join("node.db")).unwrap();
        db.set_config(presence::BACKEND_KEY, "passkey").unwrap();
    }
    let endpoint = han_node::rpc::default_endpoint(&dir);
    let rpc = if serve {
        let d = dir.clone();
        let node = world.node_with(ALICE, 41, move |c| {
            c.data_dir = Some(d);
            if passkey {
                c.presence = None;
            }
        });
        // A person's node that is set up has its home: a first space links it (needs no person, G2.8).
        node.call(han_node::api::Command::SpaceCreate {
            home: world.home_ref.clone(),
            name: "home".into(),
            visibility: "members".into(),
            join: "invite".into(),
        })
        .await
        .expect("the node reaches its home");
        let api: Arc<dyn NodeApi> = Arc::new(node);
        Some(han_node::rpc::serve(api, &endpoint).unwrap())
    } else {
        None
    };
    web.endpoint = endpoint;
    let web = han_web::start(web).await.unwrap();
    Rig {
        world,
        _rpc: rpc,
        web,
        dir,
    }
}

#[derive(Debug)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Value,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// One HTTP/1.1 request on its own connection.
async fn http(
    rig: &Rig,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Reply {
    let mut conn = tokio::net::TcpStream::connect(rig.web.local_addr())
        .await
        .unwrap();
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nhost: {RP}\r\nconnection: close\r\ncontent-length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body);
    conn.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), conn.read_to_end(&mut raw))
        .await
        .expect("the server answers")
        .unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.lines();
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();
    Reply {
        status,
        headers,
        body: serde_json::from_str(body).unwrap_or(Value::String(body.to_owned())),
    }
}

const JSON: (&str, &str) = ("content-type", "application/json");
const SAME: (&str, &str) = ("origin", ORIGIN);

async fn post(rig: &Rig, path: &str, body: Value, extra: &[(&str, &str)]) -> Reply {
    let mut headers = vec![JSON, SAME];
    headers.extend_from_slice(extra);
    http(rig, "POST", path, &headers, Some(body)).await
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Opens the WebSocket; the refusal's status when the upgrade is refused.
async fn ws(rig: &Rig, origin: &str, cookie: Option<&str>) -> Result<Ws, u16> {
    let mut req = format!("ws://{}/api/ws", rig.web.local_addr())
        .into_client_request()
        .unwrap();
    req.headers_mut().insert("origin", origin.parse().unwrap());
    if let Some(c) = cookie {
        req.headers_mut().insert("cookie", c.parse().unwrap());
    }
    match tokio_tungstenite::connect_async(req).await {
        Ok((s, _)) => Ok(s),
        Err(tungstenite::Error::Http(r)) => Err(r.status().as_u16()),
        Err(e) => panic!("websocket: {e}"),
    }
}

/// The next JSON message for which `pick` holds, skipping others.
async fn next(socket: &mut Ws, pick: impl Fn(&Value) -> bool) -> Value {
    let found = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(msg) = socket.next().await {
            if let Message::Text(t) = msg.unwrap() {
                let v: Value = serde_json::from_str(t.as_str()).unwrap();
                if pick(&v) {
                    return v;
                }
            }
        }
        panic!("the socket closed");
    })
    .await;
    found.expect("an answer on the socket")
}

async fn call(socket: &mut Ws, id: u64, cmd: Value) -> Value {
    let msg = json!({ "id": id, "op": "call", "cmd": cmd });
    socket
        .send(Message::Text(msg.to_string().into()))
        .await
        .unwrap();
    next(socket, |v| v["id"] == id).await
}

fn request_of(v: &Value) -> PasskeyRequest {
    serde_json::from_value(v.clone()).expect("a passkey request")
}

/// Adds Alice's first passkey through the face, as the setup page does.
async fn enroll(rig: &Rig, passkey: &Authenticator) {
    let begin = post(rig, "/api/setup", json!({ "code": CODE }), &[]).await;
    assert_eq!(begin.status, 200, "{:?}", begin.body);
    assert_eq!(begin.body["rp_id"], RP);
    assert_eq!(begin.body["actor"], ALICE);
    let setup = begin.body["setup"].as_str().unwrap().to_owned();

    // The code admitted this enrollment and no other.
    let again = post(rig, "/api/setup", json!({ "code": CODE }), &[]).await;
    assert_eq!(
        again.status, 410,
        "a setup code works once: {:?}",
        again.body
    );

    let add = post(
        rig,
        "/api/setup/add",
        json!({
            "setup": setup,
            "key_id": passkey.key_id,
            "public_key": passkey.public_key(),
            "credential_id": passkey.credential_id(),
        }),
        &[],
    )
    .await;
    assert_eq!(add.status, 200, "{:?}", add.body);
    let request = request_of(&add.body["request"]);
    assert_eq!(request.options[0].credential_id, passkey.credential_id());
    let answer = post(
        rig,
        "/api/setup/answer",
        json!({ "setup": setup, "assertion": passkey.get(&request) }),
        &[],
    )
    .await;
    assert_eq!(answer.status, 200, "{:?}", answer.body);
    assert_eq!(answer.body["result"]["type"], "receipt");
    // the enrollment is over: its ticket admits nothing more
    let late = post(
        rig,
        "/api/setup/add",
        json!({ "setup": setup, "key_id": "pk2", "public_key": "x", "credential_id": "y" }),
        &[],
    )
    .await;
    assert_eq!(late.status, 401);
}

/// Signs in with `passkey`: the cookie header to send, or the failed reply.
async fn sign_in(rig: &Rig, passkey: &Authenticator) -> Result<String, Reply> {
    let start = post(rig, "/api/login", json!({}), &[]).await;
    assert_eq!(start.status, 200, "{:?}", start.body);
    let request = request_of(&start.body["request"]);
    let finish = post(
        rig,
        "/api/login/finish",
        json!({ "login": start.body["login"], "assertion": passkey.get(&request) }),
        &[],
    )
    .await;
    if finish.status != 200 {
        return Err(finish);
    }
    assert!(finish.body["window_ms"].as_u64().unwrap() > 0);
    let set = finish
        .header("set-cookie")
        .expect("a session cookie")
        .to_owned();
    for attr in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
        assert!(set.contains(attr), "the cookie is {attr}: {set}");
    }
    Ok(set.split(';').next().unwrap().to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gate_refuses_without_a_cookie_or_from_another_origin() {
    let rig = rig("gate", true, false).await;

    assert_eq!(ws(&rig, ORIGIN, None).await.err(), Some(401), "no cookie");
    let forged = format!("__Host-han_session={}", "ab".repeat(32));
    assert_eq!(
        ws(&rig, ORIGIN, Some(&forged)).await.err(),
        Some(401),
        "a made-up cookie"
    );
    assert_eq!(
        ws(&rig, "https://evil.example", Some(&forged)).await.err(),
        Some(403),
        "another origin"
    );

    let cross = http(
        &rig,
        "POST",
        "/api/login",
        &[JSON, ("origin", "https://evil.example")],
        Some(json!({})),
    )
    .await;
    assert_eq!(cross.status, 403);
    let no_origin = http(&rig, "POST", "/api/login", &[JSON], Some(json!({}))).await;
    assert_eq!(no_origin.status, 403);
    let form = http(
        &rig,
        "POST",
        "/api/login",
        &[SAME, ("content-type", "text/plain")],
        Some(json!({})),
    )
    .await;
    assert_eq!(form.status, 415);
    let cross_setup = http(
        &rig,
        "POST",
        "/api/setup",
        &[JSON, ("origin", "https://evil.example")],
        Some(json!({ "code": CODE })),
    )
    .await;
    assert_eq!(cross_setup.status, 403);

    let session = http(&rig, "GET", "/api/session", &[], None).await;
    assert_eq!(session.body["signed_in"], false);
    assert_eq!(session.body["setup_open"], true);
    let wrong = post(
        &rig,
        "/api/setup",
        json!({ "code": "NOT-THE-CODE-0000000" }),
        &[],
    )
    .await;
    assert_eq!(wrong.status, 403);
    let session = http(&rig, "GET", "/api/session", &[], None).await;
    assert_eq!(
        session.body["setup_open"], true,
        "a wrong code does not use the code up"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_page_is_served_whole_with_a_strict_policy() {
    let rig = rig("page", true, false).await;
    let page = http(&rig, "GET", "/", &[], None).await;
    assert_eq!(page.status, 200);
    let csp = page.header("content-security-policy").unwrap();
    assert!(
        csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"),
        "{csp}"
    );
    assert!(
        csp.contains("connect-src 'self' wss://han.example"),
        "{csp}"
    );
    assert!(page.body.as_str().unwrap().contains("/app.js"));
    for (file, kind) in [
        ("/app.js", "text/javascript"),
        ("/lib.mjs", "text/javascript"),
        ("/app.css", "text/css"),
        ("/icon.svg", "image/svg+xml"),
        ("/manifest.webmanifest", "application/manifest+json"),
    ] {
        let r = http(&rig, "GET", file, &[], None).await;
        assert_eq!(r.status, 200, "{file}");
        assert!(
            r.header("content-type").unwrap().starts_with(kind),
            "{file}"
        );
        assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
    }
    assert_eq!(
        http(&rig, "GET", "/secret.txt", &[], None).await.status,
        404
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_enrolls_signs_in_and_uses_the_node_through_the_socket() {
    let rig = rig("journey", true, true).await;
    let passkey = Authenticator::new(7, "pk1");
    enroll(&rig, &passkey).await;

    // Somebody else's passkey gets no cookie.
    let forged = sign_in(&rig, &Authenticator::new(9, "pk1"))
        .await
        .unwrap_err();
    assert_eq!(forged.status, 401, "{:?}", forged.body);
    assert!(forged.header("set-cookie").is_none());

    let cookie = sign_in(&rig, &passkey).await.unwrap();
    let session = http(&rig, "GET", "/api/session", &[("cookie", &cookie)], None).await;
    assert_eq!(session.body["signed_in"], true);
    assert_eq!(session.body["setup_open"], false);

    // The right cookie from another origin is still refused.
    assert_eq!(
        ws(&rig, "https://evil.example", Some(&cookie)).await.err(),
        Some(403)
    );
    let mut socket = ws(&rig, ORIGIN, Some(&cookie))
        .await
        .expect("the socket opens");
    // One page per session at a time.
    assert_eq!(ws(&rig, ORIGIN, Some(&cookie)).await.err(), Some(409));

    // A read.
    let book = call(&mut socket, 1, json!({ "type": "trust_book_get" })).await;
    assert_eq!(book["ok"]["type"], "trust_book", "{book}");

    // A view, pushed.
    let view = json!({ "id": 2, "op": "view", "query": { "type": "node_status" } });
    socket
        .send(Message::Text(view.to_string().into()))
        .await
        .unwrap();
    let event = next(&mut socket, |v| v["sub"] == 2).await;
    assert_eq!(event["event"]["type"], "snapshot");
    assert_eq!(event["event"]["rows"][0]["row"]["actor"], ALICE);

    // A governing command: the sign-in unlocked this session's node connection.
    let home = serde_json::to_value(&rig.world.home_ref).unwrap();
    let created = call(
        &mut socket,
        3,
        json!({ "type": "space_create", "home": home, "name": "contacts", "visibility": "members", "join": "invite" }),
    )
    .await;
    let space = created["ok"]["space"].as_str().expect("a space").to_owned();
    let invite = call(
        &mut socket,
        4,
        json!({ "type": "invite", "space": space, "auto_admit": true }),
    )
    .await;
    assert_eq!(invite["ok"]["type"], "ticket", "{invite}");
    assert!(invite["ok"]["text"].as_str().unwrap().starts_with("han1"));

    // A malformed message is answered, and the socket lives on.
    socket
        .send(Message::Text(
            r#"{"id": 5, "op": "call", "cmd": {"type": "nope"}}"#.into(),
        ))
        .await
        .unwrap();
    let bad = next(&mut socket, |v| v["id"] == 5).await;
    assert_eq!(bad["err"]["code"], "invalid");

    // Signing out ends the session and its socket.
    let out = post(&rig, "/api/logout", json!({}), &[("cookie", &cookie)]).await;
    assert_eq!(out.status, 200);
    assert!(out.header("set-cookie").unwrap().contains("Max-Age=0"));
    let bye = next(&mut socket, |v| v.get("bye").is_some()).await;
    assert_eq!(bye["bye"], "signed out");
    assert_eq!(ws(&rig, ORIGIN, Some(&cookie)).await.err(), Some(401));
}

/// Sends `cmd` as the page does: a passkey request is answered with `passkey` and `PresenceAnswer`. The `ok`.
async fn act(socket: &mut Ws, id: &mut u64, passkey: &Authenticator, cmd: Value) -> Value {
    *id += 1;
    let first = call(socket, *id, cmd.clone()).await;
    if first["err"]["code"] != "presence_required" {
        assert!(first.get("ok").is_some(), "{cmd}: {first}");
        return first["ok"].clone();
    }
    let request = request_of(&first["err"]["passkey"]);
    let a = passkey.get(&request);
    let mut answer = serde_json::to_value(&a).unwrap();
    answer["type"] = json!("presence_answer");
    *id += 1;
    let second = call(socket, *id, answer).await;
    assert!(second.get("ok").is_some(), "{cmd} answered: {second}");
    second["ok"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_is_signed_by_the_passkey_over_the_socket() {
    const CODER: &str = "@coder:a.localhost";
    const EXEC: &str = "@exec:a.localhost";
    let rig = rig("approve", true, true).await;
    for (who, n) in [(CODER, 42), (EXEC, 43)] {
        rig.world
            .home
            .register(who, "agent", "d1", &common::pubkey(n), Some(ALICE))
            .unwrap();
    }
    let passkey = Authenticator::new(7, "pk1");
    enroll(&rig, &passkey).await;
    let cookie = sign_in(&rig, &passkey).await.unwrap();
    let mut socket = ws(&rig, ORIGIN, Some(&cookie)).await.unwrap();
    let mut id = 0;
    let home = serde_json::to_value(&rig.world.home_ref).unwrap();

    // Alice confirms her agent, gates a space on her approval and lets the agent in: each entry asks the passkey.
    let space = act(
        &mut socket,
        &mut id,
        &passkey,
        json!({ "type": "space_create", "home": home, "name": "team", "visibility": "members", "join": "invite" }),
    )
    .await["space"]
        .as_str()
        .unwrap()
        .to_owned();
    let profile = format!("profile:{CODER}");
    let _ = act(
        &mut socket,
        &mut id,
        &passkey,
        json!({ "type": "space_follow", "home": home, "space": profile }),
    )
    .await;
    act(
        &mut socket,
        &mut id,
        &passkey,
        json!({ "type": "space_await", "space": profile, "timeout_ms": 30000 }),
    )
    .await;
    let mut policy = han_seq::build::space_policy("members", "invite");
    if let han_core::Value::Object(m) = &mut policy {
        m.insert(
            "approvals".into(),
            han_core::json::parse(br#"[{"action":"*","approvers":["owner"]}]"#).unwrap(),
        );
    }
    let policy = String::from_utf8(han_core::json::canonicalize(&policy).unwrap()).unwrap();
    for cmd in [
        json!({ "type": "member_set", "space": profile, "actor": ALICE, "role": "owner" }),
        json!({ "type": "policy_set", "space": space, "policy": policy }),
        json!({ "type": "member_set", "space": space, "actor": CODER, "role": "member" }),
    ] {
        let ok = act(&mut socket, &mut id, &passkey, cmd).await;
        assert_eq!(ok["type"], "receipt", "{ok}");
    }

    // The agent proposes a push; Alice sees it with its verified plan.
    let coder = rig.world.node(CODER, 42);
    coder
        .call(han_node::api::Command::SpaceFollow {
            home: rig.world.home_ref.clone(),
            space: space.clone(),
        })
        .await
        .unwrap();
    let plan =
        r#"{"action":"git_push","target":"github:lmvdz/han-journey","args":{"to":"queue/1"}}"#;
    let proposed = coder
        .call(han_node::api::Command::EffectPropose {
            space: space.clone(),
            executor: EXEC.into(),
            plan: plan.into(),
            task: None,
            cost: None,
            repeatable: false,
            expires_at: None,
        })
        .await
        .unwrap();
    let proposal = common::id_of(&proposed);
    id += 1;
    let view = json!({ "id": id, "op": "view", "query": { "type": "approvals", "actor": ALICE } });
    let sub = id;
    socket
        .send(Message::Text(view.to_string().into()))
        .await
        .unwrap();
    let row = loop {
        let ev = next(&mut socket, |v| v["sub"] == sub).await;
        let rows: Vec<Value> = match ev["event"]["type"].as_str() {
            Some("snapshot" | "resnapshot") => {
                ev["event"]["rows"].as_array().cloned().unwrap_or_default()
            }
            Some("diff") => ev["event"]["ops"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|op| op.get("row").cloned())
                .collect(),
            _ => vec![],
        };
        if let Some(r) = rows.into_iter().find(|r| r["row"]["proposal"] == proposal) {
            break r["row"].clone();
        }
    };
    assert_eq!(row["digest_verified"], true, "{row}");
    assert_eq!(row["can_approve"], true, "{row}");
    assert_eq!(row["action"], "git_push");

    // Approving asks the passkey for this exact plan; the answer is the approval's receipt.
    let approved = act(
        &mut socket,
        &mut id,
        &passkey,
        json!({ "type": "effect_approve", "space": space, "proposal": proposal }),
    )
    .await;
    assert_eq!(approved["type"], "receipt", "{approved}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_without_passkeys_lets_nobody_in() {
    // The world's nodes confirm every prompt (a test double): the face must not take that for a person.
    let rig = rig("nopasskey", false, true).await;
    let start = post(&rig, "/api/login", json!({}), &[]).await;
    assert_eq!(start.status, 409, "{:?}", start.body);
    assert!(start.header("set-cookie").is_none());
}

/// For a browser-automation run (docs/web-face.md): Alice's passkey node behind the face at
/// `http://localhost:$HAN_WEB_BROWSER_PORT` (default 18080), `rp_id` `localhost`, for `$HAN_WEB_BROWSER_SECS` seconds
/// (default 600). Alice's passkey is a software one whose private key is printed, for the browser's virtual
/// authenticator (`WebAuthn.addCredential`); with it the rig gates a space on her approval with her agent in it
/// and makes Sam a contact. Then the agent proposes a push and Sam asks her gatekeeper for something, so the page
/// shows a held request and an approval. Run with
/// `cargo test -p han-web --test web -- --ignored --nocapture serve_for_a_browser`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "serves until a browser run is done"]
async fn serve_for_a_browser() {
    use base64::Engine as _;
    use han_node::api::{CallResult, Command, NodeError};
    const CODER: &str = "@coder:a.localhost";
    const EXEC: &str = "@exec:a.localhost";
    const SAM: &str = "@sam:a.localhost";
    let env = |k: &str, d: u64| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let port = env("HAN_WEB_BROWSER_PORT", 18080);
    let rig = rig_with(
        "browser",
        true,
        false,
        WebConfig {
            bind: format!("127.0.0.1:{port}").parse().unwrap(),
            endpoint: String::new(),
            rp_id: "localhost".into(),
            origin: format!("http://localhost:{port}"),
            setup_code: None,
            session_ttl: Duration::from_secs(3600),
        },
    )
    .await;
    let w = &rig.world;
    let d = rig.dir.clone();
    let alice = Arc::new(w.node_with(ALICE, 41, move |c| {
        c.data_dir = Some(d);
        c.presence = None;
    }));
    let passkey = Authenticator::for_rp(7, "pk1", "localhost");
    // Sends `cmd` and answers its passkey request with the rig's passkey.
    let act = async |cmd: Command| match alice.call(cmd).await {
        Err(NodeError::PresenceRequired {
            passkey: Some(r), ..
        }) => {
            let a = passkey.get(&r);
            alice
                .call(Command::PresenceAnswer {
                    pending: a.pending,
                    key_id: a.key_id,
                    authenticator_data: a.authenticator_data,
                    client_data_json: a.client_data_json,
                    signature: a.signature,
                })
                .await
                .unwrap()
        }
        other => other.unwrap(),
    };
    for (who, n) in [(CODER, 42), (EXEC, 43)] {
        w.home
            .register(who, "agent", "d1", &common::pubkey(n), Some(ALICE))
            .unwrap();
    }
    w.home
        .register(SAM, "human", "d1", &common::pubkey(44), None)
        .unwrap();
    let space = common::space_of(
        &act(Command::SpaceCreate {
            home: w.home_ref.clone(),
            name: "team".into(),
            visibility: "members".into(),
            join: "invite".into(),
        })
        .await,
    );
    act(Command::PasskeyAdd {
        key_id: passkey.key_id.into(),
        public_key: passkey.public_key(),
        credential_id: passkey.credential_id(),
        rp_id: "localhost".into(),
    })
    .await;
    let profile = format!("profile:{CODER}");
    let _ = alice
        .call(Command::SpaceFollow {
            home: w.home_ref.clone(),
            space: profile.clone(),
        })
        .await;
    act(Command::SpaceAwait {
        space: profile.clone(),
        timeout_ms: Some(30_000),
    })
    .await;
    let mut policy = han_seq::build::space_policy("members", "invite");
    if let han_core::Value::Object(m) = &mut policy {
        m.insert(
            "approvals".into(),
            han_core::json::parse(br#"[{"action":"*","approvers":["owner"]}]"#).unwrap(),
        );
    }
    let policy = String::from_utf8(han_core::json::canonicalize(&policy).unwrap()).unwrap();
    for cmd in [
        Command::MemberSet {
            space: profile,
            actor: ALICE.into(),
            role: "owner".into(),
        },
        Command::PolicySet {
            space: space.clone(),
            policy,
        },
        Command::MemberSet {
            space: space.clone(),
            actor: CODER.into(),
            role: "member".into(),
        },
        Command::ContactSet {
            actor: SAM.into(),
            nodes: Some(vec![common::pubkey(44)]),
            level: "contact".into(),
        },
    ] {
        act(cmd).await;
    }
    let api: Arc<dyn NodeApi> = alice.clone();
    let _rpc = han_node::rpc::serve(api, &han_node::rpc::default_endpoint(&rig.dir)).unwrap();

    let coder = w.node(CODER, 42);
    coder
        .call(Command::SpaceFollow {
            home: w.home_ref.clone(),
            space: space.clone(),
        })
        .await
        .unwrap();
    coder
        .call(Command::EffectPropose {
            space,
            executor: EXEC.into(),
            plan: r#"{"action":"git_push","target":"github:lmvdz/han-journey","args":{"to":"queue/fix-flaky"}}"#.into(),
            task: None,
            cost: None,
            repeatable: false,
            expires_at: None,
        })
        .await
        .unwrap();
    let sam = w.node(SAM, 44);
    let sent = sam
        .call(Command::TalkSend {
            to: common::pubkey(41),
            addrs: vec![],
            relays: vec![],
            agent: Some("gatekeeper".into()),
            text: "Can you fix the flaky test in han-journey?".into(),
            in_reply_to: None,
            terms: None,
        })
        .await
        .unwrap();
    assert!(
        matches!(sent, CallResult::TalkSent { held: true, .. }),
        "{sent:?}"
    );

    // The passkey as `WebAuthn.addCredential` takes it: PKCS#8 of the P-256 key (RFC 5915 inside, no public key).
    let mut pkcs8 = vec![
        0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27, 0x30, 0x25,
        0x02, 0x01, 0x01, 0x04, 0x20,
    ];
    pkcs8.extend_from_slice(&[7u8; 32]);
    let b64 = base64::engine::general_purpose::STANDARD;
    println!(
        "credential: {}",
        json!({
            "credentialId": b64.encode(passkey.key_id.as_bytes()),
            "isResidentCredential": false,
            "rpId": "localhost",
            "privateKey": b64.encode(&pkcs8),
            "signCount": 1,
        })
    );
    println!("ready: http://localhost:{}/", rig.web.local_addr().port());
    tokio::time::sleep(Duration::from_secs(env("HAN_WEB_BROWSER_SECS", 600))).await;
    drop((coder, sam));
}

#[test]
fn the_page_helpers_pass() {
    // The page's pure helpers have their own tests in JavaScript; they run where node or bun is installed.
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/js/lib.test.mjs");
    let Some(runner) = ["node", "bun"].into_iter().find(|r| {
        std::process::Command::new(r)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }) else {
        eprintln!("neither node nor bun is installed: tests/js/lib.test.mjs not run");
        return;
    };
    let out = std::process::Command::new(runner)
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{runner} {}:\n{}{}",
        script.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
