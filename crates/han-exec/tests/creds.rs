//! The credential-source plug-in point: both implementations pass `creds::conformance::run`, the `files` source
//! (a GitHub App against a local GitHub token endpoint, and a fixed token) and the `cred` source against a local
//! fake of Cred's documented delegation API (`POST /api/v1/delegate`, `POST /api/v1/use`: bearer agent token,
//! DPoP proofs by the agent's did:key, Permissions, raw tokens and Delegation Tokens). The same suite runs against
//! a real Cred server with `cargo test -p han-exec --test creds -- --ignored` (see `cred_live.mjs`).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use han_core::{PublicKey, SigningKey};
use han_exec::actions::HttpRequest;
use han_exec::clock::{SystemWall, Wall};
use han_exec::creds::conformance::{self, ManualWall, Subject};
use han_exec::creds::cred::{CredConfig, CredSource};
use han_exec::creds::{
    CredentialSource, Credentials, Grant, GrantRequest, Refusal, Scope, did_key,
};
use han_exec::github::{GithubAccess, GithubMinter, JwtSource};
use han_exec::{
    Action, ActionCtx, ExecConfig, GithubApp, HttpCredential, IdempotencyKey, Outcome, Secret,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// One HTTP request a fake service received.
struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

type Handler = Arc<dyn Fn(Request) -> (u16, Value) + Send + Sync>;

/// A one-request-per-connection HTTP/1.1 service on 127.0.0.1; its base URL.
async fn serve(handler: Handler) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let handler = handler.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    let Ok(n) = s.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let mut lines = head.split("\r\n");
                let mut first = lines.next().unwrap_or("").split(' ');
                let method = first.next().unwrap_or("").to_owned();
                let path = first.next().unwrap_or("").to_owned();
                let headers: Vec<(String, String)> = lines
                    .filter_map(|l| l.split_once(':'))
                    .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
                    .collect();
                let len: usize = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.parse().ok())
                    .unwrap_or(0);
                let mut body = buf[head_end + 4..].to_vec();
                while body.len() < len {
                    let Ok(n) = s.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
                let (status, answer) = handler(Request {
                    method,
                    path,
                    headers,
                    body,
                });
                let text = answer.to_string();
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

/// RFC 3339 of Unix seconds (UTC).
fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn random_hex() -> String {
    let mut b = [0u8; 12];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b).unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn actor() -> SigningKey {
    SigningKey::from_seed([0xc5; 32])
}

// ---------------------------------------------------------------------------------------------------------------
// The files source

const JWT_CANARY: &str = "app-jwt-CANARY-7d1f";

struct StaticJwt;

impl JwtSource for StaticJwt {
    fn jwt(&self, _: u64, _: u64) -> Result<Secret, String> {
        Ok(Secret::new(JWT_CANARY))
    }
}

/// GitHub's installation-token endpoint: a token for any repository but `o/refused`, with exactly the asked
/// permissions, valid an hour.
async fn github_tokens() -> String {
    serve(Arc::new(|r: Request| {
        if r.method != "POST" || r.path != "/app/installations/7/access_tokens" {
            return (404, json!({"message": "Not Found"}));
        }
        if r.header("authorization") != Some(&format!("Bearer {JWT_CANARY}")) {
            return (401, json!({"message": "Bad credentials"}));
        }
        let body = r.json();
        if body["repositories"] == json!(["refused"]) {
            return (422, json!({"message": "There is at least one repository that does not exist or is not accessible to the parent installation."}));
        }
        (
            201,
            json!({"token": format!("ghs_{}", random_hex()), "expires_at": rfc3339(SystemWall.now_secs() + 3600),
                   "permissions": body["permissions"], "repository_selection": "selected"}),
        )
    }))
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_files_source_with_a_github_app_conforms() {
    let api = github_tokens().await;
    let app = GithubApp {
        app_id: 1,
        installation_id: 7,
        api_base: Some(api),
        private_key: String::new(),
    };
    conformance::run(|wall| Subject {
        source: Arc::new(
            GithubMinter::new(&app, Box::new(StaticJwt))
                .unwrap()
                .with_wall(wall),
        ),
        actor: actor().public_key(),
        provider: "github".into(),
        scope: Scope::github("o/r", &[("contents", "write"), ("pull_requests", "write")]),
        brokered: false,
        refused: (
            "github".into(),
            Scope::github("o/refused", &[("contents", "write")]),
        ),
        canaries: vec![JWT_CANARY.into()],
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_files_source_with_a_fixed_token_conforms() {
    const TOKEN: &str = "github_pat_CANARY_5e0c";
    conformance::run(|wall| Subject {
        source: Arc::new(
            GithubMinter::from_token(Secret::new(TOKEN), None)
                .unwrap()
                .with_wall(wall),
        ),
        actor: actor().public_key(),
        provider: "github".into(),
        scope: Scope::github("o/r", &[("contents", "write"), ("issues", "write")]),
        brokered: false,
        refused: (
            "google".into(),
            Scope::new("calendar", ["calendar.readonly"]),
        ),
        canaries: vec![TOKEN.into()],
    })
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------------------------------------------
// The checked credentials, whatever the source does

/// A source that grants more than it is asked for, or a handle when a token is needed.
#[derive(Debug)]
struct Misbehaving {
    widen: bool,
}

#[async_trait::async_trait]
impl CredentialSource for Misbehaving {
    fn name(&self) -> &'static str {
        "misbehaving"
    }

    async fn grant(&self, req: &GrantRequest) -> Result<Grant, Refusal> {
        let mut scope = req.scope.clone();
        if self.widen {
            scope.actions.insert("administration:write".into());
            return Ok(Grant::Token {
                secret: Secret::new("t"),
                expires: SystemWall.now_secs() + 600,
                scope,
            });
        }
        Ok(Grant::Brokered {
            handle: Secret::new("h"),
            expires: SystemWall.now_secs() + 600,
            scope,
        })
    }
}

#[tokio::test]
async fn credentials_refuse_a_wider_grant_and_a_handle_where_a_token_is_needed() {
    for widen in [true, false] {
        let creds = Arc::new(Credentials::new(
            Arc::new(Misbehaving { widen }),
            actor().public_key(),
            Arc::new(SystemWall),
        ));
        let github = GithubAccess::new(creds, None, false);
        let e = github
            .token("o/r", &[("contents", "write")], "git_push github:o/r")
            .await
            .unwrap_err();
        let want = if widen {
            "wider than asked"
        } else {
            "needs a token"
        };
        assert!(e.contains(want), "{e}");
    }
}

#[tokio::test]
async fn a_grant_is_used_no_longer_than_the_request_asks() {
    let wall = Arc::new(ManualWall::new());
    let creds = Credentials::new(
        Arc::new(GithubMinter::from_token(Secret::new("t"), None).unwrap()),
        actor().public_key(),
        wall.clone(),
    );
    let req = creds.request(
        "github",
        Scope::github("o/r", &[("contents", "write")]),
        "test",
        Duration::from_secs(30),
        false,
    );
    let g = creds.grant(&req).await.unwrap();
    let now = wall.now_secs();
    assert_eq!(g.expires(), now + 30);
    wall.set(now + 29);
    assert!(creds.live(&g).is_ok());
    wall.set(now + 30);
    let e = creds.live(&g).unwrap_err();
    assert!(e.reason().contains("expired"), "{e}");
}

// ---------------------------------------------------------------------------------------------------------------
// The cred source against a fake of Cred's API

const AGENT_TOKEN: &str = "cred_at_CANARY_0b9e2f";

/// What the fake Cred server holds and saw.
#[derive(Default)]
struct Cred {
    /// The connection's stored scopes, by service.
    connections: HashMap<String, Vec<String>>,
    /// Permissions: allowed scopes by (agent did, service).
    permissions: HashMap<(String, String), Vec<String>>,
    /// `CRED_ALLOW_RAW_TOKENS`.
    allow_raw: bool,
    /// Misbehave: answer one more scope than granted.
    widen: bool,
    /// DPoP proof ids seen.
    jtis: HashSet<String>,
    /// Delegation Tokens issued, with their agent.
    handles: HashMap<String, String>,
    /// Delegation requests (bodies) and brokered calls (bodies).
    delegations: Vec<Value>,
    uses: Vec<Value>,
}

fn b64json(seg: &str) -> Option<Value> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(seg).ok()?).ok()
}

/// Verifies a compact EdDSA JWS by `did`'s key; its header and claims.
fn verify_jws(jws: &str, did: &str) -> Result<(Value, Value, PublicKey), String> {
    let parts: Vec<&str> = jws.split('.').collect();
    let [h, c, s] = parts[..] else {
        return Err("not a compact JWS".into());
    };
    let header = b64json(h).ok_or("header")?;
    let claims = b64json(c).ok_or("claims")?;
    if header["alg"] != "EdDSA" {
        return Err("alg".into());
    }
    let key = match header.get("jwk") {
        Some(jwk) => {
            if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" || jwk.get("d").is_some() {
                return Err("jwk".into());
            }
            PublicKey::from_base64url(jwk["x"].as_str().ok_or("x")?).map_err(|_| "x")?
        }
        None => did_to_key(did)?,
    };
    if did_key(&key) != did {
        return Err(format!("key is not {did}"));
    }
    key.verify(format!("{h}.{c}").as_bytes(), s)
        .map_err(|_| "signature".to_string())?;
    Ok((header, claims, key))
}

/// The key a did:key names (decoded with the multibase alphabet, a different code path from `did_key`).
fn did_to_key(did: &str) -> Result<PublicKey, String> {
    const ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let z = did.strip_prefix("did:key:z").ok_or("not did:key:z")?;
    let mut n: Vec<u8> = Vec::new(); // big-endian bytes
    for ch in z.chars() {
        let mut carry = ALPHABET.find(ch).ok_or("base58")? as u32;
        for b in n.iter_mut().rev() {
            carry += u32::from(*b) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            n.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let lead = z.chars().take_while(|c| *c == '1').count();
    let mut bytes = vec![0u8; lead];
    bytes.extend(n);
    if bytes.len() != 34 || bytes[..2] != [0xed, 0x01] {
        return Err("not an Ed25519 did:key".into());
    }
    PublicKey::from_base64url(&han_core::base64url::encode(&bytes[2..])).map_err(|_| "key".into())
}

/// Cred's DPoP checks: `typ`, the agent's key, signature, `htm`, `htu`, `iat` within 120 s, a fresh `jti`, and `ath`
/// and `cred_req` when given.
fn check_proof(
    st: &mut Cred,
    proof: Option<&str>,
    did: &str,
    htu: &str,
    bound: Option<(&str, &str)>,
) -> Result<(), String> {
    let (header, claims, _) = verify_jws(proof.ok_or("a DPoP proof is required")?, did)?;
    if header["typ"] != "dpop+jwt" || header.get("jwk").is_none() {
        return Err("typ/jwk".into());
    }
    if claims["htm"] != "POST" || claims["htu"] != htu {
        return Err(format!("htm/htu {claims}"));
    }
    let iat = claims["iat"].as_i64().ok_or("iat")?;
    if (iat - SystemWall.now_secs()).abs() > 120 {
        return Err("iat".into());
    }
    let jti = claims["jti"]
        .as_str()
        .filter(|j| !j.is_empty())
        .ok_or("jti")?;
    if !st.jtis.insert(jti.to_owned()) {
        return Err("replayed jti".into());
    }
    if let Some((ath, req)) = bound
        && (claims["ath"] != ath || claims["cred_req"] != req)
    {
        return Err("ath/cred_req".into());
    }
    Ok(())
}

fn refuse(status: u16, error: &str, message: &str) -> (u16, Value) {
    (status, json!({"error": error, "message": message}))
}

fn delegate(st: &mut Cred, base: &str, r: &Request) -> (u16, Value) {
    if r.header("authorization") != Some(&format!("Bearer {AGENT_TOKEN}")) {
        return (
            401,
            json!({"error": "Unauthorized. Provide a valid Bearer token."}),
        );
    }
    let body = r.json();
    let Some(service) = body["service"].as_str() else {
        return (400, json!({"error": "service is required"}));
    };
    let raw = body["token_format"] == "raw";
    if raw && !st.allow_raw {
        return refuse(
            403,
            "raw_token_disabled",
            "This server does not hand out provider tokens.",
        );
    }
    let Some(did) = body["agent_did"]
        .as_str()
        .filter(|d| d.starts_with("did:key:"))
    else {
        return refuse(400, "agent_key_required", "send agent_did as a did:key");
    };
    let endpoint = format!("{base}/api/v1/delegate");
    if let Err(m) = check_proof(st, r.header("dpop"), did, &endpoint, None) {
        return refuse(401, "invalid_dpop_proof", &m);
    }
    if let Some(a) = body.get("client_assertion") {
        let ok = verify_jws(a.as_str().unwrap_or(""), did).is_ok_and(|(_, c, _)| {
            c["iss"] == did
                && c["sub"] == did
                && c["aud"] == endpoint
                && (1..=300)
                    .contains(&(c["exp"].as_i64().unwrap_or(0) - c["iat"].as_i64().unwrap_or(0)))
        });
        if !ok
            || body["client_assertion_type"]
                != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        {
            return refuse(401, "invalid_client", "client assertion");
        }
    }
    st.delegations.push(body.clone());
    let Some(stored) = st.connections.get(service).cloned() else {
        return refuse(403, "consent_required", "No credentials stored.");
    };
    let Some(allowed) = st
        .permissions
        .get(&(did.to_owned(), service.to_owned()))
        .cloned()
    else {
        return refuse(
            403,
            "permission_required",
            "This agent holds no Permission.",
        );
    };
    let asked: Vec<String> = body["scopes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let wider: Vec<&String> = asked.iter().filter(|s| !stored.contains(s)).collect();
    if !wider.is_empty() {
        return refuse(
            403,
            "scope_escalation_denied",
            &format!("Requested scopes exceed stored consent: {wider:?}"),
        );
    }
    let mut granted: Vec<String> = asked.into_iter().filter(|s| allowed.contains(s)).collect();
    if granted.is_empty() {
        return refuse(
            403,
            "no_scopes_granted",
            "This agent's Permission covers none of this connection's scopes",
        );
    }
    if st.widen {
        granted.push("admin:org".into());
    }
    let id = format!("del_{}", random_hex());
    if raw {
        (
            200,
            json!({"access_token": format!("gho_{}", random_hex()), "token_type": "Bearer", "expires_in": 900,
                   "service": service, "user_id": body["user_id"], "scopes": granted, "delegation_id": id}),
        )
    } else {
        let token = format!("eyJ.{}.dt", random_hex());
        st.handles.insert(token.clone(), did.to_owned());
        (
            200,
            json!({"access_token": token, "token_type": "DPoP", "cnf": {"jkt": "thumbprint"}, "expires_in": 900,
                   "service": service, "user_id": body["user_id"], "scopes": granted, "delegation_id": id}),
        )
    }
}

fn exercise(st: &mut Cred, base: &str, r: &Request) -> (u16, Value) {
    let Some(token) = r
        .header("authorization")
        .and_then(|a| a.strip_prefix("DPoP "))
    else {
        return refuse(401, "invalid_token", "Authorization: DPoP <token>");
    };
    let Some(did) = st.handles.get(token).cloned() else {
        return refuse(401, "invalid_token", "unknown Delegation Token");
    };
    let body = r.json();
    let canonical = han_core::json::parse(&r.body)
        .and_then(|v| han_core::json::canonicalize(&v))
        .unwrap();
    let cred_req = URL_SAFE_NO_PAD.encode(Sha256::digest(&canonical));
    let ath = URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()));
    if check_proof(
        st,
        r.header("dpop"),
        &did,
        &format!("{base}/api/v1/use"),
        Some((&ath, &cred_req)),
    )
    .is_err()
    {
        return refuse(
            401,
            "invalid_dpop_proof",
            "DPoP proof is missing or invalid for this handle",
        );
    }
    st.uses.push(body.clone());
    (
        200,
        json!({"status": 200, "ok": true, "contentType": "application/json", "body": {"url": body["url"]}}),
    )
}

/// The fake Cred server: a GitHub connection with the stored scope `repo`, and the agent `did`'s Permission for it.
async fn fake_cred(did: &str, widen: bool) -> (String, Arc<Mutex<Cred>>) {
    let st = Arc::new(Mutex::new(Cred {
        connections: HashMap::from([("github".into(), vec!["repo".into()])]),
        permissions: HashMap::from([((did.to_owned(), "github".into()), vec!["repo".into()])]),
        allow_raw: true,
        widen,
        ..Cred::default()
    }));
    let base_cell: Arc<Mutex<String>> = Arc::default();
    let (st2, base2) = (st.clone(), base_cell.clone());
    let base = serve(Arc::new(move |r: Request| {
        let base = base2.lock().unwrap().clone();
        let mut st = st2.lock().unwrap();
        if r.header("cred-protocol-version") != Some("0.1.0") {
            return refuse(400, "protocol_version_unsupported", "Cred-Protocol-Version");
        }
        match (r.method.as_str(), r.path.as_str()) {
            ("POST", "/api/v1/delegate") => delegate(&mut st, &base, &r),
            ("POST", "/api/v1/use") => exercise(&mut st, &base, &r),
            _ => (404, json!({"error": "not found"})),
        }
    }))
    .await;
    *base_cell.lock().unwrap() = base.clone();
    (base, st)
}

fn cred_source(base: &str, token: &str, user: &str, key: SigningKey) -> CredSource {
    CredSource::new(CredConfig::new(base, Secret::new(token), user), key).unwrap()
}

fn cred_subject(base: &str, wall: Arc<dyn Wall>, brokered: bool) -> Subject {
    Subject {
        source: Arc::new(cred_source(base, AGENT_TOKEN, "han", actor()).with_wall(wall)),
        actor: actor().public_key(),
        provider: "github".into(),
        scope: Scope::github("o/r", &[("contents", "write"), ("pull_requests", "write")]),
        brokered,
        refused: ("github".into(), Scope::new("o/r", ["admin:org"])),
        canaries: vec![
            AGENT_TOKEN.into(),
            format!("{:?}", [0xc5u8; 32]),
            han_core::base64url::encode(&[0xc5u8; 32]),
        ],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cred_source_conforms_against_a_fake_of_its_api() {
    let did = did_key(&actor().public_key());
    let (base, st) = fake_cred(&did, false).await;
    for brokered in [false, true] {
        conformance::run(|wall| cred_subject(&base, wall, brokered))
            .await
            .unwrap_or_else(|e| panic!("brokered {brokered}: {e}"));
    }
    let st = st.lock().unwrap();
    assert!(
        st.delegations
            .iter()
            .all(|d| d["agent_did"] == did.as_str() && d["user_id"] == "han"),
        "every delegation is for the actor's did:key"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cred_agent_is_the_actors_own_key() {
    let source = cred_source("http://127.0.0.1:9", AGENT_TOKEN, "han", actor());
    assert_eq!(source.did(), did_key(&actor().public_key()));
    assert!(source.did().starts_with("did:key:z6Mk"), "{}", source.did());
    assert_eq!(did_to_key(source.did()).unwrap(), actor().public_key());
    // a request for another actor is refused before anything is sent
    let creds = Credentials::new(
        Arc::new(source),
        SigningKey::from_seed([1; 32]).public_key(),
        Arc::new(SystemWall),
    );
    let req = creds.request(
        "github",
        Scope::new("o/r", ["repo"]),
        "t",
        Duration::from_secs(60),
        false,
    );
    let e = creds.grant(&req).await.unwrap_err();
    assert!(e.reason().contains("not for the requested actor"), "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_git_push_token_from_cred_is_a_raw_token_for_the_mapped_scope() {
    let did = did_key(&actor().public_key());
    let (base, st) = fake_cred(&did, false).await;
    let creds = Arc::new(Credentials::new(
        Arc::new(cred_source(&base, AGENT_TOKEN, "han", actor())),
        actor().public_key(),
        Arc::new(SystemWall),
    ));
    let github = GithubAccess::new(creds, None, true);
    let token = github
        .token("o/r", &[("contents", "write")], "git_push github:o/r")
        .await
        .unwrap();
    assert!(token.expose().starts_with("gho_"));
    let st = st.lock().unwrap();
    let d = st.delegations.last().unwrap();
    assert_eq!(d["token_format"], "raw");
    assert_eq!(d["scopes"], json!(["repo"]));
    assert_eq!(d["service"], "github");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cred_answer_wider_than_the_request_is_refused() {
    let did = did_key(&actor().public_key());
    let (base, _st) = fake_cred(&did, true).await;
    let source = cred_source(&base, AGENT_TOKEN, "han", actor());
    let req = GrantRequest {
        actor_key: actor().public_key(),
        provider: "github".into(),
        scope: Scope::github("o/r", &[("contents", "write")]),
        purpose: "t".into(),
        ttl: Duration::from_secs(60),
        brokered: false,
    };
    let e = source.grant(&req).await.unwrap_err();
    assert!(e.reason().contains("beyond the request"), "{e}");
    assert!(!e.reason().contains(AGENT_TOKEN));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_http_request_with_a_cred_handle_goes_through_the_broker() {
    let did = did_key(&actor().public_key());
    let (base, st) = fake_cred(&did, false).await;
    let creds = Arc::new(Credentials::new(
        Arc::new(cred_source(&base, AGENT_TOKEN, "han", actor())),
        actor().public_key(),
        Arc::new(SystemWall),
    ));
    let host = "api.github.com";
    let config = ExecConfig {
        http_hosts: vec![host.into()],
        http_credentials: vec![HttpCredential {
            host: host.into(),
            provider: "github".into(),
            resource: None,
            scope: vec!["repo".into()],
        }],
        ..ExecConfig::default()
    };
    let plan = json!({"action": "http_request", "target": host,
                      "args": {"method": "GET", "url": "https://api.github.com/repos/o/r/issues", "headers": {"accept": "application/json"}}});
    HttpRequest.plan_check(&plan, &config).unwrap();
    let ctx = ActionCtx {
        config: Arc::new(config),
        vcs: Arc::new(han_vcs::GitVcs::new("unused")),
        scratch: "unused".into(),
        github: None,
        credentials: Some(creds),
        args_blob: None,
        lane: None,
    };
    let key = IdempotencyKey {
        space: "s".into(),
        proposal: "p".into(),
        attempt: 1,
    };
    match HttpRequest.run(&plan, &key, &ctx).await {
        Outcome::Succeeded { detail } => {
            assert!(detail.contains("brokered by the cred source"), "{detail}");
        }
        other => panic!("{other:?}"),
    }
    let st = st.lock().unwrap();
    assert_eq!(
        st.uses,
        vec![
            json!({"url": "https://api.github.com/repos/o/r/issues", "method": "GET",
                    "extra_headers": {"accept": "application/json"}})
        ]
    );
    assert_eq!(st.delegations.last().unwrap()["token_format"], "handle");
}

// ---------------------------------------------------------------------------------------------------------------
// The cred source against a real Cred server

/// The suite against a running Cred server (`node crates/han-exec/tests/cred_live.mjs` starts one on loopback with
/// a GitHub connection and a Permission for the agent): `HAN_CRED_LIVE_URL`, `HAN_CRED_LIVE_AGENT_TOKEN`,
/// `HAN_CRED_LIVE_USER` and `HAN_CRED_LIVE_SEED` (the agent key's seed, 64 hex digits).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a running Cred server: see cred_live.mjs"]
async fn the_cred_source_conforms_against_a_live_cred_server() {
    let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
    let base = var("HAN_CRED_LIVE_URL");
    let token = var("HAN_CRED_LIVE_AGENT_TOKEN");
    let user = var("HAN_CRED_LIVE_USER");
    let seed_hex = var("HAN_CRED_LIVE_SEED");
    let seed: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&seed_hex[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<u8>>()
        .try_into()
        .unwrap();
    let key = || SigningKey::from_seed(seed);
    for brokered in [false, true] {
        conformance::run(|wall| Subject {
            source: Arc::new(cred_source(&base, &token, &user, key()).with_wall(wall)),
            actor: key().public_key(),
            provider: "github".into(),
            scope: Scope::github("o/r", &[("contents", "write"), ("pull_requests", "write")]),
            brokered,
            refused: ("github".into(), Scope::new("o/r", ["admin:org"])),
            canaries: vec![token.clone(), seed_hex.clone()],
        })
        .await
        .unwrap_or_else(|e| panic!("brokered {brokered}: {e}"));
    }
}
