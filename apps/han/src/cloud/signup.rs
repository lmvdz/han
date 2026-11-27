//! `han cloud signup serve`: the page a person signs up on. The operator runs it where the provider key is (it
//! never reaches a browser or an instance) and hands out its link; a person opens the link, types a short name and
//! taps **Sign up**. The server makes the person's instance (`orchestrate::person_up`, exactly what
//! `han cloud person up` does) and sends the browser on to the person's own face with its one-time setup code,
//! where the person creates their passkey. The first person to sign up founds the team: their instance runs the
//! team's home, and everyone after them joins it (unless `--team` names a home that already exists).
//!
//! The link carries a token the server made (`/#<token>`, in the fragment, so it reaches no log): without it a
//! request is refused, and at most `--max` people sign up through one server.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use han_cloud::orchestrate::{self, PersonUp};
use han_cloud::roles::{PERSON_HOME, PersonPlan, sh};
use han_cloud::{CloudError, ComputeProvider};
use serde_json::{Value, json};
use tokio::sync::Mutex;

/// What every person who signs up through one server gets.
#[derive(Clone, Debug)]
pub struct Terms {
    /// The team relay.
    pub relay: String,
    /// The provider region.
    pub region: String,
    /// Model budget of each person's own instance (their front door), in micros.
    pub budget_micros: Option<u64>,
    /// The credits issuer people's nodes pay through.
    pub credits_issuer: Option<String>,
    /// The ServerName the founder's home gets (default `<name>-<random>.han.home.arpa`).
    pub server: Option<String>,
    /// How many people may sign up.
    pub max: usize,
    /// How long to wait for the person's face to answer at its public URL before the browser is sent there
    /// (`None`: do not wait).
    pub face_wait: Option<std::time::Duration>,
}

/// The team home people join: the founder's instance and its ServerName.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Team {
    /// The instance whose home the team uses.
    pub instance: String,
    /// That home's ServerName.
    pub server: String,
}

/// Why a sign-up was refused: an HTTP status and words for the person.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    /// The HTTP status.
    pub status: u16,
    /// What the page shows.
    pub message: String,
}

impl Refused {
    fn new(status: u16, message: impl Into<String>) -> Refused {
        Refused {
            status,
            message: message.into(),
        }
    }
}

#[derive(Default)]
struct Book {
    team: Option<Team>,
    names: Vec<String>,
}

/// The sign-ups of one server.
pub struct Signups<P> {
    provider: P,
    terms: Terms,
    token: String,
    book: Mutex<Book>,
}

/// Whether two strings are equal, in time that depends only on their lengths.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

impl<P: ComputeProvider> Signups<P> {
    /// Sign-ups on `provider` with `terms`, accepted with `token`; `team` is the home people join, if one
    /// exists already (else the first person founds it).
    pub fn new(provider: P, terms: Terms, token: String, team: Option<Team>) -> Self {
        Signups {
            provider,
            terms,
            token,
            book: Mutex::new(Book {
                team,
                names: Vec::new(),
            }),
        }
    }

    /// Signs `name` up: makes their instance, on the team's home or founding it. One at a time, so the second
    /// person always finds the first one's home.
    pub async fn sign_up(
        &self,
        token: &str,
        name: &str,
    ) -> Result<(PersonUp, PersonPlan), Refused> {
        if !same(token, &self.token) {
            return Err(Refused::new(
                403,
                "This sign-up link is not valid: ask for a new one.",
            ));
        }
        let name = name.trim().to_ascii_lowercase();
        let mut book = self.book.lock().await;
        if book.names.len() >= self.terms.max {
            return Err(Refused::new(
                429,
                "This sign-up link is used up: ask for a new one.",
            ));
        }
        if book.names.contains(&name) {
            return Err(Refused::new(
                409,
                format!("{name} is taken: choose another name."),
            ));
        }
        let server = match (&book.team, &self.terms.server) {
            (Some(t), _) => t.server.clone(),
            (None, Some(s)) => s.clone(),
            (None, None) => format!(
                "{name}-{}.han.home.arpa",
                super::random_hex(3).map_err(|e| Refused::new(500, e.to_string()))?
            ),
        };
        let plan = PersonPlan {
            name: name.clone(),
            server: server.clone(),
            relay: self.terms.relay.clone(),
            region: self.terms.region.clone(),
            budget_micros: self.terms.budget_micros,
            credits_issuer: self.terms.credits_issuer.clone(),
            team: book.team.is_some(),
        };
        // the plan's own check, before anything is made: a name that is no short lowercase name is the person's to fix
        if let Err(e) = han_cloud::roles::person_spec(&plan, &self.provider.platform()) {
            return Err(Refused::new(
                400,
                format!("Use a short lowercase name (letters, digits, - or _): {e}"),
            ));
        }
        let code = super::random_hex(16).map_err(|e| Refused::new(500, e.to_string()))?;
        let home = book.team.as_ref().map(|t| t.instance.clone());
        let up = orchestrate::person_up(&self.provider, &plan, &code, home.as_deref())
            .await
            .map_err(|e| Refused::new(502, format!("Your HAN could not be made: {e}")))?;
        // the operator's log names every instance made, whatever happens next
        println!("{}", signed_line(&up));
        if book.team.is_none() {
            book.team = Some(Team {
                instance: up.instance.clone(),
                server,
            });
        }
        book.names.push(name);
        if let Some(wait) = self.terms.face_wait {
            let face = up.face_url.split('#').next().unwrap_or_default();
            orchestrate::face_ready(face, wait).await.map_err(|e| {
                Refused::new(
                    504,
                    format!(
                        "Your HAN is made, but its face does not answer yet ({e}): ask for help."
                    ),
                )
            })?;
        }
        Ok((up, plan))
    }
}

/// The team home `instance` runs, with its ServerName (its `home.json`).
pub async fn team_of<P: ComputeProvider>(p: &P, instance: &str) -> Result<Team, CloudError> {
    let text = orchestrate::run_ok(
        p,
        instance,
        &format!("cat {}", sh(&format!("{PERSON_HOME}/home.json"))),
    )
    .await?;
    let server = super::server_of_settings(&text).map_err(|e| CloudError::Io(e.to_string()))?;
    Ok(Team {
        instance: instance.to_owned(),
        server,
    })
}

/// The line the operator's log gets for one sign-up: no setup code (that is the person's alone).
pub fn signed_line(up: &PersonUp) -> String {
    let face = up.face_url.split('#').next().unwrap_or_default();
    format!(
        "signup instance {} actor {} node {} face {}",
        up.instance, up.actor, up.node_id, face
    )
}

const PAGE: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign up for HAN</title>
<style>body{font:17px/1.4 system-ui,sans-serif;margin:0;padding:24px;max-width:420px}input,button{font:inherit;padding:12px;width:100%;box-sizing:border-box;margin:8px 0}
button{background:#1d4ed8;color:#fff;border:0;border-radius:8px}button:disabled{opacity:.5}#status.bad{color:#b91c1c}</style></head>
<body><h1>Sign up for HAN</h1>
<p>Your own HAN runs in the cloud: your home, your node and your agents. Nothing runs on this device but your passkey.</p>
<form id="form"><label for="name">Your short name</label>
<input id="name" name="name" autocomplete="nickname" autocapitalize="none" pattern="[a-z0-9_-]{1,32}" required placeholder="sam">
<button id="go" type="submit">Sign up</button></form><p id="status" role="status"></p>
<script>
const token = location.hash.slice(1);
const status = document.getElementById("status"), go = document.getElementById("go");
if (!token) { status.textContent = "This page needs the sign-up link you were given."; status.className = "bad"; go.disabled = true; }
document.getElementById("form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  go.disabled = true; status.className = ""; status.textContent = "Making your HAN (about a minute)…";
  try {
    const r = await fetch("/api/signup", {method: "POST", headers: {"content-type": "application/json"},
      body: JSON.stringify({token, name: document.getElementById("name").value})});
    const body = await r.json();
    if (!r.ok) throw new Error(body.error || r.statusText);
    status.textContent = "Ready: opening your face to create your passkey…";
    location.href = body.face;
  } catch (e) { status.className = "bad"; status.textContent = e.message; go.disabled = false; }
});
</script></body></html>
"#;

fn json_response(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [
            (CONTENT_TYPE, "application/json"),
            (CACHE_CONTROL, "no-store"),
        ],
        body.to_string(),
    )
        .into_response()
}

async fn page() -> Response {
    (
        [
            (CONTENT_TYPE, "text/html; charset=utf-8"),
            (CACHE_CONTROL, "no-store"),
        ],
        PAGE,
    )
        .into_response()
}

async fn signup<P: ComputeProvider + 'static>(
    State(s): State<Arc<Signups<P>>>,
    body: Bytes,
) -> Response {
    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let (token, name) = (
        req["token"].as_str().unwrap_or_default(),
        req["name"].as_str().unwrap_or_default(),
    );
    match s.sign_up(token, name).await {
        Ok((up, _)) => json_response(
            StatusCode::OK,
            &json!({"face": up.face_url, "actor": up.actor, "instance": up.instance}),
        ),
        Err(r) => {
            eprintln!("signup refused ({}): {}", r.status, r.message);
            json_response(
                StatusCode::from_u16(r.status).unwrap_or(StatusCode::BAD_REQUEST),
                &json!({"error": r.message}),
            )
        }
    }
}

/// The page and its one call.
pub fn router<P: ComputeProvider + 'static>(s: Arc<Signups<P>>) -> Router {
    Router::new()
        .route("/", get(page))
        .route("/api/signup", post(signup::<P>))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(s)
}

/// Serves sign-ups on `bind` until shut down; prints the sign-up link first.
pub async fn serve<P: ComputeProvider + 'static>(
    s: Signups<P>,
    bind: SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let addr = listener.local_addr()?;
    println!("link http://{addr}/#{}", s.token);
    axum::serve(listener, router(Arc::new(s)))
        .with_graceful_shutdown(async {
            let _ = crate::shutdown::requested().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use han_cloud::memory::{Memory, ok};
    use han_cloud::roles::TEAM_TICKET;

    use super::*;

    fn terms() -> Terms {
        Terms {
            relay: "https://relay.example/".into(),
            region: "us".into(),
            budget_micros: None,
            credits_issuer: None,
            server: Some("team-1.han.home.arpa".into()),
            max: 2,
            face_wait: None,
        }
    }

    fn memory() -> Memory {
        Memory::with_responder(|_, cmd| {
            if cmd.starts_with("cat '/home/node/.han/home/home.ticket'") {
                Some(ok("han1home.team\n"))
            } else if let Some(file) = cmd.strip_prefix("han key ") {
                Some(ok(&format!("PK{}\n", file.len())))
            } else if cmd.starts_with("han home register") {
                Some(ok("registered\n"))
            } else {
                cmd.starts_with("han node status").then(|| {
                    ok("running: @lars:team-1.han.home.arpa node n0de1\nrunning: @sam:team-1.han.home.arpa node n0de2\n")
                })
            }
        })
    }

    #[tokio::test]
    async fn the_first_person_founds_the_team_and_the_next_joins_its_home() {
        let s = Signups::new(memory(), terms(), "t0ken".into(), None);
        let (lars, plan) = s.sign_up("t0ken", "Lars").await.unwrap();
        assert!(!plan.team);
        assert_eq!(lars.actor, "@lars:team-1.han.home.arpa");
        assert!(lars.face_url.contains("#setup="));
        let (sam, plan) = s.sign_up("t0ken", "sam").await.unwrap();
        assert!(plan.team);
        assert_eq!(sam.actor, "@sam:team-1.han.home.arpa");
        // Sam's instance runs no home: it has the founder's ticket, and his profiles were registered there
        assert_eq!(
            s.provider.file(&sam.instance, TEAM_TICKET),
            Some((b"han1home.team".to_vec(), 0o600))
        );
        let registered = s
            .provider
            .execs(&lars.instance)
            .into_iter()
            .filter(|(c, _)| c.starts_with("han home register"))
            .count();
        assert_eq!(registered, 3);
        // the operator's line never carries the setup code
        assert!(!signed_line(&sam).contains("setup"));
    }

    #[tokio::test]
    async fn a_wrong_token_a_taken_name_a_bad_name_and_a_used_up_link_make_nothing() {
        let s = Signups::new(memory(), terms(), "t0ken".into(), None);
        assert_eq!(s.sign_up("nope", "lars").await.unwrap_err().status, 403);
        assert_eq!(s.sign_up("", "lars").await.unwrap_err().status, 403);
        assert_eq!(
            s.sign_up("t0ken", "Not A Name").await.unwrap_err().status,
            400
        );
        assert!(s.provider.ids().is_empty());
        s.sign_up("t0ken", "lars").await.unwrap();
        assert_eq!(s.sign_up("t0ken", "lars").await.unwrap_err().status, 409);
        s.sign_up("t0ken", "sam").await.unwrap();
        assert_eq!(s.sign_up("t0ken", "kim").await.unwrap_err().status, 429);
        assert_eq!(s.provider.ids().len(), 2);
    }
}
