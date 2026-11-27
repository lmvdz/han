//! A busy session answers as an aside (rubric P2, round-1 review D9): what arrives while a turn runs gets an
//! answer within [`ASIDE_BOUND`] (15 s), from a side session of the same agent, instead of waiting for the turn.
//!
//! * A front door whose turn runs: a stranger's request reaches the person's node, the host opens a side session
//!   whose prompt names the request by id only (R-24), and the agent replies with `talk_reply`; the sender has the
//!   reply while the turn still runs. Three requests, each timed from send to the reply in the sender's `Talk`
//!   view.
//! * A worker whose turn runs: a person's input is answered as the `message` item `aside:<seq>` in the session's
//!   stream while the turn still runs, and the input still drives a turn of its own once that turn ends.
//!
//! The agent is `han-fake-agent` (scripted, side sessions included); its MCP server is the real `han shim
//! mcp-stub` path (`han_host::shim::main`), tunnelled to the host's han-mcp.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use han_host::front_door::FrontDoor;
use han_host::host::{ASIDE_BOUND, HostConfig, HostDeps, RepoConfig, SandboxChoice, run_session};
use han_host::sandbox::ShimCommand;
use han_net::MemNetwork;
use han_node::api::{CallResult, Command, ItemBody, Query, Row, SessionPart, SessionState, Window};
use han_vcs::GitVcs;
use serde_json::{Value, json};

mod common;
use common::*;

/// How long the scripted turns run: well past every aside's bound, so each answer provably came while the turn
/// ran.
const TURN_MS: u64 = 25_000;

fn log_lines(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn events(log: &Path, event: &str) -> Vec<Value> {
    log_lines(log)
        .into_iter()
        .filter(|v| v["event"] == event)
        .collect()
}

/// Whether the main session's turn has ended.
fn main_turn_ended(log: &Path) -> bool {
    events(log, "prompt_end")
        .iter()
        .any(|v| v["session"] == "fake-session-1")
}

/// `han shim` as a sandbox runs it, from the fake agent's binary.
fn shim() -> ShimCommand {
    ShimCommand::new(env!("CARGO_BIN_EXE_han-fake-agent"), ["shim"])
}

fn config(
    root: &Path,
    space: &str,
    remote: &Path,
    script: &Path,
    log: &Path,
    issue: Option<&str>,
) -> HostConfig {
    let mut driver = fake_driver(script);
    driver.env.push((
        "HAN_FAKE_AGENT_LOG".into(),
        log.to_string_lossy().into_owned(),
    ));
    if issue.is_none() {
        driver.toolset = han_mcp::Toolset::FrontDoor;
    }
    let dir = root.join("coder");
    std::fs::create_dir_all(&dir).unwrap();
    HostConfig {
        space: space.into(),
        agent: CODER.into(),
        operator: Some(ALICE.into()),
        driver,
        repo: RepoConfig {
            name: "local:origin".into(),
            source: remote.to_string_lossy().into_owned(),
            base: "main".into(),
            default_branch: "main".into(),
        },
        issue: issue.map(str::to_owned),
        task: None,
        executor: EXEC.into(),
        session_dir: dir.join("s1"),
        taint_db: dir.join("taint.db"),
        guarded: false,
        strict_on_read: false,
        sandbox: SandboxChoice {
            backend: "none".into(),
            allow_advisory: true,
            ro: vec![script.to_path_buf()],
            login_dir: None,
            allow_hosts: Vec::new(),
            toolchains: Default::default(),
        },
        shim: shim(),
        node: PathBuf::from("node"),
        adapter_dir: PathBuf::new(),
        model_key: None,
        budget: None,
        turn_timeout: Duration::from_secs(120),
        exclusion: Vec::new(),
        finish: Default::default(),
    }
}

fn write_script(root: &Path, script: Value) -> PathBuf {
    let path = root.join("script.json");
    std::fs::write(&path, script.to_string()).unwrap();
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_busy_front_door_answers_new_requests_as_an_aside_within_15_s() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let remote = origin(root);
    let world = World::new(root);
    world.register(BOB, "human", 5, None);
    let talk = MemNetwork::default();
    let alice = world.node_talking(ALICE, 1, &talk);
    let coder = world.node(CODER, 2);
    let bob = world.node_talking(BOB, 5, &talk);
    let space = setup_space(&world, &alice, &[(CODER, &coder)], &[]).await;

    // The front door's first turn runs for TURN_MS; each aside replies to the first message its prompt names.
    let aside = json!({"steps": [
        {"type": "mcp_call", "id": "r", "server": "han", "tool": "talk_reply",
         "args": {"request": "{prompt:messages }", "text": "Got it: the person will see it today.",
                  "summary": "Acknowledge the request without starting work."}},
        {"type": "message", "text": "replied"},
        {"type": "end"}
    ]});
    let script = write_script(
        root,
        json!({
            "turns": [
                {"steps": [{"type": "sleep", "ms": TURN_MS}, {"type": "end"}]},
                {"steps": [{"type": "message", "text": "handled"}, {"type": "end"}]}
            ],
            "asides": [aside, aside, aside]
        }),
    );
    let log = root.join("agent-log.jsonl");
    let cfg = config(root, &space, &remote, &script, &log, None);
    let deps = HostDeps {
        api: Arc::new(coder.clone()),
        vcs: Arc::new(GitVcs::new(root.join("coder").join("objects"))),
        signer: Some((CODER.into(), "d1".into(), seed(2))),
        proxy_hook: None,
        front_door: Some(FrontDoor {
            api: Arc::new(alice.clone()),
        }),
    };
    let (_stop, rx) = tokio::sync::watch::channel(false);
    let host = tokio::spawn(run_session(cfg, deps, rx));
    until("the front door's turn runs", 60, || {
        assert!(!host.is_finished(), "the session ended early");
        !events(&log, "prompt").is_empty()
    })
    .await;

    let mut took = Vec::new();
    for i in 0..3 {
        let text = format!("can you review my patch {i}? canary-{i}");
        let sent = Instant::now();
        let id = match call(
            &bob,
            Command::TalkSend {
                to: pubkey(1),
                addrs: vec![],
                relays: vec![],
                agent: None,
                text: text.clone(),
                in_reply_to: None,
                terms: None,
            },
        )
        .await
        {
            CallResult::TalkSent { id, held, .. } => {
                assert!(held, "a stranger's request is held for the person");
                id
            }
            other => panic!("not sent: {other:?}"),
        };
        let reply = || {
            rows(
                &bob,
                Query::Talk {
                    window: Window::default(),
                },
            )
            .into_iter()
            .find_map(|r| match r {
                Row::Talk(t) if t.in_reply_to.as_deref() == Some(id.as_str()) => Some(t),
                _ => None,
            })
        };
        assert!(
            tokio::time::timeout(Duration::from_secs(20), async {
                while reply().is_none() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .is_ok(),
            "no reply for {id}; agent log: {:?}",
            events(&log, "mcp_result")
        );
        let elapsed = sent.elapsed();
        assert!(
            !main_turn_ended(&log),
            "the reply came from an aside, while the turn ran"
        );
        assert_eq!(
            reply().unwrap().text,
            "Got it: the person will see it today."
        );
        println!(
            "front door aside {i}: request to reply {:.0} ms",
            elapsed.as_secs_f64() * 1e3
        );
        assert!(
            elapsed < ASIDE_BOUND,
            "aside {i} took {elapsed:?}, over {ASIDE_BOUND:?}"
        );
        took.push(elapsed);

        // The side session's prompt named the request by id, never by its text (R-24).
        let prompts = events(&log, "side_prompt");
        assert_eq!(prompts.len(), i + 1, "one aside per request");
        let prompt = prompts[i]["prompt"].to_string();
        assert!(prompt.contains(&id), "{prompt}");
        assert!(!prompt.contains(&format!("canary-{i}")), "{prompt}");
    }
    // Each aside ran in its own side session of the same agent (the fake offers no fork: a new session with the
    // front door's MCP servers), and each was closed after.
    let opened: Vec<Value> = events(&log, "new_session");
    assert_eq!(
        opened.len(),
        4,
        "the front door's session and three side sessions"
    );
    assert_eq!(
        opened[1]["request"]["mcpServers"], opened[0]["request"]["mcpServers"],
        "a side session gets the session's tools"
    );
    until("the side sessions are closed", 10, || {
        events(&log, "close").len() == 3
    })
    .await;
    took.sort();
    println!("front door asides: max {:?}", took[took.len() - 1]);
    host.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_busy_worker_answers_an_input_as_an_aside_and_still_takes_it_as_a_turn() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let remote = origin(root);
    let world = World::new(root);
    let alice = world.node(ALICE, 1);
    let coder = world.node(CODER, 2);
    let space = setup_space(&world, &alice, &[(CODER, &coder)], &[]).await;
    call(
        &alice,
        Command::TaskCreate {
            space: space.clone(),
            to: vec![CODER.into()],
            ask: "fix the flaky test".into(),
            external: Some(ISSUE.into()),
        },
    )
    .await;

    // The task's turn runs for TURN_MS; the input's own turn ends at once. The fake forks, so
    // the aside runs in a fork of the turn's context.
    let script = write_script(
        root,
        json!({
            "fork": true,
            "modes": {"current": "acceptEdits", "available": ["default", "acceptEdits"]},
            "turns": [
                {"steps": [{"type": "sleep", "ms": TURN_MS},
                           {"type": "message", "text": "I inspected the setup."}, {"type": "end"}]},
                {"steps": [{"type": "message", "text": "on it"}, {"type": "end"}]}
            ],
            "asides": [{"steps": [
                {"type": "message", "text": "Halfway: the flake is a race in the setup; "},
                {"type": "message", "text": "the fix is next."},
                {"type": "end"}
            ]}]
        }),
    );
    let log = root.join("agent-log.jsonl");
    let mut cfg = config(root, &space, &remote, &script, &log, Some(ISSUE));
    cfg.driver.strict_mode = Some("default".into());
    cfg.driver.auto_mode = Some("acceptEdits".into());
    let deps = HostDeps {
        api: Arc::new(coder.clone()),
        vcs: Arc::new(GitVcs::new(root.join("coder").join("objects"))),
        signer: Some((CODER.into(), "d1".into(), seed(2))),
        proxy_hook: None,
        front_door: None,
    };
    let (stop, rx) = tokio::sync::watch::channel(false);
    let host = tokio::spawn(run_session(cfg, deps, rx));
    let session = loop {
        let found = rows(
            &alice,
            Query::Board {
                space: space.clone(),
                group: Default::default(),
                collapsed: vec![],
                window: Window::default(),
            },
        )
        .into_iter()
        .find_map(|r| match r {
            Row::Board(b) if b.agent == CODER => Some(b.session),
            _ => None,
        });
        if let Some(s) = found
            && !events(&log, "prompt").is_empty()
        {
            break s;
        }
        assert!(!host.is_finished(), "the session ended early");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let sent = Instant::now();
    let seq = match call(
        &alice,
        Command::SessionInput {
            space: space.clone(),
            session: session.clone(),
            text: "how far along are you?".into(),
        },
    )
    .await
    {
        CallResult::Receipt { seq, .. } => seq,
        other => panic!("{other:?}"),
    };
    let aside_id = format!("aside:{seq}");
    let answer = || {
        rows(
            &alice,
            Query::Session {
                id: session.clone(),
                part: SessionPart::Items,
                window: Window::default(),
            },
        )
        .into_iter()
        .find_map(|r| match r {
            Row::Item(i) if i.id == aside_id => Some(i.item),
            _ => None,
        })
    };
    until("the aside's answer is in the stream", 20, || {
        answer().is_some()
    })
    .await;
    let elapsed = sent.elapsed();
    assert!(!main_turn_ended(&log), "the answer came while the turn ran");
    println!(
        "worker aside: input to answer {:.0} ms",
        elapsed.as_secs_f64() * 1e3
    );
    assert!(elapsed < ASIDE_BOUND, "the aside took {elapsed:?}");
    match answer().unwrap() {
        ItemBody::Message { text, done, .. } => {
            assert_eq!(
                text,
                "Halfway: the flake is a race in the setup; the fix is next."
            );
            assert!(done);
        }
        other => panic!("not a message: {other:?}"),
    }
    // The aside ran in a fork of the turn's session, switched to the ask-first mode, with the input as its text.
    let forks = events(&log, "fork");
    assert_eq!(forks.len(), 1, "{forks:?}");
    assert_eq!(forks[0]["request"]["sessionId"], "fake-session-1");
    let aside_session = forks[0]["session"].as_str().unwrap().to_owned();
    assert!(
        events(&log, "set_mode").iter().any(|v| {
            v["request"]["sessionId"] == aside_session.as_str()
                && v["request"]["modeId"] == "default"
        }),
        "the side session runs in the strict mode"
    );
    let prompt = events(&log, "side_prompt")[0]["prompt"].to_string();
    assert!(prompt.contains("how far along are you?"), "{prompt}");
    // The aside's text never entered the turn's own stream items.
    assert!(
        !rows(
            &alice,
            Query::Session {
                id: session.clone(),
                part: SessionPart::Items,
                window: Window::default(),
            },
        )
        .into_iter()
        .any(|r| matches!(r, Row::Item(i) if i.id != aside_id
            && matches!(&i.item, ItemBody::Message { text, .. } if text.contains("Halfway")))),
        "the aside's updates stay out of the turn's items"
    );

    // The input still reaches the agent as a turn of its own once the long turn ends.
    assert!(
        tokio::time::timeout(Duration::from_secs(90), async {
            while events(&log, "prompt").len() < 2 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .is_ok(),
        "input did not drive a turn; host ended: {}; agent log: {:?}",
        host.is_finished(),
        events(&log, "prompt_end")
    );
    let second = events(&log, "prompt")[1]["prompt"].to_string();
    assert!(second.contains("how far along are you?"), "{second}");
    stop.send(true).unwrap();
    let end = tokio::time::timeout(Duration::from_secs(60), host)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(end.state, SessionState::Done);
}
