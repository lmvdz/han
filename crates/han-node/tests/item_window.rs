//! A session's `Items` view pages inside the session's stream (so a streaming session costs a view its window,
//! not its whole stream, on every item). Its windows are the same as those of the generic paging, which
//! gathers every row and pages them: a filter that asks for blank text takes every item row the same way and
//! goes the generic path, so the two reads of each window must agree.

mod common;

use common::{World, id_of, session_known, space_of, until, window};
use han_node::api::{Command, Filter, NodeApi, Query, SessionPart, ViewEvent, Window};

const ALICE: &str = "@alice:a.localhost";
const ITEMS: u64 = 60;

fn items(session: &str, w: Window) -> Query {
    Query::Session {
        id: session.to_owned(),
        part: SessionPart::Items,
        window: w,
    }
}

/// The same window under a filter every item row passes that is not taken for one.
fn generic(w: &Window) -> Window {
    Window {
        filter: Filter {
            text: Some(" ".into()),
            ..w.filter.clone()
        },
        ..w.clone()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_items_window_is_the_generic_page() {
    let world = World::new(&[(ALICE, 41)]);
    let node = world.node(ALICE, 41);
    let space = space_of(
        &node
            .call(Command::SpaceCreate {
                home: world.home_ref.clone(),
                name: "team".into(),
                visibility: "members".into(),
                join: "invite".into(),
            })
            .await
            .unwrap(),
    );
    let session = id_of(
        &node
            .call(Command::SessionOpen {
                steer_mode: None,
                space: space.clone(),
                task: None,
                title: None,
            })
            .await
            .unwrap(),
    );
    session_known(&node, &space, &session).await;
    for n in 0..ITEMS {
        // messages and reasoning, and every fifth an update of an earlier item
        let body = if n % 5 == 4 {
            serde_json::json!({"id": format!("m{}", n - 2), "turn": 1, "kind": "message", "role": "agent",
                "text": format!("line {n} again"), "done": true})
        } else if n % 3 == 0 {
            serde_json::json!({"id": format!("m{n}"), "turn": 1, "kind": "reasoning",
                "text": format!("thinking {n}")})
        } else {
            serde_json::json!({"id": format!("m{n}"), "turn": 1, "kind": "message", "role": "agent",
                "text": format!("line {n}"), "done": true})
        };
        node.call(Command::StreamPublish {
            space: space.clone(),
            session: session.clone(),
            name: "han.item/1".into(),
            body: body.to_string(),
        })
        .await
        .unwrap();
    }
    let distinct = ITEMS - ITEMS / 5;
    let all = Window {
        limit: 10_000,
        ..window()
    };
    let mut keys = Vec::new();
    until("every item reached the node", || {
        let Ok(ViewEvent::Snapshot { rows, .. }) = node.read(&items(&session, all.clone())) else {
            return false;
        };
        keys = rows.iter().map(|r| r.key().to_owned()).collect();
        // the status items the node made of the session come first
        rows.iter()
            .filter(|r| matches!(r, han_node::api::Row::Item(i) if i.id.starts_with('m')))
            .count() as u64
            == distinct
    })
    .await;
    let key = |i: usize| keys[i.min(keys.len() - 1)].clone();
    let windows = [
        window(),
        Window {
            limit: 7,
            ..window()
        },
        Window {
            limit: 7,
            from_end: true,
            ..window()
        },
        Window {
            limit: 500,
            from_end: true,
            ..window()
        },
        Window {
            limit: 9,
            cursor: Some(key(4)),
            ..window()
        },
        Window {
            limit: 9,
            cursor: Some(key(keys.len() - 3)),
            ..window()
        },
        Window {
            limit: 6,
            before: Some(key(20)),
            ..window()
        },
        Window {
            limit: 6,
            before: Some(key(3)),
            from_end: true,
            ..window()
        },
        Window {
            limit: 6,
            cursor: Some("zzz".into()),
            ..window()
        },
        Window {
            limit: 6,
            before: Some(String::new()),
            ..window()
        },
    ];
    for w in windows {
        let fast = node.read(&items(&session, w.clone())).unwrap();
        let slow = node.read(&items(&session, generic(&w))).unwrap();
        assert_eq!(fast, slow, "window {w:?}");
    }
    node.shutdown();
}
