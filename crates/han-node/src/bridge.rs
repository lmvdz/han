//! Bridges (`docs/plugin-points.md`, "Bridge"): another agent system (OpenCoven's Coven, a CI system, Slack) that
//! does work for the person takes requests from other people through HAN and answers them. A bridge is a
//! separate process in any language and a **host-class** client of the person's node: it follows the `Talk`
//! view, claims a runnable request addressed to its card (`TalkClaim`) before acting on it, and answers with
//! `TalkReply` (or asks the person with `TalkAsk`). It can never approve, govern or steer.
//!
//! The node starts each registered bridge (`han bridge add`) with [`ENDPOINT_ENV`], [`BRIDGE_ENV`] and
//! [`DATA_ENV`] set. This module is the bridge's side in Rust: what its work is ([`is_work`]) and [`echo`], the
//! reference bridge, which answers every request with its own text and is what the conformance check runs.

use std::collections::HashSet;

use crate::NodeApi;
use crate::api::{
    Command, NodeError, Query, Row, TalkRow, TalkState, ViewEvent, ViewMirror, Window,
};

/// The environment variable a bridge finds the node's host endpoint in (`role_endpoint(.., Host)`).
pub const ENDPOINT_ENV: &str = "HAN_ENDPOINT";
/// The environment variable a bridge finds its name in: the agent card requests to it are addressed to.
pub const BRIDGE_ENV: &str = "HAN_BRIDGE";
/// The environment variable a bridge finds the node's data directory in.
pub const DATA_ENV: &str = "HAN_DATA";

/// The `Talk` view a bridge follows: every message the node keeps (it keeps at most 1,000 of a level), newest
/// window, so new requests are never outside it.
pub fn talk_query() -> Query {
    Query::Talk {
        window: Window {
            limit: 10_000,
            from_end: true,
            ..Window::default()
        },
    }
}

/// Whether `row` is work for the bridge `name`: a request addressed to its card that may run (the sender's level
/// let it, or the person accepted it). A held request waits for the person and never reaches a bridge.
pub fn is_work(row: &TalkRow, name: &str) -> bool {
    row.to == name && row.state == TalkState::Runnable
}

/// The reference bridge: answers each request addressed to `name` with `echo: <its text>`, claiming it first.
/// It keeps no state outside the node: a request it finds claimed and unanswered (an earlier run of it was
/// stopped, or a claim's answer was lost) is in its hands, and it answers it, once; one claimed and answered is
/// done. Runs until the view ends; the error says why.
pub async fn echo(api: &dyn NodeApi, name: &str) -> Result<(), NodeError> {
    loop {
        match echo_view(api, name).await? {
            // fell behind: a new snapshot
            Follow::Again => continue,
            Follow::Ended => return Ok(()),
        }
    }
}

enum Follow {
    Again,
    Ended,
}

async fn echo_view(api: &dyn NodeApi, name: &str) -> Result<Follow, NodeError> {
    let mut view = api.view(talk_query());
    let mut mirror = ViewMirror::new();
    // what this run has taken in hand: it acts on each id once
    let mut taken: HashSet<String> = HashSet::new();
    loop {
        let Some(event) = view.next().await else {
            return Ok(Follow::Ended);
        };
        match event {
            ViewEvent::Failed { error, .. } => return Err(error),
            ViewEvent::Resync { .. } => return Ok(Follow::Again),
            ViewEvent::End { .. } => return Ok(Follow::Ended),
            event => mirror.apply(event),
        }
        let work: Vec<TalkRow> = mirror
            .rows()
            .into_iter()
            .filter_map(|r| match r {
                Row::Talk(t) if is_work(&t, name) && !t.replied && !taken.contains(&t.id) => {
                    Some(t)
                }
                _ => None,
            })
            .collect();
        for row in work {
            taken.insert(row.id.clone());
            if !row.claimed {
                match api.call(Command::TalkClaim { id: row.id.clone() }).await {
                    Ok(_) => {}
                    // the claim may have been taken and its answer lost: the row says, and its change comes
                    // through the view
                    Err(NodeError::Unavailable { .. }) => {
                        taken.remove(&row.id);
                        continue;
                    }
                    // claimed by another, or no longer runnable: not this run's
                    Err(_) => continue,
                }
            }
            let answer = api
                .call(Command::TalkReply {
                    id: row.id.clone(),
                    text: format!("echo: {}", row.text),
                    terms: None,
                })
                .await;
            // a sender that cannot be reached leaves the request claimed and open, visibly
            if let Err(e) = answer {
                tracing::warn!("bridge {name}: the answer to {}: {e}", row.id);
            }
        }
    }
}
