//! `han replay <space>`: replays a member's copy of a space's log through Policy (R-14, `han_net::replay`): the
//! records the person's node holds (`<data>/node.db`), the home's receipt keys from the home's ticket (the trust
//! anchor the node pinned too), and the profile views each receipt pinned, rebuilt from the profile spaces the
//! node holds. With `--follow`, the running node is first asked to follow the profile spaces it does not hold
//! far enough (a read: no presence). With `--checkpoint <file>`, the replay starts after the checkpoint an
//! earlier replay left in the file (R-14a, decision G4.6) and leaves its own there when it holds. Prints a JSON
//! report; exits 1 when the replay does not hold.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use clap::Args;
use han_core::LogRecord;
use han_net::HomeTicket;
use han_node::NodeApi;
use han_node::api::Command;
use han_node::db::NodeDb;
use han_node::rpc::{RpcClient, default_endpoint};
use han_seq::snapshot::Checkpoint;
use serde_json::{Value, json};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// Options of `han replay`.
#[derive(Args)]
pub struct ReplayArgs {
    /// The space.
    space: String,
    /// The data directory of the member's node (its `node.db`).
    #[arg(long, env = "HAN_DATA", default_value = "han-data")]
    data: PathBuf,
    /// A file holding the home's ticket (`han1home.…`): its receipt keys are the trust anchor.
    #[arg(long)]
    home_ticket_file: PathBuf,
    /// Ask the running node to follow the profile spaces it does not hold far enough, and wait for them.
    #[arg(long)]
    follow: bool,
    /// How long to wait for followed profile spaces, in seconds.
    #[arg(long, default_value_t = 60)]
    wait_secs: u64,
    /// A file for this space's checkpoint: the replay starts after the one there (if any), and writes its own
    /// there when it holds.
    #[arg(long)]
    checkpoint: Option<PathBuf>,
}

/// For each actor a receipt pinned (not a server actor), the highest seq pinned.
fn pinned_heads(records: &[LogRecord]) -> BTreeMap<String, u64> {
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for r in records {
        for (actor, &seq) in &r.receipt.profiles {
            if !actor.starts_with("@:") {
                let e = out.entry(actor.clone()).or_default();
                *e = (*e).max(seq);
            }
        }
    }
    out
}

/// The profile actors whose spaces `held` (records per actor) does not hold up to the pinned head.
fn short_of(pinned: &BTreeMap<String, u64>, held: impl Fn(&str) -> usize) -> Vec<String> {
    pinned
        .iter()
        .filter(|(a, seq)| (held(a) as u64) < **seq)
        .map(|(a, _)| a.clone())
        .collect()
}

/// The summary of a replayed state: the head, the roles and every effect with its phase and how it ended.
fn summary(state: &han_core::policy::SpaceState) -> Value {
    let v = serde_json::to_value(state).unwrap_or(Value::Null);
    json!({
        "head": v["head"],
        "roles": v["roles"],
        "effects": v["effects"],
        "tasks": v["tasks"].as_object().map_or(0, serde_json::Map::len),
    })
}

/// Runs `han replay`.
pub async fn run(args: ReplayArgs) -> Res<()> {
    let ticket_text = std::fs::read_to_string(&args.home_ticket_file)?;
    let ticket = HomeTicket::parse(ticket_text.trim()).ok_or("not a home ticket")?;
    let db = NodeDb::open(&args.data.join("node.db"))?;
    let records = db.records(&args.space)?;
    if records.is_empty() {
        return Err(format!("the node holds no records of {}", args.space).into());
    }
    let from: Option<Checkpoint> = match &args.checkpoint {
        Some(path) if path.exists() => Some(serde_json::from_slice(&std::fs::read(path)?)?),
        _ => None,
    };
    if from.as_ref().is_some_and(|cp| cp.state.space != args.space) {
        return Err("the checkpoint is of another space".into());
    }
    let skip = from
        .as_ref()
        .map_or(0, |cp| usize::try_from(cp.seq()).unwrap_or(usize::MAX))
        .min(records.len());
    let records = &records[skip..];
    let pinned = pinned_heads(records);
    let held = |a: &str| {
        db.records(&format!("profile:{a}"))
            .map(|r| r.len())
            .unwrap_or(0)
    };
    let mut followed = Vec::new();
    let missing = short_of(&pinned, held);
    if args.follow && !missing.is_empty() {
        let client = RpcClient::connect(&default_endpoint(&args.data)).await?;
        for actor in &missing {
            let space = format!("profile:{actor}");
            client
                .call(Command::SpaceFollow {
                    home: None,
                    space: space.clone(),
                })
                .await?;
            followed.push(space);
        }
        let until = tokio::time::Instant::now() + Duration::from_secs(args.wait_secs);
        while !short_of(&pinned, held).is_empty() && tokio::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    let profiles = |a: &str| db.records(&format!("profile:{a}")).unwrap_or_default();
    let result = match from {
        Some(cp) => han_net::replay_space_from(cp, records, &ticket.keys, profiles),
        None => han_net::replay_space(records, &ticket.keys, profiles),
    };
    let report = match &result {
        Ok(r) => json!({
            "space": args.space,
            "ok": true,
            "from": r.from,
            "records": r.records,
            "kinds": r.kinds,
            "profiles": r.profiles,
            "followed": followed,
            "every_decision": "allow",
            "state": summary(&r.state),
        }),
        Err(e) => json!({
            "space": args.space,
            "ok": false,
            "records": records.len(),
            "followed": followed,
            "error": e.to_string(),
        }),
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    let replay = result?;
    if let Some(path) = &args.checkpoint {
        std::fs::write(path, serde_json::to_vec(&replay.into_checkpoint())?)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_profiles_to_hold_are_the_highest_seqs_pinned_of_people_and_agents() {
        let pinned = BTreeMap::from([("@a:s".to_owned(), 3), ("@b:s".to_owned(), 1)]);
        assert_eq!(
            short_of(&pinned, |a| if a == "@a:s" { 2 } else { 1 }),
            ["@a:s"]
        );
        assert!(short_of(&pinned, |_| 3).is_empty());
    }
}
