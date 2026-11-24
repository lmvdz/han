use std::time::{Duration, Instant};

use han_core::SigningKey;
use rusqlite::types::Value as Sql;

use super::*;
use crate::card::{AgentCard, VERSION, Visibility};
use crate::conformance::minute;

/// The detail lines of `EXPLAIN QUERY PLAN sql` with `args` bound.
fn plan(d: &SqliteDirectory, sql: &str, args: Vec<Sql>) -> Vec<String> {
    let db = d.db.lock().unwrap();
    let mut st = db
        .conn
        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
        .unwrap();
    st.query_map(params_from_iter(args), |r| r.get::<_, String>(3))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn text(s: &str) -> Sql {
    Sql::Text(s.to_owned())
}

/// Every lookup and search the directory makes is a SEARCH of an index, never a SCAN, and needs no sort.
fn assert_index_plans(d: &SqliteDirectory) {
    let checks = [
        (
            "lookup by node",
            SQL_LOOKUP_NODE.to_owned(),
            vec![text("n")],
            "PRIMARY KEY (node=?)",
        ),
        (
            "lookup by owner",
            SQL_LOOKUP_OWNER.to_owned(),
            vec![text("@o:x"), Sql::Integer(5)],
            "cards_by_owner (owner=?)",
        ),
        (
            "list",
            SQL_LIST.to_owned(),
            vec![text("n"), text("m"), Sql::Integer(5)],
            "PRIMARY KEY",
        ),
        (
            "search",
            search_sql(3),
            vec![
                text("rust"),
                text("n"),
                text("m"),
                Sql::Integer(5),
                text("review"),
                text("fast"),
            ],
            "PRIMARY KEY (token=?",
        ),
    ];
    for (what, sql, args, index) in checks {
        let lines = plan(d, &sql, args);
        assert!(
            lines
                .iter()
                .all(|l| !l.starts_with("SCAN") && !l.contains("TEMP B-TREE")),
            "{what} scans or sorts: {lines:?}"
        );
        assert!(
            lines[0].starts_with("SEARCH") && lines[0].contains(index),
            "{what} is not an index lookup by {index}: {lines:?}"
        );
    }
}

#[test]
fn lookups_and_searches_are_index_lookups() {
    assert_index_plans(&SqliteDirectory::open_in_memory().unwrap());
}

const SKILLS: [&str; 40] = [
    "rust",
    "go",
    "python",
    "typescript",
    "java",
    "kotlin",
    "swift",
    "c++",
    "c#",
    "ruby",
    "sql",
    "docker",
    "kubernetes",
    "terraform",
    "aws",
    "gcp",
    "azure",
    "react",
    "vue",
    "svelte",
    "ml",
    "nlp",
    "vision",
    "audio",
    "translation",
    "legal",
    "tax",
    "accounting",
    "design",
    "figma",
    "writing",
    "editing",
    "research",
    "math",
    "physics",
    "chemistry",
    "biology",
    "security",
    "review",
    "testing",
];
const WORDS: [&str; 16] = [
    "fast",
    "careful",
    "senior",
    "junior",
    "friendly",
    "expert",
    "patient",
    "thorough",
    "quick",
    "calm",
    "bold",
    "precise",
    "agent",
    "assistant",
    "helper",
    "reviewer",
];

/// A deterministic generator (SplitMix64).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[(self.next() % from.len() as u64) as usize]
    }
}

fn seed(i: u32) -> [u8; 32] {
    let mut s = [7u8; 32];
    s[..4].copy_from_slice(&i.to_be_bytes());
    s
}

fn percentiles(mut samples: Vec<Duration>) -> (Duration, Duration) {
    samples.sort();
    let at = |p: usize| samples[(samples.len() * p / 100).min(samples.len() - 1)];
    (at(50), at(99))
}

/// 100 000 public cards (25 000 nodes, 4 agents each) in a SQLite file; prints p50/p99 of lookups and searches.
/// Run with `cargo test -p han-cards --release -- --ignored --nocapture hundred_thousand`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement: about a minute in release"]
async fn hundred_thousand_public_cards() {
    const NODES: u32 = 25_000;
    const PER_NODE: u32 = 4;
    let dir = tempfile::tempdir().unwrap();
    let d = SqliteDirectory::open(dir.path().join("cards.db")).unwrap();
    let mut rng = Rng(42);

    let start = Instant::now();
    let mut nodes = Vec::with_capacity(NODES as usize);
    let mut cards = Vec::with_capacity((NODES * PER_NODE) as usize);
    for i in 0..NODES {
        let key = SigningKey::from_seed(seed(i));
        let node = key.public_key().to_base64url();
        for a in 0..PER_NODE {
            let skills: std::collections::BTreeSet<&str> =
                (0..3).map(|_| rng.pick(&SKILLS)).collect();
            let card = AgentCard {
                v: VERSION,
                owner: format!("@person{i}:example.org"),
                node: node.clone(),
                name: format!("agent-{a}"),
                title: format!(
                    "{} {} {}",
                    rng.pick(&WORDS),
                    rng.pick(&SKILLS),
                    rng.pick(&WORDS)
                ),
                skills: skills.into_iter().map(str::to_owned).collect(),
                visibility: Visibility::Public,
                pricing: None,
                updated: minute(a),
            };
            cards.push(card.sign(&key).unwrap());
        }
        nodes.push(node);
    }
    let signed = start.elapsed();

    let start = Instant::now();
    for c in &cards {
        assert!(d.publish(c).await.unwrap());
    }
    let inserted = start.elapsed();
    assert_eq!(d.len(), cards.len());
    assert_index_plans(&d);

    let mut lookups = Vec::new();
    for _ in 0..2_000 {
        let node = &nodes[(rng.next() % u64::from(NODES)) as usize];
        let t = Instant::now();
        let got = d.lookup(&Lookup::Node(node.clone())).await.unwrap();
        lookups.push(t.elapsed());
        assert_eq!(got.len(), PER_NODE as usize);
    }
    let mut owners = Vec::new();
    for _ in 0..2_000 {
        let owner = format!("@person{}:example.org", rng.next() % u64::from(NODES));
        let t = Instant::now();
        let got = d.lookup(&Lookup::Owner(owner)).await.unwrap();
        owners.push(t.elapsed());
        assert_eq!(got.len(), PER_NODE as usize);
    }
    let mut one = Vec::new();
    let mut two = Vec::new();
    let mut paged = Vec::new();
    let mut found = 0usize;
    for _ in 0..2_000 {
        let q = Query::new(rng.pick(&SKILLS), 20);
        let t = Instant::now();
        let page = d.search(&q).await.unwrap();
        one.push(t.elapsed());
        found += page.cards.len();
        if let Some(next) = q.after(&page) {
            let t = Instant::now();
            d.search(&next).await.unwrap();
            paged.push(t.elapsed());
        }
        let q = Query::new(&format!("{} {}", rng.pick(&SKILLS), rng.pick(&WORDS)), 20);
        let t = Instant::now();
        let page = d.search(&q).await.unwrap();
        two.push(t.elapsed());
        found += page.cards.len();
    }
    assert!(found > 0);

    println!(
        "100k cards: signed in {signed:?}, published one by one in {inserted:?} ({:?} per card)",
        inserted / cards.len() as u32
    );
    for (what, samples) in [
        ("lookup by node", lookups),
        ("lookup by owner", owners),
        ("search, 1 token, 20 per page", one),
        ("search, next page", paged),
        ("search, 2 tokens, 20 per page", two),
    ] {
        let n = samples.len();
        let (p50, p99) = percentiles(samples);
        println!("{what}: p50 {p50:?}, p99 {p99:?} ({n} calls)");
    }
}
