//! The credits ledger in process: the conformance suite, concurrency, the journal.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use common::{CREDIT, Rig, conformance};
use han_pay::journal::entry_hash;
use han_pay::{
    CreditsLedger, EntryKind, GENESIS, HoldRequest, HoldState, JournalEntry, LedgerConfig,
    ManualClock, PayError, PaymentRail,
};

const TTL: u64 = 60_000;

fn config(max_open_holds: u32) -> LedgerConfig {
    LedgerConfig {
        hold_ttl_ms: TTL,
        max_open_holds,
        ..LedgerConfig::new("issuer")
    }
}

fn ledger(clock: &ManualClock) -> Arc<CreditsLedger> {
    Arc::new(CreditsLedger::open_in_memory(config(16), Arc::new(clock.clone())).unwrap())
}

#[tokio::test]
async fn the_ledger_rail_conforms() {
    let clock = ManualClock::new(1_700_000_000_000);
    let l = ledger(&clock);
    l.rail("issuer")
        .grant("alice", 100 * CREDIT, "g1")
        .await
        .unwrap();
    let rig = Rig {
        alice: l.rail("alice"),
        bob: l.rail("bob"),
        carol: l.rail("carol"),
        clock,
        ttl_ms: TTL,
        currency: "XHC".into(),
    };
    conformance(&rig).await;
    l.verify_journal().unwrap();
}

#[test]
fn only_the_issuer_grants_and_grants_are_idempotent() {
    let l = ledger(&ManualClock::new(0));
    assert!(matches!(
        l.grant("alice", "alice", CREDIT, "g"),
        Err(PayError::Forbidden { .. })
    ));
    assert!(matches!(
        l.grant("issuer", "issuer", CREDIT, "g"),
        Err(PayError::Invalid { .. })
    ));
    let e = l.grant("issuer", "alice", 5 * CREDIT, "g").unwrap();
    assert_eq!(
        (
            e.seq,
            e.kind,
            e.debit.as_str(),
            e.credit.as_str(),
            e.prev.as_str()
        ),
        (1, EntryKind::Grant, "issuer", "alice", GENESIS)
    );
    assert_eq!(l.grant("issuer", "alice", 5 * CREDIT, "g").unwrap(), e);
    assert_eq!(
        l.grant("issuer", "bob", 5 * CREDIT, "g"),
        Err(PayError::Conflict { key: "g".into() })
    );
    assert_eq!(
        l.balance("alice", "alice").unwrap().balance_micros,
        5 * CREDIT as i64
    );
    let issuer = l.balance("issuer", "issuer").unwrap();
    assert_eq!(
        issuer.balance_micros,
        -5 * CREDIT as i64,
        "minus the credits in circulation"
    );
    assert_eq!(
        l.balance("issuer", "alice").unwrap().balance_micros,
        5 * CREDIT as i64
    );
    // The issuer cannot pay out of nothing.
    assert!(matches!(
        l.hold(
            "issuer",
            &HoldRequest {
                payer: "issuer",
                payee: "bob",
                amount_micros: 1,
                currency: "XHC",
                memo: "",
                idempotency_key: "h"
            }
        ),
        Err(PayError::Insufficient { .. })
    ));
}

#[test]
fn open_holds_are_bounded_per_account() {
    let clock = ManualClock::new(0);
    let l = Arc::new(CreditsLedger::open_in_memory(config(3), Arc::new(clock)).unwrap());
    l.grant("issuer", "alice", 100 * CREDIT, "g").unwrap();
    let hold = |key: &str| {
        l.hold(
            "alice",
            &HoldRequest {
                payer: "alice",
                payee: "bob",
                amount_micros: CREDIT,
                currency: "XHC",
                memo: "",
                idempotency_key: key,
            },
        )
    };
    let first = hold("1").unwrap();
    hold("2").unwrap();
    hold("3").unwrap();
    assert!(matches!(hold("4"), Err(PayError::Limit { .. })));
    // A retry of an open hold is not a new one.
    assert_eq!(hold("1").unwrap(), first);
    l.capture("alice", &first.id).unwrap();
    hold("4").unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_holds_never_overdraw() {
    let clock = ManualClock::new(0);
    let l = Arc::new(CreditsLedger::open_in_memory(config(1000), Arc::new(clock)).unwrap());
    l.grant("issuer", "alice", 10 * CREDIT, "g").unwrap();
    let alice = l.rail("alice");
    let mut tasks = Vec::new();
    for i in 0..64 {
        let alice = alice.clone();
        tasks.push(tokio::spawn(async move {
            alice
                .hold("alice", "bob", CREDIT, "XHC", "", &format!("k{i}"))
                .await
        }));
    }
    let mut ok = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(PayError::Insufficient { .. }) => {}
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(ok, 10);
    let b = l.balance("alice", "alice").unwrap();
    assert_eq!((b.held_micros, b.available_micros), (10 * CREDIT, 0));
    l.verify_journal().unwrap();
}

#[test]
fn concurrent_holds_through_two_connections_to_one_file_never_overdraw() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credits.db");
    let clock = ManualClock::new(0);
    let open =
        || Arc::new(CreditsLedger::open(&path, config(1000), Arc::new(clock.clone())).unwrap());
    let one = open();
    one.grant("issuer", "alice", 10 * CREDIT, "g").unwrap();
    let two = open();
    let ok = Arc::new(AtomicU32::new(0));
    std::thread::scope(|s| {
        for t in 0..8 {
            let l = if t % 2 == 0 { &one } else { &two };
            let ok = &ok;
            s.spawn(move || {
                for i in 0..5 {
                    let key = format!("t{t}-{i}");
                    match l.hold(
                        "alice",
                        &HoldRequest {
                            payer: "alice",
                            payee: "bob",
                            amount_micros: CREDIT,
                            currency: "XHC",
                            memo: "",
                            idempotency_key: &key,
                        },
                    ) {
                        Ok(_) => {
                            ok.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(PayError::Insufficient { .. }) => {}
                        Err(e) => panic!("{e}"),
                    }
                }
            });
        }
    });
    assert_eq!(ok.load(Ordering::SeqCst), 10);
    assert_eq!(two.balance("alice", "alice").unwrap().available_micros, 0);
    let head = one.verify_journal().unwrap();
    assert_eq!(head, two.verify_journal().unwrap());
    assert_eq!(head.seq, 11);
}

#[test]
fn expiry_is_journalled_and_the_journal_verifies() {
    let clock = ManualClock::new(1_000);
    let l = ledger(&clock);
    l.grant("issuer", "alice", 10 * CREDIT, "g").unwrap();
    let h = l
        .hold(
            "alice",
            &HoldRequest {
                payer: "alice",
                payee: "bob",
                amount_micros: 4 * CREDIT,
                currency: "XHC",
                memo: "a report",
                idempotency_key: "k",
            },
        )
        .unwrap();
    clock.advance(TTL);
    l.expire_due().unwrap();
    let entries = l.journal(1, 100).unwrap();
    let kinds: Vec<_> = entries.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        [EntryKind::Grant, EntryKind::Hold, EntryKind::Expire]
    );
    assert_eq!(entries[2].hold_id, h.id);
    assert_eq!(
        l.get_hold("issuer", &h.id).unwrap().state,
        HoldState::Expired
    );
    let head = l.verify_journal().unwrap();
    assert_eq!(
        (head.seq, head.hash.as_str()),
        (3, entries[2].hash.as_str())
    );
    assert_eq!(l.journal_head().unwrap(), head);
}

#[test]
fn verification_detects_an_edited_journal_row_and_edited_balances() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credits.db");
    let clock = ManualClock::new(0);
    let reopen = || CreditsLedger::open(&path, config(16), Arc::new(clock.clone())).unwrap();
    {
        let l = reopen();
        l.grant("issuer", "alice", 10 * CREDIT, "g").unwrap();
        let h = l
            .hold(
                "alice",
                &HoldRequest {
                    payer: "alice",
                    payee: "bob",
                    amount_micros: 4 * CREDIT,
                    currency: "XHC",
                    memo: "",
                    idempotency_key: "k",
                },
            )
            .unwrap();
        l.capture("alice", &h.id).unwrap();
        assert_eq!(l.verify_journal().unwrap().seq, 3);
    }
    let raw = rusqlite::Connection::open(&path).unwrap();
    // The store itself refuses to change the journal…
    assert!(
        raw.execute("UPDATE journal SET amount = 1 WHERE seq = 2", [])
            .is_err()
    );
    // …so tampering takes dropping its guard first. Rewriting an amount breaks that entry's hash.
    raw.execute_batch(
        "DROP TRIGGER journal_no_update;
         UPDATE journal SET amount = 9000000 WHERE seq = 2;",
    )
    .unwrap();
    assert!(matches!(
        reopen().verify_journal(),
        Err(PayError::Tampered { seq: 2, .. })
    ));
    // Recomputing that entry's hash breaks the next entry's link instead.
    let e2 = reopen().journal(2, 1).unwrap().remove(0);
    raw.execute(
        "UPDATE journal SET hash = ?1 WHERE seq = 2",
        [entry_hash(&e2)],
    )
    .unwrap();
    assert!(matches!(
        reopen().verify_journal(),
        Err(PayError::Tampered { seq: 3, .. })
    ));
    raw.execute(
        "UPDATE journal SET amount = 4000000, hash = ?1 WHERE seq = 2",
        [e2.hash],
    )
    .unwrap();
    reopen().verify_journal().unwrap();
    // A balance edited beside an intact journal disagrees with it.
    raw.execute(
        "UPDATE accounts SET balance = balance + 1000000 WHERE id = 'bob'",
        [],
    )
    .unwrap();
    assert!(matches!(
        reopen().verify_journal(),
        Err(PayError::Tampered { seq: 0, .. })
    ));
}

#[test]
fn a_ledger_file_keeps_its_issuer_and_currency() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credits.db");
    let clock: Arc<ManualClock> = Arc::new(ManualClock::new(0));
    CreditsLedger::open(&path, config(16), clock.clone()).unwrap();
    assert!(matches!(
        CreditsLedger::open(&path, LedgerConfig::new("mallory"), clock.clone()),
        Err(PayError::Invalid { .. })
    ));
    let usd = LedgerConfig {
        currency: "USD".into(),
        ..config(16)
    };
    assert!(matches!(
        CreditsLedger::open(&path, usd, clock),
        Err(PayError::Invalid { .. })
    ));
}

/// Conformance vectors of the journal hash, computed independently (Python's `hashlib` and `json`; see
/// `docs/payments.md`).
#[test]
fn journal_hash_vectors() {
    let e1 = JournalEntry {
        seq: 1,
        at_ms: 1_700_000_000_000,
        kind: EntryKind::Grant,
        hold_id: String::new(),
        debit: "issuer".into(),
        credit: "alice".into(),
        amount_micros: 100_000_000,
        currency: "XHC".into(),
        memo: String::new(),
        prev: GENESIS.into(),
        hash: String::new(),
    };
    let h1 = entry_hash(&e1);
    assert_eq!(
        h1,
        "8f6e360d087f15a35e45e4fc5ddb8385a236ca1fcbd30e93ee9fc6469d82d3ba"
    );
    let e2 = JournalEntry {
        seq: 2,
        at_ms: 1_700_000_001_000,
        kind: EntryKind::Hold,
        hold_id: "h0123456789abcdef0123456789abcdef".into(),
        debit: "alice".into(),
        credit: "bob".into(),
        amount_micros: 5_000_000,
        currency: "XHC".into(),
        memo: "logo \"v2\" — café\n".into(),
        prev: h1,
        hash: String::new(),
    };
    assert_eq!(
        entry_hash(&e2),
        "5e72ec736499020de4ea721b6aee4a7683f56669c610702258babd3fd02ec732"
    );
}
