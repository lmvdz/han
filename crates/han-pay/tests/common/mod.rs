//! The conformance suite of [`PaymentRail`]: every implementation runs it.

use han_pay::{HoldState, ManualClock, PayError, PaymentRail};

/// One credit, in micros.
pub const CREDIT: u64 = 1_000_000;

/// Three rails on one ledger, and its clock.
///
/// Precondition: `alice` has exactly 100 credits; `bob` and `carol` have nothing; there are no holds.
pub struct Rig<R> {
    /// The payer.
    pub alice: R,
    /// The payee.
    pub bob: R,
    /// A stranger to their holds.
    pub carol: R,
    /// The ledger's clock.
    pub clock: ManualClock,
    /// The ledger's hold lifetime.
    pub ttl_ms: u64,
    /// The ledger's currency.
    pub currency: String,
}

async fn available<R: PaymentRail>(r: &R) -> i64 {
    r.balance(r.account()).await.unwrap().available_micros
}

pub async fn conformance<R: PaymentRail>(rig: &Rig<R>) {
    let (alice, bob, carol) = (&rig.alice, &rig.bob, &rig.carol);
    let (a, b) = (alice.account(), bob.account());
    let cur = rig.currency.as_str();

    // Funds.
    let start = alice.balance(a).await.unwrap();
    assert_eq!(
        (
            start.balance_micros,
            start.held_micros,
            start.available_micros
        ),
        (100 * CREDIT as i64, 0, 100 * CREDIT as i64)
    );
    assert_eq!(bob.balance(b).await.unwrap().balance_micros, 0);
    assert!(matches!(
        alice.balance(b).await,
        Err(PayError::Forbidden { .. })
    ));

    // A hold reserves.
    let h = alice
        .hold(a, b, 30 * CREDIT, cur, "logo, v2", "k1")
        .await
        .unwrap();
    assert_eq!(
        (h.payer.as_str(), h.payee.as_str(), h.amount_micros, h.state),
        (a, b, 30 * CREDIT, HoldState::Held)
    );
    assert_eq!(h.expires_at_ms, h.created_at_ms + rig.ttl_ms);
    assert_eq!(
        h.id,
        han_pay::hold_id(a, "k1"),
        "the payee can name it from the key"
    );
    let bal = alice.balance(a).await.unwrap();
    assert_eq!(
        (bal.balance_micros, bal.held_micros, bal.available_micros),
        (100 * CREDIT as i64, 30 * CREDIT, 70 * CREDIT as i64)
    );

    // A retry is the same hold, reserving nothing more; the same key for another request is a conflict.
    let again = alice
        .hold(a, b, 30 * CREDIT, cur, "logo, v2", "k1")
        .await
        .unwrap();
    assert_eq!(again, h);
    assert_eq!(available(alice).await, 70 * CREDIT as i64);
    assert_eq!(
        alice.hold(a, b, 31 * CREDIT, cur, "logo, v2", "k1").await,
        Err(PayError::Conflict { key: "k1".into() })
    );

    // Who may see and do what.
    assert_eq!(bob.get_hold(&h.id).await.unwrap(), h);
    assert!(matches!(
        carol.get_hold(&h.id).await,
        Err(PayError::Forbidden { .. })
    ));
    assert!(matches!(
        bob.capture(&h.id).await,
        Err(PayError::Forbidden { .. })
    ));
    assert!(matches!(
        carol.capture(&h.id).await,
        Err(PayError::Forbidden { .. })
    ));
    assert!(matches!(
        carol.release(&h.id).await,
        Err(PayError::Forbidden { .. })
    ));
    assert_eq!(bob.get_hold(&h.id).await.unwrap().state, HoldState::Held);

    // The payer captures: funds move once, a retry returns the same receipt.
    let r = alice.capture(&h.id).await.unwrap();
    assert_eq!(
        (
            r.hold_id.as_str(),
            r.payer.as_str(),
            r.payee.as_str(),
            r.amount_micros
        ),
        (h.id.as_str(), a, b, 30 * CREDIT)
    );
    assert_eq!(alice.capture(&h.id).await.unwrap(), r);
    let bal = alice.balance(a).await.unwrap();
    assert_eq!(
        (bal.balance_micros, bal.held_micros),
        (70 * CREDIT as i64, 0)
    );
    assert_eq!(
        bob.balance(b).await.unwrap().balance_micros,
        30 * CREDIT as i64
    );
    assert_eq!(
        bob.get_hold(&h.id).await.unwrap().state,
        HoldState::Captured
    );
    assert_eq!(
        alice.release(&h.id).await,
        Err(PayError::State {
            hold_id: h.id.clone(),
            state: HoldState::Captured
        })
    );

    // The payee releases: funds are available again; a retry is a no-op; a released hold is never captured.
    let h2 = alice.hold(a, b, 20 * CREDIT, cur, "", "k2").await.unwrap();
    assert_eq!(available(alice).await, 50 * CREDIT as i64);
    let released = bob.release(&h2.id).await.unwrap();
    assert_eq!(released.state, HoldState::Released);
    assert_eq!(available(alice).await, 70 * CREDIT as i64);
    assert_eq!(alice.release(&h2.id).await.unwrap(), released);
    assert_eq!(
        alice.capture(&h2.id).await,
        Err(PayError::State {
            hold_id: h2.id.clone(),
            state: HoldState::Released
        })
    );

    // The payer may release too.
    let h3 = alice.hold(a, b, 5 * CREDIT, cur, "", "k3").await.unwrap();
    assert_eq!(
        alice.release(&h3.id).await.unwrap().state,
        HoldState::Released
    );

    // Expiry returns the funds, and an expired hold is never captured.
    let h4 = alice.hold(a, b, 10 * CREDIT, cur, "", "k4").await.unwrap();
    assert_eq!(available(alice).await, 60 * CREDIT as i64);
    rig.clock.advance(rig.ttl_ms - 1);
    assert_eq!(alice.get_hold(&h4.id).await.unwrap().state, HoldState::Held);
    rig.clock.advance(1);
    let expired = bob.get_hold(&h4.id).await.unwrap();
    assert_eq!(
        (expired.state, expired.closed_at_ms),
        (HoldState::Expired, Some(h4.expires_at_ms))
    );
    assert_eq!(available(alice).await, 70 * CREDIT as i64);
    assert_eq!(
        alice.capture(&h4.id).await,
        Err(PayError::State {
            hold_id: h4.id.clone(),
            state: HoldState::Expired
        })
    );
    assert_eq!(alice.release(&h4.id).await.unwrap(), expired);

    // Never more than is available.
    assert_eq!(
        alice.hold(a, b, 70 * CREDIT + 1, cur, "", "k5").await,
        Err(PayError::Insufficient {
            available_micros: 70 * CREDIT,
            requested_micros: 70 * CREDIT + 1
        })
    );
    let all = alice.hold(a, b, 70 * CREDIT, cur, "", "k6").await.unwrap();
    assert!(matches!(
        alice.hold(a, b, 1, cur, "", "k7").await,
        Err(PayError::Insufficient {
            available_micros: 0,
            ..
        })
    ));
    alice.release(&all.id).await.unwrap();

    // Keys are the payer's own: carol's "k1" is not alice's.
    assert!(matches!(
        carol.hold(carol.account(), b, CREDIT, cur, "", "k1").await,
        Err(PayError::Insufficient { .. })
    ));

    // Malformed and refused requests.
    assert!(matches!(
        alice.hold(b, a, CREDIT, cur, "", "k8").await,
        Err(PayError::Forbidden { .. })
    ));
    assert!(matches!(
        alice.hold(a, b, 0, cur, "", "k8").await,
        Err(PayError::Invalid { .. })
    ));
    assert!(matches!(
        alice.hold(a, a, CREDIT, cur, "", "k8").await,
        Err(PayError::Invalid { .. })
    ));
    assert!(matches!(
        alice.hold(a, b, CREDIT, cur, "", "").await,
        Err(PayError::Invalid { .. })
    ));
    let other = if cur == "USD" { "EUR" } else { "USD" };
    assert_eq!(
        alice.hold(a, b, CREDIT, other, "", "k8").await,
        Err(PayError::Currency {
            expected: cur.into(),
            got: other.into()
        })
    );
    assert_eq!(
        alice.capture("hnothing").await,
        Err(PayError::NotFound {
            hold_id: "hnothing".into()
        })
    );

    // Where it all ended.
    let bal = alice.balance(a).await.unwrap();
    assert_eq!(
        (bal.balance_micros, bal.held_micros, bal.available_micros),
        (70 * CREDIT as i64, 0, 70 * CREDIT as i64)
    );
    assert_eq!(
        bob.balance(b).await.unwrap().balance_micros,
        30 * CREDIT as i64
    );
}
