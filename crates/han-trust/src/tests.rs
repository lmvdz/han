use super::*;

const ME: &str = "me-device";
const SAM: &str = "sam-device";
const LEE: &str = "lee-device";

fn book() -> TrustBook {
    let mut b = TrustBook {
        own: vec![ME.into()],
        ..TrustBook::default()
    };
    b.set_contact("@sam:s.example", vec![SAM.into()], CONTACT)
        .unwrap();
    b
}

#[test]
fn a_new_book_is_valid_and_invites_at_contact() {
    let b = TrustBook::default();
    b.validate().unwrap();
    assert_eq!(b.invite_level, CONTACT);
}

#[test]
fn levels_come_from_the_proven_node_not_a_name() {
    let b = book();
    assert_eq!(b.level_of(ME), (OWN, None));
    assert_eq!(b.level_of(SAM), (CONTACT, Some("@sam:s.example")));
    assert_eq!(b.level_of("anyone"), (PUBLIC, None));
}

#[test]
fn a_contact_waits_for_the_owner_and_cannot_steer() {
    let b = book();
    assert_eq!(b.decide(SAM, Action::Message).verdict, Verdict::Allow);
    assert_eq!(b.decide(SAM, Action::Run).verdict, Verdict::Ask);
    assert_eq!(b.decide(SAM, Action::Steer).verdict, Verdict::Deny);
    assert_eq!(b.decide(SAM, Action::Effect).verdict, Verdict::Ask);
    assert_eq!(
        b.decide(
            SAM,
            Action::Spend {
                amount: 1,
                spent: 0
            }
        )
        .verdict,
        Verdict::Deny
    );
}

#[test]
fn the_public_may_ask_but_never_run_effects() {
    let b = book();
    assert_eq!(b.decide("x", Action::Find).verdict, Verdict::Allow);
    assert_eq!(b.decide("x", Action::Run).verdict, Verdict::Ask);
    assert_eq!(b.decide("x", Action::Effect).verdict, Verdict::Deny);
    assert_eq!(b.decide("x", Action::Watch).verdict, Verdict::Deny);
}

#[test]
fn blocked_allows_nothing_and_cannot_be_loosened() {
    let mut b = book();
    b.set_contact("@lee:l.example", vec![LEE.into()], BLOCKED)
        .unwrap();
    for a in [
        Action::Find,
        Action::Message,
        Action::Run,
        Action::Watch,
        Action::Steer,
        Action::Effect,
    ] {
        assert_eq!(b.decide(LEE, a).verdict, Verdict::Deny, "{a:?}");
    }
    let mut loose = builtin_levels()[BLOCKED].clone();
    loose.message = true;
    assert_eq!(
        b.set_level(BLOCKED, loose.clone()),
        Err(BookError::BlockedAllows)
    );
    b.levels.insert(BLOCKED.into(), loose);
    assert_eq!(b.validate(), Err(BookError::BlockedAllows));
}

#[test]
fn a_custom_level_is_enforced() {
    let mut b = book();
    let reviewer = Level {
        find: true,
        message: true,
        auto_run: true,
        watch: true,
        steer: false,
        effects: EffectGate::Deny,
        spend_micros_per_day: 100,
        requests_per_minute: 10,
    };
    b.set_level("reviewer", reviewer).unwrap();
    b.set_contact("@lee:l.example", vec![LEE.into()], "reviewer")
        .unwrap();
    let d = b.decide(LEE, Action::Run);
    assert_eq!((d.verdict, d.level.as_str()), (Verdict::Allow, "reviewer"));
    assert_eq!(b.decide(LEE, Action::Effect).verdict, Verdict::Deny);
    assert_eq!(
        b.decide(
            LEE,
            Action::Spend {
                amount: 60,
                spent: 40
            }
        )
        .verdict,
        Verdict::Allow
    );
    assert_eq!(
        b.decide(
            LEE,
            Action::Spend {
                amount: 61,
                spent: 40
            }
        )
        .verdict,
        Verdict::Ask
    );
    // round trip through JSON keeps the decision
    let again = TrustBook::from_json(&b.to_json()).unwrap();
    assert_eq!(again.decide(LEE, Action::Run), b.decide(LEE, Action::Run));
}

#[test]
fn a_shared_device_takes_the_lower_level() {
    let mut b = book();
    b.set_contact("@pat:p.example", vec![SAM.into()], TRUSTED)
        .unwrap();
    assert_eq!(b.level_of(SAM).0, CONTACT);
    assert_eq!(b.decide(SAM, Action::Run).verdict, Verdict::Ask);
}

#[test]
fn invalid_books_are_refused() {
    let mut b = book();
    b.levels.remove(GROUP);
    assert_eq!(b.validate(), Err(BookError::MissingBuiltin(GROUP.into())));
    let mut b = book();
    assert!(matches!(
        b.set_contact("@x:y", vec![], "nope"),
        Err(BookError::UnknownLevel(_))
    ));
    assert!(matches!(
        b.set_level("Bad Name", builtin_levels()[PUBLIC].clone()),
        Err(BookError::BadName(_))
    ));
    b.invite_level = "nope".into();
    assert_eq!(b.validate(), Err(BookError::UnknownLevel("nope".into())));
    // a level that leaves out a capability is not a level
    let partial = r#"{"find":true,"message":true}"#;
    assert!(serde_json::from_str::<Level>(partial).is_err());
    let extra = serde_json::to_string(&builtin_levels()[PUBLIC])
        .unwrap()
        .replace('{', r#"{"admin":true,"#);
    assert!(
        serde_json::from_str::<Level>(&extra).is_err(),
        "unknown capabilities are refused"
    );
}
