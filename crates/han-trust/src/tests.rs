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
    assert_eq!(b.level_of(ME, &no_groups), (OWN, None));
    assert_eq!(
        b.level_of(SAM, &no_groups),
        (CONTACT, Some("@sam:s.example"))
    );
    assert_eq!(b.level_of("anyone", &no_groups), (PUBLIC, None));
}

#[test]
fn a_contact_waits_for_the_owner_and_cannot_steer() {
    let b = book();
    assert_eq!(
        b.decide(SAM, Action::Message, &no_groups).verdict,
        Verdict::Allow
    );
    assert_eq!(b.decide(SAM, Action::Run, &no_groups).verdict, Verdict::Ask);
    assert_eq!(
        b.decide(SAM, Action::Steer, &no_groups).verdict,
        Verdict::Deny
    );
    assert_eq!(
        b.decide(SAM, Action::Effect, &no_groups).verdict,
        Verdict::Ask
    );
    assert_eq!(
        b.decide(
            SAM,
            Action::Spend {
                amount: 1,
                spent: 0
            },
            &no_groups
        )
        .verdict,
        Verdict::Deny
    );
}

#[test]
fn the_public_may_ask_but_never_run_effects() {
    let b = book();
    assert_eq!(
        b.decide("x", Action::Find, &no_groups).verdict,
        Verdict::Allow
    );
    assert_eq!(b.decide("x", Action::Run, &no_groups).verdict, Verdict::Ask);
    assert_eq!(
        b.decide("x", Action::Effect, &no_groups).verdict,
        Verdict::Deny
    );
    assert_eq!(
        b.decide("x", Action::Watch, &no_groups).verdict,
        Verdict::Deny
    );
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
        assert_eq!(b.decide(LEE, a, &no_groups).verdict, Verdict::Deny, "{a:?}");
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
        asks_per_day: 2,
    };
    b.set_level("reviewer", reviewer).unwrap();
    b.set_contact("@lee:l.example", vec![LEE.into()], "reviewer")
        .unwrap();
    let d = b.decide(LEE, Action::Run, &no_groups);
    assert_eq!((d.verdict, d.level.as_str()), (Verdict::Allow, "reviewer"));
    assert_eq!(
        b.decide(LEE, Action::Effect, &no_groups).verdict,
        Verdict::Deny
    );
    assert_eq!(
        b.decide(
            LEE,
            Action::Spend {
                amount: 60,
                spent: 40
            },
            &no_groups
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
            },
            &no_groups
        )
        .verdict,
        Verdict::Ask
    );
    // round trip through JSON keeps the decision
    let again = TrustBook::from_json(&b.to_json()).unwrap();
    assert_eq!(
        again.decide(LEE, Action::Run, &no_groups),
        b.decide(LEE, Action::Run, &no_groups)
    );
}

#[test]
fn a_shared_device_takes_the_lower_level() {
    let mut b = book();
    b.set_contact("@pat:p.example", vec![SAM.into()], TRUSTED)
        .unwrap();
    assert_eq!(b.level_of(SAM, &no_groups).0, CONTACT);
    assert_eq!(b.decide(SAM, Action::Run, &no_groups).verdict, Verdict::Ask);
}

#[test]
fn a_fellow_member_of_a_group_works_freely_unless_blocked() {
    const PAT: &str = "pat-device";
    let mut b = book();
    b.set_contact("@lee:l.example", vec![LEE.into()], BLOCKED)
        .unwrap();
    let everyone = |_: &str| true;
    // a member the book does not know is at `group`: requests run on their own, the space's Policy gates effects
    let d = b.decide(PAT, Action::Run, &everyone);
    assert_eq!(
        (d.verdict, d.level.as_str(), d.actor),
        (Verdict::Allow, GROUP, None)
    );
    assert_eq!(
        b.decide(PAT, Action::Steer, &everyone).verdict,
        Verdict::Allow
    );
    assert_eq!(
        b.decide(PAT, Action::Effect, &everyone).reason,
        "the space's Policy decides"
    );
    // the same node outside every group is the public
    assert_eq!(b.level_of(PAT, &no_groups), (PUBLIC, None));
    // a contact who is also a member is raised to `group` and keeps their actor
    assert_eq!(b.level_of(SAM, &everyone), (GROUP, Some("@sam:s.example")));
    assert_eq!(
        b.decide(SAM, Action::Run, &everyone).verdict,
        Verdict::Allow
    );
    // blocking wins over membership, and the owner's own devices stay `own`
    assert_eq!(b.level_of(LEE, &everyone).0, BLOCKED);
    assert_eq!(
        b.decide(LEE, Action::Message, &everyone).verdict,
        Verdict::Deny
    );
    assert_eq!(b.level_of(ME, &everyone).0, OWN);
    // a contact at a level of the owner's that allows as much as `group` keeps it
    let partner = Level {
        spend_micros_per_day: 1,
        ..builtin_levels()[GROUP].clone()
    };
    b.set_level("partner", partner).unwrap();
    b.set_contact("@pat:p.example", vec![PAT.into()], "partner")
        .unwrap();
    assert_eq!(b.level_of(PAT, &everyone).0, "partner");
    // the predicate is asked about the proven node only
    let only_sam = |n: &str| n == SAM;
    assert_eq!(b.level_of(SAM, &only_sam).0, GROUP);
    assert_eq!(b.level_of("x", &only_sam).0, PUBLIC);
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
    // G5: a capability of a later version is ignored, never granted: the level is the one this version defines
    assert_eq!(
        serde_json::from_str::<Level>(&extra).unwrap(),
        builtin_levels()[PUBLIC],
        "an unknown capability grants nothing"
    );
}

#[test]
fn the_front_door_asks_the_person_within_the_levels_daily_budget() {
    let levels = builtin_levels();
    let ask = |level: &str, asked| levels[level].judge(Action::AskOwner { asked }).0;
    assert_eq!(
        ask(BLOCKED, 0),
        Verdict::Deny,
        "a blocked peer's request is never put to the person"
    );
    assert_eq!(ask(CONTACT, 4), Verdict::Allow);
    assert_eq!(
        ask(CONTACT, 5),
        Verdict::Deny,
        "the sixth question of the day about a contact is refused"
    );
    assert_eq!(ask(TRUSTED, 19), Verdict::Allow);
    assert_eq!(ask(TRUSTED, 20), Verdict::Deny);
    assert_eq!(ask(OWN, u32::MAX - 1), Verdict::Allow);
    // every unknown peer draws on one budget, so new node ids buy no more questions; a known peer has its own
    assert_eq!(
        ask_bucket(PUBLIC, None, "n1"),
        ask_bucket(PUBLIC, None, "n2")
    );
    assert_ne!(
        ask_bucket(CONTACT, Some("@sam:s.example"), "n1"),
        ask_bucket(CONTACT, Some("@lee:l.example"), "n2")
    );
    assert_eq!(
        ask_bucket(CONTACT, Some("@sam:s.example"), "n1"),
        ask_bucket(CONTACT, Some("@sam:s.example"), "n9"),
        "a contact's devices share its budget"
    );
    // a book stored before the budget existed reads the default
    let mut old = serde_json::to_value(&levels[CONTACT]).unwrap();
    old.as_object_mut().unwrap().remove("asksPerDay");
    let read: Level = serde_json::from_value(old).unwrap();
    assert_eq!(read.asks_per_day, DEFAULT_ASKS_PER_DAY);
}
