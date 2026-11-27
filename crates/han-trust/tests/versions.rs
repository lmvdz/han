//! A trust book written by a later version (G5): read for what this version defines, its other members kept and
//! written back, its validation unchanged; a book of a format this version doesn't read is refused.

use han_trust::{BLOCKED, BOOK_VERSION, BookError, CONTACT, TrustBook};

/// A book as a later version might write it: members this version doesn't define at the top, in a contact and
/// in a level.
fn later_book() -> serde_json::Value {
    let mut book: serde_json::Value =
        serde_json::from_str(&TrustBook::default().to_json()).unwrap();
    book["quietHours"] = serde_json::json!({"from": "22:00", "to": "07:00"});
    book["levels"]["public"]["shareCalendar"] = serde_json::json!(true);
    book["contacts"]["@sam:s.example"] = serde_json::json!({
        "actor": "@sam:s.example", "nodes": ["sam-device"], "level": "contact", "nickname": "Sam"
    });
    book
}

#[test]
fn a_later_book_loads_and_keeps_what_this_version_does_not_read() {
    let mut book = TrustBook::from_json(&later_book().to_string()).unwrap();
    assert_eq!(book.v, BOOK_VERSION);
    assert_eq!(book.contacts["@sam:s.example"].level, CONTACT);
    assert!(
        book.levels["public"].message,
        "the members it defines are read"
    );

    // Changing the book on this version and writing it back keeps the later members.
    book.set_contact(
        "@sam:s.example",
        vec!["sam-device".into(), "sam-phone".into()],
        CONTACT,
    )
    .unwrap();
    let written: serde_json::Value = serde_json::from_str(&book.to_json()).unwrap();
    assert_eq!(written["quietHours"]["from"], "22:00");
    assert_eq!(written["contacts"]["@sam:s.example"]["nickname"], "Sam");
    assert_eq!(
        written["contacts"]["@sam:s.example"]["nodes"][1],
        "sam-phone"
    );
    assert_eq!(TrustBook::from_json(&book.to_json()).unwrap(), book);
}

#[test]
fn a_later_book_is_validated_as_strictly() {
    let mut blocked_allows = later_book();
    blocked_allows["levels"][BLOCKED]["message"] = serde_json::json!(true);
    assert_eq!(
        TrustBook::from_json(&blocked_allows.to_string()),
        Err(BookError::BlockedAllows)
    );
    let mut dangling = later_book();
    dangling["inviteLevel"] = serde_json::json!("friends");
    assert_eq!(
        TrustBook::from_json(&dangling.to_string()),
        Err(BookError::UnknownLevel("friends".into()))
    );
    let mut wrong_type = later_book();
    wrong_type["levels"]["public"]["message"] = serde_json::json!("yes");
    assert!(matches!(
        TrustBook::from_json(&wrong_type.to_string()),
        Err(BookError::Json(_))
    ));
}

#[test]
fn a_book_of_another_format_is_refused_and_one_without_v_is_version_1() {
    let mut v2 = later_book();
    v2["v"] = serde_json::json!(2);
    assert_eq!(
        TrustBook::from_json(&v2.to_string()),
        Err(BookError::Version(2))
    );
    let mut unversioned = later_book();
    unversioned.as_object_mut().unwrap().remove("v");
    assert_eq!(TrustBook::from_json(&unversioned.to_string()).unwrap().v, 1);
}
