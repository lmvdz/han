use han_core::json::{self, Value};

use super::*;
use crate::conformance::{minute, node_id, node_key, test_card};

fn with(f: impl FnOnce(&mut AgentCard)) -> AgentCard {
    let mut c = test_card(1, "reviewer", "Code reviewer", &["rust", "code-review"], 1);
    f(&mut c);
    c
}

fn refused(c: AgentCard) -> bool {
    matches!(c.sign(&node_key(1)), Err(CardError::Invalid(_)))
}

#[test]
fn a_signed_card_parses_back_to_itself() {
    let card = with(|c| {
        c.pricing = Some(Pricing {
            model: PriceModel::Fixed,
            price_micros: Some(2_500_000),
            currency: Some("USD".into()),
        });
    });
    let signed = card.sign(&node_key(1)).unwrap();
    json::check_canonical(signed.as_json().as_bytes()).unwrap();
    let back = SignedCard::from_json(signed.as_json()).unwrap();
    assert_eq!(back, signed);
    assert_eq!(back.card(), &card);
    assert_eq!(back.key(), (node_id(1).as_str(), "reviewer"));
}

#[test]
fn whitespace_and_member_order_do_not_matter_but_the_canonical_form_is_kept() {
    let signed = with(|_| {}).sign(&node_key(1)).unwrap();
    let v = json::parse(signed.as_json().as_bytes()).unwrap();
    let Value::Object(m) = v else { panic!() };
    let loose = format!(
        "{{ {} }}",
        m.iter()
            .rev()
            .map(|(k, v)| format!(
                "{:?} : {}",
                k,
                String::from_utf8(json::canonicalize(v).unwrap()).unwrap()
            ))
            .collect::<Vec<_>>()
            .join(" ,\n ")
    );
    let back = SignedCard::from_json(&loose).unwrap();
    assert_eq!(back.as_json(), signed.as_json());
}

#[test]
fn any_change_breaks_the_signature() {
    let signed = with(|_| {}).sign(&node_key(1)).unwrap();
    let tampered = signed.as_json().replace("Code reviewer", "Code reviewer!");
    assert_eq!(
        SignedCard::from_json(&tampered),
        Err(CardError::BadSignature)
    );
    // The same card claimed by another node: the signature is not that node's.
    let moved = signed.as_json().replace(&node_id(1), &node_id(2));
    assert_eq!(SignedCard::from_json(&moved), Err(CardError::BadSignature));
}

#[test]
fn only_the_cards_node_signs_it() {
    assert_eq!(with(|_| {}).sign(&node_key(2)), Err(CardError::WrongKey));
}

#[test]
fn unknown_members_are_kept_and_signed() {
    let card = with(|_| {});
    let mut value = json::to_value(&card).unwrap();
    let Value::Object(m) = &mut value else {
        panic!()
    };
    m.insert(
        "languages".into(),
        Value::Array(vec![Value::Str("fr".into())]),
    );
    let body = json::canonicalize(&value).unwrap();
    let sig = node_key(1).sign(&[CARD_SIG_DOMAIN.as_bytes(), &body].concat());
    let Value::Object(m) = &mut value else {
        panic!()
    };
    m.insert("sig".into(), Value::Str(sig));
    let signed = SignedCard::from_value(&value).unwrap();
    assert_eq!(signed.card(), &card, "the known members read as before");
    assert!(signed.as_json().contains("\"languages\":[\"fr\"]"));
    // Dropping the unknown member breaks the signature: it was signed.
    let Value::Object(m) = &mut value else {
        panic!()
    };
    m.remove("languages");
    assert_eq!(SignedCard::from_value(&value), Err(CardError::BadSignature));
}

#[test]
fn members_outside_their_grammar_are_refused() {
    assert!(refused(with(|c| c.v = 2)));
    assert!(refused(with(|c| c.owner = "sam".into())));
    assert!(refused(with(|c| c.name = "has space".into())));
    assert!(refused(with(|c| c.name = "x".repeat(65))));
    assert!(refused(with(|c| c.title = "   ".into())));
    assert!(refused(with(|c| c.title = "a\u{7}b".into())));
    assert!(refused(with(|c| c.title = "x".repeat(129))));
    assert!(refused(with(|c| c.skills = vec!["Rust".into()])));
    assert!(refused(with(|c| c.skills = vec!["-rust".into()])));
    assert!(refused(with(
        |c| c.skills = vec!["rust".into(), "rust".into()]
    )));
    assert!(refused(with(
        |c| c.skills = (0..17).map(|i| format!("s{i}")).collect()
    )));
    assert!(refused(with(|c| c.updated = "2026-02-30T00:00:00Z".into())));
    let price = |model, price_micros, currency: Option<&str>| {
        with(|c| {
            c.pricing = Some(Pricing {
                model,
                price_micros,
                currency: currency.map(str::to_owned),
            });
        })
    };
    assert!(refused(price(PriceModel::Free, Some(1), Some("USD"))));
    assert!(refused(price(PriceModel::Fixed, None, None)));
    assert!(refused(price(PriceModel::Fixed, Some(1), None)));
    assert!(refused(price(PriceModel::Fixed, Some(1), Some("usd"))));
    assert!(refused(price(
        PriceModel::Fixed,
        Some(1 << 53),
        Some("USD")
    )));
    assert!(!refused(price(PriceModel::Quoted, None, None)));
    assert!(!refused(price(PriceModel::Quoted, Some(10), Some("EUR"))));
    assert!(
        !refused(with(|c| c.name = String::new())),
        "the empty name is the front door"
    );
    assert!(!refused(with(
        |c| c.skills = vec!["c++".into(), "c#".into(), "node.js".into()]
    )));
}

#[test]
fn unknown_enum_values_and_wrong_types_are_refused() {
    let signed = with(|_| {}).sign(&node_key(1)).unwrap();
    let vis = signed.as_json().replace("\"public\"", "\"followers\"");
    assert!(matches!(
        SignedCard::from_json(&vis),
        Err(CardError::Invalid(_))
    ));
    assert!(matches!(
        SignedCard::from_json("[]"),
        Err(CardError::Invalid(_))
    ));
    let unsigned = signed.as_json().replace("\"sig\"", "\"zig\"");
    assert!(matches!(
        SignedCard::from_json(&unsigned),
        Err(CardError::Invalid(_))
    ));
}

#[test]
fn size_is_bounded_before_parsing() {
    let mut text = with(|_| {})
        .sign(&node_key(1))
        .unwrap()
        .as_json()
        .to_owned();
    text.insert_str(1, &format!("\"pad\":\"{}\",", "x".repeat(MAX_CARD_BYTES)));
    assert_eq!(SignedCard::from_json(&text), Err(CardError::TooLarge));
}

#[test]
fn search_tokens_cover_title_and_skills() {
    let c = with(|c| {
        c.title = "Rust & C++ reviewer (fast)".into();
        c.skills = vec!["code-review".into(), "c#".into()];
    });
    let t: Vec<String> = c.search_tokens().into_iter().collect();
    assert_eq!(
        t,
        ["c#", "c++", "code", "fast", "review", "reviewer", "rust"]
    );
}

#[test]
fn a_removal_round_trips_and_is_bound_to_its_node() {
    let r = Removal::sign(&node_key(1), "reviewer", &minute(5)).unwrap();
    assert_eq!(Removal::from_value(&r.to_value()).unwrap(), r);
    assert_eq!(
        (r.node(), r.name(), r.at()),
        (node_id(1).as_str(), "reviewer", minute(5).as_str())
    );
    let mut v = r.to_value();
    let Value::Object(m) = &mut v else { panic!() };
    m.insert("node".into(), Value::Str(node_id(2)));
    assert_eq!(Removal::from_value(&v), Err(CardError::BadSignature));
    let mut v = r.to_value();
    let Value::Object(m) = &mut v else { panic!() };
    m.insert("extra".into(), Value::Bool(true));
    assert!(matches!(
        Removal::from_value(&v),
        Err(CardError::Invalid(_))
    ));
    assert!(Removal::sign(&node_key(1), "bad name", &minute(5)).is_err());
}
