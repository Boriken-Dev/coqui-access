//! `SignInReply` and `PasskeyChallenge`: each rule, and the values as JSON against a literal.

use coqui_access::guatiao::{Alloc, FromValue, ToValue, Value};
use coqui_access::{Offer, SignInDecision};
use coqui_access_signin::{Offered, PasskeyChallenge, Refusal, SignInReply};
use guatiao_serde::Presentation;
use guatiao_serde::text::json;

fn offers(names: &[&str]) -> Vec<Offer> {
    names
        .iter()
        .map(|name| Offer {
            method: (*name).to_owned(),
            providers: Vec::new(),
        })
        .collect()
}

fn first(names: &[&str]) -> Offered {
    let decision = SignInDecision {
        methods: offers(names),
        ..SignInDecision::default()
    };
    Offered::first(&decision, |_| true)
}

fn text<T: ToValue>(value: &T) -> String {
    json::to_string(&value.to_value().expect("converts"), Presentation::new()).expect("written")
}

fn value(text: &str) -> Value {
    json::from_str(text, Alloc::rust(), Presentation::new()).expect("reads")
}

fn read(text: &str) -> SignInReply {
    SignInReply::from_value(&value(text)).expect("an answer")
}

#[test]
fn done_is_kind_alone_or_with_data_of_any_shape() {
    assert_eq!(text(&SignInReply::done()), r#"{"kind":"done"}"#);
    for data in [
        r#"{"session":"s","n":1}"#,
        r#"["a",2]"#,
        r#""t""#,
        "7",
        "false",
    ] {
        let reply = SignInReply::done_with(value(data));
        let written = format!(r#"{{"kind":"done","data":{data}}}"#);
        assert_eq!(text(&reply), written);
        assert_eq!(read(&written), reply);
    }
    // A null is no data.
    assert_eq!(read(r#"{"kind":"done","data":null}"#), SignInReply::done());
    // A key of the data is never a key of the answer.
    let clash = SignInReply::done_with(value(r#"{"kind":"more","data":1}"#));
    assert_eq!(
        text(&clash),
        r#"{"kind":"done","data":{"kind":"more","data":1}}"#
    );
    assert_eq!(read(&text(&clash)), clash);
}

#[test]
fn more_has_the_offer_beside_kind() {
    let reply = SignInReply::more(first(&["password"]).certificate(Some(true)));
    assert_eq!(
        text(&reply),
        r#"{"kind":"more","methods":["password"],"next":false,"certificate":true}"#
    );
    assert_eq!(read(&text(&reply)), reply);
}

#[test]
fn a_waiting_step_carries_its_token_and_the_seconds_left() {
    let reply = SignInReply::waiting("t0ken", &offers(&["totp", "certificate"]), 130, 100, |o| {
        o.method == "totp"
    });
    assert_eq!(
        text(&reply),
        r#"{"kind":"more","methods":["totp"],"next":true,"ends_in_s":30,"token":"t0ken"}"#
    );
    assert_eq!(read(&text(&reply)), reply);
    let over = SignInReply::waiting("t", &offers(&["totp"]), 5, 100, |_| true);
    assert!(text(&over).contains(r#""ends_in_s":0"#), "{}", text(&over));
}

#[test]
fn a_refusal_says_its_word_whether_it_ended_and_the_wait() {
    for refusal in Refusal::ALL {
        let ended = refusal == Refusal::Ended;
        let written = format!(
            r#"{{"kind":"refused","reason":"{}","ended":{ended}}}"#,
            refusal.as_str()
        );
        assert_eq!(text(&SignInReply::refused(refusal)), written);
        assert_eq!(read(&written), SignInReply::refused(refusal));
    }
    let both = SignInReply::refused_with("too_many_attempts", true, Some(60));
    assert_eq!(
        text(&both),
        r#"{"kind":"refused","reason":"too_many_attempts","ended":true,"again_in_s":60}"#
    );
    assert_eq!(read(&text(&both)), both);
}

#[test]
fn a_word_no_type_knows_is_kept() {
    let written = r#"{"kind":"refused","reason":"Somebody's own word, ü","ended":false}"#;
    let reply = read(written);
    let SignInReply::Refused { ref reason, .. } = reply else {
        panic!("a refusal: {reply:?}");
    };
    assert_eq!(reason, "Somebody's own word, ü");
    assert_eq!(Refusal::parse(reason), None);
    assert_eq!(text(&reply), written);
    let made = SignInReply::refused_with("Somebody's own word, ü", false, None);
    assert_eq!(text(&made), written);
    // A refusal that does not say the sign-in ended did not end it.
    assert_eq!(
        read(r#"{"kind":"refused","reason":"failed"}"#),
        SignInReply::refused(Refusal::Failed)
    );
}

#[test]
fn what_is_no_answer_is_refused() {
    for bad in [
        r#"{}"#,
        r#"{"kind":"held"}"#,
        r#"{"kind":"Done"}"#,
        r#"{"methods":["password"],"next":false}"#,
        r#"{"kind":"more"}"#,
        r#"{"kind":"refused"}"#,
        r#"{"kind":"refused","reason":"failed","again_in_s":-1}"#,
        r#"{"kind":"more","methods":[],"token":1}"#,
        r#""done""#,
    ] {
        assert!(SignInReply::from_value(&value(bad)).is_err(), "{bad}");
    }
}

#[test]
fn a_challenge_hands_the_options_through_as_they_are() {
    let options = r#"{"challenge":"AA", "unknown": [1, {"deep": null}]}"#;
    let challenge = PasskeyChallenge::new(options).handle("h");
    let back = PasskeyChallenge::from_value(&value(&text(&challenge))).unwrap();
    assert_eq!(back.options, options);
    assert_eq!(back.handle.as_deref(), Some("h"));
    assert!(!text(&PasskeyChallenge::new("{}")).contains("handle"));
    assert!(!text(&challenge).contains(r#""kind""#));
}

#[test]
fn debug_shows_no_token_handle_challenge_or_data() {
    let secret = "s3cret";
    let replies = [
        format!(
            "{:?}",
            SignInReply::done_with(value(&format!(r#"{{"ticket":"{secret}"}}"#)))
        ),
        format!(
            "{:?}",
            SignInReply::waiting(secret, &offers(&["totp"]), 1, 0, |_| true)
        ),
        format!(
            "{:?}",
            PasskeyChallenge::new(format!(r#"{{"challenge":"{secret}"}}"#)).handle(secret)
        ),
        format!(
            "{:#?}",
            SignInReply::done_with(value(&format!(r#""{secret}""#)))
        ),
    ];
    for shown in replies {
        assert!(!shown.contains(secret), "{shown}");
    }
    // What is no secret is there to read.
    let refused = format!("{:?}", SignInReply::refused(Refusal::Ended));
    assert!(refused.contains("ended"), "{refused}");
}
