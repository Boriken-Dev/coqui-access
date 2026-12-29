//! The sign-in answers the Dart package reads, written from the real types to
//! `bindings/dart/coqui_access/test/sign_in_cases.json`. The test fails when that file differs
//! from what it would write; `COQUI_WRITE_SIGN_IN_CASES=1` writes it.

use std::fmt::Debug;
use std::path::Path;

use coqui_access::guatiao::schema::read::SchemaRef;
use coqui_access::guatiao::schema::validate::validate_map;
use coqui_access::guatiao::{FromValue, FromWalk, Schema, ToValue, Value, Walk};
use coqui_access::{Offer, SignInDecision};
use coqui_access_signin::{Enrolment, Offered, PasskeyChallenge, Refusal, SignInReply};
use guatiao_serde::{Presentation, Walked, from_deserializer};
use serde_json::{Value as Json, json};

const FILE: &str = "../../bindings/dart/coqui_access/test/sign_in_cases.json";

const TOKEN: &str = "0123456789abcdef0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const NOW: i64 = 1_700_000_000;

/// Request options with members this library knows nothing of.
const OPTIONS: &str = r#"{"challenge":"AAAA","rpId":"host.example","allowCredentials":[],"userVerification":"required","extensions":{"x-unknown":[1,2]},"somethingNew":true}"#;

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

fn waiting(names: &[&str], left: i64) -> Offered {
    Offered::next(&offers(names), NOW + left, NOW, |_| true)
}

fn value(json: &Json) -> Value {
    from_deserializer(json, Presentation::new()).expect("a value")
}

/// A value as the JSON a host's route answers.
fn written<T: Walk>(value: &T) -> Json {
    serde_json::to_value(Walked::new(value, Presentation::new())).unwrap()
}

/// The JSON of `made`, after the type has read it back as it was and its schema has taken it.
fn case<T>(name: &str, made: &T) -> Json
where
    T: ToValue + FromValue + Walk + FromWalk + Schema + PartialEq + Debug,
{
    let reply = written(made);
    let back: T = from_deserializer(&reply, Presentation::new()).expect("read back");
    assert_eq!(&back, made, "{name}");
    assert_eq!(written(&back), reply, "{name}");
    let schema = T::schema().unwrap();
    validate_map(SchemaRef::new(&schema).unwrap(), &value(&reply))
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    json!({"name": name, "reply": reply})
}

fn answers() -> Vec<Json> {
    let own = json!({
        "session": "host-session",
        "ticket": {"for": ["a", "b"], "n": 7, "ratio": 0.5, "yes": true},
        "kind": "not_the_answer's",
    });
    let mut cases = vec![
        case(
            "the first question: what to show",
            &SignInReply::more(first(&["password", "certificate"]).certificate(Some(false))),
        ),
        case("signed in already", &SignInReply::done()),
        case(
            "signed in, with the host's own data",
            &SignInReply::done_with(value(&own)),
        ),
        case(
            "signed in, with data that is no map",
            &SignInReply::done_with(value(&json!(["one", 2]))),
        ),
        case(
            "a password passed: a code is asked",
            &SignInReply::waiting(
                TOKEN,
                &offers(&["totp", "recovery_code"]),
                NOW + 300,
                NOW,
                |_| true,
            ),
        ),
        case(
            "a page loaded again: the waiting step, with no token",
            &SignInReply::more(waiting(&["totp"], 120)),
        ),
        case(
            "no seconds left",
            &SignInReply::waiting(TOKEN, &offers(&["totp"]), NOW - 5, NOW, |_| true),
        ),
        case(
            "a code to set up now",
            &SignInReply::more(waiting(&["totp"], 60).setup(Enrolment::NotEnrolled, true)),
        ),
        case(
            "a code somebody else must set up",
            &SignInReply::more(waiting(&["totp"], 60).setup(Enrolment::Reset, true)),
        ),
        case(
            "a method id nobody knows",
            &SignInReply::more(first(&["password", "retina_scan"])),
        ),
        case("nothing to offer", &SignInReply::more(first(&[]))),
    ];
    for refusal in Refusal::ALL {
        let name = format!("refused: {}", refusal.as_str());
        cases.push(case(&name, &SignInReply::refused(refusal)));
    }
    cases.extend([
        case(
            "refused: a word of the host's own",
            &SignInReply::refused_with("banned_by_the_host", false, None),
        ),
        case(
            "refused: a busy server says when",
            &SignInReply::refused_with(Refusal::Unavailable.as_str(), false, Some(30)),
        ),
        case(
            "refused: the last try spent, and a wait",
            &SignInReply::refused_with(Refusal::TooManyAttempts.as_str(), true, Some(60)),
        ),
        case(
            "refused: no seconds to wait",
            &SignInReply::refused_with(Refusal::TooManyAttempts.as_str(), false, Some(0)),
        ),
    ]);
    cases
}

fn challenges() -> Vec<Json> {
    vec![
        case(
            "a challenge with a handle",
            &PasskeyChallenge::new(OPTIONS).handle("kept-by-the-host"),
        ),
        case(
            "a challenge with no handle",
            &PasskeyChallenge::new(OPTIONS),
        ),
    ]
}

#[test]
fn the_cases_the_dart_package_reads_are_current() {
    let mut document = json!({"answers": answers(), "challenges": challenges()});
    // Another crate of the build may turn on serde_json's `preserve_order`.
    document.sort_all_objects();
    let text = serde_json::to_string_pretty(&document).unwrap() + "\n";
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join(FILE);
    if std::env::var_os("COQUI_WRITE_SIGN_IN_CASES").is_some() {
        std::fs::write(&file, text).unwrap();
        return;
    }
    let held = std::fs::read_to_string(&file).unwrap_or_default();
    assert_eq!(
        held, text,
        "{FILE} is stale: run with COQUI_WRITE_SIGN_IN_CASES=1"
    );
}
