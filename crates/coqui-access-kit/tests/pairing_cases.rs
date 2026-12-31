//! The answers and links the Dart package reads, written from the real types to
//! `bindings/dart/coqui_access/test/pairing_cases.json`. The test fails when that file differs
//! from what it would write; `COQUI_WRITE_PAIRING_CASES=1` writes it.

use std::path::Path;
use std::time::Duration;

use coqui_access::guatiao::{FromValue, Value};
use coqui_access_kit::pairing::{
    Approved, Asked, Asking, Code, Lookup, Offered, Polled, Request, State, link, offer_link,
};
use coqui_access_kit::session::SignedIn;
use guatiao_serde::{Presentation, Walked};
use serde_json::{Value as Json, json};

const FILE: &str = "../../bindings/dart/coqui_access/test/pairing_cases.json";

const TOKEN: &str = "0123456789abcdef0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OFFER: &str = "fedcba9876543210fedcba9876543210.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const ENDS: i64 = 1_700_000_300;

fn code(text: &str) -> Code {
    Code::from_value(&Value::from(text)).unwrap()
}

/// A value as the JSON a host's route answers.
fn written<T: coqui_access::guatiao::Walk>(value: &T) -> Json {
    serde_json::to_value(Walked::new(value, Presentation::new())).unwrap()
}

/// One answer of a poll.
fn polled(name: &str, reply: Polled) -> Json {
    json!({"name": name, "call": "poll", "reply": written(&reply)})
}

fn answers() -> Vec<Json> {
    let asked = Asked {
        token: TOKEN.to_owned(),
        code: Some(code("7Q2X9K")),
        compare: None,
        ends: ENDS,
        left_s: 300,
        again_s: 3,
    };
    let taken = Asked {
        code: None,
        compare: Some(code("M4T7")),
        ..asked.clone()
    };
    let full = Asking::Full {
        again_in: Duration::from_secs(42),
    };
    let approved = Approved {
        person: "ana".to_owned(),
        by_session: None,
        device: "Living room".to_owned(),
        signed_in: SignedIn::new("ana", Vec::new()),
    };
    let none: Option<Asked> = None;
    vec![
        json!({"name": "a device that asked", "call": "ask",
               "reply": written(&Asking::Asked(asked))}),
        json!({"name": "nothing may be pushed out", "call": "ask", "reply": written(&full),
               "again_in_s": 42}),
        json!({"name": "an offer taken", "call": "take", "reply": written(&Some(taken))}),
        json!({"name": "an offer not there to take", "call": "take", "reply": written(&none)}),
        polled(
            "waiting",
            Polled::Waiting {
                ends: ENDS,
                left_s: 297,
                again_s: 3,
            },
        ),
        polled(
            "approved, as the kit answers its host",
            Polled::Approved(approved),
        ),
        polled("denied", Polled::Denied),
        polled("gone", Polled::Gone),
    ]
}

/// The request under `TOKEN`'s id as a signed-in person sees it, of a device that asked.
fn seen(state: State) -> Request {
    Request {
        id: "0123456789abcdef0123456789abcdef".to_owned(),
        device: "Living room".to_owned(),
        address: Some("192.0.2.7".parse().unwrap()),
        code: None,
        compare: None,
        made: ENDS - 300,
        ends: ENDS,
        left_s: 296,
        state,
    }
}

/// What the routes of the signed-in person answer.
fn person_answers() -> Vec<Json> {
    let offered = Offered {
        id: "fedcba9876543210fedcba9876543210".to_owned(),
        offer: OFFER.to_owned(),
        ends: ENDS,
        left_s: 300,
    };
    let found = Lookup::Found(Request {
        code: Some(code("7Q2X9K")),
        ..seen(State::Waiting)
    });
    let refused = Lookup::Refused {
        clears_in: Duration::from_secs(840),
    };
    let untaken = Request {
        device: String::new(),
        address: None,
        ..seen(State::Waiting)
    };
    let taken = Request {
        device: "Telephone".to_owned(),
        address: Some("2001:db8::7".parse().unwrap()),
        compare: Some(code("M4T7")),
        ..seen(State::Waiting)
    };
    let none: Option<Request> = None;
    let request = |name: &str, reply: Request| json!({"name": name, "call": "request", "reply": written(&Some(reply))});
    vec![
        json!({"name": "an offer", "call": "offer", "reply": written(&offered)}),
        json!({"name": "the request a code stands for", "call": "find",
               "reply": written(&found)}),
        json!({"name": "no such code", "call": "find", "reply": written(&Lookup::NotFound)}),
        json!({"name": "too many wrong codes", "call": "find", "reply": written(&refused),
               "clears_in_s": 840}),
        request("an offer nobody took", untaken),
        request("an offer taken", taken),
        request("waiting", seen(State::Waiting)),
        request("approved", seen(State::Approved)),
        request("fetched", seen(State::Fetched)),
        request("signed_in", seen(State::SignedIn)),
        request("denied", seen(State::Denied)),
        request(
            "ended",
            Request {
                left_s: 0,
                ..seen(State::Ended)
            },
        ),
        json!({"name": "not theirs to see", "call": "request", "reply": written(&none)}),
    ]
}

fn links() -> Vec<Json> {
    let pages = [
        "https://host/pair",
        "https://host/app/pair/",
        "https://host/pair?lang=es",
        "https://host/#/pair",
        "https://host/#/pair?from=tv",
        "https://host/pair#",
        "https://host/#/pair?",
        "https://host/#/pair?from=tv&",
        "https://host/#section",
        "https://host/#/pair?code=OLD",
        "https://host/#/pair?offer=OLD",
    ];
    let mut cases = Vec::new();
    for page in pages {
        cases.push(json!({"page": page, "code": "7Q2X9K", "link": link(page, "7Q2X9K")}));
        cases.push(json!({"page": page, "offer": OFFER, "link": offer_link(page, OFFER)}));
    }
    cases
}

#[test]
fn the_cases_the_dart_package_reads_are_current() {
    let mut every = answers();
    every.extend(person_answers());
    let mut document = json!({"answers": every, "links": links()});
    // Another crate of the build may turn on serde_json's `preserve_order`.
    document.sort_all_objects();
    let text = serde_json::to_string_pretty(&document).unwrap() + "\n";
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join(FILE);
    if std::env::var_os("COQUI_WRITE_PAIRING_CASES").is_some() {
        std::fs::write(&file, text).unwrap();
        return;
    }
    let held = std::fs::read_to_string(&file).unwrap_or_default();
    assert_eq!(
        held, text,
        "{FILE} is stale: run with COQUI_WRITE_PAIRING_CASES=1"
    );
}
