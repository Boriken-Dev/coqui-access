//! The answers and links the Dart package reads, written from the real types to
//! `bindings/dart/coqui_access/test/pairing_cases.json`. The test fails when that file differs
//! from what it would write; `COQUI_WRITE_PAIRING_CASES=1` writes it.

use std::path::Path;
use std::time::Duration;

use coqui_access::guatiao::{FromValue, Value};
use coqui_access_kit::pairing::{Approved, Asked, Asking, Code, Polled, link, offer_link};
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
    let mut document = json!({"answers": answers(), "links": links()});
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
