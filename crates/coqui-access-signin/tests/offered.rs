//! `Offered` and `Refusal`: each rule, and the values as JSON against a literal.

use coqui_access::guatiao::{Alloc, FromValue, ToValue};
use coqui_access::{Offer, SignInDecision};
use coqui_access_signin::{Enrolment, Offered, Refusal, Setup};
use guatiao_serde::Presentation;
use guatiao_serde::text::json;

fn offer(method: &str) -> Offer {
    Offer {
        method: method.to_owned(),
        providers: Vec::new(),
    }
}

fn offers(names: &[&str]) -> Vec<Offer> {
    names.iter().map(|n| offer(n)).collect()
}

fn text<T: ToValue>(value: &T) -> String {
    json::to_string(&value.to_value().expect("converts"), Presentation::new()).expect("written")
}

fn read<T: FromValue>(text: &str) -> T {
    let value = json::from_str(text, Alloc::rust(), Presentation::new()).expect("reads");
    T::from_value(&value).expect("a value of the type")
}

fn decision(names: &[&str]) -> SignInDecision {
    SignInDecision {
        methods: offers(names),
        ..SignInDecision::default()
    }
}

#[test]
fn first_keeps_order_and_each_method_once() {
    let d = decision(&[
        "password",
        "certificate",
        "password",
        "passkey",
        "certificate",
    ]);
    let got = Offered::first(&d, |_| true);
    assert_eq!(got.methods, ["password", "certificate", "passkey"]);
    assert!(!got.next);
    assert_eq!(got.ends_in_s, None);
    assert_eq!(got.setup, None);
    assert_eq!(got.certificate, None);
}

#[test]
fn usable_leaves_out_what_the_host_cannot_do() {
    let d = decision(&["password", "passkey", "certificate"]);
    let got = Offered::first(&d, |o| o.method != "passkey");
    assert_eq!(got.methods, ["password", "certificate"]);
    let got = Offered::next(&d.methods, 10, 0, |o| o.method == "certificate");
    assert_eq!(got.methods, ["certificate"]);
}

#[test]
fn next_is_a_later_step_with_seconds_never_negative() {
    let o = offers(&["totp", "totp", "recovery_code"]);
    let got = Offered::next(&o, 160, 100, |_| true);
    assert!(got.next);
    assert_eq!(got.methods, ["totp", "recovery_code"]);
    assert_eq!(got.ends_in_s, Some(60));
    assert_eq!(Offered::next(&o, 100, 100, |_| true).ends_in_s, Some(0));
    assert_eq!(Offered::next(&o, 90, 100, |_| true).ends_in_s, Some(0));
    assert_eq!(
        Offered::next(&o, i64::MIN, i64::MAX, |_| true).ends_in_s,
        Some(0)
    );
    assert_eq!(
        Offered::next(&o, i64::MAX, i64::MIN, |_| true).ends_in_s,
        Some(i64::MAX as u64)
    );
}

#[test]
fn setup_follows_the_enrolment() {
    let step = || Offered::next(&offers(&["totp"]), 10, 0, |_| true);
    assert_eq!(
        step().setup(Enrolment::NotEnrolled, true).setup,
        Some(Setup::Allowed)
    );
    assert_eq!(
        step().setup(Enrolment::NotEnrolled, false).setup,
        Some(Setup::Administrator)
    );
    assert_eq!(
        step().setup(Enrolment::Reset, true).setup,
        Some(Setup::Administrator)
    );
    assert_eq!(
        step().setup(Enrolment::Reset, false).setup,
        Some(Setup::Administrator)
    );
    for may in [true, false] {
        assert_eq!(step().setup(Enrolment::Enrolled, may).setup, None);
        assert_eq!(step().setup(Enrolment::CannotTell, may).setup, None);
    }
}

#[test]
fn setup_says_nothing_without_a_one_time_code() {
    let step = Offered::next(&offers(&["password", "passkey"]), 10, 0, |_| true);
    assert_eq!(step.setup(Enrolment::NotEnrolled, true).setup, None);
    // A code the host cannot do now is not among the methods either.
    let step = Offered::next(&offers(&["totp", "password"]), 10, 0, |o| {
        o.method != "totp"
    });
    assert_eq!(step.setup(Enrolment::NotEnrolled, true).setup, None);
}

#[test]
fn certificate_is_what_the_host_says() {
    let d = decision(&["certificate"]);
    assert_eq!(
        Offered::first(&d, |_| true)
            .certificate(Some(false))
            .certificate,
        Some(false)
    );
    assert_eq!(
        Offered::first(&d, |_| true).certificate(None).certificate,
        None
    );
}

#[test]
fn offered_is_this_json() {
    let first = Offered::first(&decision(&["password", "certificate"]), |_| true);
    assert_eq!(
        text(&first),
        r#"{"methods":["password","certificate"],"next":false}"#
    );
    let later = Offered::next(&offers(&["totp"]), 130, 100, |_| true)
        .setup(Enrolment::NotEnrolled, true)
        .certificate(Some(true));
    assert_eq!(
        text(&later),
        r#"{"methods":["totp"],"next":true,"ends_in_s":30,"setup":"allowed","certificate":true}"#
    );
    assert_eq!(read::<Offered>(&text(&later)), later);
    assert_eq!(read::<Offered>(&text(&first)), first);
    let admin = Offered::next(&offers(&["totp"]), 5, 0, |_| true).setup(Enrolment::Reset, true);
    assert!(text(&admin).contains(r#""setup":"administrator""#));
}

#[test]
fn a_refusal_is_its_word_and_back() {
    let words = [
        "failed",
        "ended",
        "not_offered",
        "too_many_attempts",
        "unavailable",
        "no_certificate",
        "certificate_expired",
        "certificate_not_enrolled",
        "disabled",
    ];
    assert_eq!(Refusal::ALL.len(), words.len());
    for (refusal, word) in Refusal::ALL.into_iter().zip(words) {
        assert_eq!(refusal.as_str(), word);
        assert_eq!(Refusal::parse(word), Some(refusal));
        assert_eq!(text(&refusal), format!("\"{word}\""));
        assert_eq!(read::<Refusal>(&format!("\"{word}\"")), refusal);
    }
    assert_eq!(Refusal::parse("Failed"), None);
    assert_eq!(Refusal::parse("credentials"), None);
    assert_eq!(Refusal::parse(""), None);
}
