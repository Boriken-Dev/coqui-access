//! The contract, pinned.
//!
//! A provider library built against this crate keeps working with a newer host only while
//! two things hold, and the compiler checks neither:
//!
//! - the **tables**: each kind's name and the hash Guatiao takes over every method's name and
//!   its argument and return types as written, optional (default-bodied) methods included;
//! - the **required keys** of each model: a field that is not an `Option`.
//!
//! A failure here is not a test to update in passing: it means every provider library
//! already built stops loading (a table) or starts failing at its first call (a key).
//! `kinds.json` is the same contract as data, for bindings and generators.

use std::fmt::Debug;
use std::path::PathBuf;

use coqui_access::guatiao::library::Kind;
use coqui_access::guatiao::library::kind::kind_document;
use coqui_access::guatiao::{FromValue, Map, ToValue, Value};
use coqui_access::{
    AccountInfo, AccountPut, Accounts, Attempt, Authenticator, AuthorizationDecision,
    AuthorizationRequest, Authorizer, Challenge, ChallengeRequest, Challenger, Claims,
    Continuation, CredentialInfo, Description, Directory, Factor, Lookup, Negotiated, Negotiation,
    NegotiationStep, Negotiator, Offer, Person, PutIntent, PutOutcome, SignInContext,
    SignInDecision, SignInPolicy, Verdict, Waiting,
};
use guatiao_serde::Presentation;
use guatiao_serde::text::json;

fn table<K: ?Sized + Kind>() -> (&'static str, bool, u32) {
    (K::NAME, K::OBJECT, K::FLOOR_HASH)
}

#[test]
fn every_kind_has_the_table_built_providers_were_built_against() {
    assert_eq!(
        [
            table::<dyn Authenticator>(),
            table::<dyn Directory>(),
            table::<dyn Authorizer>(),
            table::<dyn Accounts>(),
            table::<dyn SignInPolicy>(),
            table::<dyn Challenger>(),
            table::<dyn Negotiator>(),
        ],
        [
            ("coqui_authenticator", false, PINNED_AUTHENTICATOR),
            ("coqui_directory", false, PINNED_DIRECTORY),
            ("coqui_authorizer", false, PINNED_AUTHORIZER),
            ("coqui_accounts", false, PINNED_ACCOUNTS),
            ("coqui_sign_in_policy", false, PINNED_SIGN_IN_POLICY),
            ("coqui_challenger", false, PINNED_CHALLENGER),
            ("coqui_negotiator", false, PINNED_NEGOTIATOR),
        ],
        "a method of a kind was added or changed, or a type one of them names was renamed: \
         every provider library built before this change is now refused at load. \
         The hash covers optional methods too: extend with a new kind instead."
    );
}

/// The keys a model writes when every optional field is absent: the ones a reader cannot
/// do without.
fn required<T: Default + ToValue>() -> Vec<String> {
    let value = T::default().to_value().expect("a model converts");
    let map = Map::try_from(value).expect("a model is a map");
    let mut keys: Vec<String> = map.iter().map(|entry| entry.key().to_string()).collect();
    keys.sort();
    keys
}

/// A model written by a newer build, with a key this build has never heard of, still reads.
fn reads_past_what_it_does_not_know<T>() -> Vec<String>
where
    T: Default + ToValue + FromValue + PartialEq + Debug,
{
    let value = T::default().to_value().expect("a model converts");
    let mut map = Map::try_from(value).expect("a model is a map");
    map.set("added_by_a_later_version", "anything");
    let read = T::from_value(&Value::from(map)).expect("an unknown key is skipped");
    assert_eq!(read, T::default());
    required::<T>()
}

fn keys(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn every_model_requires_the_keys_it_always_did_and_skips_ones_it_does_not_know() {
    assert_eq!(reads_past_what_it_does_not_know::<Description>(), keys(&[]));
    assert_eq!(
        reads_past_what_it_does_not_know::<Attempt>(),
        keys(&["headers"])
    );
    assert_eq!(
        reads_past_what_it_does_not_know::<Lookup>(),
        keys(&["by", "value"])
    );
    assert_eq!(reads_past_what_it_does_not_know::<Claims>(), keys(&[]));
    assert_eq!(
        reads_past_what_it_does_not_know::<Person>(),
        keys(&["attributes", "groups", "id", "name"])
    );
    assert_eq!(
        reads_past_what_it_does_not_know::<AuthorizationRequest>(),
        keys(&["action", "person", "resource"])
    );
    assert_eq!(
        reads_past_what_it_does_not_know::<AuthorizationDecision>(),
        keys(&["allowed", "limits"])
    );
    assert_eq!(
        reads_past_what_it_does_not_know::<AccountInfo>(),
        keys(&["groups", "id", "name"])
    );
    assert_eq!(
        reads_past_what_it_does_not_know::<AccountPut>(),
        keys(&["name"])
    );
    assert_eq!(reads_past_what_it_does_not_know::<PutOutcome>(), keys(&[]));
    assert_eq!(
        reads_past_what_it_does_not_know::<Waiting>(),
        keys(&["shown"])
    );
    assert_eq!(
        reads_past_what_it_does_not_know::<SignInContext>(),
        keys(&["done", "purpose"])
    );
    assert_eq!(
        reads_past_what_it_does_not_know::<SignInDecision>(),
        keys(&["complete", "methods"])
    );
    assert_eq!(
        reads_past_what_it_does_not_know::<ChallengeRequest>(),
        keys(&[])
    );
    assert_eq!(
        reads_past_what_it_does_not_know::<Challenge>(),
        keys(&["challenge", "expires_unix", "options"])
    );
    assert_eq!(
        reads_past_what_it_does_not_know::<CredentialInfo>(),
        keys(&["id"])
    );
    assert_eq!(
        reads_past_what_it_does_not_know::<Factor>(),
        keys(&["method"])
    );
    assert_eq!(
        reads_past_what_it_does_not_know::<Offer>(),
        keys(&["method"])
    );
}

/// A request written before `method` existed still reads, and says no method.
#[test]
fn a_waiting_label_round_trips_when_present() {
    let waiting = Waiting {
        shown: "canonical-id".to_owned(),
        label: Some("GROUP-EDID".to_owned()),
        ..Waiting::default()
    };
    assert_eq!(
        Waiting::from_value(&waiting.to_value().unwrap()).unwrap(),
        waiting
    );
}

#[test]
fn an_attempt_written_before_method_existed_still_reads() {
    let mut map = Map::new();
    map.set("headers", Vec::<String>::new().to_value().unwrap());
    map.set("name", "alice");
    let read = Attempt::from_value(&Value::from(map)).expect("an old attempt reads");
    assert_eq!(read.method, None);
    assert_eq!(read.name.as_deref(), Some("alice"));
}

#[test]
fn each_sign_in_model_round_trips_with_every_field_set() {
    let context = SignInContext {
        purpose: "sign_in".to_owned(),
        done: vec![Factor {
            method: "password".to_owned(),
            provider: Some("coqui_access_password".to_owned()),
            person: Some("p1".to_owned()),
        }],
        address: Some("192.0.2.7".to_owned()),
        client: Some("browser".to_owned()),
        service: Some("portal".to_owned()),
        time_unix: Some(1_700_000_000),
        person: Some(Person {
            id: "p1".to_owned(),
            name: "alice".to_owned(),
            ..Person::default()
        }),
        attributes: [("tab".to_owned(), "x".to_value().unwrap())].into(),
    };
    let decision = SignInDecision {
        complete: false,
        methods: vec![Offer {
            method: "totp".to_owned(),
            providers: vec!["coqui_access_totp".to_owned()],
        }],
        rule: Some("outside".to_owned()),
        limits: [("session_seconds".to_owned(), 60u32.to_value().unwrap())].into(),
    };
    let value = context.to_value().unwrap();
    assert_eq!(SignInContext::from_value(&value).unwrap(), context);
    let value = decision.to_value().unwrap();
    assert_eq!(SignInDecision::from_value(&value).unwrap(), decision);
    let outcome = PutOutcome {
        secret: Some("s".to_owned()),
        codes: Some(vec!["a".to_owned(), "b".to_owned()]),
    };
    let value = outcome.to_value().unwrap();
    assert_eq!(PutOutcome::from_value(&value).unwrap(), outcome);
    let put = AccountPut {
        name: "alice".to_owned(),
        display_name: Some("Alice".to_owned()),
        ..AccountPut::default()
    };
    let value = put.to_value().unwrap();
    assert_eq!(AccountPut::from_value(&value).unwrap(), put);
    let proved = AccountPut {
        name: "alice".to_owned(),
        proved_current: true,
        ..AccountPut::default()
    };
    let value = proved.to_value().unwrap();
    assert_eq!(AccountPut::from_value(&value).unwrap(), proved);
    assert_ne!(proved, put);
    let administered = AccountPut {
        name: "alice".to_owned(),
        reset: true,
        unlock: true,
        ..AccountPut::default()
    };
    let value = administered.to_value().unwrap();
    assert_eq!(AccountPut::from_value(&value).unwrap(), administered);
    // Written without the two, an old put still reads and says neither.
    let value = put.to_value().unwrap();
    let read = AccountPut::from_value(&value).unwrap();
    assert!(!read.reset && !read.unlock);
    assert_eq!(read.intent, None, "an old put means either");
    for intent in [PutIntent::Create, PutIntent::Change] {
        let meant = AccountPut {
            name: "alice".to_owned(),
            intent: Some(intent),
            ..AccountPut::default()
        };
        let value = meant.to_value().unwrap();
        assert_eq!(AccountPut::from_value(&value).unwrap(), meant);
    }
    let value = AccountPut {
        intent: Some(PutIntent::Create),
        ..AccountPut::default()
    }
    .to_value()
    .unwrap();
    let map = Map::try_from(value).unwrap();
    assert_eq!(map.get("intent"), Some(&Value::from("create")));
}

/// An account that cannot be read says so, and one that can says nothing: an old host reads
/// both.
#[test]
fn an_unreadable_account_says_so_and_a_read_one_writes_nothing() {
    let read = AccountInfo {
        id: "a".to_owned(),
        name: "alice".to_owned(),
        ..AccountInfo::default()
    };
    let map = Map::try_from(read.to_value().unwrap()).unwrap();
    assert_eq!(map.get("unreadable"), None, "left out when absent");
    assert_eq!(map.get("unreadable_reason"), None);
    assert!(!read.is_unreadable());
    let lost = AccountInfo::unreadable_at("bob");
    assert!(lost.is_unreadable());
    // Its own id cannot be read, so a host that compares ids alone finds it by its key.
    assert_eq!((lost.name.as_str(), lost.id.as_str()), ("bob", "bob"));
    let value = lost.to_value().unwrap();
    assert_eq!(AccountInfo::from_value(&value).unwrap(), lost);
    let map = Map::try_from(value).unwrap();
    assert_eq!(map.get("unreadable"), Some(&Value::from(true)));
}

/// `taken` and the ownership refusals are told apart from every other refusal, as `busy` is.
#[test]
fn a_taken_name_and_ownership_refusals_are_their_own_refusals() {
    use coqui_access::error::{
        ambiguous, busy, disabled, full, is_ambiguous, is_busy, is_disabled, is_full, is_others,
        is_taken, is_unowned, is_unreadable, others, taken, unowned, unreadable,
    };
    use coqui_access::guatiao::Status;

    assert!(is_taken(&taken()));
    assert!(!is_taken(&busy()) && !is_taken(&ambiguous()));
    assert!(!is_busy(&taken()));

    let all = [
        (
            "taken",
            taken(),
            is_taken as fn(&_) -> bool,
            Status::GUATIAO_ERR_BAD_VALUE,
        ),
        ("others", others(), is_others, Status::GUATIAO_ERR_BAD_VALUE),
        ("full", full(), is_full, Status::GUATIAO_ERR_BAD_VALUE),
        (
            "disabled",
            disabled(),
            is_disabled,
            Status::GUATIAO_ERR_BAD_VALUE,
        ),
        (
            "unowned",
            unowned(),
            is_unowned,
            Status::GUATIAO_ERR_BAD_VALUE,
        ),
        (
            "unreadable",
            unreadable(),
            is_unreadable,
            Status::GUATIAO_ERR_INTERNAL,
        ),
        ("busy", busy(), is_busy, Status::GUATIAO_ERR_BAD_VALUE),
        (
            "ambiguous",
            ambiguous(),
            is_ambiguous,
            Status::GUATIAO_ERR_BAD_VALUE,
        ),
    ];
    for (i, (name, error, check, status)) in all.iter().enumerate() {
        assert_eq!(error.status, *status, "{name}");
        assert!(check(error), "{name}");
        for (j, (other_name, other, _, _)) in all.iter().enumerate() {
            if i != j {
                assert!(!check(other), "{name} matched {other_name}");
            }
        }
    }
}

/// The `owner`, `only` and `claim` fields round-trip, default when absent, and `Debug` hides
/// every `owner` value.
#[test]
fn owner_fields_round_trip_and_debug_hides_values() {
    let put = AccountPut {
        name: "alice".to_owned(),
        owner: Some("owner-secret-1".to_owned()),
        only: true,
        claim: true,
        ..AccountPut::default()
    };
    let read = AccountPut::from_value(&put.to_value().unwrap()).unwrap();
    assert_eq!(read, put);

    let bare_put = AccountPut {
        name: "alice".to_owned(),
        ..AccountPut::default()
    };
    let map = Map::try_from(bare_put.to_value().unwrap()).unwrap();
    assert_eq!(map.get("only"), None);
    assert_eq!(map.get("claim"), None);
    assert_eq!(map.get("owner"), None);

    let info = AccountInfo {
        id: "id-1".to_owned(),
        name: "alice".to_owned(),
        owner: Some("owner-secret-2".to_owned()),
        ..AccountInfo::default()
    };
    assert_eq!(
        AccountInfo::from_value(&info.to_value().unwrap()).unwrap(),
        info
    );

    let lookup = Lookup {
        by: "id".to_owned(),
        value: "id-1".to_owned(),
        owner: Some("owner-secret-3".to_owned()),
        ..Lookup::default()
    };
    assert_eq!(
        Lookup::from_value(&lookup.to_value().unwrap()).unwrap(),
        lookup
    );

    let person = Person {
        id: "id-1".to_owned(),
        name: "alice".to_owned(),
        owner: Some("owner-secret-4".to_owned()),
        ..Person::default()
    };
    assert_eq!(
        Person::from_value(&person.to_value().unwrap()).unwrap(),
        person
    );

    let shown = format!("{put:?} {lookup:?} {person:?}");
    for leaked in ["owner-secret-1", "owner-secret-3", "owner-secret-4"] {
        assert!(!shown.contains(leaked), "{shown}");
    }
    assert!(
        shown.contains("only: true") && shown.contains("claim: true"),
        "{shown}"
    );
}

/// A passkey sign-in's models round-trip, an attempt written before `challenge` existed still
/// reads, and a debug line shows no challenge, option text, credential id or account name.
#[test]
fn the_challenge_models_round_trip_and_show_no_value() {
    let request = ChallengeRequest {
        method: Some("passkey".to_owned()),
        name: Some("alice-secret-name".to_owned()),
        peer: Some("192.0.2.77".to_owned()),
    };
    let challenge = Challenge {
        challenge: "challenge-secret".to_owned(),
        options: "{\"publicKey\":\"options-secret\"}".to_owned(),
        expires_unix: 1_700_000_300,
    };
    let credential = CredentialInfo {
        id: "credential-secret".to_owned(),
        label: Some("label-secret".to_owned()),
        made_unix: Some(1),
        used_unix: Some(2),
        synced: Some(true),
        disabled: Some(false),
    };
    let info = AccountInfo {
        id: "a".to_owned(),
        name: "alice".to_owned(),
        credentials: Some(vec![credential.clone()]),
        ..AccountInfo::default()
    };
    assert_eq!(
        ChallengeRequest::from_value(&request.to_value().unwrap()).unwrap(),
        request
    );
    assert_eq!(
        Challenge::from_value(&challenge.to_value().unwrap()).unwrap(),
        challenge
    );
    assert_eq!(
        AccountInfo::from_value(&info.to_value().unwrap()).unwrap(),
        info
    );
    let attempt = Attempt {
        challenge: Some("challenge-secret".to_owned()),
        ..Attempt::default()
    };
    assert_eq!(
        Attempt::from_value(&attempt.to_value().unwrap()).unwrap(),
        attempt
    );
    let shown = format!("{request:?} {challenge:?} {credential:?} {attempt:?}");
    for leaked in [
        "alice-secret-name",
        "192.0.2.77",
        "challenge-secret",
        "options-secret",
        "credential-secret",
        "label-secret",
    ] {
        assert!(!shown.contains(leaked), "{shown}");
    }
    assert!(shown.contains("passkey"));
    assert!(coqui_access::error::is_busy(&coqui_access::error::busy()));
    assert!(!coqui_access::error::is_busy(
        &coqui_access::error::ambiguous()
    ));
}

/// A lookup written before claims existed still reads, and says none.
#[test]
fn a_lookup_written_before_claims_existed_still_reads() {
    let mut map = Map::new();
    map.set("by", "id");
    map.set("value", "x");
    let read = Lookup::from_value(&Value::from(map)).expect("an old lookup reads");
    assert_eq!(read.claims, None);
}

#[test]
fn claims_round_trip_and_show_counts_not_values() {
    let claims = Claims {
        values: [(
            "san.upn".to_owned(),
            vec!["someone@corp.example".to_owned()],
        )]
        .into(),
        certificate: Some(vec![1_u8, 2, 3].into()),
    };
    let lookup = Lookup {
        by: "claims".to_owned(),
        value: "label".to_owned(),
        claims: Some(claims.clone()),
        ..Lookup::default()
    };
    let value = lookup.to_value().unwrap();
    assert_eq!(Lookup::from_value(&value).unwrap(), lookup);
    assert_eq!(claims.get("san.upn"), ["someone@corp.example"]);
    assert!(claims.get("san.email").is_empty());
    let shown = format!("{lookup:?}");
    assert!(
        !shown.contains("someone@corp") && !shown.contains("label"),
        "{shown}"
    );
}

/// A debug line is read in logs: it holds words and counts, never an identity or a code.
#[test]
fn a_debug_line_of_a_sign_in_model_holds_no_identity_address_or_code() {
    let context = SignInContext {
        purpose: "sign_in".to_owned(),
        address: Some("192.0.2.77".to_owned()),
        person: Some(Person {
            id: "identity-7".to_owned(),
            name: "alice-secret-name".to_owned(),
            ..Person::default()
        }),
        ..SignInContext::default()
    };
    let mut context = context;
    context.done.push(Factor {
        method: "password".to_owned(),
        provider: None,
        person: Some("identity-9".to_owned()),
    });
    let shown = format!("{context:?} {:?}", context.done[0]);
    for leaked in [
        "192.0.2.77",
        "identity-7",
        "identity-9",
        "alice-secret-name",
    ] {
        assert!(!shown.contains(leaked), "{shown}");
    }
    assert!(shown.contains("sign_in"));
    let outcome = PutOutcome {
        secret: Some("hunter2-secret".to_owned()),
        codes: Some(vec!["CODE-AAAA".to_owned()]),
    };
    let shown = format!("{outcome:?}");
    assert!(
        !shown.contains("hunter2") && !shown.contains("CODE-AAAA"),
        "{shown}"
    );
    let attempt = Attempt {
        method: Some("totp".to_owned()),
        ..Attempt::default()
    };
    assert!(format!("{attempt:?}").contains("totp"));
}

#[test]
fn a_verdict_round_trips_in_each_form() {
    let valid = Verdict::Valid(Lookup {
        by: "id".to_owned(),
        value: "x".to_owned(),
        ..Lookup::default()
    });
    for verdict in [Verdict::Unknown, Verdict::Invalid, valid] {
        let value = verdict.to_value().unwrap();
        assert_eq!(Verdict::from_value(&value).unwrap(), verdict);
    }
}

/// The negotiation models require only what a token exchange cannot do without, skip keys a
/// later build adds, round-trip in each form, and show lengths in `Debug`, never a token.
#[test]
fn the_negotiation_models_round_trip_and_show_no_token() {
    assert_eq!(
        reads_past_what_it_does_not_know::<Negotiation>(),
        keys(&["token"])
    );
    assert_eq!(
        reads_past_what_it_does_not_know::<Continuation>(),
        keys(&["context", "token"])
    );
    let negotiation = Negotiation {
        token: vec![0x60, 0x82, 0x01].into(),
        context: Some("context-secret".to_owned()),
        peer: Some("192.0.2.9".to_owned()),
        secure: Some(true),
        channel_binding: Some(b"tls-server-end-point:abc".to_vec().into()),
    };
    assert_eq!(
        Negotiation::from_value(&negotiation.to_value().unwrap()).unwrap(),
        negotiation
    );
    let continued = NegotiationStep::Continue(Continuation {
        token: vec![1, 2, 3].into(),
        context: "context-secret".to_owned(),
    });
    let done = NegotiationStep::Done(Negotiated {
        verdict: Verdict::Valid(Lookup {
            by: "name".to_owned(),
            value: "alice-secret-name".to_owned(),
            ..Lookup::default()
        }),
        token: Some(vec![9].into()),
        expires_unix: Some(1_700_000_000),
    });
    for step in [
        continued.clone(),
        done.clone(),
        NegotiationStep::Done(Negotiated::unknown()),
        NegotiationStep::Done(Negotiated::of(Verdict::Invalid)),
    ] {
        assert_eq!(
            NegotiationStep::from_value(&step.to_value().unwrap()).unwrap(),
            step
        );
    }
    let shown = format!("{negotiation:?} {continued:?} {done:?}");
    for leaked in [
        "context-secret",
        "192.0.2.9",
        "alice-secret-name",
        "tls-server",
    ] {
        assert!(!shown.contains(leaked), "{shown}");
    }
    assert!(shown.contains("secure"));
    assert_eq!(coqui_access::takes::NEGOTIATE, "negotiate");
    assert_eq!(coqui_access::methods::NEGOTIATE, "negotiate");
}

/// Every kind as one document, in declaration order.
fn rendered() -> String {
    let document = kind_document(&[
        <dyn Authenticator as Kind>::describe,
        <dyn Directory as Kind>::describe,
        <dyn Authorizer as Kind>::describe,
        <dyn Accounts as Kind>::describe,
        <dyn SignInPolicy as Kind>::describe,
        <dyn Challenger as Kind>::describe,
        <dyn Negotiator as Kind>::describe,
    ]);
    let value = json::from_str(
        &document,
        coqui_access::guatiao::Alloc::rust(),
        Presentation::new(),
    )
    .expect("a kind description is JSON");
    let mut text = json::to_string_pretty(&value, Presentation::new()).expect("written");
    text.push('\n');
    text
}

#[test]
fn the_committed_description_is_what_this_build_describes() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("kinds.json");
    let fresh = rendered();
    if std::env::var_os("GUATIAO_WRITE_HEADER").is_some() {
        std::fs::write(&path, &fresh).expect("the description is written");
    }
    let committed = std::fs::read_to_string(&path).expect("kinds.json is committed");
    assert!(
        committed == fresh,
        "kinds.json is not what this build describes. Regenerate it only for a change that \
         means to break providers:\n  GUATIAO_WRITE_HEADER=1 cargo test -p coqui-access --test contract"
    );
}

const PINNED_AUTHENTICATOR: u32 = 3_375_864_644;
const PINNED_DIRECTORY: u32 = 2_407_154_769;
const PINNED_AUTHORIZER: u32 = 2_693_612_885;
const PINNED_ACCOUNTS: u32 = 610_858_279;
const PINNED_SIGN_IN_POLICY: u32 = 3_582_266_584;
const PINNED_CHALLENGER: u32 = 2_325_826_137;
const PINNED_NEGOTIATOR: u32 = 3_503_062_249;
