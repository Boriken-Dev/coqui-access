//! The exchange logic against a scripted acceptor: no Kerberos.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::Duration;

use coqui_access::guatiao::library::ProviderError;
use coqui_access::guatiao::{FromValue, ToValue, Value};
use coqui_access::{
    Authenticator, Limit, Negotiated, Negotiation, NegotiationStep, Negotiator, Verdict, takes,
};
use guatiao_builder::Described;

use crate::engine::{Acceptor, Account, Context, Established, Progress, Refused};
use crate::{AccountFrom, ChannelBinding, LookupBy, Negotiate, NegotiateConfig};

/// One scripted leg.
#[derive(Clone)]
enum Leg {
    More(Vec<u8>),
    Done(Vec<u8>, Established),
    Reject,
    NotMine,
    Fail,
}

#[derive(Default)]
struct Seen {
    begun: usize,
    bindings: Vec<Option<Vec<u8>>>,
}

struct Scripted {
    legs: Vec<Leg>,
    /// How the exchanges after the first are scripted, one entry each, the last for every one after.
    later: Option<Vec<Vec<Leg>>>,
    seen: Arc<Mutex<Seen>>,
}

struct ScriptedContext {
    legs: VecDeque<Leg>,
    seen: Arc<Mutex<Seen>>,
}

impl Acceptor for Scripted {
    fn begin(&self) -> Result<Box<dyn Context>, ProviderError> {
        let mut seen = self.seen.lock().unwrap();
        seen.begun += 1;
        let legs = match &self.later {
            Some(later) if seen.begun > 1 => later[(seen.begun - 2).min(later.len() - 1)].clone(),
            _ => self.legs.clone(),
        };
        drop(seen);
        Ok(Box::new(ScriptedContext {
            legs: legs.into(),
            seen: self.seen.clone(),
        }))
    }
}

impl Context for ScriptedContext {
    fn step(&mut self, _token: &[u8], binding: Option<&[u8]>) -> Result<Progress, Refused> {
        self.seen
            .lock()
            .unwrap()
            .bindings
            .push(binding.map(<[u8]>::to_vec));
        match self.legs.pop_front().expect("a scripted leg") {
            Leg::More(reply) => Ok(Progress::More(reply)),
            Leg::Done(reply, established) => Ok(Progress::Done(reply, established)),
            Leg::Reject => Err(Refused::Rejected),
            Leg::NotMine => Err(Refused::NotMine),
            Leg::Fail => Err(Refused::Failed(ProviderError::internal("could not tell"))),
        }
    }
}

/// A ticket of a domain, with the directory's record of the account.
fn alice() -> Established {
    Established {
        principal: Some("alice@COQUI.TEST".to_owned()),
        account: Some("alice".to_owned()),
        downlevel: Some("COQUI\\alice".to_owned()),
        sid: Some("S-1-5-21-1-2-3-1104".to_owned()),
        target: Some("HTTP/ai6.coqui.test@COQUI.TEST".to_owned()),
        opened: Some("HTTP/ai6.coqui.test@COQUI.TEST".to_owned()),
        service_realm: Some("COQUI.TEST".to_owned()),
        kerberos: true,
        bound: true,
        binding_reported: true,
        expires_unix: Some(1_700_000_000),
        ..Established::default()
    }
}

/// The same ticket of a realm without a directory.
fn recordless() -> Established {
    Established {
        account: None,
        downlevel: None,
        sid: None,
        ..alice()
    }
}

/// `alice` with a client name that is not the account's.
fn named(principal: &str) -> Established {
    Established {
        principal: Some(principal.to_owned()),
        ..alice()
    }
}

fn by(lookup: LookupBy, account_from: AccountFrom) -> NegotiateConfig {
    NegotiateConfig {
        lookup,
        account_from,
        ..config()
    }
}

const LOOKUPS: [LookupBy; 4] = [
    LookupBy::Name,
    LookupBy::Principal,
    LookupBy::Downlevel,
    LookupBy::Sid,
];

fn config() -> NegotiateConfig {
    NegotiateConfig {
        service_names: vec!["HTTP/ai6.coqui.test".to_owned()],
        ..NegotiateConfig::default()
    }
}

fn scripted(config: NegotiateConfig, legs: Vec<Leg>) -> (Negotiate, Arc<Mutex<Seen>>) {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let acceptor = Scripted {
        legs,
        later: None,
        seen: seen.clone(),
    };
    let names = config.service_names.clone();
    (
        Negotiate::with_acceptor(config, names, Box::new(acceptor)),
        seen,
    )
}

fn token(byte: u8) -> Negotiation {
    Negotiation {
        token: vec![0x60, byte].into(),
        channel_binding: Some(b"tls-server-end-point:abc".to_vec().into()),
        ..Negotiation::default()
    }
}

fn verdict(step: NegotiationStep) -> Verdict {
    match step {
        NegotiationStep::Done(Negotiated { verdict, .. }) => verdict,
        other => panic!("expected the end, got {other:?}"),
    }
}

fn one(config: NegotiateConfig, established: Established) -> NegotiationStep {
    let (provider, _) = scripted(config, vec![Leg::Done(Vec::new(), established)]);
    provider.negotiate(token(1)).unwrap()
}

#[test]
fn a_kerberos_ticket_for_this_service_is_valid_and_names_the_account() {
    let step = one(config(), alice());
    let NegotiationStep::Done(Negotiated {
        verdict: Verdict::Valid(lookup),
        token,
        expires_unix,
    }) = step
    else {
        panic!("expected a valid end");
    };
    assert_eq!(
        (lookup.by.as_str(), lookup.value.as_str()),
        ("name", "alice")
    );
    let claims = lookup.claims.unwrap();
    assert_eq!(claims.get("principal"), ["alice@COQUI.TEST"]);
    assert_eq!(claims.get("realm"), ["COQUI.TEST"]);
    assert_eq!(claims.get("account"), ["alice"]);
    assert_eq!(claims.get("downlevel"), ["COQUI\\alice"]);
    assert_eq!(claims.get("sid"), ["S-1-5-21-1-2-3-1104"]);
    assert_eq!((token, expires_unix), (None, Some(1_700_000_000)));
}

#[test]
fn the_reply_token_rides_with_the_success() {
    let (provider, _) = scripted(config(), vec![Leg::Done(vec![7, 8], alice())]);
    let NegotiationStep::Done(done) = provider.negotiate(token(1)).unwrap() else {
        panic!("expected the end");
    };
    assert_eq!(done.token.unwrap().0, [7, 8]);
}

#[test]
fn every_lookup_answers_from_the_record_whatever_the_client_name_is() {
    for principal in [
        "alice@COQUI.TEST",
        "bob@COQUI.TEST",
        "bob\\@other.test@COQUI.TEST",
    ] {
        // The record decides under either setting.
        for from in [AccountFrom::Directory, AccountFrom::Principal] {
            for (lookup, expected) in [
                (LookupBy::Name, ("name", "alice")),
                (LookupBy::Principal, ("name", "alice@COQUI.TEST")),
                (LookupBy::Downlevel, ("name", "COQUI\\alice")),
                (LookupBy::Sid, ("id", "S-1-5-21-1-2-3-1104")),
            ] {
                let Verdict::Valid(lookup) = verdict(one(by(lookup, from), named(principal)))
                else {
                    panic!("expected valid");
                };
                assert_eq!((lookup.by.as_str(), lookup.value.as_str()), expected);
                assert_eq!(lookup.claims.unwrap().get("principal"), [principal]);
            }
        }
    }
    // A name the platform did not give is a refusal, never another name.
    let mut without = alice();
    without.sid = None;
    let config = by(LookupBy::Sid, AccountFrom::Directory);
    assert_eq!(verdict(one(config, without)), Verdict::Invalid);
}

#[test]
fn a_ticket_without_the_record_is_invalid_unless_the_client_name_is_asked_for() {
    for lookup in LOOKUPS {
        let config = by(lookup, AccountFrom::Directory);
        assert_eq!(verdict(one(config, recordless())), Verdict::Invalid);
    }
    for (lookup, expected) in [
        (LookupBy::Name, "alice"),
        (LookupBy::Principal, "alice@COQUI.TEST"),
    ] {
        let config = by(lookup, AccountFrom::Principal);
        let Verdict::Valid(lookup) = verdict(one(config, recordless())) else {
            panic!("expected valid");
        };
        assert_eq!(
            (lookup.by.as_str(), lookup.value.as_str()),
            ("name", expected)
        );
        let claims = lookup.claims.unwrap();
        assert_eq!(claims.get("principal"), ["alice@COQUI.TEST"]);
        assert!(!claims.values.contains_key("account"));
    }
}

/// A record that cannot be taken is not one that is absent: the client name does not stand in.
#[test]
fn a_record_that_could_not_be_taken_is_invalid_under_either_setting() {
    let mut refused = recordless();
    refused.record_refused = true;
    for from in [AccountFrom::Directory, AccountFrom::Principal] {
        let config = by(LookupBy::Name, from);
        assert_eq!(verdict(one(config, refused.clone())), Verdict::Invalid);
    }
}

#[test]
fn a_directorys_names_without_the_directory_are_refused_at_build() {
    for lookup in [LookupBy::Downlevel, LookupBy::Sid] {
        let error = Negotiate::new(by(lookup, AccountFrom::Principal)).unwrap_err();
        assert!(
            error.message.contains("account_from") && error.message.contains("lookup"),
            "{error:?}"
        );
    }
}

/// A ticket whose client name is alice's and whose record names `name` in `domain`.
fn recorded(name: &str, domain: &str) -> Established {
    let mut established = recordless();
    established.take_record(Some(Account {
        name: name.to_owned(),
        domain: domain.to_owned(),
        sid: "S-1-5-21-1-2-3-1105".to_owned(),
    }));
    established
}

/// What either platform reads goes through the engine: the record's names, and no client name in
/// place of a record that could not be taken.
#[test]
fn a_record_the_platform_took_decides_and_one_it_could_not_take_is_refused() {
    for (lookup, expected) in [
        (LookupBy::Name, "bob"),
        (LookupBy::Principal, "bob@COQUI.TEST"),
        (LookupBy::Downlevel, "COQUI\\bob"),
        (LookupBy::Sid, "S-1-5-21-1-2-3-1105"),
    ] {
        let config = by(lookup, AccountFrom::Directory);
        let Verdict::Valid(lookup) = verdict(one(config, recorded("bob", "COQUI"))) else {
            panic!("expected valid");
        };
        assert_eq!(lookup.value, expected);
    }
    let mut refused = alice();
    refused.take_record(None);
    for from in [AccountFrom::Directory, AccountFrom::Principal] {
        let config = by(LookupBy::Name, from);
        assert_eq!(verdict(one(config, refused.clone())), Verdict::Invalid);
    }
}

/// A directory reads `name@domain` and `DOMAIN\name` as an account of that domain.
#[test]
fn a_record_whose_name_would_be_read_as_another_domains_is_refused() {
    for (name, domain) in [
        ("bob@other.test", "COQUI"),
        ("@", "COQUI"),
        ("OTHER\\bob", "COQUI"),
        ("bob\n", "COQUI"),
        ("bob\0", "COQUI"),
        ("", "COQUI"),
        ("bob", ""),
        ("bob", "OTHER\\COQUI"),
        ("bob", "a@COQUI"),
    ] {
        for from in [AccountFrom::Directory, AccountFrom::Principal] {
            let config = by(LookupBy::Name, from);
            assert_eq!(
                verdict(one(config, recorded(name, domain))),
                Verdict::Invalid,
                "{name:?} {domain:?}"
            );
        }
    }
}

#[test]
fn a_machine_account_is_unknown_unless_admitted() {
    let mut machine = alice();
    machine.principal = Some("WORKSTATION$@COQUI.TEST".to_owned());
    machine.account = Some("WORKSTATION$".to_owned());
    // Either name says so: the record's, and the client's.
    let mut by_record = machine.clone();
    by_record.principal = Some("workstation@COQUI.TEST".to_owned());
    let mut by_client = machine.clone();
    by_client.account = Some("workstation".to_owned());
    let mut admitting = config();
    admitting.machine_accounts = true;
    for machine in [machine, by_record, by_client] {
        assert_eq!(verdict(one(config(), machine.clone())), Verdict::Unknown);
        assert!(matches!(
            verdict(one(admitting.clone(), machine)),
            Verdict::Valid(_)
        ));
    }
}

#[test]
fn a_realm_the_service_does_not_serve_is_unknown_until_listed() {
    let mut other = alice();
    other.principal = Some("bob@OTHER.TEST".to_owned());
    assert_eq!(verdict(one(config(), other.clone())), Verdict::Unknown);
    let mut config = config();
    config.realms = vec!["other.test".to_owned()];
    assert!(matches!(
        verdict(one(config.clone(), other)),
        Verdict::Valid(_)
    ));
    // A list replaces the service's own realm.
    assert_eq!(verdict(one(config, alice())), Verdict::Unknown);
}

/// The realm is the ticket's, and the domain is the record's: a client of a trusted realm is
/// `Unknown` until that realm is listed, and is then named in its own domain.
#[test]
fn a_ticket_of_a_trusted_realm_is_held_to_its_realm_and_named_in_its_domain() {
    let mut trusted = alice();
    trusted.principal = Some("alice@OTHER.TEST".to_owned());
    trusted.downlevel = Some("OTHER\\alice".to_owned());
    trusted.sid = Some("S-1-5-21-7-8-9-1104".to_owned());
    for (lookup, expected) in [
        // The realm is dropped: the same answer as for the service's own alice.
        (LookupBy::Name, "alice"),
        (LookupBy::Principal, "alice@OTHER.TEST"),
        (LookupBy::Downlevel, "OTHER\\alice"),
        (LookupBy::Sid, "S-1-5-21-7-8-9-1104"),
    ] {
        let mut config = by(lookup, AccountFrom::Directory);
        assert_eq!(
            verdict(one(config.clone(), trusted.clone())),
            Verdict::Unknown
        );
        config.realms = vec!["OTHER.TEST".to_owned()];
        let Verdict::Valid(lookup) = verdict(one(config, trusted.clone())) else {
            panic!("expected valid");
        };
        assert_eq!(lookup.value, expected);
    }
    // The record's domain does not make the ticket one of the service's realm, or keep it out.
    trusted.principal = Some("alice@COQUI.TEST".to_owned());
    assert!(matches!(verdict(one(config(), trusted)), Verdict::Valid(_)));
}

#[test]
fn the_target_must_be_a_service_name_in_any_case_and_with_or_without_realm() {
    let mut aliased = alice();
    aliased.target = Some("http/AI6.COQUI.TEST".to_owned());
    assert!(matches!(verdict(one(config(), aliased)), Verdict::Valid(_)));
    let mut with_realm = config();
    with_realm.service_names = vec!["HTTP/ai6.coqui.test@COQUI.TEST".to_owned()];
    assert!(matches!(
        verdict(one(with_realm.clone(), alice())),
        Verdict::Valid(_)
    ));
    let mut wrong = alice();
    wrong.target = Some("HOST/ai6.coqui.test@COQUI.TEST".to_owned());
    assert_eq!(verdict(one(config(), wrong)), Verdict::Invalid);
    let mut alias = alice();
    alias.target = Some("HTTP/alias.coqui.test@COQUI.TEST".to_owned());
    assert_eq!(verdict(one(config(), alias.clone())), Verdict::Invalid);
    let mut both = config();
    both.service_names.push("HTTP/alias.coqui.test".to_owned());
    assert!(matches!(verdict(one(both, alias)), Verdict::Valid(_)));
}

#[test]
fn a_kerberos_context_that_names_no_target_is_invalid() {
    let mut nameless = alice();
    nameless.target = None;
    assert_eq!(verdict(one(config(), nameless)), Verdict::Invalid);
}

#[test]
fn a_context_that_completes_on_another_package_is_unknown_unless_ntlm_is_on() {
    let mut ntlm = alice();
    ntlm.kerberos = false;
    ntlm.principal = None;
    ntlm.account = None;
    ntlm.sid = None;
    ntlm.downlevel = Some("COQUI\\alice".to_owned());
    ntlm.target = None;
    ntlm.service_realm = Some("COQUI".to_owned());
    // The client has no Kerberos, like one that sent a raw NTLM token: not this provider's.
    assert_eq!(verdict(one(config(), ntlm.clone())), Verdict::Unknown);
    let mut on = config();
    on.ntlm = true;
    on.channel_binding = ChannelBinding::Off;
    let Verdict::Valid(lookup) = verdict(one(on, ntlm)) else {
        panic!("expected valid");
    };
    assert_eq!(lookup.value, "alice");
}

#[test]
fn a_raw_ntlm_token_is_unknown_unless_ntlm_is_on() {
    let ntlm = Negotiation {
        token: b"NTLMSSP\0\x01\0\0\0".to_vec().into(),
        ..token(1)
    };
    let (off, seen) = scripted(config(), vec![Leg::Reject]);
    assert_eq!(
        verdict(off.negotiate(ntlm.clone()).unwrap()),
        Verdict::Unknown
    );
    assert_eq!(
        seen.lock().unwrap().begun,
        0,
        "it never reached the acceptor"
    );
    let mut on = config();
    on.ntlm = true;
    let (on, seen) = scripted(on, vec![Leg::Reject]);
    assert_eq!(verdict(on.negotiate(ntlm).unwrap()), Verdict::Invalid);
    assert_eq!(seen.lock().unwrap().begun, 1);
}

#[test]
fn an_empty_or_oversize_token_is_invalid() {
    let (provider, seen) = scripted(
        {
            let mut config = config();
            config.max_token_bytes = Limit::at(4);
            config
        },
        vec![Leg::Reject],
    );
    let empty = Negotiation::default();
    assert_eq!(
        verdict(provider.negotiate(empty).unwrap()),
        Verdict::Invalid
    );
    let big = Negotiation {
        token: vec![1; 5].into(),
        ..token(1)
    };
    assert_eq!(verdict(provider.negotiate(big).unwrap()), Verdict::Invalid);
    assert_eq!(seen.lock().unwrap().begun, 0);
}

#[test]
fn a_replayed_token_is_invalid_until_the_cache_is_off() {
    let (provider, _) = scripted(
        config(),
        vec![
            Leg::Done(Vec::new(), alice()),
            Leg::Done(Vec::new(), alice()),
        ],
    );
    assert!(matches!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Valid(_)
    ));
    assert_eq!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Invalid
    );
    let mut off = config();
    off.replay_cache_entries = Limit::at(0);
    let (provider, _) = provider_with(off);
    assert!(matches!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Valid(_)
    ));
    assert!(matches!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Valid(_)
    ));
}

/// A provider whose every exchange ends valid in one leg.
fn provider_with(config: NegotiateConfig) -> (Negotiate, Arc<Mutex<Seen>>) {
    scripted(config, vec![Leg::Done(Vec::new(), alice())])
}

#[test]
fn a_digest_ages_out_after_twice_the_skew() {
    let mut config = config();
    config.clock_skew_seconds = 0;
    let (provider, _) = provider_with(config);
    assert!(matches!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Valid(_)
    ));
    sleep(Duration::from_millis(5));
    assert!(matches!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Valid(_)
    ));
}

#[test]
fn a_full_replay_cache_forgets_its_oldest() {
    let mut config = config();
    config.replay_cache_entries = Limit::at(2);
    let (provider, _) = provider_with(config);
    for byte in [1, 2, 3] {
        assert!(matches!(
            verdict(provider.negotiate(token(byte)).unwrap()),
            Verdict::Valid(_)
        ));
    }
    assert_eq!(
        verdict(provider.negotiate(token(3)).unwrap()),
        Verdict::Invalid
    );
    assert!(matches!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Valid(_)
    ));
}

#[test]
fn two_legs_continue_then_finish() {
    let (provider, seen) = scripted(
        config(),
        vec![Leg::More(vec![5, 5]), Leg::Done(vec![6], alice())],
    );
    let NegotiationStep::Continue(next) = provider.negotiate(token(1)).unwrap() else {
        panic!("expected another leg");
    };
    assert_eq!(next.token.0, [5, 5]);
    assert!(!next.context.is_empty());
    let second = Negotiation {
        context: Some(next.context.clone()),
        ..token(2)
    };
    assert!(matches!(
        verdict(provider.negotiate(second.clone()).unwrap()),
        Verdict::Valid(_)
    ));
    assert_eq!(
        seen.lock().unwrap().begun,
        1,
        "one context across both legs"
    );
    // The context is used up.
    assert_eq!(
        verdict(
            provider
                .negotiate(Negotiation {
                    token: vec![0x60, 3].into(),
                    ..second
                })
                .unwrap()
        ),
        Verdict::Invalid
    );
}

#[test]
fn an_unknown_expired_or_over_long_exchange_is_invalid() {
    let unknown = Negotiation {
        context: Some("nope".to_owned()),
        ..token(1)
    };
    let (provider, _) = scripted(config(), vec![Leg::More(vec![1])]);
    assert_eq!(
        verdict(provider.negotiate(unknown).unwrap()),
        Verdict::Invalid
    );

    let mut quick = config();
    quick.context_seconds = 0;
    let (provider, _) = scripted(quick, vec![Leg::More(vec![1]), Leg::Reject]);
    let NegotiationStep::Continue(next) = provider.negotiate(token(1)).unwrap() else {
        panic!("expected another leg");
    };
    sleep(Duration::from_millis(5));
    let late = Negotiation {
        context: Some(next.context),
        ..token(2)
    };
    assert_eq!(verdict(provider.negotiate(late).unwrap()), Verdict::Invalid);

    let mut short = config();
    short.max_legs = Limit::at(2);
    let (provider, _) = scripted(
        short,
        vec![Leg::More(vec![1]), Leg::More(vec![2]), Leg::More(vec![3])],
    );
    let NegotiationStep::Continue(first) = provider.negotiate(token(1)).unwrap() else {
        panic!("expected another leg");
    };
    let NegotiationStep::Continue(second) = provider
        .negotiate(Negotiation {
            context: Some(first.context),
            ..token(2)
        })
        .unwrap()
    else {
        panic!("expected another leg");
    };
    let third = Negotiation {
        context: Some(second.context),
        ..token(3)
    };
    assert_eq!(
        verdict(provider.negotiate(third).unwrap()),
        Verdict::Invalid
    );
}

#[test]
fn too_many_waiting_exchanges_is_an_error_not_a_verdict() {
    let mut config = config();
    config.pending_contexts = Limit::at(1);
    let (provider, _) = scripted(config, vec![Leg::More(vec![1])]);
    assert!(matches!(
        provider.negotiate(token(1)).unwrap(),
        NegotiationStep::Continue(_)
    ));
    let error = provider.negotiate(token(2)).unwrap_err();
    assert!(coqui_access::error::is_busy(&error));
}

#[test]
fn a_refused_leg_is_invalid_and_an_acceptor_that_could_not_tell_is_an_error() {
    let (provider, _) = scripted(config(), vec![Leg::Reject]);
    assert_eq!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Invalid
    );
    let (provider, _) = scripted(config(), vec![Leg::Fail]);
    assert!(provider.negotiate(token(1)).is_err());
}

#[test]
fn channel_binding_rules() {
    // Required, the consumer gave none: Invalid, and the acceptor is never asked.
    let (provider, seen) = provider_with(config());
    let bare = Negotiation {
        channel_binding: None,
        ..token(1)
    };
    assert_eq!(verdict(provider.negotiate(bare).unwrap()), Verdict::Invalid);
    assert_eq!(seen.lock().unwrap().begun, 0);
    // Required, the client's ticket carried none: Invalid.
    let mut unbound = alice();
    unbound.bound = false;
    assert_eq!(verdict(one(config(), unbound.clone())), Verdict::Invalid);
    // When sent: a client that sent none is taken, and the binding is still handed over.
    let mut when_sent = config();
    when_sent.channel_binding = ChannelBinding::WhenSent;
    let (provider, seen) = scripted(
        when_sent.clone(),
        vec![Leg::Done(Vec::new(), unbound.clone())],
    );
    assert!(matches!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Valid(_)
    ));
    assert_eq!(
        seen.lock().unwrap().bindings,
        [Some(b"tls-server-end-point:abc".to_vec())]
    );
    // When sent, the consumer gave none: taken, with nothing to check against.
    let (provider, seen) = scripted(when_sent, vec![Leg::Done(Vec::new(), unbound.clone())]);
    let bare = Negotiation {
        channel_binding: None,
        ..token(1)
    };
    assert!(matches!(
        verdict(provider.negotiate(bare).unwrap()),
        Verdict::Valid(_)
    ));
    assert_eq!(seen.lock().unwrap().bindings, [None]);
    // Off: nothing is handed over, whatever the consumer gave.
    let mut off = config();
    off.channel_binding = ChannelBinding::Off;
    let (provider, seen) = scripted(off, vec![Leg::Done(Vec::new(), unbound)]);
    assert!(matches!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Valid(_)
    ));
    assert_eq!(seen.lock().unwrap().bindings, [None]);
}

#[test]
fn authenticate_is_not_mine_and_describe_says_what_it_takes() {
    let (provider, _) = provider_with(config());
    assert_eq!(
        provider
            .authenticate(coqui_access::Attempt::default())
            .unwrap(),
        Verdict::Unknown
    );
    assert_eq!(
        provider.describe().unwrap().takes.as_deref(),
        Some(takes::NEGOTIATE)
    );
}

#[test]
fn no_value_of_these_settings_is_refused() {
    let mut open = config();
    open.ntlm = true;
    open.machine_accounts = true;
    open.channel_binding = ChannelBinding::Off;
    open.replay_cache_entries = Limit::at(0);
    open.max_legs = Limit::UNBOUNDED;
    open.max_token_bytes = Limit::UNBOUNDED;
    open.pending_contexts = Limit::UNBOUNDED;
    open.clock_skew_seconds = 0;
    open.context_seconds = 0;
    let (provider, _) = provider_with(open);
    assert!(matches!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Valid(_)
    ));
}

#[test]
fn the_defaults_are_the_plans() {
    let config = NegotiateConfig::default();
    assert!(config.service_names.is_empty() && config.realms.is_empty());
    assert_eq!(config.lookup, LookupBy::Name);
    assert_eq!(config.account_from, AccountFrom::Directory);
    assert!(!config.machine_accounts && !config.ntlm);
    assert_eq!(config.channel_binding, ChannelBinding::Required);
    assert_eq!(config.keytab, None);
    assert_eq!(config.max_token_bytes, Limit::at(65_536));
    assert_eq!(config.max_legs, Limit::at(3));
    assert_eq!(config.pending_contexts, Limit::at(1_024));
    assert_eq!(
        (config.context_seconds, config.clock_skew_seconds),
        (30, 300)
    );
    assert_eq!(config.replay_cache_entries, Limit::at(65_536));
}

#[test]
fn the_configuration_reads_writes_and_refuses_unknown_keys() {
    let empty = Value::from(coqui_access::guatiao::Map::new());
    let read = Described::<NegotiateConfig>::from_value(&empty).expect("an empty one reads");
    assert_eq!(read.0, NegotiateConfig::default());
    let written = Described(config()).to_value().unwrap();
    assert_eq!(
        Described::<NegotiateConfig>::from_value(&written)
            .unwrap()
            .0,
        config()
    );
    let mut map = coqui_access::guatiao::Map::new();
    map.set("lookup", "principal");
    map.set("channel_binding", "when-sent");
    map.set("account_from", "principal");
    let read = Described::<NegotiateConfig>::from_value(&Value::from(map)).unwrap();
    assert_eq!(
        (read.0.lookup, read.0.channel_binding, read.0.account_from),
        (
            LookupBy::Principal,
            ChannelBinding::WhenSent,
            AccountFrom::Principal
        )
    );
    let mut map = coqui_access::guatiao::Map::new();
    map.set("weakenings", "x");
    assert!(Described::<NegotiateConfig>::from_value(&Value::from(map)).is_err());
}

#[test]
fn nothing_secret_is_shown() {
    let step = one(config(), alice());
    let shown = format!("{step:?} {:?} {:?}", token(9), provider_with(config()).0);
    assert!(
        !shown.contains("alice") && !shown.contains("tls-server"),
        "{shown}"
    );
}

/// H1: the realm of the service is the one the key that opened the ticket says, never the realm
/// the ticket carries in the clear, which the client sets.
#[test]
fn a_realm_the_ticket_says_does_not_make_a_client_of_that_realm_local() {
    let mut forged = alice();
    forged.principal = Some("bob@OTHER.TEST".to_owned());
    forged.target = Some("HTTP/ai6.coqui.test@OTHER.TEST".to_owned());
    forged.service_realm = Some("COQUI.TEST".to_owned());
    assert!(!matches!(verdict(one(config(), forged)), Verdict::Valid(_)));
    // No realm to hold the client's against is no match, not every match.
    let mut unsure = alice();
    unsure.service_realm = None;
    unsure.target = Some("HTTP/ai6.coqui.test".to_owned());
    assert_eq!(verdict(one(config(), unsure)), Verdict::Unknown);
}

/// M2: what the replay cache keeps is what was taken, so a token that was not taken is not held
/// against the client, and junk cannot push a taken token out.
#[test]
fn a_raw_ntlm_negotiate_is_unknown_each_time_it_is_sent() {
    let ntlm = Negotiation {
        token: b"NTLMSSP\0\x01\0\0\0".to_vec().into(),
        ..token(1)
    };
    let (provider, _) = scripted(config(), vec![Leg::Reject]);
    for _ in 0..2 {
        assert_eq!(
            verdict(provider.negotiate(ntlm.clone()).unwrap()),
            Verdict::Unknown
        );
    }
}

#[test]
fn junk_does_not_push_a_taken_token_out_of_a_full_replay_cache() {
    let mut config = config();
    config.replay_cache_entries = Limit::at(2);
    // The first exchange is taken, the next two are refused by the mechanism, and the mechanism
    // would take the fourth: a replay of the first, which only this cache can tell.
    let acceptor = Scripted {
        legs: vec![Leg::Done(Vec::new(), alice())],
        later: Some(vec![
            vec![Leg::Reject],
            vec![Leg::Reject],
            vec![Leg::Done(Vec::new(), alice())],
        ]),
        seen: Arc::new(Mutex::new(Seen::default())),
    };
    let names = config.service_names.clone();
    let provider = Negotiate::with_acceptor(config, names, Box::new(acceptor));
    assert!(matches!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Valid(_)
    ));
    // Two tokens the mechanism refuses; neither is kept.
    for byte in [2, 3] {
        assert_eq!(
            verdict(provider.negotiate(token(byte)).unwrap()),
            Verdict::Invalid
        );
    }
    assert_eq!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Invalid
    );
}

/// M1: the key that opened the ticket must be a name served here, whatever the ticket says in
/// the clear; and the label must name the realm of that key.
#[test]
fn the_key_that_opened_the_ticket_must_be_a_served_name() {
    // The label says a served name, the key that opened it is another service's.
    let mut relabelled = alice();
    relabelled.opened = Some("HOST/ai6.coqui.test@COQUI.TEST".to_owned());
    assert_eq!(verdict(one(config(), relabelled)), Verdict::Invalid);
    // Two names of one key: the key's name is served, and so is the label.
    let mut alias = alice();
    alias.target = Some("HTTP/alias.coqui.test@COQUI.TEST".to_owned());
    let mut both = config();
    both.service_names.push("HTTP/alias.coqui.test".to_owned());
    assert!(matches!(
        verdict(one(both.clone(), alias.clone())),
        Verdict::Valid(_)
    ));
    // Listed only as the label: the key that opened it is not served.
    let mut only_alias = config();
    only_alias.service_names = vec!["HTTP/alias.coqui.test".to_owned()];
    assert_eq!(verdict(one(only_alias, alias)), Verdict::Invalid);
    // A label that names another realm than the key's is a forgery.
    let mut other = alice();
    other.target = Some("HTTP/ai6.coqui.test@OTHER.TEST".to_owned());
    assert_eq!(verdict(one(config(), other)), Verdict::Invalid);
}

/// L1: a platform that does not report the binding cannot say `required` is met.
#[test]
fn required_is_unsupported_where_the_platform_reports_no_binding_result() {
    let mut unreported = alice();
    unreported.bound = false;
    unreported.binding_reported = false;
    let (provider, _) = scripted(config(), vec![Leg::Done(Vec::new(), unreported.clone())]);
    let error = provider.negotiate(token(1)).unwrap_err();
    assert_eq!(
        error.status,
        coqui_access::guatiao::Status::GUATIAO_ERR_UNSUPPORTED
    );
    // `when-sent` and `off` need no such report.
    let mut when_sent = config();
    when_sent.channel_binding = ChannelBinding::WhenSent;
    assert!(matches!(
        verdict(one(when_sent, unreported)),
        Verdict::Valid(_)
    ));
}

/// A client with no Kerberos at all is not this provider's, and is told so.
#[test]
fn a_client_that_offers_no_kerberos_is_unknown() {
    let (provider, _) = scripted(config(), vec![Leg::NotMine]);
    assert_eq!(
        verdict(provider.negotiate(token(1)).unwrap()),
        Verdict::Unknown
    );
}
