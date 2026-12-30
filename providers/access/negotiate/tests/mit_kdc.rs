//! The GSSAPI acceptor against a throwaway MIT KDC in a container.
//!
//! Ignored by default. `COQUI_TEST_KRB5=podman` (or `docker`; `1` means `podman`) builds the
//! image from `tests/container/`, starts the KDC with its port published on loopback, and runs
//! every scenario against it; the container and the image are removed afterwards. The KDC serves
//! one realm, `COQUI.TEST`. The client is the
//! machine's own libgssapi, signing in as accounts of the container whose passwords the test makes
//! up for the run. Nobody's real credential is used.
//!
//! Each scenario runs on its own and a failure is reported with the others, by name.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use coqui_access::{Negotiation, NegotiationStep, Negotiator, Verdict};
use coqui_access_negotiate::{AccountFrom, ChannelBinding, Negotiate, NegotiateConfig};

mod support;
use support::*;

const HTTP: &str = "HTTP/localhost@COQUI.TEST";

/// The passwords the test made up for the run.
struct Passwords {
    alice: String,
    workstation: String,
}

/// Builds and starts the KDC.
fn start(runtime: &str) -> (Kdc, Passwords) {
    let passwords = Passwords {
        alice: random_text(),
        workstation: random_text(),
    };
    let kdc = Kdc::start(
        runtime,
        "container",
        &[
            ("ALICE_PW", &passwords.alice),
            ("WS_PW", &passwords.workstation),
            ("SHARED_PW", &random_text()),
        ],
    );
    (kdc, passwords)
}

/// Replaces the realm and the service name in the plaintext ticket of a real token. The encrypted
/// part is untouched, so the key still opens it.
fn relabel(token: &[u8], realm: Option<&str>, name: Option<&[&str]>) -> Vec<u8> {
    rewrite_ticket(token, &|field, _| match (field, realm, name) {
        (0xa1, Some(realm), _) => Some(encode(0x1b, realm.as_bytes())),
        (0xa2, _, Some(parts)) => {
            let strings: Vec<u8> = parts
                .iter()
                .flat_map(|part| encode(0x1b, part.as_bytes()))
                .collect();
            Some(encode(
                0x30,
                &[
                    encode(0xa0, &encode(0x02, &[2])),
                    encode(0xa1, &encode(0x30, &strings)),
                ]
                .concat(),
            ))
        }
        _ => None,
    })
}

// --- the provider and what it answers ----------------------------------------------------------

fn provider(keytab: &str, names: &[&str], binding: ChannelBinding) -> Negotiate {
    let mut config = NegotiateConfig::default();
    config.account_from = AccountFrom::Principal;
    config.keytab = Some(keytab.to_owned());
    config.service_names = names.iter().map(|name| (*name).to_owned()).collect();
    config.channel_binding = binding;
    Negotiate::new(config).expect("the keytab gives acceptor credentials")
}

/// What the scenarios share.
struct World {
    keytab: String,
    alice: Client,
    workstation: Client,
}

impl World {
    fn strict(&self) -> Negotiate {
        provider(&self.keytab, &["HTTP/localhost"], ChannelBinding::Required)
    }
}

/// Everything the first version of this test held: one sign-in, and each rule it is held to.
fn alice_signs_in_through_every_rule(world: &World) {
    let alice = &world.alice;
    let keytab = &world.keytab;

    // The service names a keytab holds are what an empty configuration derives.
    let mut derive = NegotiateConfig::default();
    derive.keytab = Some(keytab.clone());
    let derived = Negotiate::new(derive).unwrap();
    assert_eq!(derived.service_names(), [HTTP]);

    // Valid: alice, with the binding both sides hold.
    let step = world
        .strict()
        .negotiate(leg(alice.token(HTTP, Some(BINDING)), Some(BINDING)))
        .unwrap();
    let NegotiationStep::Done(done) = &step else {
        panic!("expected the end, got {step:?}");
    };
    assert!(
        done.token.is_some(),
        "mutual authentication answers a token"
    );
    assert!(done.expires_unix.is_some_and(|at| at > 0));
    let Verdict::Valid(lookup) = &done.verdict else {
        panic!("expected valid: {step:?}");
    };
    assert_eq!(
        (lookup.by.as_str(), lookup.value.as_str()),
        ("name", "alice")
    );
    let claims = lookup.claims.as_ref().unwrap();
    assert_eq!(claims.get("principal"), ["alice@COQUI.TEST"]);
    assert_eq!(claims.get("realm"), ["COQUI.TEST"]);

    // A binding that does not match: refused by the mechanism.
    let step = world
        .strict()
        .negotiate(leg(
            alice.token(HTTP, Some(b"tls-server-end-point:other")),
            Some(BINDING),
        ))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);

    // No binding from the client: refused when required, taken when sent.
    let step = world
        .strict()
        .negotiate(leg(alice.token(HTTP, None), Some(BINDING)))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);
    let step = provider(keytab, &["HTTP/localhost"], ChannelBinding::WhenSent)
        .negotiate(leg(alice.token(HTTP, None), Some(BINDING)))
        .unwrap();
    assert_eq!(valid_name(step), "alice");
    // With the check off, no binding is asked of the mechanism.
    let step = provider(keytab, &["HTTP/localhost"], ChannelBinding::Off)
        .negotiate(leg(alice.token(HTTP, Some(BINDING)), Some(BINDING)))
        .unwrap();
    assert_eq!(valid_name(step), "alice");

    // A ticket for a service the keytab holds a key for, but this provider does not serve.
    let step = world
        .strict()
        .negotiate(leg(
            alice.token("HOST/localhost@COQUI.TEST", Some(BINDING)),
            Some(BINDING),
        ))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);

    // A replay of a token that was taken.
    let replayed = world.strict();
    let token = alice.token(HTTP, Some(BINDING));
    assert_eq!(
        valid_name(
            replayed
                .negotiate(leg(token.clone(), Some(BINDING)))
                .unwrap()
        ),
        "alice"
    );
    assert_eq!(
        verdict(replayed.negotiate(leg(token, Some(BINDING))).unwrap()),
        Verdict::Invalid
    );

    // One key under two names: the alias is taken only when it is listed.
    let alias = "HTTP/alias.coqui.test@COQUI.TEST";
    let step = world
        .strict()
        .negotiate(leg(alice.token(alias, Some(BINDING)), Some(BINDING)))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);
    let both = provider(
        keytab,
        &["HTTP/localhost", "HTTP/alias.coqui.test"],
        ChannelBinding::Required,
    );
    let step = both
        .negotiate(leg(alice.token(alias, Some(BINDING)), Some(BINDING)))
        .unwrap();
    assert_eq!(valid_name(step), "alice");

    // A garbage token and an unreadable keytab.
    assert_eq!(
        verdict(
            both.negotiate(leg(vec![0x60, 0x03, 0x06, 0x01, 0x01], Some(BINDING)))
                .unwrap()
        ),
        Verdict::Invalid
    );
    let mut missing = NegotiateConfig::default();
    missing.keytab = Some(format!("{keytab}.nope"));
    assert!(Negotiate::new(missing).is_err());
}

/// H1: a ticket whose plaintext realm is rewritten is refused: the realm the service takes
/// tickets for is the realm of the key that opened it, and the realm in the clear is a label.
/// With the realm named in `realms`, the label is still refused.
fn a_rewritten_realm_is_refused(world: &World) {
    let real = world.alice.token(HTTP, Some(BINDING));
    let forged = relabel(&real, Some("OTHER.TEST"), None);
    let step = world
        .strict()
        .negotiate(leg(forged.clone(), Some(BINDING)))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);
    let mut config = NegotiateConfig::default();
    config.account_from = AccountFrom::Principal;
    config.keytab = Some(world.keytab.clone());
    config.service_names = vec!["HTTP/localhost".to_owned()];
    config.realms = vec!["COQUI.TEST".to_owned(), "OTHER.TEST".to_owned()];
    let listed = Negotiate::new(config).unwrap();
    let step = listed.negotiate(leg(forged, Some(BINDING))).unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);
}

/// M1: another service's ticket, relabelled as this service's, is refused.
fn a_rewritten_service_name_is_refused(world: &World) {
    let host = world
        .alice
        .token("HOST/localhost@COQUI.TEST", Some(BINDING));
    let forged = relabel(&host, None, Some(&["HTTP", "localhost"]));
    let step = world
        .strict()
        .negotiate(leg(forged.clone(), Some(BINDING)))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid, "relabelled, binding held");
    // Without a binding to hold it to, the key that opened the ticket still decides.
    let step = provider(&world.keytab, &["HTTP/localhost"], ChannelBinding::Off)
        .negotiate(leg(forged, None))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid, "relabelled, no binding");
    // The relabelling of a name this provider serves to another it serves does no harm: the key
    // that opened the ticket is a served name, and so is the label.
    let alias = world
        .alice
        .token("HTTP/alias.coqui.test@COQUI.TEST", Some(BINDING));
    let relabelled = relabel(&alias, None, Some(&["HTTP", "localhost"]));
    let step = world
        .strict()
        .negotiate(leg(relabelled, Some(BINDING)))
        .unwrap();
    assert_eq!(valid_name(step), "alice");
}

/// A realm of MIT Kerberos alone has no directory's record in its tickets, which the default asks
/// for.
fn the_default_refuses_a_ticket_without_a_record(world: &World) {
    let mut config = NegotiateConfig::default();
    config.keytab = Some(world.keytab.clone());
    config.service_names = vec!["HTTP/localhost".to_owned()];
    let default = Negotiate::new(config).unwrap();
    let token = world.alice.token(HTTP, Some(BINDING));
    let step = default.negotiate(leg(token, Some(BINDING))).unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);
}

fn a_machine_account_is_unknown_unless_admitted(world: &World) {
    let token = world.workstation.token(HTTP, Some(BINDING));
    let step = world.strict().negotiate(leg(token, Some(BINDING))).unwrap();
    assert_eq!(verdict(step), Verdict::Unknown);
    let mut config = NegotiateConfig::default();
    config.account_from = AccountFrom::Principal;
    config.keytab = Some(world.keytab.clone());
    config.service_names = vec!["HTTP/localhost".to_owned()];
    config.machine_accounts = true;
    let admitting = Negotiate::new(config).unwrap();
    let token = world.workstation.token(HTTP, Some(BINDING));
    assert_eq!(
        valid_name(admitting.negotiate(leg(token, Some(BINDING))).unwrap()),
        "ws$"
    );
}

fn microsofts_kerberos_oid_is_taken(world: &World) {
    // A Windows client lists Microsoft's Kerberos OID where a browser lists the standard one, and
    // sends the Kerberos token after it. The OIDs have one length, so the list is a byte
    // replacement away: the first OID of the token is the list's.
    let mut token = world.alice.token(HTTP, Some(BINDING));
    let at = token
        .windows(KRB5.len())
        .position(|window| window == KRB5)
        .expect("the mechanism list names Kerberos");
    token[at..at + KRB5.len()].copy_from_slice(&KRB5_MS);
    let step = world.strict().negotiate(leg(token, Some(BINDING))).unwrap();
    assert_eq!(valid_name(step), "alice");
}

fn a_bare_kerberos_token_is_refused_not_an_error(world: &World) {
    let client = Client::new("alice@COQUI.TEST", &world.alice_password(), &KRB5);
    let token = client
        .start(HTTP, Some(BINDING), Framing::RawKerberos)
        .step(&[])
        .unwrap();
    let step = world
        .strict()
        .negotiate(leg(token, Some(BINDING)))
        .expect("a bare Kerberos token is a refusal, not a failure to find out");
    assert_eq!(verdict(step), Verdict::Invalid);
}

/// The mechanism token inside a SPNEGO token: the OCTET STRING that holds a Kerberos token.
fn mech_token(token: &[u8]) -> Option<Vec<u8>> {
    for (tag, content) in elements(token)? {
        if tag == 0x04 && content.first() == Some(&0x60) {
            return Some(content.to_vec());
        }
        if tag & 0x20 != 0
            && let Some(found) = mech_token(content)
        {
            return Some(found);
        }
    }
    None
}

/// An exchange of more than one leg: the client lists a mechanism the acceptor does not take
/// first and sends no token with it, so the acceptor names Kerberos and waits for the token, which
/// the client then sends in a `NegTokenResp`.
fn a_second_leg_continues_the_exchange(world: &World) {
    let ntlm = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
    let mechs = encode(0x30, &[encode(0x06, &ntlm), encode(0x06, &KRB5)].concat());
    let init = encode(
        0x60,
        &[
            encode(0x06, &SPNEGO),
            encode(0xa0, &encode(0x30, &encode(0xa0, &mechs))),
        ]
        .concat(),
    );
    let provider = world.strict();
    let step = provider.negotiate(leg(init, Some(BINDING))).unwrap();
    let NegotiationStep::Continue(next) = step else {
        panic!("expected another leg, got {step:?}");
    };
    // The client's Kerberos token, as the second leg of the exchange.
    let real = world.alice.token(HTTP, Some(BINDING));
    let kerberos = mech_token(&real).expect("a Kerberos token inside the SPNEGO one");
    let response = encode(
        0xa1,
        &encode(
            0x30,
            &[
                encode(0xa0, &encode(0x0a, &[1])),
                encode(0xa2, &encode(0x04, &kerberos)),
            ]
            .concat(),
        ),
    );
    let step = provider
        .negotiate(Negotiation {
            context: Some(next.context.clone()),
            ..leg(response, Some(BINDING))
        })
        .unwrap();
    // The acceptor took the Kerberos token and waits for the client's closing message, which
    // only a client that holds the context can make: a second `Continue`, on the same exchange.
    let NegotiationStep::Continue(last) = step else {
        panic!("expected a second leg to follow, got {step:?}");
    };
    assert_ne!(
        last.context, next.context,
        "each leg has a context of its own"
    );
    // The first leg's context was used up by the second.
    let again = Negotiation {
        context: Some(next.context),
        ..leg(vec![0xa1, 0x00], Some(BINDING))
    };
    assert_eq!(
        verdict(provider.negotiate(again).unwrap()),
        Verdict::Invalid
    );
}

impl World {
    fn alice_password(&self) -> String {
        std::env::var("COQUI_NEGOTIATE_TEST_ALICE").expect("set by the test")
    }
}

#[test]
#[ignore = "needs a container runtime: COQUI_TEST_KRB5=podman"]
fn the_acceptor_against_a_real_kdc() {
    let (kdc, passwords) = start(&runtime("COQUI_TEST_KRB5"));
    // SAFETY: the only test of this process, and the variables are set before GSSAPI is used.
    unsafe {
        std::env::set_var("KRB5_CONFIG", kdc.path("client/krb5.conf"));
        std::env::set_var("COQUI_NEGOTIATE_TEST_ALICE", &passwords.alice);
    }
    let world = World {
        keytab: kdc.path("out/svc.keytab").to_str().unwrap().to_owned(),
        alice: Client::new("alice@COQUI.TEST", &passwords.alice, &SPNEGO),
        workstation: Client::new("ws$@COQUI.TEST", &passwords.workstation, &SPNEGO),
    };
    let scenarios: [Named<World>; 8] = [
        ("every rule", alice_signs_in_through_every_rule),
        ("no record", the_default_refuses_a_ticket_without_a_record),
        ("rewritten realm", a_rewritten_realm_is_refused),
        (
            "rewritten service name",
            a_rewritten_service_name_is_refused,
        ),
        (
            "machine account",
            a_machine_account_is_unknown_unless_admitted,
        ),
        ("Microsoft's OID", microsofts_kerberos_oid_is_taken),
        (
            "bare Kerberos token",
            a_bare_kerberos_token_is_refused_not_an_error,
        ),
        ("second leg", a_second_leg_continues_the_exchange),
    ];
    run_all(&world, &scenarios);
}
