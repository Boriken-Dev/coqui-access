//! The GSSAPI acceptor against a throwaway Samba Active Directory domain controller in a
//! container: a ticket of a domain carries the directory's record of the account (the PAC), and the
//! account is answered from it.
//!
//! Ignored by default. `COQUI_TEST_SAMBA_DC=podman` (or `docker`; `1` means `podman`) builds the
//! image from `tests/samba/`, starts the domain controller with its KDC published on loopback, and
//! runs every scenario against it; the container and the image are removed afterwards. The client
//! is the machine's own libgssapi, signing in as accounts of the container whose passwords the test
//! makes up for the run. Nobody's real credential is used.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use std::fs;

use coqui_access::{Lookup, Negotiator, Verdict};
use coqui_access_negotiate::{AccountFrom, LookupBy, Negotiate, NegotiateConfig};
use picky_krb::crypto::CipherSuite;

mod support;
use support::*;

const HTTP: &str = "HTTP/localhost@COQUI.TEST";
const BARE: &str = "HTTP/bare.coqui.test@COQUI.TEST";
/// The key usage a ticket's encrypted part is sealed with (RFC 4120 section 7.5.1).
const TICKET_USAGE: i32 = 2;
const AES256: u16 = 18;

struct World {
    kdc: Kdc,
    alice: Client,
    mallory: Client,
    nadia: Client,
}

impl World {
    fn keytab(&self, name: &str) -> String {
        self.kdc.path(name).to_str().unwrap().to_owned()
    }

    fn provider(&self, lookup: LookupBy, account_from: AccountFrom) -> Negotiate {
        let mut config = NegotiateConfig::default();
        config.keytab = Some(self.keytab("out/svc.keytab"));
        config.service_names = vec!["HTTP/localhost".to_owned()];
        config.lookup = lookup;
        config.account_from = account_from;
        Negotiate::new(config).expect("the keytab gives acceptor credentials")
    }

    /// The account's security identifier, as the directory itself says it.
    fn sid(&self, account: &str) -> String {
        fs::read_to_string(self.kdc.path("out/sids"))
            .unwrap()
            .lines()
            .filter_map(|line| line.split_once(' '))
            .find(|(name, _)| *name == account)
            .map(|(_, sid)| sid.to_owned())
            .expect("the entry point wrote the identifier")
    }

    fn lookup(&self, client: &Client, by: LookupBy) -> Lookup {
        let token = client.token(HTTP, Some(BINDING));
        let step = self
            .provider(by, AccountFrom::Directory)
            .negotiate(leg(token, Some(BINDING)));
        match verdict(step.unwrap()) {
            Verdict::Valid(lookup) => lookup,
            other => panic!("expected valid by {by:?}, got {other:?}"),
        }
    }

    /// `client`'s ticket is `account`'s, whichever name is asked for.
    fn is_answered_as(&self, client: &Client, account: &str) {
        for (by, kind, value) in [
            (LookupBy::Name, "name", account.to_owned()),
            (LookupBy::Principal, "name", format!("{account}@COQUI.TEST")),
            (LookupBy::Downlevel, "name", format!("COQUI\\{account}")),
            (LookupBy::Sid, "id", self.sid(account)),
        ] {
            let lookup = self.lookup(client, by);
            assert_eq!((lookup.by.as_str(), lookup.value), (kind, value), "{by:?}");
        }
    }
}

fn an_ordinary_ticket_names_its_account(world: &World) {
    world.is_answered_as(&world.alice, "alice");
}

/// The ticket was asked for with an enterprise name, and its client name is that name:
/// `alice\@other.test@COQUI.TEST`.
fn a_ticket_for_an_enterprise_name_names_the_account_that_holds_it(world: &World) {
    let claims = world
        .lookup(&world.mallory, LookupBy::Name)
        .claims
        .expect("claims");
    assert_eq!(claims.get("principal"), ["alice\\@other.test@COQUI.TEST"]);
    world.is_answered_as(&world.mallory, "mallory");
}

/// The client name of the ticket is `carol@COQUI.TEST`, nadia's userPrincipalName when it was
/// issued and the name of another account since.
fn a_ticket_whose_client_name_is_another_accounts_names_its_own(world: &World) {
    // The service ticket is fetched, and kept by the client, before the name moves.
    world.nadia.token(HTTP, Some(BINDING));
    for command in [
        [
            "samba-tool",
            "user",
            "rename",
            "nadia",
            "--upn=nadia@COQUI.TEST",
        ],
        ["samba-tool", "user", "create", "carol", "--random-password"],
    ] {
        let done = world.kdc.exec(&command);
        assert!(done.status.success(), "{command:?}: {}", text(&done));
    }
    let claims = world
        .lookup(&world.nadia, LookupBy::Name)
        .claims
        .expect("claims");
    assert_eq!(claims.get("principal"), ["carol@COQUI.TEST"]);
    world.is_answered_as(&world.nadia, "nadia");
}

/// The service's account is marked NO_AUTH_DATA_REQUIRED, so the KDC leaves the record out.
fn a_ticket_without_the_record_is_invalid(world: &World) {
    let mut config = NegotiateConfig::default();
    config.keytab = Some(world.keytab("out/bare.keytab"));
    config.service_names = vec!["HTTP/bare.coqui.test".to_owned()];
    let provider = Negotiate::new(config).unwrap();
    let token = world.alice.token(BARE, Some(BINDING));
    let step = provider.negotiate(leg(token, Some(BINDING))).unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);
}

/// The key of the first aes256 entry of an MIT keytab.
fn aes256_key(keytab: &[u8]) -> Vec<u8> {
    let mut rest = &keytab[2..];
    let take = |from: &mut &[u8], count: usize| {
        let (part, after) = from.split_at(count);
        *from = after;
        part.to_vec()
    };
    let short = |from: &mut &[u8]| u16::from_be_bytes(take(from, 2).try_into().unwrap());
    while !rest.is_empty() {
        let size = i32::from_be_bytes(take(&mut rest, 4).try_into().unwrap());
        let entry = take(&mut rest, size.unsigned_abs() as usize);
        if size < 0 {
            continue;
        }
        let mut entry = entry.as_slice();
        // The realm, then the components.
        for _ in 0..=short(&mut entry) {
            let length = usize::from(short(&mut entry));
            take(&mut entry, length);
        }
        // The name's type, the time and the version.
        take(&mut entry, 9);
        let kind = short(&mut entry);
        let length = usize::from(short(&mut entry));
        if kind == AES256 {
            return take(&mut entry, length);
        }
    }
    panic!("no aes256 key in the keytab");
}

/// The same token with its ticket's encrypted part opened with the service's key, edited and sealed
/// again: what the ticket says changes, and the signature inside the record does not.
fn resealed(token: &[u8], key: &[u8], edit: &dyn Fn(&mut Vec<u8>)) -> Vec<u8> {
    rewrite_ticket(token, &|field, value| {
        if field != 0xa3 {
            return None;
        }
        // EncryptedData ::= SEQUENCE { etype [0], kvno [1] OPTIONAL, cipher [2] OCTET STRING }
        let (_, sequence) = elements(value).unwrap()[0];
        let fields: Vec<u8> = elements(sequence)
            .unwrap()
            .into_iter()
            .flat_map(|(field, value)| match field {
                0xa0 => {
                    assert_eq!(value, encode(0x02, &[AES256 as u8]), "the ticket's cipher");
                    encode(field, value)
                }
                0xa2 => {
                    let (_, sealed) = elements(value).unwrap()[0];
                    let cipher = CipherSuite::Aes256CtsHmacSha196.cipher();
                    let mut open = cipher.decrypt(key, TICKET_USAGE, sealed).expect("opens");
                    edit(&mut open);
                    let sealed = cipher.encrypt(key, TICKET_USAGE, &open).expect("seals");
                    encode(field, &encode(0x04, &sealed))
                }
                _ => encode(field, value),
            })
            .collect();
        Some(encode(0x30, &fields))
    })
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A record that is not the one the KDC signed is not taken, and the client name does not stand in
/// for it where a ticket without a record would be answered by that name.
fn a_record_whose_signature_does_not_match_is_invalid(world: &World) {
    let key = aes256_key(&fs::read(world.keytab("out/svc.keytab")).unwrap());
    let answer = |from: AccountFrom, edit: &dyn Fn(&mut Vec<u8>)| {
        let token = resealed(&world.alice.token(HTTP, Some(BINDING)), &key, edit);
        let step = world
            .provider(LookupBy::Name, from)
            .negotiate(leg(token, Some(BINDING)));
        verdict(step.unwrap())
    };
    let (from, to) = (utf16("alice"), utf16("clive"));
    let rename = |open: &mut Vec<u8>| {
        let found: Vec<usize> = (0..open.len() - from.len())
            .filter(|at| open[*at..].starts_with(&from))
            .collect();
        assert!(!found.is_empty(), "the record names the account");
        for at in found {
            open[at..at + to.len()].copy_from_slice(&to);
        }
    };
    for from in [AccountFrom::Directory, AccountFrom::Principal] {
        // Opened and sealed again with nothing changed, the ticket is as good as it was.
        assert!(matches!(answer(from, &|_| ()), Verdict::Valid(_)));
        assert_eq!(answer(from, &rename), Verdict::Invalid, "{from:?}");
    }
}

#[test]
#[ignore = "needs a container runtime: COQUI_TEST_SAMBA_DC=podman"]
fn the_acceptor_against_an_active_directory_domain() {
    let (alice, mallory, nadia) = (random_text(), random_text(), random_text());
    let kdc = Kdc::start(
        &runtime("COQUI_TEST_SAMBA_DC"),
        "samba",
        &[
            ("ALICE_PW", &alice),
            ("MALLORY_PW", &mallory),
            ("NADIA_PW", &nadia),
        ],
    );
    // SAFETY: the only test of this process, and the variable is set before GSSAPI is used.
    unsafe {
        std::env::set_var("KRB5_CONFIG", kdc.path("client/krb5.conf"));
    }
    let world = World {
        alice: Client::new("alice@COQUI.TEST", &alice, &SPNEGO),
        mallory: Client::enterprise("alice@other.test", &mallory),
        nadia: Client::new("carol@COQUI.TEST", &nadia, &SPNEGO),
        kdc,
    };
    run_all(
        &world,
        &[
            ("ordinary ticket", an_ordinary_ticket_names_its_account),
            (
                "enterprise name",
                a_ticket_for_an_enterprise_name_names_the_account_that_holds_it,
            ),
            (
                "another account's name",
                a_ticket_whose_client_name_is_another_accounts_names_its_own,
            ),
            ("no record", a_ticket_without_the_record_is_invalid),
            (
                "signature",
                a_record_whose_signature_does_not_match_is_invalid,
            ),
        ],
    );
}
