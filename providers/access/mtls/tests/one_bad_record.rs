//! A peer that reads and is wrong closes itself and nobody else, at start-up and while running. Its
//! certificate is "could not find out", never handed to another peer or the waiting list.

use std::sync::Arc;

use coqui_access::guatiao::library::ProviderError;
use coqui_access::guatiao::{Bytes, Status};
use coqui_access::{
    AccountInfo, AccountPut, Accounts, Attempt, Authenticator, Directory, Lookup, Verdict,
};
use coqui_access_kit::{MemoryTable, Table};
use coqui_access_mtls::{MtlsAccounts, PeerRecord, Pin};
use coqui_peer_tls::PeerId;
use rcgen::{CertificateParams, KeyPair};

fn id_of(text: &str) -> PeerId {
    PeerId::of(text.as_bytes())
}

/// `name`'s record, pinning the certificate whose bytes are its name.
fn record(id: &str, name: &str) -> PeerRecord {
    PeerRecord::new(id, name, &id_of(name))
}

/// The same with a key pin cut short beside the good fingerprint.
fn damaged(id: &str, name: &str) -> PeerRecord {
    let mut record = record(id, name);
    let mut pin = Pin::parse(&format!("key:sha256:{}", "a".repeat(64))).unwrap();
    pin.value.truncate(20);
    record.pins.push(pin);
    record
}

fn over(
    records: impl IntoIterator<Item = PeerRecord>,
) -> (Arc<MemoryTable<PeerRecord>>, MtlsAccounts) {
    let table = Arc::new(MemoryTable::from_records(records));
    let peers = MtlsAccounts::builder()
        .table(table.clone())
        .build()
        .expect("one bad peer does not refuse the table");
    (table, peers)
}

fn present(peers: &MtlsAccounts, name: &str) -> Result<Verdict, ProviderError> {
    peers.authenticate(Attempt {
        secure: Some(true),
        certificate: Some(id_of(name).to_string()),
        ..Attempt::default()
    })
}

fn signs_in(peers: &MtlsAccounts, name: &str) {
    let answer = present(peers, name);
    assert!(
        matches!(answer, Ok(Verdict::Valid(_))),
        "{name}: {answer:?}"
    );
}

/// "Could not find out": never `Unknown`, `None`, not found or a refusal of the request.
fn internal<T: std::fmt::Debug>(answer: Result<T, ProviderError>) {
    let refused = answer.expect_err("a peer set aside answered");
    assert_eq!(refused.status, Status::GUATIAO_ERR_INTERNAL, "{refused:?}");
}

fn by(by: &str, value: &str) -> Lookup {
    Lookup {
        by: by.to_owned(),
        value: value.to_owned(),
        ..Lookup::default()
    }
}

fn pinning(name: &str, certificate: &str) -> AccountPut {
    AccountPut {
        name: name.to_owned(),
        secret: Some(id_of(certificate).to_string()),
        ..AccountPut::default()
    }
}

fn refused(peers: &MtlsAccounts) -> Vec<(String, String)> {
    peers
        .accounts()
        .unwrap()
        .into_iter()
        .filter(AccountInfo::is_unreadable)
        .map(|info| (info.name, info.unreadable_reason.unwrap_or_default()))
        .collect()
}

fn pair(name: &str, reason: &str) -> (String, String) {
    (name.to_owned(), reason.to_owned())
}

#[test]
fn a_bad_peer_at_start_up_closes_itself_alone() {
    let mut bad = damaged("2", "ben");
    bad.owner = Some("owner-2".to_owned());
    let (_, peers) = over([record("1", "ana"), bad]);
    signs_in(&peers, "ana");
    internal(present(&peers, "ben"));
    assert!(peers.waiting().unwrap().is_empty(), "not a stranger's");
    internal(peers.lookup(by("name", "ben")));
    internal(peers.lookup(by("certificate", &id_of("ben").to_string())));
    let reason = "a pin is no SHA-256 fingerprint or public key";
    assert_eq!(refused(&peers), [pair("ben", reason)]);
    let listed = peers.accounts().unwrap();
    assert_eq!(listed[1].owner.as_deref(), Some("owner-2"));
    assert!(!format!("{listed:?}").contains("sha256:"));
}

#[test]
fn a_certificate_that_is_no_fingerprint_closes_its_peer_alone() {
    for certificate in [
        "bad".to_owned(),
        format!("sha512:{}", "a".repeat(128)),
        id_of("ben").to_string()[..20].to_owned(),
    ] {
        let mut bad = record("2", "ben");
        bad.certificate = Some(certificate);
        let (_, peers) = over([record("1", "ana"), bad]);
        signs_in(&peers, "ana");
        internal(present(&peers, "ben"));
        assert!(peers.waiting().unwrap().is_empty(), "not a stranger's");
        let reason = "the certificate is not identified by its SHA-256 fingerprint";
        assert_eq!(refused(&peers), [pair("ben", reason)]);
    }
}

#[test]
fn a_peer_that_goes_bad_while_running_closes_itself_alone_until_it_is_mended() {
    let (table, peers) = over([record("1", "ana"), record("2", "ben")]);
    signs_in(&peers, "ben");
    table.put(damaged("2", "ben")).unwrap();
    signs_in(&peers, "ana");
    internal(present(&peers, "ben"));
    table.put(record("2", "ben")).unwrap();
    signs_in(&peers, "ben");
}

#[test]
fn two_peers_of_one_id_are_both_refused_at_start_up_and_while_running() {
    let (table, peers) = over([record("1", "ana"), record("1", "ben"), record("2", "cat")]);
    signs_in(&peers, "cat");
    internal(present(&peers, "ana"));
    internal(present(&peers, "ben"));
    internal(peers.lookup(by("id", "1")));
    let reason = "another record has the same id";
    assert_eq!(refused(&peers), [pair("ana", reason), pair("ben", reason)]);
    table.put(record("2", "ben")).unwrap();
    signs_in(&peers, "ana");
    internal(present(&peers, "cat"));
}

#[test]
fn two_peers_of_one_pin_are_both_refused_and_the_others_sign_in() {
    let (table, peers) = over([record("1", "ana"), record("2", "ben")]);
    table
        .put(PeerRecord::new("3", "cat", &id_of("ana")))
        .unwrap();
    signs_in(&peers, "ben");
    internal(present(&peers, "ana"));
    let reason = "another record has the same pin";
    assert_eq!(refused(&peers), [pair("ana", reason), pair("cat", reason)]);
}

#[test]
fn a_certificate_whose_key_a_bad_peer_pins_does_not_sign_another_peer_in() {
    let key = KeyPair::generate().unwrap();
    let der = CertificateParams::new(vec!["shared".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .der()
        .to_vec();
    // Of two good peers this is a refusal: neither pin wins over the other.
    let ana = PeerRecord::new("1", "ana", &PeerId::of(&der));
    let ben = PeerRecord::keyed("2", "ben", Pin::key_of_certificate(&der).unwrap());
    let presented = || Attempt {
        secure: Some(true),
        certificate: Some(PeerId::of(&der).to_string()),
        certificates: Some(vec![Bytes::from(der.clone())]),
        ..Attempt::default()
    };
    let (table, peers) = over([ana, ben.clone()]);
    assert_eq!(peers.authenticate(presented()).unwrap(), Verdict::Invalid);
    table.put(ben.disabled(true).groups([""])).unwrap();
    internal(peers.authenticate(presented()));
}

#[test]
fn a_bad_peer_is_held_and_neither_its_name_nor_its_pin_is_free() {
    let (table, peers) = over([record("1", "ana"), damaged("2", "ben")]);
    let before = table.load().unwrap();
    internal(peers.put(pinning("ben", "new")));
    internal(peers.put(AccountPut {
        disabled: Some(false),
        secret: None,
        ..pinning("ben", "")
    }));
    internal(peers.put(pinning("eva", "ben")));
    assert_eq!(table.load().unwrap(), before, "nothing written");
    peers
        .put(AccountPut {
            disabled: Some(true),
            secret: None,
            ..pinning("ana", "")
        })
        .unwrap();
    assert_eq!(present(&peers, "ana").unwrap(), Verdict::Invalid);
    peers.remove("ben".to_owned()).unwrap();
    peers.put(pinning("eva", "ben")).unwrap();
    signs_in(&peers, "ben");
}

#[test]
fn a_table_of_bad_peers_alone_is_not_a_table_of_none() {
    let (_, peers) = over([damaged("1", "ana")]);
    let listed = peers.accounts().unwrap();
    assert_eq!(listed.len(), 1, "a first-run rule sees an account");
    assert!(listed[0].is_unreadable());
}
