//! A peer kept in a database that cannot be read: held, listed and refused. A certificate that
//! matches nobody read may be that peer's, so it is "could not find out", never handed to the
//! CA or the waiting list.

use std::borrow::Cow;
use std::sync::Arc;

use coqui_access::guatiao::library::ProviderError;
use coqui_access::guatiao::{FromValue, Status, ToValue};
use coqui_access::{
    AccountPut, Accounts, Attempt, Authenticator, Directory, Lookup, Person, Verdict,
};
use coqui_access_kit::db::{AccessTables, TableNames};
use coqui_access_kit::pins::{PinCheck, PinSet, PinSource};
use coqui_access_kit::{Keyed, Table};
use coqui_access_mtls::{MtlsAccounts, PeerRecord};
use coqui_db::records::{RecordSchema, Store};
use coqui_db::{Location, Settings};
use coqui_peer_tls::Identity;

const KIND: &str = "test:peers";

/// Something else kept under the kind: what a record that does not read as a peer is.
#[derive(Debug, Clone, ToValue, FromValue)]
#[map(crate = ::coqui_access::guatiao)]
struct Stray {
    name: String,
}

impl Keyed for Stray {
    fn key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

fn tables(dir: &tempfile::TempDir) -> AccessTables {
    let schema = AccessTables::declare(
        RecordSchema::builder("mtls_test", 1),
        &TableNames::default(),
    )
    .build()
    .unwrap();
    let location = Location::file(&dir.path().join("access.db"));
    let store = Store::open(location, &schema, Settings::default()).unwrap();
    AccessTables::new(Arc::new(store), TableNames::default())
}

fn presenting(certificate: Option<&str>) -> Attempt {
    Attempt {
        secure: Some(true),
        certificate: certificate.map(str::to_owned),
        peer: Some("192.0.2.7:4000".to_owned()),
        ..Attempt::default()
    }
}

fn pinning(name: &str, pin: &str) -> AccountPut {
    AccountPut {
        name: name.to_owned(),
        secret: Some(pin.to_owned()),
        ..AccountPut::default()
    }
}

fn by(by: &str, value: &str) -> Lookup {
    Lookup {
        by: by.to_owned(),
        value: value.to_owned(),
        ..Lookup::default()
    }
}

fn person(name: &str) -> Person {
    Person {
        name: name.to_owned(),
        ..Person::default()
    }
}

/// "Could not find out": never `Unknown`, `None`, not found or a refusal of the request.
fn internal<T: std::fmt::Debug>(answer: Result<T, ProviderError>) {
    let refused = answer.expect_err("an unreadable peer answered");
    assert_eq!(refused.status, Status::GUATIAO_ERR_INTERNAL, "{refused:?}");
}

#[test]
fn a_peer_that_cannot_be_read_is_held_and_refused() {
    let dir = tempfile::tempdir().unwrap();
    let tables = tables(&dir);
    let peers = MtlsAccounts::builder()
        .table(Arc::new(tables.table::<PeerRecord>(KIND)))
        .build()
        .unwrap();
    let known = Identity::generate().unwrap().fingerprint().to_string();
    let other = Identity::generate().unwrap().fingerprint().to_string();
    peers.put(pinning("site-a", &known)).unwrap();
    tables
        .table::<Stray>(KIND)
        .put(Stray {
            name: "lost".to_owned(),
        })
        .unwrap();

    let listed = peers.accounts().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(
        (listed[0].name.as_str(), listed[0].unreadable),
        ("site-a", None)
    );
    assert_eq!(
        (listed[1].name.as_str(), listed[1].unreadable),
        ("lost", Some(true))
    );

    // A certificate a readable peer pins is that peer's; no certificate is nobody's.
    assert!(matches!(
        peers.authenticate(presenting(Some(&known))).unwrap(),
        Verdict::Valid(_)
    ));
    assert_eq!(
        peers.authenticate(presenting(None)).unwrap(),
        Verdict::Unknown
    );
    assert!(peers.lookup(by("name", "site-a")).unwrap().is_some());
    assert_eq!(peers.lookup(by("name", "nobody")).unwrap(), None);

    // A certificate nobody read pins may be the lost peer's (disabled, say).
    internal(peers.authenticate(presenting(Some(&other))));
    assert!(
        peers.waiting().unwrap().is_empty(),
        "not written down as waiting"
    );
    internal(peers.lookup(by("certificate", &other)));
    internal(peers.lookup(by("name", "lost")));
    internal(peers.lookup(by("id", "nobody")));
    internal(peers.lookup(by("email", "nobody@example.com")));
    internal(peers.put(pinning("lost", &other)));
    internal(peers.put(pinning("lost", &format!("remove:{other}"))));
    internal(peers.put(AccountPut {
        disabled: Some(true),
        ..AccountPut {
            name: "lost".to_owned(),
            ..AccountPut::default()
        }
    }));
    let mut pins = PinSet::default();
    pins.fingerprint = Some(other.clone());
    internal(peers.check(&person("lost"), &pins));
    assert_eq!(
        peers.check(&person("site-a"), &pins).unwrap(),
        PinCheck::Absent
    );

    // The administrator's way out; then a stranger's certificate waits as before.
    peers.remove("lost".to_owned()).unwrap();
    assert_eq!(
        peers.authenticate(presenting(Some(&other))).unwrap(),
        Verdict::Unknown
    );
    assert_eq!(peers.waiting().unwrap().len(), 1);
}
