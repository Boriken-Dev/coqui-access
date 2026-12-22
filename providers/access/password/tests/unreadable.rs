//! A password account kept in a database that cannot be read: held, listed and refused, never
//! "no such account", so a sign-in is never passed on to the next provider.

use std::borrow::Cow;
use std::sync::Arc;

use coqui_access::guatiao::library::ProviderError;
use coqui_access::guatiao::{FromValue, Status, ToValue};
use coqui_access::{AccountPut, Accounts, Attempt, Authenticator, Directory, Lookup, Verdict};
use coqui_access_kit::db::{AccessTables, TableNames};
use coqui_access_kit::{Argon2Params, Keyed, Table};
use coqui_access_password::{AccountRecord, PasswordAccounts};
use coqui_db::records::{RecordSchema, Store};
use coqui_db::{Location, Settings};

const KIND: &str = "test:passwords";

/// Something else kept under the kind: what a record that does not read as an account is.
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
        RecordSchema::builder("password_test", 1),
        &TableNames::default(),
    )
    .build()
    .unwrap();
    let location = Location::file(&dir.path().join("access.db"));
    let store = Store::open(location, &schema, Settings::default()).unwrap();
    AccessTables::new(Arc::new(store), TableNames::default())
}

fn named(name: &str) -> AccountPut {
    AccountPut {
        name: name.to_owned(),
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

fn sign_in(accounts: &PasswordAccounts, name: &str) -> Result<Verdict, ProviderError> {
    accounts.authenticate(Attempt {
        name: Some(name.to_owned()),
        secret: Some("correct horse".to_owned()),
        ..Attempt::default()
    })
}

/// "Could not find out": never `Unknown`, `None`, not found or a refusal of the request.
fn internal<T: std::fmt::Debug>(answer: Result<T, ProviderError>) {
    let refused = answer.expect_err("an unreadable account answered");
    assert_eq!(refused.status, Status::GUATIAO_ERR_INTERNAL, "{refused:?}");
}

#[test]
fn a_password_account_that_cannot_be_read_is_held_and_refused() {
    let dir = tempfile::tempdir().unwrap();
    let tables = tables(&dir);
    let accounts = PasswordAccounts::builder()
        .table(Arc::new(tables.table::<AccountRecord>(KIND)))
        .argon2(Argon2Params::new(64, 1, 1).unwrap())
        .build()
        .unwrap();
    accounts
        .put(AccountPut {
            secret: Some("correct horse".to_owned()),
            ..named("ana")
        })
        .unwrap();
    tables
        .table::<Stray>(KIND)
        .put(Stray {
            name: "lost".to_owned(),
        })
        .unwrap();

    let listed = accounts.accounts().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(
        (listed[0].name.as_str(), listed[0].unreadable),
        ("ana", None)
    );
    let lost = &listed[1];
    assert_eq!((lost.name.as_str(), lost.unreadable), ("lost", Some(true)));
    assert!(lost.is_unreadable() && lost.id == lost.name && lost.disabled.is_none());

    // The accounts that read are as they were, and nobody is still nobody.
    assert!(matches!(
        sign_in(&accounts, "ana").unwrap(),
        Verdict::Valid(_)
    ));
    assert_eq!(sign_in(&accounts, "nobody").unwrap(), Verdict::Unknown);
    assert!(accounts.lookup(by("name", "ana")).unwrap().is_some());
    assert_eq!(accounts.lookup(by("name", "nobody")).unwrap(), None);

    // Never `Unknown`, which would pass the sign-in on to the next provider.
    internal(sign_in(&accounts, "lost"));
    internal(accounts.lookup(by("name", "lost")));
    internal(accounts.lookup(by("id", "nobody")));
    internal(accounts.lookup(by("email", "nobody@example.com")));
    internal(accounts.put(AccountPut {
        secret: Some("another horse".to_owned()),
        ..named("lost")
    }));
    internal(accounts.put(AccountPut {
        disabled: Some(true),
        ..named("lost")
    }));
    internal(accounts.put(AccountPut {
        intent: Some(coqui_access::PutIntent::Change),
        disabled: Some(true),
        ..named("lost")
    }));

    // The administrator's way out.
    accounts.remove("lost".to_owned()).unwrap();
    assert_eq!(accounts.accounts().unwrap().len(), 1);
    assert_eq!(sign_in(&accounts, "lost").unwrap(), Verdict::Unknown);
}
