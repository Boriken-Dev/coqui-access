//! A key account kept in a database that cannot be read: held, listed and refused, never "no
//! such account".

use std::borrow::Cow;
use std::sync::Arc;

use coqui_access::guatiao::library::ProviderError;
use coqui_access::guatiao::{FromValue, Status, ToValue};
use coqui_access::{AccountPut, Accounts, Attempt, Authenticator, Directory, Lookup, Verdict};
use coqui_access_key::{KeyRecord, Keys};
use coqui_access_kit::db::{AccessTables, TableNames};
use coqui_access_kit::{Keyed, Table};
use coqui_db::records::{RecordSchema, Store};
use coqui_db::{Location, Settings};

const KIND: &str = "test:keys";

/// Something else kept under the kind: what a record that does not read as a key account is.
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
    let schema =
        AccessTables::declare(RecordSchema::builder("key_test", 1), &TableNames::default())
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

/// "Could not find out": never `None`, not found or a refusal of the request.
fn internal<T: std::fmt::Debug>(answer: Result<T, ProviderError>) {
    let refused = answer.expect_err("an unreadable account answered");
    assert_eq!(refused.status, Status::GUATIAO_ERR_INTERNAL, "{refused:?}");
}

#[test]
fn a_key_account_that_cannot_be_read_is_held_and_refused() {
    let dir = tempfile::tempdir().unwrap();
    let tables = tables(&dir);
    let keys = Keys::builder()
        .table(Arc::new(tables.table::<KeyRecord>(KIND)))
        .build()
        .unwrap();
    let key = keys.put(named("ana")).unwrap().secret.unwrap();
    tables
        .table::<Stray>(KIND)
        .put(Stray {
            name: "lost".to_owned(),
        })
        .unwrap();

    let listed = keys.accounts().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(
        (listed[0].name.as_str(), listed[0].unreadable),
        ("ana", None)
    );
    assert_eq!(
        (listed[1].name.as_str(), listed[1].unreadable),
        ("lost", Some(true))
    );

    // The accounts that read are as they were; a key of nobody's lets nobody in.
    let Verdict::Valid(found) = keys
        .authenticate(Attempt {
            secret: Some(key),
            ..Attempt::default()
        })
        .unwrap()
    else {
        panic!("a readable key was refused");
    };
    let id = keys.lookup(found).unwrap().unwrap().id;
    assert_eq!(
        keys.authenticate(Attempt {
            secret: Some(keys.new_key().unwrap()),
            ..Attempt::default()
        })
        .unwrap(),
        Verdict::Unknown
    );
    assert_eq!(keys.lookup(by("name", "ana")).unwrap().unwrap().id, id);
    assert_eq!(keys.lookup(by("name", "nobody")).unwrap(), None);

    // The one that does not read, and anything found by other than the name.
    internal(keys.lookup(by("name", "lost")));
    internal(keys.lookup(by("id", "nobody")));
    internal(keys.lookup(by("email", "nobody@example.com")));
    internal(keys.put(named("lost")));
    internal(keys.put(AccountPut {
        disabled: Some(true),
        ..named("lost")
    }));
    internal(keys.put(AccountPut {
        intent: Some(coqui_access::PutIntent::Change),
        ..named("lost")
    }));

    // The administrator's way out.
    keys.remove("lost".to_owned()).unwrap();
    assert_eq!(keys.accounts().unwrap().len(), 1);
    assert_eq!(keys.lookup(by("id", "nobody")).unwrap(), None);
}
