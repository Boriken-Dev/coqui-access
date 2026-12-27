//! A key account that reads and is wrong closes itself and nobody else, at start-up and while
//! running, and is never "no such account".

use std::sync::Arc;

use coqui_access::guatiao::Status;
use coqui_access::guatiao::library::ProviderError;
use coqui_access::{
    AccountInfo, AccountPut, Accounts, Attempt, Authenticator, Directory, Lookup, PutIntent,
    Verdict,
};
use coqui_access_key::{KeyRecord, Keys};
use coqui_access_kit::{KeyHash, MemoryTable, Table};

fn hash(key: &str) -> String {
    KeyHash::Sha256.hash(key).unwrap()
}

/// `name`'s record, its key being `ck_<name>`.
fn record(id: &str, name: &str) -> KeyRecord {
    KeyRecord::new(id, name, hash(&format!("ck_{name}")))
}

/// The same, its hash cut short.
fn damaged(id: &str, name: &str) -> KeyRecord {
    let mut record = record(id, name);
    record.hash.truncate(30);
    record
}

fn over(records: impl IntoIterator<Item = KeyRecord>) -> (Arc<MemoryTable<KeyRecord>>, Keys) {
    let table = Arc::new(MemoryTable::from_records(records));
    let keys = Keys::builder()
        .table(table.clone())
        .build()
        .expect("one bad account does not refuse the table");
    (table, keys)
}

fn present(keys: &Keys, name: &str) -> Verdict {
    keys.authenticate(Attempt {
        secret: Some(format!("ck_{name}")),
        ..Attempt::default()
    })
    .expect("a key is judged whatever another account is")
}

fn taken(keys: &Keys, name: &str) {
    let Verdict::Valid(found) = present(keys, name) else {
        panic!("{name}'s key was refused");
    };
    assert_eq!(keys.lookup(found).unwrap().unwrap().name, name);
}

/// "Could not find out": never `None`, not found or a refusal of the request.
fn internal<T: std::fmt::Debug>(answer: Result<T, ProviderError>) {
    let refused = answer.expect_err("an account set aside answered");
    assert_eq!(refused.status, Status::GUATIAO_ERR_INTERNAL, "{refused:?}");
}

fn by(by: &str, value: &str) -> Lookup {
    Lookup {
        by: by.to_owned(),
        value: value.to_owned(),
        ..Lookup::default()
    }
}

fn named(name: &str) -> AccountPut {
    AccountPut {
        name: name.to_owned(),
        ..AccountPut::default()
    }
}

fn refused(keys: &Keys) -> Vec<(String, String)> {
    keys.accounts()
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
fn a_bad_key_account_at_start_up_closes_itself_alone() {
    let bad = damaged("2", "ben");
    let left = bad.hash.clone();
    let (_, keys) = over([record("1", "ana"), bad]);
    taken(&keys, "ana");
    assert_eq!(present(&keys, "ben"), Verdict::Unknown, "it opens nothing");
    internal(keys.lookup(by("name", "ben")));
    internal(keys.lookup(by("id", "2")));
    assert_eq!(refused(&keys), [pair("ben", "the key's hash is damaged")]);
    let shown = format!("{:?}", keys.accounts().unwrap());
    assert!(!shown.contains(left.trim_start_matches("sha256:")));
}

#[test]
fn a_key_account_that_goes_bad_while_running_closes_itself_alone_until_it_is_mended() {
    let (table, keys) = over([record("1", "ana"), record("2", "ben")]);
    taken(&keys, "ben");
    table.put(damaged("2", "ben")).unwrap();
    taken(&keys, "ana");
    assert_eq!(present(&keys, "ben"), Verdict::Unknown);
    table.put(record("2", "ben")).unwrap();
    taken(&keys, "ben");
}

#[test]
fn two_key_accounts_of_one_id_are_both_refused_at_start_up_and_while_running() {
    let (table, keys) = over([record("1", "ana"), record("1", "ben"), record("2", "cat")]);
    let reason = "another record has the same id";
    taken(&keys, "cat");
    for name in ["ana", "ben"] {
        assert_eq!(present(&keys, name), Verdict::Unknown);
        internal(keys.lookup(by("name", name)));
    }
    internal(keys.lookup(by("id", "1")));
    assert_eq!(refused(&keys), [pair("ana", reason), pair("ben", reason)]);

    table.put(record("3", "ben")).unwrap();
    taken(&keys, "ana");
    table.put(record("2", "ben")).unwrap();
    taken(&keys, "ana");
    assert_eq!(present(&keys, "cat"), Verdict::Unknown);
    assert_eq!(refused(&keys), [pair("ben", reason), pair("cat", reason)]);
}

#[test]
fn two_accounts_of_one_key_are_both_refused_and_the_others_are_taken() {
    let (table, keys) = over([record("1", "ana"), record("2", "ben")]);
    taken(&keys, "ana");
    table
        .put(KeyRecord::new("3", "cat", hash("ck_ana")))
        .unwrap();
    taken(&keys, "ben");
    assert_eq!(present(&keys, "ana"), Verdict::Unknown);
    let reason = "another record has the same key";
    assert_eq!(refused(&keys), [pair("ana", reason), pair("cat", reason)]);
}

#[test]
fn a_bad_key_account_is_held_and_its_name_is_not_free() {
    let (table, keys) = over([record("1", "ana"), damaged("2", "ben")]);
    let before = table.load().unwrap();
    for intent in [None, Some(PutIntent::Create), Some(PutIntent::Change)] {
        internal(keys.put(AccountPut {
            intent,
            ..named("ben")
        }));
    }
    assert_eq!(table.load().unwrap(), before, "nothing written");
    let made = keys.put(named("eva")).unwrap().secret;
    let verdict = keys
        .authenticate(Attempt {
            secret: made,
            ..Attempt::default()
        })
        .unwrap();
    assert!(matches!(verdict, Verdict::Valid(_)));
    keys.remove("ana".to_owned()).unwrap();
    keys.remove("ben".to_owned()).unwrap();
    assert!(refused(&keys).is_empty());
    assert!(keys.remove("ben".to_owned()).is_err());
}

#[test]
fn a_table_of_bad_key_accounts_alone_is_not_a_table_of_none() {
    let (_, keys) = over([damaged("1", "ana")]);
    let listed = keys.accounts().unwrap();
    assert_eq!(listed.len(), 1, "a first-run rule sees an account");
    assert!(listed[0].is_unreadable());
}
