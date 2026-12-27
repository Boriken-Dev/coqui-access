//! An account that reads and is wrong closes itself and nobody else, at start-up and while running,
//! and is never "no such account".

use std::sync::Arc;

use coqui_access::guatiao::Status;
use coqui_access::guatiao::library::ProviderError;
use coqui_access::{
    AccountInfo, AccountPut, Accounts, Attempt, Authenticator, Directory, Lookup, PutIntent,
    Verdict,
};
use coqui_access_kit::{Argon2Params, MemoryTable, PasswordHasher, Table};
use coqui_access_password::{AccountRecord, PasswordAccounts};

/// A hash an editor spoilt: what is left of it must not be said.
const DAMAGED: &str = "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ*";

fn cheap() -> Argon2Params {
    Argon2Params::new(64, 1, 1).unwrap()
}

fn record(id: &str, name: &str) -> AccountRecord {
    let hash = PasswordHasher::new(cheap()).unwrap().hash("pw").unwrap();
    AccountRecord::new(id, name, hash)
}

fn damaged(id: &str, name: &str) -> AccountRecord {
    AccountRecord::new(id, name, DAMAGED)
}

type Memory = Arc<MemoryTable<AccountRecord>>;

fn over(records: impl IntoIterator<Item = AccountRecord>) -> (Memory, PasswordAccounts) {
    let table = Arc::new(MemoryTable::from_records(records));
    let accounts = PasswordAccounts::builder()
        .table(table.clone())
        .argon2(cheap())
        .build()
        .expect("one bad account does not refuse the table");
    (table, accounts)
}

fn sign_in(accounts: &PasswordAccounts, name: &str) -> Result<Verdict, ProviderError> {
    accounts.authenticate(Attempt {
        name: Some(name.to_owned()),
        secret: Some("pw".to_owned()),
        ..Attempt::default()
    })
}

fn signs_in(accounts: &PasswordAccounts, name: &str) {
    let answer = sign_in(accounts, name);
    assert!(
        matches!(answer, Ok(Verdict::Valid(_))),
        "{name}: {answer:?}"
    );
}

/// "Could not find out": never `Unknown`, `None`, not found or a refusal of the request.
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

/// The name and the reason of every account listed as one that cannot be used.
fn refused(accounts: &PasswordAccounts) -> Vec<(String, String)> {
    accounts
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
fn a_bad_account_at_start_up_closes_itself_alone() {
    let long = "n".repeat(300);
    let (_, accounts) = over([
        record("1", "ana"),
        damaged("2", "ben"),
        record("3", &long),
        record("4", "dan").groups([""]),
    ]);
    signs_in(&accounts, "ana");
    for name in ["ben", &long, "dan"] {
        internal(sign_in(&accounts, name));
        internal(accounts.lookup(by("name", name)));
    }
    assert_eq!(
        refused(&accounts),
        [
            pair("ben", "the password hash is damaged"),
            pair(&long, "the name is not valid"),
            pair("dan", "the groups are not valid"),
        ]
    );
    let shown = format!("{:?}", accounts.accounts().unwrap());
    assert!(!shown.contains("argon2id") && !shown.contains("c2Fsd"));
}

#[test]
fn an_account_that_goes_bad_while_running_closes_itself_alone_until_it_is_mended() {
    let (table, accounts) = over([record("1", "ana"), record("2", "ben")]);
    signs_in(&accounts, "ben");
    table.put(damaged("2", "ben")).unwrap();
    signs_in(&accounts, "ana");
    internal(sign_in(&accounts, "ben"));
    assert_eq!(
        refused(&accounts),
        [pair("ben", "the password hash is damaged")]
    );
    table.put(record("2", "ben")).unwrap();
    signs_in(&accounts, "ben");
    assert!(refused(&accounts).is_empty());
}

#[test]
fn two_accounts_of_one_id_at_start_up_are_both_refused_and_the_others_sign_in() {
    let (_, accounts) = over([record("1", "ana"), record("1", "ben"), record("2", "cat")]);
    signs_in(&accounts, "cat");
    internal(sign_in(&accounts, "ana"));
    internal(sign_in(&accounts, "ben"));
    internal(accounts.lookup(by("id", "1")));
    let reason = "another record has the same id";
    assert_eq!(
        refused(&accounts),
        [pair("ana", reason), pair("ben", reason)]
    );
}

#[test]
fn two_accounts_that_come_to_share_an_id_while_running_are_both_refused() {
    let (table, accounts) = over([record("1", "ana"), record("2", "cat")]);
    signs_in(&accounts, "ana");
    // Whichever is the newcomer, and though it is damaged too, nobody can say whose the id is.
    table.put(damaged("1", "ben")).unwrap();
    signs_in(&accounts, "cat");
    internal(sign_in(&accounts, "ana"));
    internal(sign_in(&accounts, "ben"));
    assert_eq!(accounts.accounts().unwrap().len(), 3);
    accounts.remove("ben".to_owned()).unwrap();
    signs_in(&accounts, "ana");
}

#[test]
fn a_bad_account_is_held_and_its_name_is_not_free() {
    let (table, accounts) = over([record("1", "ana"), damaged("2", "ben")]);
    let before = table.load().unwrap();
    for intent in [None, Some(PutIntent::Create), Some(PutIntent::Change)] {
        internal(accounts.put(AccountPut {
            secret: Some("mine".to_owned()),
            intent,
            ..named("ben")
        }));
    }
    internal(accounts.put(AccountPut {
        disabled: Some(false),
        ..named("ben")
    }));
    assert_eq!(table.load().unwrap(), before, "nothing written");

    // The others are managed as ever, beside it.
    accounts
        .put(AccountPut {
            secret: Some("pw".to_owned()),
            ..named("eva")
        })
        .unwrap();
    signs_in(&accounts, "eva");
    accounts
        .put(AccountPut {
            disabled: Some(true),
            ..named("ana")
        })
        .unwrap();
    assert_eq!(sign_in(&accounts, "ana").unwrap(), Verdict::Invalid);
    accounts.remove("ana".to_owned()).unwrap();

    accounts.remove("ben".to_owned()).unwrap();
    assert_eq!(sign_in(&accounts, "ben").unwrap(), Verdict::Unknown);
    assert!(accounts.remove("ben".to_owned()).is_err());
}

#[test]
fn a_table_of_bad_accounts_alone_is_not_a_table_of_none() {
    let (_, accounts) = over([damaged("1", "ana")]);
    let listed = accounts.accounts().unwrap();
    assert_eq!(listed.len(), 1, "a first-run rule sees an account");
    assert!(listed[0].is_unreadable());
}

#[test]
fn an_email_address_of_a_bad_account_does_not_pass_to_the_next_one_that_has_it() {
    let shared = "team@example.com";
    let (_, accounts) = over([
        damaged("1", "ana").email(shared),
        record("2", "ben").email(shared),
        record("3", "cat").email("cat@example.com"),
    ]);
    internal(accounts.lookup(by("email", shared)));
    let cat = accounts.lookup(by("email", "cat@example.com")).unwrap();
    assert_eq!(cat.unwrap().id, "3");
}
