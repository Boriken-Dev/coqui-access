//! What a table answers when one of its records fails a check: that record is held and cannot be
//! used, the others are read and written as if it were right.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use coqui_access::AccountPut;
use coqui_access_kit::{
    Keyed, MemoryTable, RecordChecks, Reloading, Revision, Snapshot, SourceError, Table,
    TableChange, plan_enrol,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Badge {
    name: String,
    number: String,
    colour: String,
    owner: Option<String>,
}

impl Keyed for Badge {
    fn key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

fn badge(name: &str, number: &str) -> Badge {
    Badge {
        name: name.to_owned(),
        number: number.to_owned(),
        colour: "red".to_owned(),
        owner: None,
    }
}

const BAD: &str = "the number is not a number";
const SHARED: &str = "another record has the same number";
const SAME_KEY: &str = "another record has the same name";

/// At most five badges, each number of digits.
fn alone() -> RecordChecks<Badge> {
    RecordChecks::new(5, |badge: &Badge| {
        let digits = badge.number.bytes().all(|byte| byte.is_ascii_digit());
        (!digits).then_some(BAD)
    })
}

/// The same, no number twice.
fn checks() -> RecordChecks<Badge> {
    alone().unshared(SHARED, |badge| vec![Cow::Borrowed(&*badge.number)])
}

fn over(records: impl IntoIterator<Item = Badge>) -> (Arc<MemoryTable<Badge>>, Reloading<Badge>) {
    let table = Arc::new(MemoryTable::from_records(records));
    let badges = Reloading::checked(table.clone(), checks()).unwrap();
    (table, badges)
}

/// The names that can be used, and those set aside with their reasons.
fn sorted(badges: &Reloading<Badge>) -> (Vec<String>, Vec<(String, &'static str)>) {
    badges
        .read(|records| {
            let aside: Vec<_> = records
                .set_aside()
                .iter()
                .map(|aside| (aside.record.name.clone(), aside.reason))
                .collect();
            for (name, _) in &aside {
                assert!(records.unreadable().contains(name));
            }
            let usable = records.readable().iter().map(|badge| badge.name.clone());
            Ok((usable.collect(), aside))
        })
        .unwrap()
}

fn unreadable<T: std::fmt::Debug>(answer: Result<T, SourceError>) {
    assert_eq!(answer.unwrap_err(), SourceError::Unreadable);
}

fn invalid<T: std::fmt::Debug>(answer: Result<T, SourceError>) {
    let refused = answer.unwrap_err();
    assert!(matches!(refused, SourceError::Invalid(_)), "{refused:?}");
}

/// A table that keeps two records of one key, as a file written by hand does, and has only the
/// methods a table must have.
struct ByHand(Mutex<Vec<Badge>>);

impl Table<Badge> for ByHand {
    fn load(&self) -> Result<Snapshot<Badge>, SourceError> {
        let records = self.0.lock().unwrap().clone();
        Ok(Snapshot::new(Revision::new(0), records))
    }
}

#[test]
fn a_record_that_fails_its_own_check_is_set_aside_alone() {
    let (table, badges) = over([badge("ana", "1"), badge("ben", "x")]);
    let ben = || vec![("ben".to_owned(), BAD)];
    assert_eq!(sorted(&badges), (vec!["ana".to_owned()], ben()));
    table.put(badge("cat", "2")).unwrap();
    table.put(badge("ana", "y")).unwrap();
    assert_eq!(sorted(&badges).0, ["cat"], "one that goes bad later");
    table.put(badge("ana", "1")).unwrap();
    assert_eq!(sorted(&badges).1, ben());
}

#[test]
fn a_record_set_aside_is_never_absent() {
    let mut ben = badge("ben", "x");
    ben.colour = "blue".to_owned();
    let mut cat = badge("cat", "2");
    cat.colour = "blue".to_owned();
    let (_, badges) = over([badge("ana", "1"), ben, cat]);
    badges
        .read(|records| {
            assert!(records.key("ana")?.is_some());
            assert!(records.key("eva")?.is_none());
            unreadable(records.key("ben"));
            unreadable(records.find(|badge| badge.number == "7"));
            assert!(records.find(|badge| badge.number == "1")?.is_some());
            // Blue is cat's, and ben's too: whose it is cannot be said.
            unreadable(records.find(|badge| badge.colour == "blue"));
            Ok(())
        })
        .unwrap();
    unreadable(badges.get("ben"));
    unreadable(badges.update_one("ben", |_| Ok((None, ()))));
    assert!(badges.get("eva").unwrap().is_none());
}

#[test]
fn records_that_share_a_value_are_all_set_aside() {
    let (_, badges) = over([badge("ana", "1"), badge("ben", "1"), badge("cat", "2")]);
    let (usable, aside) = sorted(&badges);
    assert_eq!(usable, ["cat"]);
    let named = |name: &str| (name.to_owned(), SHARED);
    assert_eq!(aside, [named("ana"), named("ben")]);
    // Each is right by itself, and is not answered by itself.
    unreadable(badges.get("ana"));
    unreadable(badges.update_one("ana", |_| Ok((None, ()))));
}

#[test]
fn records_of_one_key_are_all_set_aside() {
    let held = vec![badge("ana", "1"), badge("ben", "2"), badge("ana", "x")];
    let badges = Reloading::checked(Arc::new(ByHand(Mutex::new(held))), alone()).unwrap();
    let (usable, aside) = sorted(&badges);
    assert_eq!(usable, ["ben"]);
    let ana = || ("ana".to_owned(), SAME_KEY);
    assert_eq!(aside, [ana(), ana()]);
    badges
        .read(|records| {
            assert_eq!(records.unreadable(), ["ana"], "each key once");
            Ok(())
        })
        .unwrap();
    // These two ask the table itself, for the one record.
    unreadable(badges.get("ana"));
    unreadable(badges.update_one("ana", |_| Ok((None, ()))));
}

#[test]
fn a_bad_record_that_shares_a_value_takes_the_other_with_it() {
    let (_, badges) = over([badge("ana", "x"), badge("ben", "x"), badge("cat", "2")]);
    assert_eq!(sorted(&badges).0, ["cat"]);

    let mut bad = badge("ben", "1");
    bad.colour = String::new();
    let checks = RecordChecks::new(5, |badge: &Badge| {
        badge.colour.is_empty().then_some("no colour")
    })
    .unshared(SHARED, |badge| vec![Cow::Borrowed(&*badge.number)]);
    let table = MemoryTable::from_records([badge("ana", "1"), bad, badge("cat", "2")]);
    let badges = Reloading::checked(Arc::new(table), checks).unwrap();
    let (usable, aside) = sorted(&badges);
    assert_eq!(usable, ["cat"]);
    assert_eq!(aside[0], ("ana".to_owned(), SHARED));
    assert_eq!(aside[1], ("ben".to_owned(), "no colour"));
}

#[test]
fn too_many_records_are_an_error_for_all() {
    let many = |count: usize| (0..count).map(|at| badge(&format!("b{at}"), &at.to_string()));
    let table = Arc::new(MemoryTable::from_records(many(6)));
    invalid(Reloading::checked(table, checks()));
    let (table, badges) = over(many(5));
    invalid(badges.put_with(|_| Ok((badge("one-more", "9"), ()))));
    // A bad one counts.
    table.put(badge("one-more", "x")).unwrap();
    invalid(badges.read(|_| Ok(())));
}

#[test]
fn what_is_written_is_judged_beside_the_records_set_aside() {
    let (table, badges) = over([badge("ana", "1"), badge("ben", "x")]);
    let before = table.load().unwrap();
    let put = |record: Badge| badges.put_with(move |_| Ok((record, ())));
    unreadable(put(badge("ben", "3")));
    unreadable(badges.change_with(|_| Ok((TableChange::put_one(badge("ben", "3")), ()))));
    unreadable(badges.change_with(|_| {
        let mut change = TableChange::put_one(badge("ben", "3"));
        change.remove.push("ben".to_owned());
        Ok((change, ()))
    }));
    assert_eq!(put(badge("eva", "y")), Err(SourceError::invalid(BAD)));
    assert_eq!(put(badge("eva", "1")), Err(SourceError::invalid(SHARED)));
    assert_eq!(table.load().unwrap(), before, "nothing written");

    // What a record set aside holds is not free either.
    table.put(badge("cat", "1")).unwrap();
    assert_eq!(put(badge("eva", "1")), Err(SourceError::invalid(SHARED)));
}

#[test]
fn a_record_set_aside_stops_no_write_to_another() {
    let (_, badges) = over([badge("ana", "1"), badge("ben", "x"), badge("cat", "2")]);
    badges.put_with(|_| Ok((badge("eva", "3"), ()))).unwrap();
    badges
        .update_one("ana", |held| {
            let mut ana = held.cloned().unwrap();
            ana.colour = "blue".to_owned();
            Ok((Some(ana), ()))
        })
        .unwrap();
    assert_eq!(badges.get("ana").unwrap().unwrap().colour, "blue");
    assert!(badges.remove("cat").unwrap());
    assert_eq!(sorted(&badges).0, ["ana", "eva"]);
}

#[test]
fn a_record_set_aside_is_removed_or_replaced_and_what_it_shared_is_free_again() {
    let (_, badges) = over([badge("ana", "1"), badge("ben", "1"), badge("cat", "x")]);
    assert!(badges.remove("ben").unwrap());
    assert!(!badges.remove("ben").unwrap());
    assert_eq!(sorted(&badges).0, ["ana"]);
    invalid(badges.replace(badge("cat", "y")));
    badges.replace(badge("cat", "2")).unwrap();
    assert_eq!(sorted(&badges), (vec!["ana".into(), "cat".into()], vec![]));
}

#[test]
fn the_accounts_that_cannot_be_used_are_listed_with_a_reason_and_an_owner() {
    let mut ben = badge("ben", "hunter2");
    ben.owner = Some("owner-1".to_owned());
    let (_, badges) = over([badge("ana", "1"), ben]);
    let listed = badges
        .read(|records| Ok(records.unreadable_accounts(|badge| badge.owner.as_deref())))
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].is_unreadable());
    assert_eq!(listed[0].name, "ben");
    assert_eq!(listed[0].owner.as_deref(), Some("owner-1"));
    assert_eq!(listed[0].unreadable_reason.as_deref(), Some(BAD));
    assert!(!format!("{listed:?}").contains("hunter2"));
}

#[test]
fn a_check_of_all_the_records_together_still_refuses_the_table() {
    let table = Arc::new(MemoryTable::from_records([badge("ana", "1")]));
    let badges = Reloading::new(table.clone(), |records: &[Badge]| {
        match records.iter().all(|badge| badge.number != "x") {
            true => Ok(()),
            false => Err(SourceError::invalid("one is wrong")),
        }
    })
    .unwrap();
    assert!(badges.get("ana").unwrap().is_some());
    table.put(badge("ben", "x")).unwrap();
    invalid(badges.read(|_| Ok(())));
}

#[test]
fn an_owners_only_credential_is_not_planned_while_another_of_theirs_is_set_aside() {
    let owned = |name: &str, number: &str| Badge {
        owner: Some("owner-1".to_owned()),
        ..badge(name, number)
    };
    let (_, badges) = over([owned("ana", "1"), owned("old", "x")]);
    let plan = |only: bool| {
        let account = AccountPut {
            name: "ana".to_owned(),
            owner: Some("owner-1".to_owned()),
            only,
            ..AccountPut::default()
        };
        badges.read(|records| {
            plan_enrol(records, &account, |held| held.owner.as_deref(), |_| false).map(drop)
        })
    };
    unreadable(plan(true));
    plan(false).unwrap();
}
