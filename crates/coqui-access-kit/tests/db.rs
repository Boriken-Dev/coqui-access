//! Every kind's records in one database: on SQLite always, and on PostgreSQL in the tests named
//! `postgres`, which run with `--ignored` and `COQUI_ACCESS_TEST_POSTGRES_URL` naming a server
//! whose user may make schemas.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use coqui_access::guatiao::{FromValue, ToValue};
use coqui_access_kit::db::{AccessTables, DbTable, TableNames};
use coqui_access_kit::session::{Checked, SessionLimits, SessionRecord, Sessions, SignedIn};
use coqui_access_kit::{Keyed, Sealable, Sealer, SourceError, Table};
use coqui_db::records::{RecordSchema, Store};
use coqui_db::testing::TestSchema;
use coqui_db::{Location, Settings};
use sha2::Digest;

const POSTGRES: &str = "COQUI_ACCESS_TEST_POSTGRES_URL";

/// A database two stores open, as two processes would.
struct Db {
    location: Location,
    // Dropped after the stores a test opened on it.
    _schema: Option<TestSchema>,
    _dir: Option<tempfile::TempDir>,
}

impl Db {
    fn sqlite() -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self {
            location: Location::file(&dir.path().join("access.db")),
            _schema: None,
            _dir: Some(dir),
        }
    }

    fn postgres() -> Self {
        let server = std::env::var(POSTGRES)
            .unwrap_or_else(|_| panic!("{POSTGRES} names no PostgreSQL server for this test"));
        let schema = TestSchema::create(&server).unwrap();
        Self {
            location: schema.location(),
            _schema: Some(schema),
            _dir: None,
        }
    }

    fn schema() -> RecordSchema {
        AccessTables::declare(
            RecordSchema::builder("access_test", 1),
            &TableNames::default(),
        )
        .build()
        .unwrap()
    }

    /// One process's tables.
    fn open(&self) -> AccessTables {
        let store =
            Store::open(self.location.clone(), &Self::schema(), Settings::default()).unwrap();
        AccessTables::new(Arc::new(store), TableNames::default())
    }
}

/// Runs a test on SQLite, and on PostgreSQL when asked.
macro_rules! on_both {
    ($($name:ident),* $(,)?) => {$(
        mod $name {
            #[test]
            fn sqlite() {
                super::$name(&super::Db::sqlite());
            }

            #[test]
            #[ignore = "PostgreSQL: set COQUI_ACCESS_TEST_POSTGRES_URL and pass --ignored"]
            fn postgres() {
                super::$name(&super::Db::postgres());
            }
        }
    )*};
}

#[derive(Debug, Clone, PartialEq, Eq, ToValue, FromValue)]
#[map(crate = ::coqui_access::guatiao)]
struct Account {
    name: String,
    hash: String,
    #[map(default)]
    count: i64,
}

impl Keyed for Account {
    fn key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

fn account(name: &str) -> Account {
    Account {
        name: name.to_owned(),
        hash: format!("sha256:{name}"),
        count: 0,
    }
}

/// A record of an account kept under a key of its own.
#[derive(Debug, Clone, PartialEq, Eq, ToValue, FromValue)]
#[map(crate = ::coqui_access::guatiao)]
struct Pin {
    id: String,
    account: String,
}

impl Keyed for Pin {
    fn key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }

    fn account(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.account))
    }
}

/// What another type writes under a kind: a record its table cannot read.
#[derive(Debug, Clone, PartialEq, Eq, ToValue, FromValue)]
#[map(crate = ::coqui_access::guatiao)]
struct Stray {
    name: String,
}

impl Keyed for Stray {
    fn key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, ToValue, FromValue)]
#[map(crate = ::coqui_access::guatiao)]
struct Factor {
    name: String,
    secret: String,
}

impl Keyed for Factor {
    fn key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

impl Sealable for Factor {
    fn secrets_mut(&mut self) -> Vec<(Cow<'_, str>, &mut String)> {
        vec![(Cow::Borrowed("secret"), &mut self.secret)]
    }
}

const KEYS: &str = "test:keys";
const PASSWORDS: &str = "test:passwords";
const PINS: &str = "test:pins";
const FACTORS: &str = "test:factors";

on_both!(
    an_unreadable_record_fails_its_own_key_only_and_is_never_written_over,
    a_put_that_changes_nothing_leaves_the_revision,
    changes_made_at_once_through_two_stores_are_not_lost,
    each_store_sees_the_others_changes,
    tables_apart_from_each_other_in_both_directions_do_not_deadlock,
    remove_account_takes_every_kind_by_name_and_id_and_nobody_elses,
    a_sealed_record_opens_only_in_its_place_and_follows_a_changed_key,
    a_sealer_with_no_key_refuses_reads_and_writes,
    records_of_several_kinds_change_together_or_not_at_all,
    a_change_of_several_kinds_keeps_each_tables_checks,
    accounts_and_sessions_are_carried_over_in_one_change,
    changes_at_once_keep_kinds_apart,
);

fn an_unreadable_record_fails_its_own_key_only_and_is_never_written_over(db: &Db) {
    let tables = db.open();
    let accounts = tables.table::<Account>(KEYS);
    accounts.put(account("ana")).unwrap();
    tables
        .table::<Stray>(KEYS)
        .put(Stray {
            name: "bad".to_owned(),
        })
        .unwrap();
    assert!(accounts.get("bad").is_err());
    assert_eq!(accounts.get("ana").unwrap(), Some(account("ana")));
    assert_eq!(accounts.get("nobody").unwrap(), None);
    let snapshot = accounts.load().unwrap();
    assert_eq!(snapshot.records, [account("ana")]);
    assert_eq!(snapshot.unreadable, ["bad"]);
    let before = snapshot.revision;
    assert_eq!(accounts.put_new(account("bad")), Err(SourceError::Taken));
    assert!(accounts.put(account("bad")).is_err());
    assert!(
        accounts
            .update_one("bad", &mut |_| Ok(Some(account("bad"))))
            .is_err()
    );
    assert!(accounts.update(&mut |_| Ok(Some(account("bad")))).is_err());
    assert_eq!(accounts.load().unwrap().revision, before, "nothing written");
    assert!(accounts.get("bad").is_err(), "still there, as it was");
    // An administrator may put another in its place: one write, never a moment without a record.
    accounts.replace(account("bad")).unwrap();
    let replaced = accounts.load().unwrap();
    assert!(replaced.unreadable.is_empty());
    assert_eq!(replaced.revision.get(), before.get() + 1, "one change");
    tables
        .table::<Stray>(KEYS)
        .replace(Stray {
            name: "bad".to_owned(),
        })
        .unwrap();
    assert!(accounts.get("bad").is_err());
    // It can be removed, and then the key is free.
    assert!(accounts.remove("bad").unwrap());
    accounts.put_new(account("bad")).unwrap();
    assert!(accounts.load().unwrap().unreadable.is_empty());
}

fn a_put_that_changes_nothing_leaves_the_revision(db: &Db) {
    let tables = db.open();
    let accounts = tables.table::<Account>(KEYS);
    accounts.put(account("ana")).unwrap();
    let before = accounts.load().unwrap().revision;
    accounts.put(account("ana")).unwrap();
    assert_eq!(accounts.changes_since(before).unwrap(), None);
    assert!(!accounts.remove("nobody").unwrap());
    assert_eq!(accounts.changes_since(before).unwrap(), None);
    accounts
        .put(Account {
            count: 1,
            ..account("ana")
        })
        .unwrap();
    assert!(accounts.changes_since(before).unwrap().is_some());
    // Another kind's change is not this kind's.
    let now = accounts.load().unwrap().revision;
    tables
        .table::<Account>(PASSWORDS)
        .put(account("ben"))
        .unwrap();
    assert_eq!(accounts.changes_since(now).unwrap(), None);
}

fn changes_made_at_once_through_two_stores_are_not_lost(db: &Db) {
    let one = db.open().table::<Account>(KEYS);
    let two = db.open().table::<Account>(KEYS);
    one.put(account("ana")).unwrap();
    const EACH: i64 = 25;
    std::thread::scope(|scope| {
        for table in [&one, &two] {
            scope.spawn(move || {
                for _ in 0..EACH {
                    table
                        .update_one("ana", &mut |current| {
                            let mut next = current.cloned().unwrap();
                            next.count += 1;
                            Ok(Some(next))
                        })
                        .unwrap();
                }
            });
        }
    });
    assert_eq!(one.get("ana").unwrap().unwrap().count, 2 * EACH);
    assert_eq!(two.get("ana").unwrap().unwrap().count, 2 * EACH);
    // Two creates of one key at once make one record.
    let made: usize = std::thread::scope(|scope| {
        let threads: Vec<_> = [&one, &two]
            .into_iter()
            .map(|table| scope.spawn(move || usize::from(table.put_new(account("ben")).is_ok())))
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    assert_eq!(made, 1);
}

fn each_store_sees_the_others_changes(db: &Db) {
    let one = db.open().table::<Account>(KEYS);
    let two = db.open().table::<Account>(KEYS);
    let seen = one.load().unwrap();
    assert_eq!(one.changes_since(seen.revision).unwrap(), None);
    two.put(account("ana")).unwrap();
    let changed = one.changes_since(seen.revision).unwrap().expect("a change");
    assert_eq!(changed.records, [account("ana")]);
    assert!(two.remove("ana").unwrap());
    assert!(
        one.changes_since(changed.revision)
            .unwrap()
            .expect("a change")
            .records
            .is_empty()
    );
}

fn tables_apart_from_each_other_in_both_directions_do_not_deadlock(db: &Db) {
    let first = db.open();
    let second = db.open();
    let keys =
        [&first, &second].map(|tables| tables.table::<Account>(KEYS).apart_from(&[PASSWORDS]));
    let passwords =
        [&first, &second].map(|tables| tables.table::<Account>(PASSWORDS).apart_from(&[KEYS]));
    let started = Instant::now();
    std::thread::scope(|scope| {
        for (n, (keys, passwords)) in keys.iter().zip(passwords.iter()).enumerate() {
            scope.spawn(move || {
                for i in 0..15 {
                    let _ = keys.put(account(&format!("k{n}-{i}")));
                    let _ = passwords.put(account(&format!("p{n}-{i}")));
                }
            });
            scope.spawn(move || {
                for i in 0..15 {
                    let _ = passwords.put(account(&format!("q{n}-{i}")));
                    let _ = keys.put(account(&format!("j{n}-{i}")));
                }
            });
        }
    });
    assert!(started.elapsed() < Duration::from_secs(60));
    assert_eq!(keys[0].load().unwrap().records.len(), 60);
    assert_eq!(passwords[1].load().unwrap().records.len(), 60);
    // One name is one account across them, however many try at once.
    let made: usize = std::thread::scope(|scope| {
        let threads = vec![
            scope.spawn(|| usize::from(keys[0].put_new(account("ana")).is_ok())),
            scope.spawn(|| usize::from(passwords[1].put_new(account("ana")).is_ok())),
            scope.spawn(|| usize::from(keys[1].put(account("ana")).is_ok())),
            scope.spawn(|| usize::from(passwords[0].put(account("ana")).is_ok())),
        ];
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    let held = [
        keys[0].get("ana").unwrap(),
        passwords[0].get("ana").unwrap(),
    ];
    assert_eq!(held.iter().flatten().count(), 1, "one kind holds the name");
    assert!(made >= 1);
    assert_eq!(
        passwords[0].put_new(account("k0-1")),
        Err(SourceError::Taken)
    );
    assert_eq!(passwords[0].put(account("k0-1")), Err(SourceError::Taken));
}

fn remove_account_takes_every_kind_by_name_and_id_and_nobody_elses(db: &Db) {
    let tables = db.open();
    let other = db.open();
    let keys = tables.table::<Account>(KEYS);
    let passwords = tables.table::<Account>(PASSWORDS);
    let pins = tables.table::<Pin>(PINS);
    for name in ["ana", "ben"] {
        keys.put(account(name)).unwrap();
        passwords.put(account(name)).unwrap();
        for n in 0..2 {
            pins.put(Pin {
                id: format!("pin-{name}-{n}"),
                account: format!("id-{name}"),
            })
            .unwrap();
        }
    }
    let seen = [&keys, &passwords].map(|table| table.load().unwrap().revision);
    let pins_seen = pins.load().unwrap().revision;
    let removed = other.remove_account(&["ana", "id-ana"]).unwrap();
    assert_eq!(removed.total(), 4);
    assert_eq!(
        removed.kinds.into_iter().collect::<Vec<_>>(),
        [
            (KEYS.to_owned(), 1),
            (PASSWORDS.to_owned(), 1),
            (PINS.to_owned(), 2)
        ]
    );
    assert_eq!(keys.load().unwrap().records, [account("ben")]);
    assert_eq!(passwords.load().unwrap().records, [account("ben")]);
    assert_eq!(pins.load().unwrap().records.len(), 2);
    assert!(pins.get("pin-ben-0").unwrap().is_some());
    for (table, seen) in [&keys, &passwords].into_iter().zip(seen) {
        assert!(
            table.changes_since(seen).unwrap().is_some(),
            "the revision moved"
        );
    }
    assert!(pins.changes_since(pins_seen).unwrap().is_some());
    assert_eq!(other.remove_account(&["ana", "id-ana"]).unwrap().total(), 0);
    assert_eq!(other.remove_account(&[]).unwrap().total(), 0);
}

const OLD: &[u8] = b"the old key, thirty-two bytes long";
const NEW: &[u8] = b"the new key, thirty-two bytes long";

fn factor(name: &str) -> Factor {
    Factor {
        name: name.to_owned(),
        secret: "JBSWY3DPEHPK3PXP".to_owned(),
    }
}

/// A record as it is kept, read with no sealer.
#[derive(Debug, Clone, PartialEq, Eq, ToValue, FromValue)]
#[map(crate = ::coqui_access::guatiao)]
struct Kept {
    name: String,
    secret: String,
}

impl Keyed for Kept {
    fn key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

fn sealed(tables: &AccessTables, kind: &'static str, keys: &[&[u8]]) -> DbTable<Factor> {
    tables
        .table::<Factor>(kind)
        .sealed(Arc::new(Sealer::new(keys).unwrap()))
}

fn a_sealed_record_opens_only_in_its_place_and_follows_a_changed_key(db: &Db) {
    let tables = db.open();
    let factors = sealed(&tables, FACTORS, &[OLD]);
    factors.put(factor("ana")).unwrap();
    assert_eq!(factors.get("ana").unwrap(), Some(factor("ana")));
    let raw = tables.table::<Kept>(FACTORS);
    let kept = raw.get("ana").unwrap().unwrap();
    assert!(kept.secret.starts_with("aes256gcm1:"), "kept sealed");
    assert!(!kept.secret.contains("JBSWY3DPEHPK3PXP"));
    // Moved to another key, or another kind, it does not open.
    raw.put(Kept {
        name: "ben".to_owned(),
        ..kept.clone()
    })
    .unwrap();
    tables
        .table::<Kept>("test:other")
        .put(kept.clone())
        .unwrap();
    assert!(factors.get("ben").is_err());
    assert!(sealed(&tables, "test:other", &[OLD]).get("ana").is_err());
    assert_eq!(factors.load().unwrap().unreadable, ["ben"]);
    // A changed key opens what the old one sealed, and seals with the new one.
    let changed = sealed(&tables, FACTORS, &[NEW, OLD]);
    assert_eq!(changed.get("ana").unwrap(), Some(factor("ana")));
    changed
        .update_one("ana", &mut |current| {
            Ok(current.map(|held| Factor {
                secret: "KRSXG5CTMVRXEZLU".to_owned(),
                ..held.clone()
            }))
        })
        .unwrap();
    assert_eq!(
        sealed(&tables, FACTORS, &[NEW])
            .get("ana")
            .unwrap()
            .unwrap()
            .secret,
        "KRSXG5CTMVRXEZLU"
    );
    assert!(
        factors.get("ana").is_err(),
        "the old key alone no longer opens it"
    );
}

fn a_sealer_with_no_key_refuses_reads_and_writes(db: &Db) {
    let tables = db.open();
    sealed(&tables, FACTORS, &[OLD]).put(factor("ana")).unwrap();
    let none = sealed(&tables, FACTORS, &[]);
    assert!(matches!(
        none.put(factor("ben")),
        Err(SourceError::Unavailable(_))
    ));
    assert!(matches!(none.get("ana"), Err(SourceError::Unavailable(_))));
    assert!(matches!(none.load(), Err(SourceError::Unavailable(_))));
    assert_eq!(
        tables.table::<Kept>(FACTORS).load().unwrap().records.len(),
        1
    );
}

/// A row as tables made before the `account` column kept it.
#[derive(Debug, Clone, PartialEq, ToValue, FromValue, coqui_access::guatiao::Schema)]
#[map(crate = ::coqui_access::guatiao)]
struct OldRow {
    kind: String,
    key: String,
    #[map(default)]
    record: coqui_access::guatiao::Value,
}

#[derive(Debug, Clone, PartialEq, ToValue, FromValue, coqui_access::guatiao::Schema)]
#[map(crate = ::coqui_access::guatiao)]
struct OldRevision {
    kind: String,
    revision: i64,
}

on_both!(
    tables_made_before_the_account_column_gain_it_and_rows_go_by_their_key,
    of_account_and_remove_account_use_account_index_and_handle_unreadable,
    a_nul_in_a_key_or_an_account_is_refused_and_finds_nothing,
    mutate_removes_and_puts_atomically_and_rolls_back_on_failure,
);

fn tables_made_before_the_account_column_gain_it_and_rows_go_by_their_key(db: &Db) {
    use coqui_db::records::Table as RecordTable;

    let names = TableNames::default();
    let old_rows = RecordTable::new::<OldRow>(&names.records).key(&["kind", "key"]);
    let old = RecordSchema::builder("access_test", 1)
        .table(&old_rows)
        .table(&RecordTable::new::<OldRevision>(&names.revisions).key(&["kind"]))
        .build()
        .unwrap();
    {
        let store = Store::open(db.location.clone(), &old, Settings::default()).unwrap();
        store
            .write(|tx| {
                for name in ["ana", "ben"] {
                    tx.put(
                        &old_rows,
                        &OldRow {
                            kind: KEYS.to_owned(),
                            key: name.to_owned(),
                            record: account(name).to_value().unwrap(),
                        },
                    )?;
                }
                Ok::<_, coqui_db::Error>(())
            })
            .unwrap();
    }
    let schema = AccessTables::step_account(
        AccessTables::declare(RecordSchema::builder("access_test", 2), &names),
        &names,
        2,
    )
    .build()
    .unwrap();
    let store = Store::open(db.location.clone(), &schema, Settings::default()).unwrap();
    let tables = AccessTables::new(Arc::new(store), names);
    let keys = tables.table::<Account>(KEYS);
    assert_eq!(
        keys.load().unwrap().records,
        [account("ana"), account("ben")]
    );
    let removed = tables.remove_account(&["ana", "id-ana"]).unwrap();
    assert_eq!(removed.total(), 1);
    assert_eq!(keys.load().unwrap().records, [account("ben")]);
}

#[derive(Debug, Clone, PartialEq, Eq, ToValue, FromValue)]
#[map(crate = ::coqui_access::guatiao)]
struct StrayOwned {
    id: String,
    owner: String,
}

impl Keyed for StrayOwned {
    fn key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }

    fn account(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.owner))
    }
}

fn of_account_and_remove_account_use_account_index_and_handle_unreadable(db: &Db) {
    let tables = db.open();
    let pins = tables.table::<Pin>(PINS);
    let other_kind = tables.table::<Pin>("test:other_pins");
    let pin = |id: &str, account: &str| Pin {
        id: id.to_owned(),
        account: account.to_owned(),
    };
    pins.put(pin("p1", "id-ana")).unwrap();
    pins.put(pin("p2", "id-ana")).unwrap();
    pins.put(pin("p3", "id-ben")).unwrap();
    pins.put(pin("p4", "id-ana\nline")).unwrap();
    other_kind.put(pin("p9", "id-ana")).unwrap();

    // An unreadable row owned by id-ana and one owned by id-ben.
    let stray = tables.table::<StrayOwned>(PINS);
    stray
        .put(StrayOwned {
            id: "bad-ana".to_owned(),
            owner: "id-ana".to_owned(),
        })
        .unwrap();
    stray
        .put(StrayOwned {
            id: "bad-ben".to_owned(),
            owner: "id-ben".to_owned(),
        })
        .unwrap();

    assert_eq!(
        pins.of_account("id-ana").unwrap(),
        [pin("p1", "id-ana"), pin("p2", "id-ana")]
    );
    assert_eq!(pins.of_account("id-ben").unwrap(), [pin("p3", "id-ben")]);
    assert_eq!(
        pins.of_account("id-ana\nline").unwrap(),
        [pin("p4", "id-ana\nline")]
    );
    assert!(pins.of_account("nobody").unwrap().is_empty());

    let rev_before = pins.load().unwrap().revision;
    let other_rev_before = other_kind.load().unwrap().revision;
    assert_eq!(pins.remove_account("nobody").unwrap(), 0);
    assert_eq!(pins.load().unwrap().revision, rev_before);

    // Removes readable and unreadable rows for id-ana, leaving id-ben and other kinds.
    assert_eq!(pins.remove_account("id-ana").unwrap(), 3);
    assert_ne!(pins.load().unwrap().revision, rev_before);
    assert_eq!(other_kind.load().unwrap().revision, other_rev_before);
    assert!(pins.of_account("id-ana").unwrap().is_empty());
    assert_eq!(pins.get("bad-ana"), Ok(None));
    assert_eq!(pins.of_account("id-ben").unwrap(), [pin("p3", "id-ben")]);
    assert_eq!(pins.get("bad-ben"), Err(SourceError::Unreadable));
    assert_eq!(
        other_kind.of_account("id-ana").unwrap(),
        [pin("p9", "id-ana")]
    );
}

fn a_nul_in_a_key_or_an_account_is_refused_and_finds_nothing(db: &Db) {
    let tables = db.open();
    let pins = tables.table::<Pin>(PINS);
    let pin = |id: &str, account: &str| Pin {
        id: id.to_owned(),
        account: account.to_owned(),
    };
    pins.put(pin("p1", "ana")).unwrap();
    let before = pins.load().unwrap();

    for refused in [pin("p\0", "ana"), pin("p2", "ana\0")] {
        let invalid = |answer| matches!(answer, Err(SourceError::Invalid(_)));
        assert!(invalid(pins.put(refused.clone())));
        assert!(invalid(pins.put_new(refused.clone())));
        assert!(invalid(pins.replace(refused.clone())));
        assert!(invalid(pins.update(&mut |_| Ok(Some(refused.clone())))));
        assert!(invalid(
            pins.update_one(&refused.id, &mut |_| Ok(Some(refused.clone())))
        ));
    }
    assert_eq!(pins.get("p1\0"), Ok(None));
    assert_eq!(pins.remove("p1\0"), Ok(false));
    assert_eq!(pins.of_account("ana\0"), Ok(Vec::new()));
    assert_eq!(pins.remove_account("ana\0"), Ok(0));
    assert_eq!(tables.remove_account(&["ana\0"]).unwrap().total(), 0);
    assert_eq!(pins.load().unwrap(), before);
    assert_eq!(tables.remove_account(&["ana\0", "ana"]).unwrap().total(), 1);
}

fn mutate_removes_and_puts_atomically_and_rolls_back_on_failure(db: &Db) {
    let tables = db.open();
    let keys = tables.table::<Account>(KEYS);
    keys.put(account("ana")).unwrap();
    keys.put(account("ben")).unwrap();
    tables
        .table::<StrayOwned>(KEYS)
        .put(StrayOwned {
            id: "lost".to_owned(),
            owner: "id-lost".to_owned(),
        })
        .unwrap();
    let before = keys.load().unwrap().revision;

    // Removing an old record and putting a new one bumps revision once.
    keys.mutate(&mut |_| {
        Ok(coqui_access_kit::TableChange::replace_with(
            vec!["ana".to_owned()],
            vec![account("ana-renamed")],
        ))
    })
    .unwrap();
    let after = keys.load().unwrap();
    assert_eq!(after.revision.get(), before.get() + 1);
    assert_eq!(after.records, [account("ana-renamed"), account("ben")]);

    // A failure mid-mutate (putting over an unreadable row) rolls back the removal too.
    let err = keys
        .mutate(&mut |_| {
            Ok(coqui_access_kit::TableChange::replace_with(
                vec!["ben".to_owned()],
                vec![account("lost")],
            ))
        })
        .unwrap_err();
    assert_eq!(err, SourceError::Unreadable);
    let kept = keys.load().unwrap();
    assert_eq!(kept.revision, after.revision);
    assert_eq!(kept.records, [account("ana-renamed"), account("ben")]);
}

fn records_of_several_kinds_change_together_or_not_at_all(db: &Db) {
    let tables = db.open();
    let keys = tables.table::<Account>(KEYS);
    let passwords = tables.table::<Account>(PASSWORDS);
    let factors = sealed(&tables, FACTORS, &[OLD]);
    let revisions = || {
        [
            keys.load().unwrap().revision.get(),
            passwords.load().unwrap().revision.get(),
            factors.load().unwrap().revision.get(),
        ]
    };
    let answer = tables.change(|change| {
        change.put_new(&keys, &account("ana"))?;
        change.put(&keys, &account("ben"))?;
        change.put(&factors, &factor("ana"))?;
        assert_eq!(change.get(&keys, "ana")?, Some(account("ana")));
        assert_eq!(change.get(&factors, "ana")?, Some(factor("ana")));
        assert_eq!(change.get(&passwords, "ana")?, None);
        Ok(7)
    });
    assert_eq!(answer, Ok(7));
    assert_eq!(revisions(), [1, 0, 1], "once for each kind that changed");
    assert_eq!(
        keys.load().unwrap().records,
        [account("ana"), account("ben")]
    );
    let kept = tables.table::<Kept>(FACTORS).get("ana").unwrap().unwrap();
    assert!(kept.secret.starts_with("aes256gcm1:"), "kept sealed");

    // One operation refused, or an error of the host's own: none of the rest is kept.
    let refused = tables.change(|change| {
        change.put(&passwords, &account("cat"))?;
        assert!(change.remove(&keys, "ben")?);
        change.put(&factors, &factor("cat"))?;
        change.put_new(&keys, &account("ana"))
    });
    assert_eq!(refused, Err(SourceError::Taken));
    let stopped: Result<(), _> = tables.change(|change| {
        change.put(&passwords, &account("cat"))?;
        Err(SourceError::invalid("the host stops"))
    });
    assert_eq!(stopped, Err(SourceError::invalid("the host stops")));
    assert_eq!(revisions(), [1, 0, 1]);
    assert_eq!(
        keys.load().unwrap().records,
        [account("ana"), account("ben")]
    );
    assert!(passwords.load().unwrap().records.is_empty());
    assert_eq!(factors.get("cat").unwrap(), None);

    // A refusal the host goes on from wrote nothing by itself.
    tables
        .change(|change| {
            assert_eq!(
                change.put_new(&keys, &account("ana")),
                Err(SourceError::Taken)
            );
            change.put(&passwords, &account("cat"))
        })
        .unwrap();
    assert_eq!(revisions(), [1, 1, 1]);

    // What changes nothing moves no revision.
    tables
        .change(|change| {
            change.put(&keys, &account("ana"))?;
            assert!(!change.remove(&passwords, "nobody")?);
            Ok(())
        })
        .unwrap();
    assert_eq!(revisions(), [1, 1, 1]);
}

fn a_change_of_several_kinds_keeps_each_tables_checks(db: &Db) {
    let tables = db.open();
    let keys = tables.table::<Account>(KEYS).apart_from(&[PASSWORDS]);
    let passwords = tables.table::<Account>(PASSWORDS).apart_from(&[KEYS]);
    let pins = tables.table::<Pin>(PINS);

    // Apart from what the same change wrote.
    let both = tables.change(|change| {
        change.put(&keys, &account("ana"))?;
        change.put(&passwords, &account("ana"))
    });
    assert_eq!(both, Err(SourceError::Taken));
    assert!(keys.load().unwrap().records.is_empty());

    let nul = tables.change(|change| {
        change.put(
            &pins,
            &Pin {
                id: "p1".to_owned(),
                account: "ana\0".to_owned(),
            },
        )
    });
    assert!(matches!(nul, Err(SourceError::Invalid(_))));

    let no_key = sealed(&tables, FACTORS, &[]);
    let unsealed = tables.change(|change| {
        change.put(&keys, &account("ana"))?;
        change.put(&no_key, &factor("ana"))
    });
    assert!(matches!(unsealed, Err(SourceError::Unavailable(_))));
    assert!(keys.load().unwrap().records.is_empty());

    // An unreadable record is never written over, only removed first.
    tables
        .table::<Stray>(KEYS)
        .put(Stray {
            name: "bad".to_owned(),
        })
        .unwrap();
    let over = tables.change(|change| change.put(&keys, &account("bad")));
    assert_eq!(over, Err(SourceError::Unreadable));
    let read = tables.change(|change| change.get(&keys, "bad"));
    assert_eq!(read, Err(SourceError::Unreadable));
    tables
        .change(|change| {
            assert!(change.remove(&keys, "bad")?);
            change.put_new(&keys, &account("bad"))
        })
        .unwrap();
    assert_eq!(keys.get("bad").unwrap(), Some(account("bad")));

    // A table of another store or of other names is not written through this one.
    let other = db.open().table::<Account>(KEYS);
    let foreign = tables.change(|change| change.put(&other, &account("eve")));
    assert!(
        matches!(foreign, Err(SourceError::Invalid(_))),
        "{foreign:?}"
    );
    assert_eq!(keys.get("eve").unwrap(), None);
}

fn accounts_and_sessions_are_carried_over_in_one_change(db: &Db) {
    let tables = db.open();
    let accounts = tables.table::<Account>(KEYS);
    let held = Arc::new(tables.table::<SessionRecord>("test:sessions"));
    let sessions = Sessions::new(held.clone(), SessionLimits::DEFAULT).unwrap();
    let token = "a token made elsewhere, of many random bits";
    let digest: [u8; 32] = sha2::Sha256::digest(token.as_bytes()).into();
    let now = coqui_access_kit::unix_now();
    let record = sessions
        .import_record(
            digest,
            SignedIn::new("ana", Vec::new()),
            now - 10,
            now,
            None,
        )
        .unwrap();
    let carry = |name: &str| {
        tables.change(|change| {
            change.put(&accounts, &account("ana"))?;
            match change.put_new(&held, &record) {
                Ok(()) | Err(SourceError::Taken) => {}
                Err(other) => return Err(other),
            }
            change.put_new(&accounts, &account(name))
        })
    };
    assert_eq!(carry("ana"), Err(SourceError::Taken));
    assert!(matches!(sessions.check(token).unwrap(), Checked::Gone));
    carry("ben").unwrap();
    assert!(matches!(sessions.check(token).unwrap(), Checked::Stands(_)));
    carry("cat").unwrap();
    assert_eq!(sessions.list("ana").unwrap().len(), 1);
}

/// On PostgreSQL the counters a change holds from its start are what keeps this; SQLite has one
/// writer at a time whatever is held.
fn changes_at_once_keep_kinds_apart(db: &Db) {
    let (one, two) = (db.open(), db.open());
    let inside = AtomicUsize::new(0);
    let create = |tables: &AccessTables, kind: &'static str, apart: &'static str| {
        let table = tables.table::<Account>(kind).apart_from(&[apart]);
        tables.change(|change| {
            // Gives the other change the time to be inside too, which it must not manage.
            inside.fetch_add(1, Ordering::SeqCst);
            let since = Instant::now();
            while inside.load(Ordering::SeqCst) < 2 && since.elapsed() < Duration::from_millis(500)
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            change.put_new(&table, &account("ana"))
        })
    };
    let answers = std::thread::scope(|scope| {
        let keys = scope.spawn(|| create(&one, KEYS, PASSWORDS));
        let passwords = scope.spawn(|| create(&two, PASSWORDS, KEYS));
        [keys.join().unwrap(), passwords.join().unwrap()]
    });
    assert_eq!(answers.iter().filter(|answer| answer.is_ok()).count(), 1);
    assert!(answers.contains(&Err(SourceError::Taken)), "{answers:?}");
}
