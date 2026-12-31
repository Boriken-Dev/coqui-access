//! Ownership, `only`, `claim`, `owned_only`, `waits`, `max_pins(0)`, `owner_of`, two-pin
//! owner conflicts, last-pin removal, unreadable records, and concurrent races for
//! `coqui-access-mtls`.

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use coqui_access::error::{is_disabled, is_full, is_others, is_unowned, is_unreadable};
use coqui_access::guatiao::Status;
use coqui_access::guatiao::{FromValue, ToValue};
use coqui_access::{
    AccountPut, Accounts, Attempt, Authenticator, Directory, Lookup, Person, Verdict,
};
use coqui_access_kit::db::{AccessTables, TableNames};
use coqui_access_kit::pins::{PinCheck, PinSet, PinSource};
use coqui_access_kit::{Keyed, MemoryTable, Mutate, Snapshot, SourceError, Table, UpdateOne};
use coqui_access_mtls::{MtlsAccounts, PeerRecord, Pin};
use coqui_db::records::{RecordSchema, Store};
use coqui_db::testing::TestSchema;
use coqui_db::{Location, Settings};
use coqui_peer_tls::Identity;
use rcgen::{CertificateParams, DnType, KeyPair};

const POSTGRES: &str = "COQUI_ACCESS_TEST_POSTGRES_URL";

enum Backend {
    Memory,
    Sqlite {
        _dir: tempfile::TempDir,
        tables: Box<AccessTables>,
    },
}

impl Backend {
    fn memory() -> Self {
        Self::Memory
    }

    fn sqlite() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let schema = AccessTables::declare(
            RecordSchema::builder("mtls_owners_test", 1),
            &TableNames::default(),
        )
        .build()
        .unwrap();
        let store = Store::open(
            Location::file(&dir.path().join("access.db")),
            &schema,
            Settings::default(),
        )
        .unwrap();
        Self::Sqlite {
            _dir: dir,
            tables: Box::new(AccessTables::new(Arc::new(store), TableNames::default())),
        }
    }

    fn table(&self, kind: &'static str) -> Arc<dyn Table<PeerRecord>> {
        match self {
            Self::Memory => Arc::new(MemoryTable::new()),
            Self::Sqlite { tables, .. } => Arc::new(tables.table::<PeerRecord>(kind)),
        }
    }
}

fn fp() -> String {
    Identity::generate().unwrap().fingerprint().canonical()
}

fn cert_attempt(fp: &str) -> Attempt {
    Attempt {
        secure: Some(true),
        certificate: Some(fp.to_owned()),
        peer: Some("192.0.2.7:4000".to_owned()),
        ..Attempt::default()
    }
}

fn enrol_put(name: &str, pin: &str, owner: Option<&str>) -> AccountPut {
    AccountPut {
        name: name.to_owned(),
        secret: Some(pin.to_owned()),
        owner: owner.map(str::to_owned),
        ..AccountPut::default()
    }
}

fn put_rules_for(backend: &Backend) {
    let peers = MtlsAccounts::builder()
        .table(backend.table("test:mtls_rules"))
        .build()
        .unwrap();

    let p_a1 = fp();
    let p_a2 = fp();
    let p_b1 = fp();
    let p_leg = fp();
    let p_other = fp();

    // 1. Enrolling with owner over nobody's makes it theirs; AccountInfo::id stays random.
    peers.put(enrol_put("alice", &p_a1, Some("o1"))).unwrap();
    let listed = peers.accounts().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].owner.as_deref(), Some("o1"));
    assert_ne!(listed[0].id, "o1");
    assert_ne!(listed[0].id, "alice");
    let orig_id = listed[0].id.clone();

    let Verdict::Valid(lookup) = peers.authenticate(cert_attempt(&p_a1)).unwrap() else {
        panic!("alice should authenticate");
    };
    assert_eq!(lookup.owner.as_deref(), Some("o1"));
    assert_eq!(lookup.value, orig_id);

    // 2. Enrolling with same owner at same name adds another pin and keeps id.
    peers.put(enrol_put("alice", &p_a2, Some("o1"))).unwrap();
    assert_eq!(peers.accounts().unwrap()[0].id, orig_id);

    // 3. Enrolling without owner over owned record is `unowned`, and leaves record untouched.
    let err = peers.put(enrol_put("alice", &p_other, None)).unwrap_err();
    assert!(is_unowned(&err), "{err:?}");
    assert_eq!(
        peers.authenticate(cert_attempt(&p_other)).unwrap(),
        Verdict::Unknown
    );

    // 4. Renamed account: enrolling with same owner under new name moves the one record in one write.
    let p_a3 = fp();
    peers.put(enrol_put("alicia", &p_a3, Some("o1"))).unwrap();
    let listed = peers.accounts().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "alicia");
    assert_eq!(listed[0].owner.as_deref(), Some("o1"));
    assert_eq!(listed[0].id, orig_id);
    for p in [&p_a1, &p_a2, &p_a3] {
        assert!(matches!(
            peers.authenticate(cert_attempt(p)).unwrap(),
            Verdict::Valid(_)
        ));
    }

    // 5. Taking away or changing with owner: NOT_FOUND when record under that name is not theirs.
    let err = peers
        .put(AccountPut {
            name: "alicia".to_owned(),
            owner: Some("o2".to_owned()),
            disabled: Some(true),
            ..AccountPut::default()
        })
        .unwrap_err();
    assert_eq!(err.status, Status::GUATIAO_ERR_NOT_FOUND);
    let err = peers
        .put(AccountPut {
            name: "alicia".to_owned(),
            owner: Some("o2".to_owned()),
            secret: Some(format!("remove:{p_a1}")),
            ..AccountPut::default()
        })
        .unwrap_err();
    assert_eq!(err.status, Status::GUATIAO_ERR_NOT_FOUND);

    // Taking away or changing with their own owner succeeds; without owner (admin) succeeds too.
    peers
        .put(AccountPut {
            name: "alicia".to_owned(),
            owner: Some("o1".to_owned()),
            groups: Some(vec!["staff".to_owned()]),
            ..AccountPut::default()
        })
        .unwrap();
    peers
        .put(AccountPut {
            name: "alicia".to_owned(),
            owner: None,
            groups: Some(vec!["admins".to_owned()]),
            ..AccountPut::default()
        })
        .unwrap();
    assert_eq!(peers.accounts().unwrap()[0].groups, ["admins"]);

    // 6. Enrolling with a new owner over a gone owner's disabled record replaces it whole.
    peers
        .put(AccountPut {
            name: "alicia".to_owned(),
            disabled: Some(true),
            ..AccountPut::default()
        })
        .unwrap();
    // Same owner cannot enrol while disabled; disabled is not lifted.
    let err = peers
        .put(enrol_put("alicia", &p_other, Some("o1")))
        .unwrap_err();
    assert!(is_disabled(&err), "{err:?}");
    assert_eq!(peers.accounts().unwrap()[0].disabled, Some(true));

    // Another owner (account of same name) takes its place whole, lifting disabling and old pins.
    peers.put(enrol_put("alicia", &p_b1, Some("o2"))).unwrap();
    let listed = peers.accounts().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].owner.as_deref(), Some("o2"));
    assert_eq!(listed[0].disabled, Some(false));
    assert_ne!(listed[0].id, orig_id);
    assert!(listed[0].groups.is_empty());
    // Old owner's credentials no longer open the new account!
    for p in [&p_a1, &p_a2, &p_a3] {
        assert_eq!(
            peers.authenticate(cert_attempt(p)).unwrap(),
            Verdict::Unknown
        );
    }
    assert!(matches!(
        peers.authenticate(cert_attempt(&p_b1)).unwrap(),
        Verdict::Valid(l) if l.owner.as_deref() == Some("o2")
    ));

    // 7. Ownerless record: enrolling without owner works; enrolling with owner is `unowned`.
    peers.put(enrol_put("legacy", &p_leg, None)).unwrap();
    let err = peers
        .put(enrol_put("legacy", &p_other, Some("o3")))
        .unwrap_err();
    assert!(is_unowned(&err), "{err:?}");
    assert!(matches!(
        peers.authenticate(cert_attempt(&p_leg)).unwrap(),
        Verdict::Valid(l) if l.owner.is_none()
    ));
    // Same ownerless record disabled cannot be enrolled without owner either.
    peers
        .put(AccountPut {
            name: "legacy".to_owned(),
            disabled: Some(true),
            ..AccountPut::default()
        })
        .unwrap();
    let err = peers.put(enrol_put("legacy", &p_other, None)).unwrap_err();
    assert!(is_disabled(&err), "{err:?}");
    peers
        .put(AccountPut {
            name: "legacy".to_owned(),
            disabled: Some(false),
            ..AccountPut::default()
        })
        .unwrap();

    // 8. `claim` in all four cases: missing, unowned, same owner, another owner.
    let err = peers
        .put(AccountPut {
            name: "nobody".to_owned(),
            owner: Some("o3".to_owned()),
            claim: true,
            ..AccountPut::default()
        })
        .unwrap_err();
    assert_eq!(err.status, Status::GUATIAO_ERR_NOT_FOUND);

    peers
        .put(AccountPut {
            name: "legacy".to_owned(),
            owner: Some("o3".to_owned()),
            claim: true,
            ..AccountPut::default()
        })
        .unwrap();
    // Same owner claim is a no-op.
    peers
        .put(AccountPut {
            name: "legacy".to_owned(),
            owner: Some("o3".to_owned()),
            claim: true,
            ..AccountPut::default()
        })
        .unwrap();
    // Another owner claim is `others`.
    let err = peers
        .put(AccountPut {
            name: "legacy".to_owned(),
            owner: Some("o4".to_owned()),
            claim: true,
            ..AccountPut::default()
        })
        .unwrap_err();
    assert!(is_others(&err), "{err:?}");
}

#[test]
fn put_rules_hold_on_memory_and_sqlite() {
    put_rules_for(&Backend::memory());
    put_rules_for(&Backend::sqlite());
}

#[test]
fn recreating_same_name_without_owner_would_open_it_but_with_owner_does_not() {
    let peers = MtlsAccounts::builder().build().unwrap();
    let cert_old = fp();
    let cert_new = fp();

    // Without owner: removing and recreating under "alice" by hand, or using the same name:
    // if an ownerless record is replaced only by name, PinSource::check only knew "alice".
    peers.put(enrol_put("alice", &cert_old, None)).unwrap();
    let person_new = Person {
        id: "user-2".to_owned(),
        name: "alice".to_owned(),
        ..Person::default()
    };
    let mut pins_old = PinSet::default();
    pins_old.fingerprint = Some(cert_old.clone());
    // Without owner on the record, PinSource::check matched by name "alice" even for user-2!
    assert_eq!(
        peers.check(&person_new, &pins_old).unwrap(),
        PinCheck::Holds
    );

    // With owners: user-1 enrols cert_old under "alice", then user-2 exists as "alice".
    peers.remove("alice".to_owned()).unwrap();
    peers
        .put(enrol_put("alice", &cert_old, Some("user-1")))
        .unwrap();
    assert_eq!(
        peers.check(&person_new, &pins_old).unwrap(),
        PinCheck::Absent,
        "old user's cert must not open new user of the same name"
    );
    // And when user-2 enrols cert_new under "alice", cert_old no longer signs in at all.
    peers
        .put(enrol_put("alice", &cert_new, Some("user-2")))
        .unwrap();
    assert_eq!(
        peers.authenticate(cert_attempt(&cert_old)).unwrap(),
        Verdict::Unknown
    );
    assert!(matches!(
        peers.authenticate(cert_attempt(&cert_new)).unwrap(),
        Verdict::Valid(l) if l.owner.as_deref() == Some("user-2")
    ));
}

#[test]
fn only_replaces_in_one_write_and_failing_table_leaves_what_was_held() {
    struct FailingWrite {
        inner: MemoryTable<PeerRecord>,
        fail: AtomicBool,
    }
    impl Table<PeerRecord> for FailingWrite {
        fn load(&self) -> Result<Snapshot<PeerRecord>, SourceError> {
            self.inner.load()
        }
        fn put(&self, record: PeerRecord) -> Result<(), SourceError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(SourceError::unavailable("disk full"));
            }
            self.inner.put(record)
        }
        fn remove(&self, key: &str) -> Result<bool, SourceError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(SourceError::unavailable("disk full"));
            }
            self.inner.remove(key)
        }
        fn update_one(
            &self,
            key: &str,
            make: &mut UpdateOne<'_, PeerRecord>,
        ) -> Result<(), SourceError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(SourceError::unavailable("disk full"));
            }
            self.inner.update_one(key, make)
        }
        fn mutate(&self, make: &mut Mutate<'_, PeerRecord>) -> Result<(), SourceError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(SourceError::unavailable("disk full"));
            }
            self.inner.mutate(make)
        }
    }

    let table = Arc::new(FailingWrite {
        inner: MemoryTable::new(),
        fail: AtomicBool::new(false),
    });
    let peers = MtlsAccounts::builder()
        .table(table.clone())
        .build()
        .unwrap();
    let p1 = fp();
    let p2 = fp();
    let p3 = fp();
    peers.put(enrol_put("alice", &p1, Some("o1"))).unwrap();
    peers.put(enrol_put("alice", &p2, Some("o1"))).unwrap();

    // Failing write leaves both p1 and p2 intact.
    table.fail.store(true, Ordering::SeqCst);
    assert!(
        peers
            .put(AccountPut {
                only: true,
                ..enrol_put("alicia", &p3, Some("o1"))
            })
            .is_err()
    );
    table.fail.store(false, Ordering::SeqCst);
    assert_eq!(peers.accounts().unwrap()[0].name, "alice");
    assert!(matches!(
        peers.authenticate(cert_attempt(&p1)).unwrap(),
        Verdict::Valid(_)
    ));
    assert!(matches!(
        peers.authenticate(cert_attempt(&p2)).unwrap(),
        Verdict::Valid(_)
    ));

    // Succeeding `only` replaces p1 and p2 with p3 and moves to "alicia" in one write.
    let before = table.load().unwrap().revision;
    peers
        .put(AccountPut {
            only: true,
            ..enrol_put("alicia", &p3, Some("o1"))
        })
        .unwrap();
    assert_eq!(table.load().unwrap().revision.get(), before.get() + 1);
    assert_eq!(peers.accounts().unwrap().len(), 1);
    assert_eq!(peers.accounts().unwrap()[0].name, "alicia");
    assert_eq!(
        peers.authenticate(cert_attempt(&p1)).unwrap(),
        Verdict::Unknown
    );
    assert_eq!(
        peers.authenticate(cert_attempt(&p2)).unwrap(),
        Verdict::Unknown
    );
    assert!(matches!(
        peers.authenticate(cert_attempt(&p3)).unwrap(),
        Verdict::Valid(_)
    ));
}

#[test]
fn only_replaces_an_unowned_peers_certificates_in_one_write() {
    let table = Arc::new(MemoryTable::new());
    let peers = MtlsAccounts::builder()
        .table(table.clone())
        .build()
        .unwrap();
    let first = fp();
    let second = fp();
    let replacement = fp();
    peers
        .put(AccountPut {
            groups: Some(vec!["operators".to_owned()]),
            ..enrol_put("alice", &first, None)
        })
        .unwrap();
    peers.put(enrol_put("alice", &second, None)).unwrap();
    let before = table.load().unwrap();
    assert_eq!(before.records.len(), 1);
    let original = &before.records[0];
    assert_eq!(original.certificate.as_deref(), Some(first.as_str()));
    assert_eq!(original.pins.len(), 1);
    assert_eq!(original.pins[0].value, second);

    peers
        .put(AccountPut {
            only: true,
            ..enrol_put("alice", &replacement, None)
        })
        .unwrap();

    let after = table.load().unwrap();
    assert_eq!(after.revision.get(), before.revision.get() + 1);
    assert_eq!(after.records.len(), 1);
    let peer = &after.records[0];
    assert_eq!(peer.name, "alice");
    assert_eq!(peer.owner, None);
    assert_eq!(peer.id, original.id);
    assert_eq!(peer.groups, ["operators"]);
    assert_eq!(peer.certificate.as_deref(), Some(replacement.as_str()));
    assert!(peer.pins.is_empty());
}

#[test]
fn remove_last_pin_takes_record_leaves_disabled_and_races_do_not_lose_new_pin() {
    let peers = MtlsAccounts::builder().build().unwrap();
    let p1 = fp();
    peers.put(enrol_put("alice", &p1, Some("o1"))).unwrap();
    peers
        .put(AccountPut {
            name: "alice".to_owned(),
            secret: Some(format!("remove:{p1}")),
            owner: Some("o1".to_owned()),
            ..AccountPut::default()
        })
        .unwrap();
    assert!(peers.accounts().unwrap().is_empty());

    // Disabled record stays with no pin.
    let p2 = fp();
    peers.put(enrol_put("bob", &p2, Some("o2"))).unwrap();
    peers
        .put(AccountPut {
            name: "bob".to_owned(),
            disabled: Some(true),
            ..AccountPut::default()
        })
        .unwrap();
    peers
        .put(AccountPut {
            name: "bob".to_owned(),
            secret: Some(format!("remove:{p2}")),
            owner: Some("o2".to_owned()),
            ..AccountPut::default()
        })
        .unwrap();
    let bob = peers.accounts().unwrap();
    assert_eq!(bob.len(), 1);
    assert_eq!(bob[0].name, "bob");
    assert_eq!(bob[0].disabled, Some(true));
    assert_eq!(
        peers.authenticate(cert_attempt(&p2)).unwrap(),
        Verdict::Unknown
    );

    // Concurrent remove of last pin vs enrol of a new pin: new pin is never lost.
    for _ in 0..50 {
        let table = Arc::new(MemoryTable::new());
        let a = Arc::new(
            MtlsAccounts::builder()
                .table(table.clone())
                .build()
                .unwrap(),
        );
        let b = Arc::new(MtlsAccounts::builder().table(table).build().unwrap());
        let old = fp();
        let new = fp();
        a.put(enrol_put("carol", &old, Some("o3"))).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let t1 = {
            let a = a.clone();
            let barrier = barrier.clone();
            let old = old.clone();
            std::thread::spawn(move || {
                barrier.wait();
                a.put(AccountPut {
                    name: "carol".to_owned(),
                    secret: Some(format!("remove:{old}")),
                    owner: Some("o3".to_owned()),
                    ..AccountPut::default()
                })
            })
        };
        let t2 = {
            let b = b.clone();
            let barrier = barrier.clone();
            let new = new.clone();
            std::thread::spawn(move || {
                barrier.wait();
                b.put(enrol_put("carol", &new, Some("o3")))
            })
        };
        t1.join().unwrap().unwrap();
        t2.join().unwrap().unwrap();
        assert!(matches!(
            a.authenticate(cert_attempt(&new)).unwrap(),
            Verdict::Valid(_)
        ));
    }
}

fn race_two_providers(
    mut make_tables: impl FnMut() -> (Arc<dyn Table<PeerRecord>>, Arc<dyn Table<PeerRecord>>),
    rounds: usize,
) {
    for _ in 0..rounds {
        let (t1, t2) = make_tables();
        let p1 = Arc::new(MtlsAccounts::builder().table(t1).build().unwrap());
        let p2 = Arc::new(MtlsAccounts::builder().table(t2).build().unwrap());
        let cert = fp();
        let barrier = Arc::new(Barrier::new(2));
        let h1 = {
            let p1 = p1.clone();
            let barrier = barrier.clone();
            let cert = cert.clone();
            std::thread::spawn(move || {
                barrier.wait();
                p1.put(enrol_put("alice", &cert, Some("o1")))
            })
        };
        let h2 = {
            let p2 = p2.clone();
            let barrier = barrier.clone();
            let cert = cert.clone();
            std::thread::spawn(move || {
                barrier.wait();
                p2.put(enrol_put("bob", &cert, Some("o2")))
            })
        };
        let r1 = h1.join().unwrap();
        let r2 = h2.join().unwrap();
        match (r1, r2) {
            (Ok(_), Err(e)) | (Err(e), Ok(_)) => assert!(is_others(&e), "{e:?}"),
            other => panic!("expected one Ok and one others(), got {other:?}"),
        }
    }
}

#[test]
fn racing_enrolments_of_one_cert_across_two_providers_give_one_ok_and_one_others() {
    race_two_providers(
        || {
            let shared = Arc::new(MemoryTable::new());
            (shared.clone(), shared)
        },
        40,
    );
    let dir = tempfile::tempdir().unwrap();
    let loc = Location::file(&dir.path().join("race.db"));
    let schema = AccessTables::declare(
        RecordSchema::builder("mtls_race", 1),
        &TableNames::default(),
    )
    .build()
    .unwrap();
    let mut round = 0usize;
    race_two_providers(
        || {
            round += 1;
            let kind: &'static str = Box::leak(format!("test:race_{round}").into_boxed_str());
            let s1 = Store::open(loc.clone(), &schema, Settings::default()).unwrap();
            let s2 = Store::open(loc.clone(), &schema, Settings::default()).unwrap();
            let a1 = AccessTables::new(Arc::new(s1), TableNames::default()).table(kind);
            let a2 = AccessTables::new(Arc::new(s2), TableNames::default()).table(kind);
            (Arc::new(a1), Arc::new(a2))
        },
        20,
    );
}

#[test]
#[ignore = "PostgreSQL: set COQUI_ACCESS_TEST_POSTGRES_URL and pass --ignored"]
fn racing_enrolments_of_one_cert_across_two_providers_on_postgres() {
    let server = std::env::var(POSTGRES)
        .unwrap_or_else(|_| panic!("{POSTGRES} names no PostgreSQL server for this test"));
    let test_schema = TestSchema::create(&server).unwrap();
    let loc = test_schema.location();
    let schema = AccessTables::declare(
        RecordSchema::builder("mtls_pg_race", 1),
        &TableNames::default(),
    )
    .build()
    .unwrap();
    let mut round = 0usize;
    race_two_providers(
        || {
            round += 1;
            let kind: &'static str = Box::leak(format!("test:pg_race_{round}").into_boxed_str());
            let s1 = Store::open(loc.clone(), &schema, Settings::default()).unwrap();
            let s2 = Store::open(loc.clone(), &schema, Settings::default()).unwrap();
            let a1 = AccessTables::new(Arc::new(s1), TableNames::default()).table(kind);
            let a2 = AccessTables::new(Arc::new(s2), TableNames::default()).table(kind);
            (Arc::new(a1), Arc::new(a2))
        },
        20,
    );
}

#[test]
fn owned_only_waits_max_pins_zero_owner_of_and_two_owner_cert_conflict() {
    // owned_only
    let peers = MtlsAccounts::builder().owned_only(true).build().unwrap();
    let p_unowned = fp();
    let p_owned = fp();
    peers.put(enrol_put("legacy", &p_unowned, None)).unwrap();
    peers.put(enrol_put("alice", &p_owned, Some("o1"))).unwrap();
    assert_eq!(
        peers.authenticate(cert_attempt(&p_unowned)).unwrap(),
        Verdict::Invalid
    );
    assert!(
        peers
            .lookup(Lookup {
                by: "name".to_owned(),
                value: "legacy".to_owned(),
                ..Lookup::default()
            })
            .unwrap()
            .is_none()
    );
    let mut ps = PinSet::default();
    ps.fingerprint = Some(p_unowned.clone());
    assert_eq!(
        peers
            .check(
                &Person {
                    name: "legacy".to_owned(),
                    ..Person::default()
                },
                &ps
            )
            .unwrap(),
        PinCheck::Absent
    );
    assert!(matches!(
        peers.authenticate(cert_attempt(&p_owned)).unwrap(),
        Verdict::Valid(_)
    ));

    // owner_of
    let custom = MtlsAccounts::builder()
        .owner_of(|person| person.owner.clone().unwrap_or_else(|| person.id.clone()))
        .build()
        .unwrap();
    let cert = fp();
    custom
        .put(enrol_put("alice", &cert, Some("uuid:111")))
        .unwrap();
    let mut pin_set = PinSet::default();
    pin_set.fingerprint = Some(cert.clone());
    assert_eq!(
        custom
            .check(
                &Person {
                    id: "cn=alice".to_owned(),
                    name: "alice".to_owned(),
                    owner: Some("uuid:111".to_owned()),
                    ..Person::default()
                },
                &pin_set
            )
            .unwrap(),
        PinCheck::Holds
    );
    assert_eq!(
        custom
            .check(
                &Person {
                    id: "cn=alice".to_owned(),
                    name: "alice".to_owned(),
                    owner: Some("uuid:222".to_owned()),
                    ..Person::default()
                },
                &pin_set
            )
            .unwrap(),
        PinCheck::Absent
    );

    // waits: expires after duration
    let clock = Arc::new(AtomicI64::new(1_000));
    let reader = clock.clone();
    let waiting_peers = MtlsAccounts::builder()
        .waits(Duration::from_secs(30))
        .clock(move || reader.load(Ordering::SeqCst))
        .build()
        .unwrap();
    waiting_peers.authenticate(cert_attempt(&fp())).unwrap();
    assert_eq!(waiting_peers.waiting().unwrap().len(), 1);
    clock.store(1_031, Ordering::SeqCst);
    assert!(waiting_peers.waiting().unwrap().is_empty());

    let no_wait = MtlsAccounts::builder()
        .waits(Duration::ZERO)
        .build()
        .unwrap();
    no_wait.authenticate(cert_attempt(&fp())).unwrap();
    assert!(no_wait.waiting().unwrap().is_empty());

    // max_pins 0: builds and refuses enrolment with `full()`
    let zero = MtlsAccounts::builder().max_pins(0).build().unwrap();
    let err = zero.put(enrol_put("alice", &fp(), Some("o1"))).unwrap_err();
    assert!(is_full(&err), "{err:?}");

    // A certificate that finds two owners through a fingerprint and a key is Invalid.
    let kp = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, "dual-pin");
    let der = params.self_signed(&kp).unwrap().der().to_vec();
    let fp_pin = Identity::generate().unwrap();
    let _ = fp_pin;
    let leaf_fp = coqui_peer_tls::PeerId::of(&der).canonical();
    let key_pin = Pin::key_of_certificate(&der).unwrap().text();
    let dual = MtlsAccounts::builder().build().unwrap();
    dual.put(enrol_put("alice", &leaf_fp, Some("o1"))).unwrap();
    dual.put(enrol_put("bob", &key_pin, Some("o2"))).unwrap();
    let attempt = Attempt {
        secure: Some(true),
        certificates: Some(vec![der.into()]),
        ..Attempt::default()
    };
    assert_eq!(dual.authenticate(attempt).unwrap(), Verdict::Invalid);
}

#[test]
fn unreadable_record_stops_enrolling_with_unreadable_and_remove_account_cleans_by_owner() {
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

    let backend = Backend::sqlite();
    let tables = match &backend {
        Backend::Sqlite { tables, .. } => tables,
        Backend::Memory => unreachable!(),
    };
    let peers = MtlsAccounts::builder()
        .table(Arc::new(tables.table::<PeerRecord>("test:mtls_unreadable")))
        .build()
        .unwrap();
    let p_good = fp();
    peers
        .put(enrol_put("alice", &p_good, Some("owner-alice")))
        .unwrap();
    tables
        .table::<Stray>("test:mtls_unreadable")
        .put(Stray {
            name: "lost".to_owned(),
        })
        .unwrap();

    // Enrolling a newcomer is `unreadable`.
    let err = peers
        .put(enrol_put("bob", &fp(), Some("owner-bob")))
        .unwrap_err();
    assert!(is_unreadable(&err), "{err:?}");

    // Readable record still signs in; accounts() lists both; remove takes unreadable.
    assert!(matches!(
        peers.authenticate(cert_attempt(&p_good)).unwrap(),
        Verdict::Valid(_)
    ));
    assert_eq!(peers.accounts().unwrap().len(), 2);
    peers.remove("lost".to_owned()).unwrap();
    assert_eq!(peers.accounts().unwrap().len(), 1);

    // AccessTables::remove_account removes by owner even if renamed or unrelated to key.
    let removed = tables.remove_account(&["owner-alice"]).unwrap();
    assert_eq!(removed.total(), 1);
    assert!(peers.accounts().unwrap().is_empty());
}

#[test]
fn an_account_made_again_takes_its_own_card_and_nobody_elses() {
    for backend in [Backend::memory(), Backend::sqlite()] {
        let peers = MtlsAccounts::builder()
            .table(backend.table("test:mtls_again"))
            .build()
            .unwrap();
        let (card, other) = (fp(), fp());
        let owner_of = |pin: &str| match peers.authenticate(cert_attempt(pin)).unwrap() {
            Verdict::Valid(lookup) => lookup.owner,
            _ => None,
        };
        // The record that holds the card is the one that gives way.
        peers.put(enrol_put("ana", &card, Some("o1"))).unwrap();
        peers.put(enrol_put("ana", &card, Some("o2"))).unwrap();
        assert_eq!(owner_of(&card).as_deref(), Some("o2"));
        assert_eq!(peers.accounts().unwrap().len(), 1);
        let refused = peers.put(enrol_put("ben", &card, Some("o3"))).unwrap_err();
        assert!(is_others(&refused), "{refused:?}");

        // The same for somebody renamed to the name of an account that is gone.
        peers.put(enrol_put("old", &other, Some("o4"))).unwrap();
        peers.put(enrol_put("ana", &card, Some("o4"))).unwrap();
        assert_eq!(owner_of(&card).as_deref(), Some("o4"));
        assert_eq!(owner_of(&other).as_deref(), Some("o4"));
        assert_eq!(peers.accounts().unwrap().len(), 1);
    }
}

#[test]
fn enabling_a_disabled_peer_left_with_no_pin_lets_them_enrol_again() {
    let peers = MtlsAccounts::builder().build().unwrap();
    let set = |disabled: bool| AccountPut {
        name: "ana".to_owned(),
        disabled: Some(disabled),
        ..AccountPut::default()
    };
    let card = fp();
    peers.put(enrol_put("ana", &card, Some("o1"))).unwrap();
    peers.put(set(true)).unwrap();
    peers
        .put(enrol_put("ana", &format!("remove:{card}"), Some("o1")))
        .unwrap();
    let refused = peers.put(enrol_put("ana", &card, Some("o1"))).unwrap_err();
    assert!(is_disabled(&refused), "{refused:?}");
    peers.put(set(false)).unwrap();
    assert!(peers.accounts().unwrap().is_empty());
    peers.put(enrol_put("ana", &card, Some("o1"))).unwrap();
}

#[test]
fn a_pin_source_goes_by_the_directorys_owner_before_its_id() {
    let peers = MtlsAccounts::builder().build().unwrap();
    let card = fp();
    peers.put(enrol_put("ana", &card, Some("uuid:1"))).unwrap();
    let mut pins = PinSet::default();
    pins.fingerprint = Some(card);
    let check = |id: &str, owner: Option<&str>| {
        let person = Person {
            id: id.to_owned(),
            name: "ana".to_owned(),
            owner: owner.map(str::to_owned),
            ..Person::default()
        };
        peers.check(&person, &pins).unwrap()
    };
    assert_eq!(check("cn=ana", Some("uuid:1")), PinCheck::Holds);
    assert_eq!(check("cn=ana", Some("uuid:2")), PinCheck::Absent);
    assert_eq!(check("uuid:1", None), PinCheck::Holds);
    assert_eq!(check("uuid:1", Some("uuid:2")), PinCheck::Absent);
}
