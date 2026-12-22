//! Account ownership rules (`owner`, `only`, `claim`, `owned_only`) for `coqui-access-totp`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use coqui_access::error::{is_disabled, is_others, is_taken, is_unowned, is_unreadable};
use coqui_access::guatiao::Status;
use coqui_access::guatiao::library::ProviderError;
use coqui_access::{AccountPut, Accounts, Attempt, Authenticator, PutIntent, Verdict};
use coqui_access_kit::db::{AccessTables, TableNames};
use coqui_access_kit::{
    MemoryTable, Mutate, Revision, Sealer, Snapshot, SourceError, Table, Update,
};
use coqui_access_totp::{PendingTotp, TotpAccounts, TotpRecord};
use coqui_db::records::{RecordSchema, Store};
use coqui_db::{Location, Settings};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

const START: i64 = 1_700_000_000;

fn code(key: &[u8], unix: i64) -> String {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(key).unwrap();
    mac.update(&((unix / 30) as u64).to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let number = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    format!("{:06}", number % 1_000_000)
}

fn secret_of(link: &str) -> Vec<u8> {
    let secret = link
        .split(['?', '&'])
        .find_map(|part| part.strip_prefix("secret="))
        .unwrap();
    data_encoding::BASE32_NOPAD
        .decode(secret.as_bytes())
        .unwrap()
}

struct Harness {
    clock: Arc<AtomicI64>,
    records: Arc<dyn Table<TotpRecord>>,
    pending: Arc<dyn Table<PendingTotp>>,
    totp: TotpAccounts,
    _dir: Option<tempfile::TempDir>,
}

fn memory_harness(
    configure: impl FnOnce(coqui_access_totp::TotpBuilder) -> coqui_access_totp::TotpBuilder,
) -> Harness {
    let clock = Arc::new(AtomicI64::new(START));
    let reader = clock.clone();
    let records: Arc<dyn Table<TotpRecord>> = Arc::new(MemoryTable::new());
    let pending: Arc<dyn Table<PendingTotp>> = Arc::new(MemoryTable::new());
    let builder = TotpAccounts::builder()
        .issuer("Example")
        .table(records.clone())
        .pending(pending.clone())
        .clock(move || reader.load(Ordering::SeqCst));
    let totp = configure(builder).build().unwrap();
    Harness {
        clock,
        records,
        pending,
        totp,
        _dir: None,
    }
}

fn sqlite_harness(
    configure: impl FnOnce(coqui_access_totp::TotpBuilder) -> coqui_access_totp::TotpBuilder,
) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let schema = AccessTables::declare(
        RecordSchema::builder("totp_owners_test", 1),
        &TableNames::default(),
    )
    .build()
    .unwrap();
    let store = Store::open(
        Location::file(&dir.path().join("totp.db")),
        &schema,
        Settings::default(),
    )
    .unwrap();
    let tables = AccessTables::new(Arc::new(store), TableNames::default());
    let clock = Arc::new(AtomicI64::new(START));
    let reader = clock.clone();
    let records: Arc<dyn Table<TotpRecord>> = Arc::new(tables.table::<TotpRecord>("test:totp"));
    let pending: Arc<dyn Table<PendingTotp>> =
        Arc::new(tables.table::<PendingTotp>("test:totp_pending"));
    let builder = TotpAccounts::builder()
        .issuer("Example")
        .table(records.clone())
        .pending(pending.clone())
        .clock(move || reader.load(Ordering::SeqCst));
    let totp = configure(builder).build().unwrap();
    Harness {
        clock,
        records,
        pending,
        totp,
        _dir: Some(dir),
    }
}

fn enrol(
    harness: &Harness,
    name: &str,
    owner: Option<&str>,
    proved_current: bool,
) -> Result<Vec<u8>, ProviderError> {
    let begun = harness.totp.put(AccountPut {
        name: name.to_owned(),
        owner: owner.map(str::to_owned),
        proved_current,
        ..AccountPut::default()
    })?;
    let key = secret_of(begun.secret.as_deref().unwrap());
    let now = harness.clock.load(Ordering::SeqCst);
    harness.totp.put(AccountPut {
        name: name.to_owned(),
        owner: owner.map(str::to_owned),
        secret: Some(code(&key, now)),
        ..AccountPut::default()
    })?;
    Ok(key)
}

fn present(harness: &Harness, name: &str, key: &[u8]) -> Result<Verdict, ProviderError> {
    let now = harness.clock.load(Ordering::SeqCst);
    harness.totp.authenticate(Attempt {
        name: Some(name.to_owned()),
        secret: Some(code(key, now)),
        ..Attempt::default()
    })
}

/// Fault demonstration + fix: without owners, a new account under the same name (for instance a
/// name recreated outside the provider) has the same key and the first person's secret opens it;
/// with `owner`, `Lookup::owner` distinguishes the owner before replacement and once the new
/// owner confirms, the first person's code no longer works.
#[test]
fn recreating_same_name_without_owner_would_open_it_but_with_owner_does_not() {
    let legacy = memory_harness(|b| b);
    let first_key = enrol(&legacy, "id-alice", None, false).unwrap();
    legacy.clock.store(START + 30, Ordering::SeqCst);
    let Verdict::Valid(legacy_lookup) = present(&legacy, "id-alice", &first_key).unwrap() else {
        panic!("expected Valid");
    };
    assert_eq!(legacy_lookup.owner, None);

    let owned = memory_harness(|b| b);
    let key_1 = enrol(&owned, "id-alice", Some("owner-1"), false).unwrap();
    owned.clock.store(START + 30, Ordering::SeqCst);
    let Verdict::Valid(before) = present(&owned, "id-alice", &key_1).unwrap() else {
        panic!("expected Valid for owner-1");
    };
    assert_eq!(before.owner.as_deref(), Some("owner-1"));
    assert_ne!(before.owner.as_deref(), Some("owner-2"));

    // Owner-2 begins enrolling at the same name: needs no `proved_current` and leaves owner-1's
    // secret intact until confirmation.
    let begun = owned
        .totp
        .put(AccountPut {
            name: "id-alice".to_owned(),
            owner: Some("owner-2".to_owned()),
            ..AccountPut::default()
        })
        .unwrap();
    let key_2 = secret_of(begun.secret.as_deref().unwrap());
    owned.clock.store(START + 60, Ordering::SeqCst);
    assert!(matches!(
        present(&owned, "id-alice", &key_1).unwrap(),
        Verdict::Valid(lookup) if lookup.owner.as_deref() == Some("owner-1")
    ));

    // Once owner-2 confirms, owner-1's code no longer works.
    owned
        .totp
        .put(AccountPut {
            name: "id-alice".to_owned(),
            owner: Some("owner-2".to_owned()),
            secret: Some(code(&key_2, START + 60)),
            ..AccountPut::default()
        })
        .unwrap();
    owned.clock.store(START + 90, Ordering::SeqCst);
    assert_eq!(
        present(&owned, "id-alice", &key_1).unwrap(),
        Verdict::Invalid
    );
    assert!(matches!(
        present(&owned, "id-alice", &key_2).unwrap(),
        Verdict::Valid(lookup) if lookup.owner.as_deref() == Some("owner-2")
    ));
}

#[test]
fn put_rules_pending_disabled_reset_claim_and_rename_hold_on_memory_and_sqlite() {
    for make in [memory_harness, sqlite_harness] {
        let h = make(|b| b);

        // 1. Enrol nobody's -> owner-a's; AccountInfo::id stays record name, owner set.
        let key_a1 = enrol(&h, "alice", Some("owner-a"), false).unwrap();
        let info = h
            .totp
            .accounts()
            .unwrap()
            .into_iter()
            .find(|a| a.name == "alice")
            .unwrap();
        assert_eq!(info.id, "alice");
        assert_eq!(info.owner.as_deref(), Some("owner-a"));

        // 2. Rotation for same owner requires proved_current; PendingTotp carries owner; wrong owner
        // cannot confirm and does not consume pending.
        let no_proof = h
            .totp
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                ..AccountPut::default()
            })
            .unwrap_err();
        assert_eq!(no_proof.status, Status::GUATIAO_ERR_BAD_VALUE);

        let rot_link = h
            .totp
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                proved_current: true,
                only: true,
                ..AccountPut::default()
            })
            .unwrap()
            .secret
            .unwrap();
        let key_a2 = secret_of(&rot_link);
        assert_eq!(
            h.pending
                .load()
                .unwrap()
                .records
                .iter()
                .find(|e| e.name == "alice")
                .unwrap()
                .owner
                .as_deref(),
            Some("owner-a")
        );
        h.clock.store(START + 30, Ordering::SeqCst);
        let wrong_confirm = h
            .totp
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-b".to_owned()),
                secret: Some(code(&key_a2, START + 30)),
                ..AccountPut::default()
            })
            .unwrap_err();
        assert_eq!(wrong_confirm.status, Status::GUATIAO_ERR_NOT_FOUND);
        assert!(
            h.pending
                .load()
                .unwrap()
                .records
                .iter()
                .any(|e| e.name == "alice")
        );

        h.totp
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                secret: Some(code(&key_a2, START + 30)),
                ..AccountPut::default()
            })
            .unwrap();
        h.clock.store(START + 60, Ordering::SeqCst);
        assert_eq!(present(&h, "alice", &key_a1).unwrap(), Verdict::Invalid);
        assert!(matches!(
            present(&h, "alice", &key_a2).unwrap(),
            Verdict::Valid(_)
        ));

        // 3. Reset mark: begin of same owner (with or without owner) leaves reset: true until
        // confirmation, and confirm clears it.
        h.totp
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                reset: true,
                ..AccountPut::default()
            })
            .unwrap();
        let reset_begin = h
            .totp
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                ..AccountPut::default()
            })
            .unwrap();
        let key_a3 = secret_of(reset_begin.secret.as_deref().unwrap());
        assert_eq!(
            h.totp
                .accounts()
                .unwrap()
                .into_iter()
                .find(|a| a.name == "alice")
                .unwrap()
                .reset,
            Some(true)
        );
        h.clock.store(START + 90, Ordering::SeqCst);
        assert_eq!(present(&h, "alice", &key_a3).unwrap(), Verdict::Unknown);
        h.totp
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                secret: Some(code(&key_a3, START + 90)),
                ..AccountPut::default()
            })
            .unwrap();
        assert_eq!(
            h.totp
                .accounts()
                .unwrap()
                .into_iter()
                .find(|a| a.name == "alice")
                .unwrap()
                .reset,
            None
        );

        // 4. Changes (`disabled`, `reset`, `unlock`) with wrong owner -> NOT_FOUND and pending stays;
        // `only` on change -> BAD_VALUE.
        let rot2 = h
            .totp
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                proved_current: true,
                ..AccountPut::default()
            })
            .unwrap()
            .secret
            .unwrap();
        let rot2_key = secret_of(&rot2);
        for wrong in [
            AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-b".to_owned()),
                disabled: Some(true),
                ..AccountPut::default()
            },
            AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-b".to_owned()),
                unlock: true,
                ..AccountPut::default()
            },
            AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-b".to_owned()),
                reset: true,
                ..AccountPut::default()
            },
        ] {
            assert_eq!(
                h.totp.put(wrong).unwrap_err().status,
                Status::GUATIAO_ERR_NOT_FOUND
            );
        }
        assert!(
            h.pending
                .load()
                .unwrap()
                .records
                .iter()
                .any(|e| e.name == "alice")
        );
        assert_eq!(
            h.totp
                .put(AccountPut {
                    name: "alice".to_owned(),
                    owner: Some("owner-a".to_owned()),
                    only: true,
                    disabled: Some(true),
                    ..AccountPut::default()
                })
                .unwrap_err()
                .status,
            Status::GUATIAO_ERR_BAD_VALUE
        );

        // 5. Disabled refuses enrol (begin and confirm) of same owner, even if pending existed.
        h.totp
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                disabled: Some(true),
                ..AccountPut::default()
            })
            .unwrap();
        assert!(is_disabled(
            &h.totp
                .put(AccountPut {
                    name: "alice".to_owned(),
                    owner: Some("owner-a".to_owned()),
                    proved_current: true,
                    ..AccountPut::default()
                })
                .unwrap_err()
        ));
        h.clock.store(START + 120, Ordering::SeqCst);
        assert!(is_disabled(
            &h.totp
                .put(AccountPut {
                    name: "alice".to_owned(),
                    owner: Some("owner-a".to_owned()),
                    secret: Some(code(&rot2_key, START + 120)),
                    ..AccountPut::default()
                })
                .unwrap_err()
        ));

        // 6. Replaced whole at confirmation by gone owner's successor (lifting disabled).
        let succ_link = h
            .totp
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-new".to_owned()),
                ..AccountPut::default()
            })
            .unwrap()
            .secret
            .unwrap();
        assert_eq!(
            h.totp
                .accounts()
                .unwrap()
                .into_iter()
                .find(|a| a.name == "alice")
                .unwrap()
                .disabled,
            Some(true)
        );
        let succ_key = secret_of(&succ_link);
        h.clock.store(START + 150, Ordering::SeqCst);
        h.totp
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-new".to_owned()),
                secret: Some(code(&succ_key, START + 150)),
                ..AccountPut::default()
            })
            .unwrap();
        let after_replace = h
            .totp
            .accounts()
            .unwrap()
            .into_iter()
            .find(|a| a.name == "alice")
            .unwrap();
        assert_eq!(after_replace.owner.as_deref(), Some("owner-new"));
        assert_eq!(after_replace.disabled, Some(false));

        // 7. Renamed account keeps its one record (old name stays until confirm, then moves atomically).
        let ren_link = h
            .totp
            .put(AccountPut {
                name: "alice-renamed".to_owned(),
                owner: Some("owner-new".to_owned()),
                proved_current: true,
                ..AccountPut::default()
            })
            .unwrap()
            .secret
            .unwrap();
        assert!(h.totp.accounts().unwrap().iter().any(|a| a.name == "alice"));
        let ren_key = secret_of(&ren_link);
        h.clock.store(START + 180, Ordering::SeqCst);
        h.totp
            .put(AccountPut {
                name: "alice-renamed".to_owned(),
                owner: Some("owner-new".to_owned()),
                secret: Some(code(&ren_key, START + 180)),
                ..AccountPut::default()
            })
            .unwrap();
        let list = h.totp.accounts().unwrap();
        assert!(!list.iter().any(|a| a.name == "alice"));
        assert_eq!(
            list.iter().find(|a| a.name == "alice-renamed").unwrap().id,
            "alice-renamed"
        );
        assert!(is_taken(
            &h.totp
                .put(AccountPut {
                    name: "alice-renamed".to_owned(),
                    owner: Some("owner-new".to_owned()),
                    intent: Some(PutIntent::Create),
                    ..AccountPut::default()
                })
                .unwrap_err()
        ));

        // 8. Unowned & claim rules.
        let _ = enrol(&h, "legacy", None, false).unwrap();
        assert!(is_unowned(
            &h.totp
                .put(AccountPut {
                    name: "alice-renamed".to_owned(),
                    owner: None,
                    ..AccountPut::default()
                })
                .unwrap_err()
        ));
        assert!(is_unowned(
            &h.totp
                .put(AccountPut {
                    name: "legacy".to_owned(),
                    owner: Some("owner-x".to_owned()),
                    ..AccountPut::default()
                })
                .unwrap_err()
        ));
        assert_eq!(
            h.totp
                .put(AccountPut {
                    name: "missing".to_owned(),
                    owner: Some("owner-x".to_owned()),
                    claim: true,
                    ..AccountPut::default()
                })
                .unwrap_err()
                .status,
            Status::GUATIAO_ERR_NOT_FOUND
        );
        assert_eq!(
            h.totp
                .put(AccountPut {
                    name: "legacy".to_owned(),
                    owner: Some("owner-l".to_owned()),
                    claim: true,
                    disabled: Some(false),
                    ..AccountPut::default()
                })
                .unwrap_err()
                .status,
            Status::GUATIAO_ERR_BAD_VALUE
        );
        h.totp
            .put(AccountPut {
                name: "legacy".to_owned(),
                owner: Some("owner-l".to_owned()),
                claim: true,
                ..AccountPut::default()
            })
            .unwrap();
        h.totp
            .put(AccountPut {
                name: "legacy".to_owned(),
                owner: Some("owner-l".to_owned()),
                claim: true,
                ..AccountPut::default()
            })
            .unwrap();
        assert!(is_others(
            &h.totp
                .put(AccountPut {
                    name: "legacy".to_owned(),
                    owner: Some("owner-other".to_owned()),
                    claim: true,
                    ..AccountPut::default()
                })
                .unwrap_err()
        ));

        // 9. Keyed::account is owner.
        assert_eq!(h.records.remove_account("owner-new").unwrap(), 1);
    }
}

struct FailOnMutateTable {
    inner: Arc<MemoryTable<TotpRecord>>,
    fail: Arc<AtomicBool>,
}

impl Table<TotpRecord> for FailOnMutateTable {
    fn load(&self) -> Result<Snapshot<TotpRecord>, SourceError> {
        self.inner.load()
    }
    fn changes_since(&self, since: Revision) -> Result<Option<Snapshot<TotpRecord>>, SourceError> {
        self.inner.changes_since(since)
    }
    fn put(&self, record: TotpRecord) -> Result<(), SourceError> {
        self.inner.put(record)
    }
    fn update(&self, make: &mut Update<'_, TotpRecord>) -> Result<(), SourceError> {
        self.inner.update(make)
    }
    fn mutate(&self, make: &mut Mutate<'_, TotpRecord>) -> Result<(), SourceError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(SourceError::unavailable("simulated write failure"));
        }
        self.inner.mutate(make)
    }
    fn remove(&self, key: &str) -> Result<bool, SourceError> {
        self.inner.remove(key)
    }
}

#[test]
fn only_is_one_write_owned_only_and_unreadable_rules() {
    let clock = Arc::new(AtomicI64::new(START));
    let reader = clock.clone();
    let inner = Arc::new(MemoryTable::new());
    let fail = Arc::new(AtomicBool::new(false));
    let table: Arc<dyn Table<TotpRecord>> = Arc::new(FailOnMutateTable {
        inner: inner.clone(),
        fail: fail.clone(),
    });
    let totp = TotpAccounts::builder()
        .table(table.clone())
        .clock(move || reader.load(Ordering::SeqCst))
        .build()
        .unwrap();
    let totp_owned = TotpAccounts::builder()
        .table(table)
        .owned_only(true)
        .clock({
            let clock = clock.clone();
            move || clock.load(Ordering::SeqCst)
        })
        .build()
        .unwrap();

    // Unowned legacy account fails on `owned_only`.
    let legacy_begun = totp
        .put(AccountPut {
            name: "legacy".to_owned(),
            ..AccountPut::default()
        })
        .unwrap();
    let legacy_key = secret_of(legacy_begun.secret.as_deref().unwrap());
    totp.put(AccountPut {
        name: "legacy".to_owned(),
        secret: Some(code(&legacy_key, START)),
        ..AccountPut::default()
    })
    .unwrap();
    clock.store(START + 30, Ordering::SeqCst);
    assert_eq!(
        totp_owned
            .authenticate(Attempt {
                name: Some("legacy".to_owned()),
                secret: Some(code(&legacy_key, START + 30)),
                ..Attempt::default()
            })
            .unwrap(),
        Verdict::Invalid
    );
    assert!(matches!(
        totp.authenticate(Attempt {
            name: Some("legacy".to_owned()),
            secret: Some(code(&legacy_key, START + 30)),
            ..Attempt::default()
        })
        .unwrap(),
        Verdict::Valid(_)
    ));

    // Only write failure leaves what was held.
    let begun1 = totp
        .put(AccountPut {
            name: "alice".to_owned(),
            owner: Some("owner-1".to_owned()),
            ..AccountPut::default()
        })
        .unwrap();
    let k1 = secret_of(begun1.secret.as_deref().unwrap());
    totp.put(AccountPut {
        name: "alice".to_owned(),
        owner: Some("owner-1".to_owned()),
        secret: Some(code(&k1, START + 30)),
        ..AccountPut::default()
    })
    .unwrap();

    let begun2 = totp
        .put(AccountPut {
            name: "alice".to_owned(),
            owner: Some("owner-1".to_owned()),
            proved_current: true,
            only: true,
            ..AccountPut::default()
        })
        .unwrap();
    let k2 = secret_of(begun2.secret.as_deref().unwrap());
    fail.store(true, Ordering::SeqCst);
    assert!(
        totp.put(AccountPut {
            name: "alice".to_owned(),
            owner: Some("owner-1".to_owned()),
            only: true,
            secret: Some(code(&k2, START + 30)),
            ..AccountPut::default()
        })
        .is_err()
    );
    // Old secret still works when mutate failed.
    clock.store(START + 60, Ordering::SeqCst);
    assert!(matches!(
        totp.authenticate(Attempt {
            name: Some("alice".to_owned()),
            secret: Some(code(&k1, START + 60)),
            ..Attempt::default()
        })
        .unwrap(),
        Verdict::Valid(_)
    ));

    // Unreadable record blocks enrolling another owner (could be theirs renamed), while readable
    // record still authenticates.
    let dir = tempfile::tempdir().unwrap();
    let schema = AccessTables::declare(
        RecordSchema::builder("totp_unreadable_owners", 1),
        &TableNames::default(),
    )
    .build()
    .unwrap();
    let store = Arc::new(
        Store::open(
            Location::file(&dir.path().join("totp.db")),
            &schema,
            Settings::default(),
        )
        .unwrap(),
    );
    let tables = AccessTables::new(store, TableNames::default());
    let old_sealer = Arc::new(Sealer::new(&[b"old key for totp unreadable!!!!!"]).unwrap());
    let new_sealer = Arc::new(Sealer::new(&[b"new key for totp unreadable!!!!!"]).unwrap());
    let before = TotpAccounts::builder()
        .table(Arc::new(
            tables.table::<TotpRecord>("test:t").sealed(old_sealer),
        ))
        .clock(|| START)
        .build()
        .unwrap();
    let link_ana = before
        .put(AccountPut {
            name: "ana".to_owned(),
            owner: Some("owner-ana".to_owned()),
            ..AccountPut::default()
        })
        .unwrap()
        .secret
        .unwrap();
    let key_ana = secret_of(&link_ana);
    before
        .put(AccountPut {
            name: "ana".to_owned(),
            owner: Some("owner-ana".to_owned()),
            secret: Some(code(&key_ana, START)),
            ..AccountPut::default()
        })
        .unwrap();
    drop(before);

    // Put readable `ben` directly under new_sealer.
    let mem = Arc::new(MemoryTable::new());
    let mem_totp = TotpAccounts::builder()
        .table(mem.clone())
        .clock(|| START)
        .build()
        .unwrap();
    let link_ben = mem_totp
        .put(AccountPut {
            name: "ben".to_owned(),
            owner: Some("owner-ben".to_owned()),
            ..AccountPut::default()
        })
        .unwrap()
        .secret
        .unwrap();
    let key_ben = secret_of(&link_ben);
    mem_totp
        .put(AccountPut {
            name: "ben".to_owned(),
            owner: Some("owner-ben".to_owned()),
            secret: Some(code(&key_ben, START)),
            ..AccountPut::default()
        })
        .unwrap();
    let ben_record = mem.load().unwrap().records.remove(0);
    let sealed_new = tables.table::<TotpRecord>("test:t").sealed(new_sealer);
    sealed_new.put(ben_record).unwrap();

    let totp_u = TotpAccounts::builder()
        .table(Arc::new(sealed_new))
        .clock(|| START + 30)
        .build()
        .unwrap();
    assert!(matches!(
        totp_u
            .authenticate(Attempt {
                name: Some("ben".to_owned()),
                secret: Some(code(&key_ben, START + 30)),
                ..Attempt::default()
            })
            .unwrap(),
        Verdict::Valid(lookup) if lookup.owner.as_deref() == Some("owner-ben")
    ));
    let blocked = totp_u
        .put(AccountPut {
            name: "carol".to_owned(),
            owner: Some("owner-carol".to_owned()),
            ..AccountPut::default()
        })
        .unwrap_err();
    assert!(is_unreadable(&blocked), "got {blocked:?}");
    let listed = totp_u.accounts().unwrap();
    assert!(
        listed
            .iter()
            .any(|a| a.name == "ana" && a.unreadable == Some(true))
    );
    totp_u.remove("ana".to_owned()).unwrap();
    totp_u
        .put(AccountPut {
            name: "carol".to_owned(),
            owner: Some("owner-carol".to_owned()),
            ..AccountPut::default()
        })
        .unwrap();
}

#[test]
fn a_reset_takes_an_enrolment_waiting_with_no_account_behind_it() {
    for harness in [memory_harness(|b| b), sqlite_harness(|b| b)] {
        let reset = |owner: Option<&str>| {
            harness.totp.put(AccountPut {
                name: "ana".to_owned(),
                owner: owner.map(str::to_owned),
                reset: true,
                ..AccountPut::default()
            })
        };
        let begin = || {
            harness
                .totp
                .put(AccountPut {
                    name: "ana".to_owned(),
                    owner: Some("o1".to_owned()),
                    ..AccountPut::default()
                })
                .unwrap()
        };
        let waiting = || harness.pending.load().unwrap().records.len();

        begin();
        assert!(reset(Some("o2")).is_err());
        assert_eq!(waiting(), 1, "somebody else's is left alone");
        assert!(reset(Some("o1")).is_err());
        assert_eq!(waiting(), 0);
        begin();
        assert!(reset(None).is_err());
        assert_eq!(waiting(), 0);
    }
}
