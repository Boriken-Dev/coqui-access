//! Account ownership rules (`owner`, `only`, `claim`, `owned_only`) for `coqui-access-passkey`.

mod support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use coqui_access::error::{is_disabled, is_others, is_unowned, is_unreadable};
use coqui_access::guatiao::Status;
use coqui_access::guatiao::library::ProviderError;
use coqui_access::{
    AccountPut, Accounts, Attempt, Authenticator, ChallengeRequest, Challenger, Directory, Lookup,
    PutIntent, Verdict,
};
use coqui_access_kit::db::{AccessTables, TableNames};
use coqui_access_kit::{
    MemoryTable, Mutate, Revision, Sealer, Snapshot, SourceError, Table, Update,
};
use coqui_access_passkey::{Ceremony, PasskeyAccount, Passkeys, PendingRegistration};
use coqui_db::records::{RecordSchema, Store};
use coqui_db::{Location, Settings};
use support::{Device, ORIGIN, RP_ID, challenge_of, client_data};

struct Harness {
    accounts: Arc<dyn Table<PasskeyAccount>>,
    pending: Arc<dyn Table<PendingRegistration>>,
    passkeys: Passkeys,
    _dir: Option<tempfile::TempDir>,
}

fn memory_harness(
    configure: impl FnOnce(
        coqui_access_passkey::PasskeysBuilder,
    ) -> coqui_access_passkey::PasskeysBuilder,
) -> Harness {
    let accounts: Arc<dyn Table<PasskeyAccount>> = Arc::new(MemoryTable::new());
    let pending: Arc<dyn Table<PendingRegistration>> = Arc::new(MemoryTable::new());
    let ceremonies: Arc<dyn Table<Ceremony>> = Arc::new(MemoryTable::new());
    let builder = Passkeys::builder()
        .rp_id(RP_ID)
        .origin(ORIGIN)
        .table(accounts.clone())
        .pending(pending.clone())
        .ceremonies(ceremonies);
    let passkeys = configure(builder).build().unwrap();
    Harness {
        accounts,
        pending,
        passkeys,
        _dir: None,
    }
}

fn sqlite_harness(
    configure: impl FnOnce(
        coqui_access_passkey::PasskeysBuilder,
    ) -> coqui_access_passkey::PasskeysBuilder,
) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let schema = AccessTables::declare(
        RecordSchema::builder("passkey_owners_test", 1),
        &TableNames::default(),
    )
    .build()
    .unwrap();
    let store = Store::open(
        Location::file(&dir.path().join("passkey.db")),
        &schema,
        Settings::default(),
    )
    .unwrap();
    let tables = AccessTables::new(Arc::new(store), TableNames::default());
    let accounts: Arc<dyn Table<PasskeyAccount>> =
        Arc::new(tables.table::<PasskeyAccount>("test:passkeys"));
    let pending: Arc<dyn Table<PendingRegistration>> =
        Arc::new(tables.table::<PendingRegistration>("test:passkey_pending"));
    let ceremonies: Arc<dyn Table<Ceremony>> =
        Arc::new(tables.table::<Ceremony>("test:passkey_ceremonies"));
    let builder = Passkeys::builder()
        .rp_id(RP_ID)
        .origin(ORIGIN)
        .table(accounts.clone())
        .pending(pending.clone())
        .ceremonies(ceremonies);
    let passkeys = configure(builder).build().unwrap();
    Harness {
        accounts,
        pending,
        passkeys,
        _dir: Some(dir),
    }
}

async fn enrol(
    passkeys: &Passkeys,
    name: &str,
    owner: Option<&str>,
    device: &mut Device,
) -> Result<(), ProviderError> {
    let begun = passkeys.put(AccountPut {
        name: name.to_owned(),
        owner: owner.map(str::to_owned),
        ..AccountPut::default()
    })?;
    let options = begun.secret.unwrap();
    let answer = device.register(ORIGIN, &options).await.unwrap();
    passkeys
        .put(AccountPut {
            name: name.to_owned(),
            owner: owner.map(str::to_owned),
            secret: Some(answer),
            ..AccountPut::default()
        })
        .map(|_| ())
}

async fn sign_in(
    passkeys: &Passkeys,
    name: Option<&str>,
    device: &mut Device,
) -> Result<Verdict, ProviderError> {
    let options = passkeys
        .challenge(ChallengeRequest {
            method: Some("passkey".to_owned()),
            name: name.map(str::to_owned),
            peer: None,
        })?
        .options;
    let answer = device.authenticate(ORIGIN, &options).await.unwrap();
    passkeys.authenticate(Attempt {
        method: Some("passkey".to_owned()),
        challenge: Some(challenge_of(&options)),
        secret: Some(answer),
        ..Attempt::default()
    })
}

/// Fault demonstration + fix: without `owner`, deleting/recreating an account under the same name
/// (or a second person adding a passkey to it) lets the first person's passkey open the new
/// account; with `owner`, the first person's `Lookup::owner` never matches the new owner and once
/// the new owner confirms, the first person's passkey is rejected.
#[tokio::test]
async fn recreating_same_name_without_owner_would_open_it_but_with_owner_does_not() {
    let legacy = memory_harness(|builder| builder);
    let mut first_dev = Device::new();
    let mut second_dev = Device::new();
    enrol(&legacy.passkeys, "alice", None, &mut first_dev)
        .await
        .unwrap();
    // Second "alice" enrols without owner and shares the same PasskeyAccount record (`id`).
    enrol(&legacy.passkeys, "alice", None, &mut second_dev)
        .await
        .unwrap();
    let Verdict::Valid(legacy_lookup) = sign_in(&legacy.passkeys, Some("alice"), &mut first_dev)
        .await
        .unwrap()
    else {
        panic!("expected Valid without owner");
    };
    assert_eq!(legacy_lookup.owner, None);

    // Now with owners: owner-1 enrols `alice`, then the host's directory account `alice` is
    // replaced by `owner-2`.
    let owned = memory_harness(|builder| builder);
    let mut owner1_dev = Device::new();
    let mut owner2_dev = Device::new();
    enrol(&owned.passkeys, "alice", Some("owner-1"), &mut owner1_dev)
        .await
        .unwrap();
    let owner1_id = owned.passkeys.accounts().unwrap()[0].id.clone();

    // Even if owner-1's passkey verifies before owner-2 confirms, Lookup::owner is "owner-1".
    let Verdict::Valid(before) = sign_in(&owned.passkeys, Some("alice"), &mut owner1_dev)
        .await
        .unwrap()
    else {
        panic!("expected Valid while owner-1's record is still held");
    };
    assert_eq!(before.owner.as_deref(), Some("owner-1"));
    assert_ne!(before.owner.as_deref(), Some("owner-2"));

    // Owner-2 begins registering: owner-1's record is untouched until confirmation.
    let begun = owned
        .passkeys
        .put(AccountPut {
            name: "alice".to_owned(),
            owner: Some("owner-2".to_owned()),
            ..AccountPut::default()
        })
        .unwrap();
    assert_eq!(owned.passkeys.accounts().unwrap()[0].id, owner1_id);
    assert_eq!(
        owned.passkeys.accounts().unwrap()[0].owner.as_deref(),
        Some("owner-1")
    );

    let answer = owner2_dev
        .register(ORIGIN, begun.secret.as_deref().unwrap())
        .await
        .unwrap();
    owned
        .passkeys
        .put(AccountPut {
            name: "alice".to_owned(),
            owner: Some("owner-2".to_owned()),
            secret: Some(answer),
            ..AccountPut::default()
        })
        .unwrap();

    // Now owner-1's passkey does NOT open owner-2's `alice` (neither discoverable nor named).
    assert_eq!(
        sign_in(&owned.passkeys, None, &mut owner1_dev)
            .await
            .unwrap(),
        Verdict::Invalid
    );
    let alice_challenge = owned
        .passkeys
        .challenge(ChallengeRequest {
            method: Some("passkey".to_owned()),
            name: Some("alice".to_owned()),
            peer: None,
        })
        .unwrap()
        .options;
    let forged = owner1_dev
        .raw_assertion(
            RP_ID,
            &client_data(
                "webauthn.get",
                &challenge_of(&alice_challenge),
                ORIGIN,
                false,
            ),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        owned
            .passkeys
            .authenticate(Attempt {
                method: Some("passkey".to_owned()),
                challenge: Some(challenge_of(&alice_challenge)),
                secret: Some(forged),
                ..Attempt::default()
            })
            .unwrap(),
        Verdict::Invalid
    );
    let Verdict::Valid(after) = sign_in(&owned.passkeys, Some("alice"), &mut owner2_dev)
        .await
        .unwrap()
    else {
        panic!("expected owner-2's passkey to sign in");
    };
    assert_eq!(after.owner.as_deref(), Some("owner-2"));
    assert_ne!(owned.passkeys.accounts().unwrap()[0].id, owner1_id);
}

#[tokio::test]
async fn put_rules_and_two_step_pending_hold_on_memory_and_sqlite() {
    for make in [memory_harness, sqlite_harness] {
        let harness = make(|builder| builder);
        let p = &harness.passkeys;
        let mut dev_a = Device::new();
        let mut dev_a2 = Device::new();
        let mut dev_b = Device::new();
        let mut dev_legacy = Device::new();

        // 1. Enrol nobody's -> makes it owner-a's; AccountInfo::id is stable and owner is kept.
        enrol(p, "alice", Some("owner-a"), &mut dev_a)
            .await
            .unwrap();
        let info_a = p
            .accounts()
            .unwrap()
            .into_iter()
            .find(|account| account.name == "alice")
            .unwrap();
        assert_eq!(info_a.owner.as_deref(), Some("owner-a"));
        assert_eq!(info_a.id.len(), 32);

        // 2. Two-step pending: PendingRegistration carries owner; wrong owner cannot confirm and
        // does not consume the pending registration; rightful owner can still confirm.
        let opts = p
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                ..AccountPut::default()
            })
            .unwrap()
            .secret
            .unwrap();
        assert_eq!(
            harness
                .pending
                .load()
                .unwrap()
                .records
                .iter()
                .find(|pending| pending.name == "alice")
                .unwrap()
                .owner
                .as_deref(),
            Some("owner-a")
        );
        let answer_a2 = dev_a2.register(ORIGIN, &opts).await.unwrap();
        let wrong_owner_confirm = p
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-b".to_owned()),
                secret: Some(answer_a2.clone()),
                ..AccountPut::default()
            })
            .unwrap_err();
        assert_eq!(wrong_owner_confirm.status, Status::GUATIAO_ERR_NOT_FOUND);
        assert!(
            harness
                .pending
                .load()
                .unwrap()
                .records
                .iter()
                .any(|entry| entry.name == "alice")
        );

        p.put(AccountPut {
            name: "alice".to_owned(),
            owner: Some("owner-a".to_owned()),
            secret: Some(answer_a2),
            ..AccountPut::default()
        })
        .unwrap();
        assert_eq!(
            p.accounts().unwrap()[0].credentials.as_ref().unwrap().len(),
            2
        );
        assert_eq!(p.accounts().unwrap()[0].id, info_a.id);

        // 3. Duplicate credential on another account -> others.
        let b_opts = p
            .put(AccountPut {
                name: "bob".to_owned(),
                owner: Some("owner-b".to_owned()),
                ..AccountPut::default()
            })
            .unwrap()
            .secret
            .unwrap();
        // Copy alice's pending state as bob so dev_a2 could answer or steal: actually copy
        // alice's pending & re-use dev_a's credential on bob by copying registration answer via
        // raw pending table entry.
        let dup_opts = p
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                only: true,
                ..AccountPut::default()
            })
            .unwrap()
            .secret
            .unwrap();
        let mut bob_entry = harness
            .pending
            .load()
            .unwrap()
            .records
            .into_iter()
            .find(|entry| entry.name == "alice")
            .unwrap();
        p.put(AccountPut {
            name: "alice".to_owned(),
            owner: Some("owner-a".to_owned()),
            reset: false,
            secret: Some(format!(
                "label:{}",
                p.accounts().unwrap()[0].credentials.as_ref().unwrap()[0].id
            )),
            display_name: Some("key1".to_owned()),
            ..AccountPut::default()
        })
        .unwrap();
        bob_entry.name = "bob".to_owned();
        bob_entry.id = "b".repeat(32);
        bob_entry.owner = Some("owner-b".to_owned());
        harness.pending.put(bob_entry).unwrap();
        let reused_ans = Device::new().register(ORIGIN, &dup_opts).await.unwrap();
        // First confirm for bob succeeds; second confirm for carol with SAME answer/cred gets others.
        p.put(AccountPut {
            name: "bob".to_owned(),
            owner: Some("owner-b".to_owned()),
            secret: Some(reused_ans.clone()),
            ..AccountPut::default()
        })
        .unwrap();
        let mut alice_copy = harness
            .pending
            .load()
            .unwrap()
            .records
            .into_iter()
            .find(|entry| entry.name == "alice")
            .unwrap();
        alice_copy.name = "carol".to_owned();
        alice_copy.owner = Some("owner-c".to_owned());
        harness.pending.put(alice_copy).unwrap();
        let others = p
            .put(AccountPut {
                name: "carol".to_owned(),
                owner: Some("owner-c".to_owned()),
                secret: Some(reused_ans),
                ..AccountPut::default()
            })
            .unwrap_err();
        assert!(is_others(&others), "expected others, got {others:?}");
        let _ = b_opts;

        // 4. Unowned rules & claim rules.
        enrol(p, "legacy", None, &mut dev_legacy).await.unwrap();
        let owned_by_owner_denied = p
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: None,
                ..AccountPut::default()
            })
            .unwrap_err();
        assert!(is_unowned(&owned_by_owner_denied));
        let owner_over_unowned = p
            .put(AccountPut {
                name: "legacy".to_owned(),
                owner: Some("owner-x".to_owned()),
                ..AccountPut::default()
            })
            .unwrap_err();
        assert!(is_unowned(&owner_over_unowned));

        // claim: missing -> NOT_FOUND; extra fields -> BAD_VALUE; unowned -> ok; same -> ok; other -> others.
        let claim_missing = p
            .put(AccountPut {
                name: "missing".to_owned(),
                owner: Some("owner-x".to_owned()),
                claim: true,
                ..AccountPut::default()
            })
            .unwrap_err();
        assert_eq!(claim_missing.status, Status::GUATIAO_ERR_NOT_FOUND);
        let claim_extra = p
            .put(AccountPut {
                name: "legacy".to_owned(),
                owner: Some("owner-x".to_owned()),
                claim: true,
                disabled: Some(true),
                ..AccountPut::default()
            })
            .unwrap_err();
        assert_eq!(claim_extra.status, Status::GUATIAO_ERR_BAD_VALUE);
        let claim_no_owner = p
            .put(AccountPut {
                name: "legacy".to_owned(),
                claim: true,
                ..AccountPut::default()
            })
            .unwrap_err();
        assert_eq!(claim_no_owner.status, Status::GUATIAO_ERR_BAD_VALUE);
        p.put(AccountPut {
            name: "legacy".to_owned(),
            owner: Some("owner-l".to_owned()),
            claim: true,
            ..AccountPut::default()
        })
        .unwrap();
        p.put(AccountPut {
            name: "legacy".to_owned(),
            owner: Some("owner-l".to_owned()),
            claim: true,
            ..AccountPut::default()
        })
        .unwrap();
        let claim_other = p
            .put(AccountPut {
                name: "legacy".to_owned(),
                owner: Some("owner-other".to_owned()),
                claim: true,
                ..AccountPut::default()
            })
            .unwrap_err();
        assert!(is_others(&claim_other));

        // 5. Taking away or changing (`remove:`, `label:`, `disabled`, `groups`, `reset`, `unlock`):
        // wrong owner -> NOT_FOUND; right owner -> ok; `only` -> BAD_VALUE; reset wrong owner keeps pending.
        let alice_cred = p
            .accounts()
            .unwrap()
            .into_iter()
            .find(|account| account.name == "alice")
            .unwrap()
            .credentials
            .unwrap()[0]
            .id
            .clone();
        for change in [
            AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-b".to_owned()),
                disabled: Some(true),
                ..AccountPut::default()
            },
            AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-b".to_owned()),
                groups: Some(vec!["g".to_owned()]),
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
            AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-b".to_owned()),
                secret: Some(format!("remove:{alice_cred}")),
                ..AccountPut::default()
            },
            AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-b".to_owned()),
                secret: Some(format!("label:{alice_cred}")),
                display_name: Some("lbl".to_owned()),
                ..AccountPut::default()
            },
        ] {
            let err = p.put(change).unwrap_err();
            assert_eq!(err.status, Status::GUATIAO_ERR_NOT_FOUND);
        }
        assert!(
            harness
                .pending
                .load()
                .unwrap()
                .records
                .iter()
                .any(|entry| entry.name == "alice")
        );

        let only_on_change = p
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                only: true,
                disabled: Some(true),
                ..AccountPut::default()
            })
            .unwrap_err();
        assert_eq!(only_on_change.status, Status::GUATIAO_ERR_BAD_VALUE);

        // 6. Disabled record refuses enrol (begin and confirm) of same owner, even if pending existed before disable!
        let pre_opts = p
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                ..AccountPut::default()
            })
            .unwrap()
            .secret
            .unwrap();
        let pre_ans = Device::new().register(ORIGIN, &pre_opts).await.unwrap();
        p.put(AccountPut {
            name: "alice".to_owned(),
            owner: Some("owner-a".to_owned()),
            disabled: Some(true),
            ..AccountPut::default()
        })
        .unwrap();
        assert!(is_disabled(
            &p.put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                ..AccountPut::default()
            })
            .unwrap_err()
        ));
        assert!(is_disabled(
            &p.put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-a".to_owned()),
                secret: Some(pre_ans),
                ..AccountPut::default()
            })
            .unwrap_err()
        ));

        // Gone owner's disabled record is replaced whole on confirmation by new owner, lifting disabled.
        let new_opts = p
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-new".to_owned()),
                ..AccountPut::default()
            })
            .unwrap()
            .secret
            .unwrap();
        // Before confirm, disabled owner-a record is still there!
        let still_old = p
            .accounts()
            .unwrap()
            .into_iter()
            .find(|account| account.name == "alice")
            .unwrap();
        assert_eq!(still_old.owner.as_deref(), Some("owner-a"));
        assert_eq!(still_old.disabled, Some(true));
        let new_ans = dev_b.register(ORIGIN, &new_opts).await.unwrap();
        p.put(AccountPut {
            name: "alice".to_owned(),
            owner: Some("owner-new".to_owned()),
            secret: Some(new_ans),
            ..AccountPut::default()
        })
        .unwrap();
        let replaced = p
            .accounts()
            .unwrap()
            .into_iter()
            .find(|account| account.name == "alice")
            .unwrap();
        assert_eq!(replaced.owner.as_deref(), Some("owner-new"));
        assert_eq!(replaced.disabled, Some(false));
        assert_ne!(replaced.id, info_a.id);

        // 7. Renamed account keeps its one record (same id, old name removed atomically).
        let rename_opts = p
            .put(AccountPut {
                name: "alice-renamed".to_owned(),
                owner: Some("owner-new".to_owned()),
                ..AccountPut::default()
            })
            .unwrap()
            .secret
            .unwrap();
        // Old name stays until confirm.
        assert!(
            p.accounts()
                .unwrap()
                .iter()
                .any(|account| account.name == "alice")
        );
        let rename_ans = dev_b.register(ORIGIN, &rename_opts).await.unwrap();
        p.put(AccountPut {
            name: "alice-renamed".to_owned(),
            owner: Some("owner-new".to_owned()),
            secret: Some(rename_ans),
            ..AccountPut::default()
        })
        .unwrap();
        let listed = p.accounts().unwrap();
        assert!(!listed.iter().any(|account| account.name == "alice"));
        let moved = listed
            .iter()
            .find(|account| account.name == "alice-renamed")
            .unwrap();
        assert_eq!(moved.id, replaced.id);
        assert_eq!(moved.credentials.as_ref().unwrap().len(), 2);

        // Intent Create on a held record of same owner -> taken.
        let taken = p
            .put(AccountPut {
                name: "alice-renamed".to_owned(),
                owner: Some("owner-new".to_owned()),
                intent: Some(PutIntent::Create),
                ..AccountPut::default()
            })
            .unwrap_err();
        assert!(coqui_access::error::is_taken(&taken));

        // 8. Keyed::account is owner -> remove_account removes by owner!
        assert_eq!(harness.accounts.remove_account("owner-new").unwrap(), 1);
        assert!(
            !p.accounts()
                .unwrap()
                .iter()
                .any(|account| account.name == "alice-renamed")
        );
    }
}

struct FailOnMutateTable {
    inner: Arc<MemoryTable<PasskeyAccount>>,
    fail: Arc<AtomicBool>,
}

impl Table<PasskeyAccount> for FailOnMutateTable {
    fn load(&self) -> Result<Snapshot<PasskeyAccount>, SourceError> {
        self.inner.load()
    }
    fn changes_since(
        &self,
        since: Revision,
    ) -> Result<Option<Snapshot<PasskeyAccount>>, SourceError> {
        self.inner.changes_since(since)
    }
    fn put(&self, record: PasskeyAccount) -> Result<(), SourceError> {
        self.inner.put(record)
    }
    fn update(&self, make: &mut Update<'_, PasskeyAccount>) -> Result<(), SourceError> {
        self.inner.update(make)
    }
    fn mutate(&self, make: &mut Mutate<'_, PasskeyAccount>) -> Result<(), SourceError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(SourceError::unavailable("simulated write failure"));
        }
        self.inner.mutate(make)
    }
    fn remove(&self, key: &str) -> Result<bool, SourceError> {
        self.inner.remove(key)
    }
}

#[tokio::test]
async fn only_is_one_write_and_failing_table_leaves_what_was_held() {
    let inner = Arc::new(MemoryTable::new());
    let fail = Arc::new(AtomicBool::new(false));
    let table: Arc<dyn Table<PasskeyAccount>> = Arc::new(FailOnMutateTable {
        inner: inner.clone(),
        fail: fail.clone(),
    });
    let passkeys = Passkeys::builder()
        .rp_id(RP_ID)
        .origin(ORIGIN)
        .table(table)
        .build()
        .unwrap();
    let mut d1 = Device::new();
    let mut d2 = Device::new();
    enrol(&passkeys, "alice", Some("owner-1"), &mut d1)
        .await
        .unwrap();
    let first_cred = passkeys.accounts().unwrap()[0]
        .credentials
        .as_ref()
        .unwrap()[0]
        .id
        .clone();

    let opts = passkeys
        .put(AccountPut {
            name: "alice".to_owned(),
            owner: Some("owner-1".to_owned()),
            only: true,
            ..AccountPut::default()
        })
        .unwrap()
        .secret
        .unwrap();
    let ans = d2.register(ORIGIN, &opts).await.unwrap();

    fail.store(true, Ordering::SeqCst);
    assert!(
        passkeys
            .put(AccountPut {
                name: "alice".to_owned(),
                owner: Some("owner-1".to_owned()),
                only: true,
                secret: Some(ans.clone()),
                ..AccountPut::default()
            })
            .is_err()
    );
    // Original passkey is untouched when mutate failed.
    let held = inner.load().unwrap().records;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].credentials.len(), 1);
    assert_eq!(held[0].credentials[0].id, first_cred);

    // Retry succeeding with a fresh begin succeeds and replaces atomically.
    fail.store(false, Ordering::SeqCst);
    let opts2 = passkeys
        .put(AccountPut {
            name: "alice".to_owned(),
            owner: Some("owner-1".to_owned()),
            only: true,
            ..AccountPut::default()
        })
        .unwrap()
        .secret
        .unwrap();
    let ans2 = d2.register(ORIGIN, &opts2).await.unwrap();
    passkeys
        .put(AccountPut {
            name: "alice".to_owned(),
            owner: Some("owner-1".to_owned()),
            only: true,
            secret: Some(ans2),
            ..AccountPut::default()
        })
        .unwrap();
    let updated = passkeys.accounts().unwrap();
    assert_eq!(updated[0].credentials.as_ref().unwrap().len(), 1);
    assert_ne!(updated[0].credentials.as_ref().unwrap()[0].id, first_cred);
}

#[tokio::test]
async fn owned_only_and_concurrent_enrolments_across_two_providers() {
    let accounts = Arc::new(MemoryTable::new());
    let pending = Arc::new(MemoryTable::new());
    let ceremonies = Arc::new(MemoryTable::new());
    let p_open = Passkeys::builder()
        .rp_id(RP_ID)
        .origin(ORIGIN)
        .table(accounts.clone())
        .pending(pending.clone())
        .ceremonies(ceremonies.clone())
        .build()
        .unwrap();
    let p_owned = Passkeys::builder()
        .rp_id(RP_ID)
        .origin(ORIGIN)
        .table(accounts.clone())
        .pending(pending.clone())
        .ceremonies(ceremonies.clone())
        .owned_only(true)
        .build()
        .unwrap();

    let mut d_legacy = Device::new();
    let mut d_owned = Device::new();
    enrol(&p_open, "legacy", None, &mut d_legacy).await.unwrap();
    enrol(&p_open, "owned", Some("owner-1"), &mut d_owned)
        .await
        .unwrap();

    // `owned_only` blocks challenge, lookup, and authenticate on unowned record.
    assert!(
        p_owned
            .lookup(Lookup {
                by: "name".to_owned(),
                value: "legacy".to_owned(),
                ..Lookup::default()
            })
            .unwrap()
            .is_none()
    );
    assert_eq!(
        p_owned
            .challenge(ChallengeRequest {
                method: Some("passkey".to_owned()),
                name: Some("legacy".to_owned()),
                peer: None,
            })
            .unwrap_err()
            .status,
        Status::GUATIAO_ERR_NOT_FOUND
    );
    // Discoverable sign-in challenged via open provider is still Invalid when answered to `owned_only`.
    let options = p_open
        .challenge(ChallengeRequest {
            method: Some("passkey".to_owned()),
            name: None,
            peer: None,
        })
        .unwrap()
        .options;
    let ans_legacy = d_legacy.authenticate(ORIGIN, &options).await.unwrap();
    assert_eq!(
        p_owned
            .authenticate(Attempt {
                method: Some("passkey".to_owned()),
                challenge: Some(challenge_of(&options)),
                secret: Some(ans_legacy),
                ..Attempt::default()
            })
            .unwrap(),
        Verdict::Invalid
    );
    // Owned record signs in on `owned_only`.
    let Verdict::Valid(valid) = sign_in(&p_owned, Some("owned"), &mut d_owned)
        .await
        .unwrap()
    else {
        panic!("expected Valid");
    };
    assert_eq!(valid.owner.as_deref(), Some("owner-1"));

    // Two providers racing to confirm the same credential for two people -> 1 Ok, 1 others.
    for round in 0..8 {
        let a_name = format!("race_a_{round}");
        let b_name = format!("race_b_{round}");
        let opts = p_open
            .put(AccountPut {
                name: a_name.clone(),
                owner: Some(format!("owner-a-{round}")),
                ..AccountPut::default()
            })
            .unwrap()
            .secret
            .unwrap();
        let mut entry = pending
            .load()
            .unwrap()
            .records
            .into_iter()
            .find(|entry| entry.name == a_name)
            .unwrap();
        entry.name = b_name.clone();
        entry.owner = Some(format!("owner-b-{round}"));
        pending.put(entry).unwrap();
        let ans = Device::new().register(ORIGIN, &opts).await.unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let (b1, b2) = (barrier.clone(), barrier.clone());
        let p1 = Passkeys::builder()
            .rp_id(RP_ID)
            .origin(ORIGIN)
            .table(accounts.clone())
            .pending(pending.clone())
            .build()
            .unwrap();
        let p2 = Passkeys::builder()
            .rp_id(RP_ID)
            .origin(ORIGIN)
            .table(accounts.clone())
            .pending(pending.clone())
            .build()
            .unwrap();
        let ans1 = ans.clone();
        let ans2 = ans;
        let t1 = thread::spawn(move || {
            b1.wait();
            p1.put(AccountPut {
                name: a_name,
                owner: Some(format!("owner-a-{round}")),
                secret: Some(ans1),
                ..AccountPut::default()
            })
        });
        let t2 = thread::spawn(move || {
            b2.wait();
            p2.put(AccountPut {
                name: b_name,
                owner: Some(format!("owner-b-{round}")),
                secret: Some(ans2),
                ..AccountPut::default()
            })
        });
        let (r1, r2) = (t1.join().unwrap(), t2.join().unwrap());
        match (r1, r2) {
            (Ok(_), Err(err)) | (Err(err), Ok(_)) => assert!(is_others(&err), "got {err:?}"),
            other => panic!("expected one ok and one others, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn unreadable_record_stops_enrolling_with_unreadable_but_readable_signs_in() {
    let dir = tempfile::tempdir().unwrap();
    let schema = AccessTables::declare(
        RecordSchema::builder("passkey_unreadable_owners", 1),
        &TableNames::default(),
    )
    .build()
    .unwrap();
    let store = Arc::new(
        Store::open(
            Location::file(&dir.path().join("passkey.db")),
            &schema,
            Settings::default(),
        )
        .unwrap(),
    );
    let tables = AccessTables::new(store, TableNames::default());
    let old_sealer = Arc::new(Sealer::new(&[b"old key for passkey unreadable!!"]).unwrap());
    let new_sealer = Arc::new(Sealer::new(&[b"new key for passkey unreadable!!"]).unwrap());

    // First seal `ana` under `old_sealer`.
    let before = Passkeys::builder()
        .rp_id(RP_ID)
        .origin(ORIGIN)
        .table(Arc::new(
            tables
                .table::<PasskeyAccount>("test:pk")
                .sealed(old_sealer.clone()),
        ))
        .pending(Arc::new(
            tables
                .table::<PendingRegistration>("test:pk_pending")
                .sealed(old_sealer),
        ))
        .build()
        .unwrap();
    enrol(&before, "ana", Some("owner-ana"), &mut Device::new())
        .await
        .unwrap();
    drop(before);

    // Enrol `readable` in memory and write its record alone under `new_sealer` without loading
    // `ana` first.
    let mem_accounts = Arc::new(MemoryTable::new());
    let mem_passkeys = Passkeys::builder()
        .rp_id(RP_ID)
        .origin(ORIGIN)
        .table(mem_accounts.clone())
        .build()
        .unwrap();
    let mut d_readable = Device::new();
    enrol(&mem_passkeys, "readable", Some("owner-r"), &mut d_readable)
        .await
        .unwrap();
    let readable_record = mem_accounts.load().unwrap().records.remove(0);
    let new_accounts = tables
        .table::<PasskeyAccount>("test:pk")
        .sealed(new_sealer.clone());
    new_accounts.put(readable_record).unwrap();

    // Reloading under the new key sees `readable` and unreadable `ana`.
    let passkeys = Passkeys::builder()
        .rp_id(RP_ID)
        .origin(ORIGIN)
        .table(Arc::new(new_accounts))
        .pending(Arc::new(
            tables
                .table::<PendingRegistration>("test:pk_pending")
                .sealed(new_sealer),
        ))
        .build()
        .unwrap();
    assert!(matches!(
        sign_in(&passkeys, Some("readable"), &mut d_readable)
            .await
            .unwrap(),
        Verdict::Valid(lookup) if lookup.owner.as_deref() == Some("owner-r")
    ));

    let listed = passkeys.accounts().unwrap();
    assert!(
        listed
            .iter()
            .any(|info| info.name == "ana" && info.unreadable == Some(true))
    );
    assert!(
        listed
            .iter()
            .any(|info| info.name == "readable" && info.owner.as_deref() == Some("owner-r"))
    );

    // Enrolling while `ana` is unreadable is `unreadable`.
    let blocked = passkeys
        .put(AccountPut {
            name: "ben".to_owned(),
            owner: Some("owner-ben".to_owned()),
            ..AccountPut::default()
        })
        .unwrap_err();
    assert!(
        is_unreadable(&blocked),
        "expected unreadable, got {blocked:?}"
    );

    // Removing the unreadable record unblocks enrolling `ben`.
    passkeys.remove("ana".to_owned()).unwrap();
    let mut d_ben = Device::new();
    enrol(&passkeys, "ben", Some("owner-ben"), &mut d_ben)
        .await
        .unwrap();
    assert!(matches!(
        sign_in(&passkeys, Some("ben"), &mut d_ben).await.unwrap(),
        Verdict::Valid(lookup) if lookup.owner.as_deref() == Some("owner-ben")
    ));
}
