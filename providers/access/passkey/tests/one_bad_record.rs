//! An account that reads and is wrong closes itself and nobody else, at start-up and while running,
//! and no answer about it says "nobody" or "no passkey".

mod support;

use std::sync::Arc;

use coqui_access::guatiao::Status;
use coqui_access::guatiao::library::ProviderError;
use coqui_access::{
    AccountInfo, AccountPut, Accounts, Attempt, Authenticator, ChallengeRequest, Challenger,
    Directory, Lookup, PutIntent, Verdict,
};
use coqui_access_kit::{MemoryTable, Table};
use coqui_access_passkey::{PasskeyAccount, Passkeys, PendingRegistration};
use support::{Device, ORIGIN, RP_ID};

struct Fixture {
    table: Arc<MemoryTable<PasskeyAccount>>,
    pending: Arc<MemoryTable<PendingRegistration>>,
    passkeys: Passkeys,
}

impl Fixture {
    /// The provider over `table`, as a process starting now opens it.
    fn open(table: Arc<MemoryTable<PasskeyAccount>>) -> Self {
        let pending = Arc::new(MemoryTable::new());
        let passkeys = Passkeys::builder()
            .rp_id(RP_ID)
            .origin(ORIGIN)
            .table(table.clone())
            .pending(pending.clone())
            .build()
            .expect("one bad account does not refuse the table");
        Self {
            table,
            pending,
            passkeys,
        }
    }

    fn new() -> Self {
        Self::open(Arc::new(MemoryTable::new()))
    }

    async fn enrol(&self, name: &str) -> Device {
        let mut device = Device::new();
        let options = self.passkeys.put(named(name)).unwrap().secret.unwrap();
        let answer = device.register(ORIGIN, &options).await.unwrap();
        self.passkeys
            .put(AccountPut {
                secret: Some(answer),
                ..named(name)
            })
            .unwrap();
        device
    }

    fn challenge(&self, name: Option<&str>) -> Result<String, ProviderError> {
        self.passkeys
            .challenge(ChallengeRequest {
                method: Some("passkey".to_owned()),
                name: name.map(str::to_owned),
                peer: None,
            })
            .map(|challenge| challenge.options)
    }

    /// Signs in with `device`, the challenge asked for `name` or for whoever it is.
    async fn sign_in(
        &self,
        name: Option<&str>,
        device: &mut Device,
    ) -> Result<Verdict, ProviderError> {
        let options = self.challenge(name)?;
        let answer = device.authenticate(ORIGIN, &options).await.unwrap();
        self.passkeys.authenticate(Attempt {
            method: Some("passkey".to_owned()),
            challenge: Some(support::challenge_of(&options)),
            secret: Some(answer),
            ..Attempt::default()
        })
    }

    /// `name` signs in both ways: named, and found by the passkey alone.
    async fn signs_in(&self, name: &str, device: &mut Device) {
        for asked in [Some(name), None] {
            let answer = self.sign_in(asked, device).await;
            assert!(
                matches!(answer, Ok(Verdict::Valid(_))),
                "{asked:?}: {answer:?}"
            );
        }
    }

    /// `name` is "could not find out" both ways.
    async fn cannot_tell(&self, name: &str, device: &mut Device) {
        internal(self.challenge(Some(name)));
        internal(self.sign_in(None, device).await);
    }

    /// `name`'s record changed by hand.
    fn edit(&self, name: &str, change: impl Fn(&mut PasskeyAccount)) {
        let mut record = self.table.get(name).unwrap().unwrap();
        change(&mut record);
        self.table.put(record).unwrap();
    }

    fn refused(&self) -> Vec<(String, String)> {
        self.passkeys
            .accounts()
            .unwrap()
            .into_iter()
            .filter(AccountInfo::is_unreadable)
            .map(|info| (info.name, info.unreadable_reason.unwrap_or_default()))
            .collect()
    }
}

fn named(name: &str) -> AccountPut {
    AccountPut {
        name: name.to_owned(),
        ..AccountPut::default()
    }
}

fn reset(name: &str) -> AccountPut {
    AccountPut {
        reset: true,
        ..named(name)
    }
}

/// Not a group: empty.
fn damage(record: &mut PasskeyAccount) {
    record.groups = vec![String::new()];
}

/// "Could not find out": never `Unknown`, `Invalid`, not found or a refusal of the request.
fn internal<T: std::fmt::Debug>(answer: Result<T, ProviderError>) {
    let refused = answer.expect_err("an account set aside answered");
    assert_eq!(refused.status, Status::GUATIAO_ERR_INTERNAL, "{refused:?}");
}

fn pair(name: &str, reason: &str) -> (String, String) {
    (name.to_owned(), reason.to_owned())
}

#[tokio::test]
async fn a_bad_account_at_start_up_closes_itself_alone() {
    let before = Fixture::new();
    let (mut ana, mut ben) = (before.enrol("ana").await, before.enrol("ben").await);
    before.edit("ben", |record| {
        damage(record);
        record.owner = Some("owner-ben".to_owned());
    });
    let fixture = Fixture::open(before.table.clone());
    fixture.signs_in("ana", &mut ana).await;
    fixture.cannot_tell("ben", &mut ben).await;
    assert_eq!(fixture.refused(), [pair("ben", "the groups are not valid")]);
    let listed = fixture.passkeys.accounts().unwrap();
    assert_eq!(listed[1].owner.as_deref(), Some("owner-ben"));
}

#[tokio::test]
async fn an_account_that_goes_bad_while_running_closes_itself_alone_until_it_is_mended() {
    let fixture = Fixture::new();
    let (mut ana, mut ben) = (fixture.enrol("ana").await, fixture.enrol("ben").await);
    fixture.signs_in("ben", &mut ben).await;
    // Asked for while the account was good, answered when it is not.
    let options = fixture.challenge(Some("ben")).unwrap();
    let answer = ben.authenticate(ORIGIN, &options).await.unwrap();
    fixture.edit("ben", damage);
    internal(fixture.passkeys.authenticate(Attempt {
        challenge: Some(support::challenge_of(&options)),
        secret: Some(answer),
        ..Attempt::default()
    }));
    fixture.signs_in("ana", &mut ana).await;
    fixture.cannot_tell("ben", &mut ben).await;
    fixture.edit("ben", |record| record.groups.clear());
    fixture.signs_in("ben", &mut ben).await;
}

#[tokio::test]
async fn two_accounts_of_one_id_at_start_up_are_both_refused_and_the_others_sign_in() {
    let before = Fixture::new();
    let (mut ana, mut cat) = (before.enrol("ana").await, before.enrol("cat").await);
    before.enrol("ben").await;
    let id = before.table.get("ana").unwrap().unwrap().id;
    before.edit("ben", |record| record.id = id.clone());
    let fixture = Fixture::open(before.table.clone());
    fixture.signs_in("cat", &mut cat).await;
    fixture.cannot_tell("ana", &mut ana).await;
    internal(fixture.challenge(Some("ben")));
    let reason = "another record has the same id";
    assert_eq!(
        fixture.refused(),
        [pair("ana", reason), pair("ben", reason)]
    );
}

#[tokio::test]
async fn two_accounts_that_come_to_share_an_id_while_running_are_both_refused() {
    let fixture = Fixture::new();
    let (mut ana, mut cat) = (fixture.enrol("ana").await, fixture.enrol("cat").await);
    fixture.enrol("ben").await;
    let id = fixture.table.get("ana").unwrap().unwrap().id;
    let options = fixture.challenge(Some("ana")).unwrap();
    let answer = ana.authenticate(ORIGIN, &options).await.unwrap();
    fixture.edit("ben", |record| record.id = id.clone());
    internal(fixture.passkeys.authenticate(Attempt {
        challenge: Some(support::challenge_of(&options)),
        secret: Some(answer),
        ..Attempt::default()
    }));
    fixture.cannot_tell("ana", &mut ana).await;
    fixture.signs_in("cat", &mut cat).await;
    internal(fixture.passkeys.lookup(Lookup {
        by: "id".to_owned(),
        value: id,
        ..Lookup::default()
    }));
    fixture.passkeys.remove("ben".to_owned()).unwrap();
    fixture.signs_in("ana", &mut ana).await;
}

#[tokio::test]
async fn a_bad_account_is_held_and_nobody_registers_in_its_place() {
    let fixture = Fixture::new();
    fixture.enrol("ana").await;
    let options = fixture.passkeys.put(named("ana")).unwrap().secret.unwrap();
    let answer = Device::new().register(ORIGIN, &options).await.unwrap();
    fixture.edit("ana", damage);
    let before = fixture.table.load().unwrap();
    for intent in [None, Some(PutIntent::Create), Some(PutIntent::Change)] {
        internal(fixture.passkeys.put(AccountPut {
            intent,
            ..named("ana")
        }));
    }
    internal(fixture.passkeys.put(AccountPut {
        secret: Some(answer),
        ..named("ana")
    }));
    internal(fixture.passkeys.put(AccountPut {
        disabled: Some(false),
        ..named("ana")
    }));
    assert_eq!(fixture.table.load().unwrap(), before, "nothing written");
    let listed = fixture.passkeys.accounts().unwrap();
    assert_eq!(listed.len(), 1, "a first-run rule sees an account");
    assert!(listed[0].is_unreadable());
}

#[tokio::test]
async fn a_reset_takes_a_bad_account_whole_and_one_that_is_disabled_not_at_all() {
    let fixture = Fixture::new();
    fixture.enrol("ana").await;
    fixture.enrol("ben").await;
    fixture.edit("ana", damage);
    fixture.edit("ben", |record| {
        damage(record);
        record.disabled = true;
    });
    let taken = fixture.passkeys.put(AccountPut {
        intent: Some(PutIntent::Create),
        ..reset("ana")
    });
    assert!(coqui_access::error::is_taken(&taken.unwrap_err()));
    fixture
        .passkeys
        .put(AccountPut {
            intent: Some(PutIntent::Change),
            ..reset("ana")
        })
        .expect("it is held, so it can be changed");
    assert_eq!(fixture.table.get("ana").unwrap(), None);

    // The reset would let the person register again, which an administrator has stopped.
    let refused = fixture.passkeys.put(reset("ben")).unwrap_err();
    assert!(coqui_access::error::is_disabled(&refused), "{refused:?}");
    assert_eq!(fixture.refused().len(), 1);
    fixture.passkeys.remove("ben".to_owned()).unwrap();
    assert!(fixture.passkeys.accounts().unwrap().is_empty());
}

#[tokio::test]
async fn a_bad_registration_waiting_stops_nobody_else_and_goes_with_a_reset() {
    let fixture = Fixture::new();
    fixture.enrol("ana").await;
    fixture.passkeys.put(named("ana")).unwrap();
    let mut waiting = fixture.pending.load().unwrap().records.remove(0);
    waiting.owner = Some(String::new());
    fixture.pending.put(waiting).unwrap();
    let mut ben = fixture.enrol("ben").await;
    fixture.signs_in("ben", &mut ben).await;
    internal(fixture.passkeys.put(AccountPut {
        secret: Some("{}".to_owned()),
        ..named("ana")
    }));
    assert_eq!(fixture.passkeys.waiting().unwrap()[0].shown, "ana");
    fixture.passkeys.put(reset("ana")).unwrap();
    assert!(fixture.passkeys.waiting().unwrap().is_empty());
    fixture.enrol("ana").await;
}
