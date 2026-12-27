//! An enrolment that reads and is wrong closes its own account and nobody else's, at start-up and
//! while running, and is never "not enrolled". The account is the person's id, so two that share an
//! id are two records of one name.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use coqui_access::guatiao::Status;
use coqui_access::guatiao::library::ProviderError;
use coqui_access::{AccountInfo, AccountPut, Accounts, Attempt, Authenticator, PutIntent, Verdict};
use coqui_access_kit::{MemoryTable, Revision, Snapshot, SourceError, Table};
use coqui_access_totp::{PendingTotp, TotpAccounts, TotpRecord};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

const START: i64 = 1_700_000_000;

/// A table that keeps what it is given, as a file written by hand does: two records of one name.
struct ByHand(Mutex<(u64, Vec<TotpRecord>)>);

impl ByHand {
    fn new() -> Self {
        Self(Mutex::new((0, Vec::new())))
    }

    fn write(&self, records: Vec<TotpRecord>) {
        let mut state = self.0.lock().unwrap();
        *state = (state.0 + 1, records);
    }

    fn records(&self) -> Vec<TotpRecord> {
        self.0.lock().unwrap().1.clone()
    }
}

impl Table<TotpRecord> for ByHand {
    fn load(&self) -> Result<Snapshot<TotpRecord>, SourceError> {
        let state = self.0.lock().unwrap();
        Ok(Snapshot::new(Revision::new(state.0), state.1.clone()))
    }

    fn put(&self, record: TotpRecord) -> Result<(), SourceError> {
        let mut records = self.records();
        match records.iter().position(|held| held.name == record.name) {
            Some(at) => records[at] = record,
            None => records.push(record),
        }
        self.write(records);
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<bool, SourceError> {
        let mut records = self.records();
        let before = records.len();
        records.retain(|held| held.name != key);
        let removed = records.len() < before;
        self.write(records);
        Ok(removed)
    }
}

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

struct Setup {
    clock: Arc<AtomicI64>,
    table: Arc<ByHand>,
    pending: Arc<MemoryTable<PendingTotp>>,
    totp: TotpAccounts,
}

impl Setup {
    /// The provider over `table`, as a process starting now opens it.
    fn open(table: Arc<ByHand>, clock: Arc<AtomicI64>) -> Self {
        let pending = Arc::new(MemoryTable::new());
        let reader = clock.clone();
        let totp = TotpAccounts::builder()
            .table(table.clone())
            .pending(pending.clone())
            .clock(move || reader.load(Ordering::SeqCst))
            .build()
            .expect("one bad enrolment does not refuse the table");
        Self {
            clock,
            table,
            pending,
            totp,
        }
    }

    fn new() -> Self {
        Self::open(Arc::new(ByHand::new()), Arc::new(AtomicI64::new(START)))
    }

    /// Another process, started after what was done to the table.
    fn started_again(&self) -> Self {
        Self::open(self.table.clone(), self.clock.clone())
    }

    /// Enrols `name` and answers its key.
    fn enrol(&self, name: &str) -> Vec<u8> {
        let link = self.totp.put(named(name)).unwrap().secret.unwrap();
        let secret = link
            .split(['?', '&'])
            .find_map(|part| part.strip_prefix("secret="))
            .unwrap();
        let key = data_encoding::BASE32_NOPAD
            .decode(secret.as_bytes())
            .unwrap();
        self.totp
            .put(AccountPut {
                secret: Some(code(&key, self.clock.load(Ordering::SeqCst))),
                ..named(name)
            })
            .unwrap();
        key
    }

    /// Presents the code of a step not used yet.
    fn present(&self, name: &str, key: &[u8]) -> Result<Verdict, ProviderError> {
        let now = self.clock.fetch_add(60, Ordering::SeqCst) + 60;
        self.totp.authenticate(Attempt {
            name: Some(name.to_owned()),
            secret: Some(code(key, now)),
            ..Attempt::default()
        })
    }

    fn signs_in(&self, name: &str, key: &[u8]) {
        let answer = self.present(name, key);
        assert!(
            matches!(answer, Ok(Verdict::Valid(_))),
            "{name}: {answer:?}"
        );
    }

    /// Changes `name`'s record by hand.
    fn edit(&self, name: &str, change: impl Fn(&mut TotpRecord)) {
        let mut records = self.table.records();
        records
            .iter_mut()
            .filter(|held| held.name == name)
            .for_each(change);
        self.table.write(records);
    }

    fn refused(&self) -> Vec<(String, String)> {
        self.totp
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

/// A secret cut short by an editor: what is left of it must not be said.
fn damage(record: &mut TotpRecord) {
    record.secret = "JBSWY3DP!".to_owned();
}

/// "Could not find out": never `Unknown`, `Invalid`, not found or a refusal of the request.
fn internal<T: std::fmt::Debug>(answer: Result<T, ProviderError>) {
    let refused = answer.expect_err("an enrolment set aside answered");
    assert_eq!(refused.status, Status::GUATIAO_ERR_INTERNAL, "{refused:?}");
}

fn pair(name: &str, reason: &str) -> (String, String) {
    (name.to_owned(), reason.to_owned())
}

#[test]
fn a_bad_enrolment_at_start_up_closes_its_own_account_alone() {
    let before = Setup::new();
    let (ana, ben) = (before.enrol("id-ana"), before.enrol("id-ben"));
    before.edit("id-ben", |record| {
        damage(record);
        record.owner = Some("owner-ben".to_owned());
    });
    let setup = before.started_again();
    setup.signs_in("id-ana", &ana);
    internal(setup.present("id-ben", &ben));
    assert_eq!(setup.refused(), [pair("id-ben", "the secret is damaged")]);
    let listed = setup.totp.accounts().unwrap();
    assert_eq!(listed[1].owner.as_deref(), Some("owner-ben"));
    assert!(!format!("{listed:?}").contains("JBSWY"));
}

#[test]
fn an_enrolment_that_goes_bad_while_running_closes_its_own_account_alone() {
    let setup = Setup::new();
    let (ana, ben) = (setup.enrol("id-ana"), setup.enrol("id-ben"));
    setup.signs_in("id-ben", &ben);
    let good = setup.table.records();
    setup.edit("id-ben", damage);
    setup.signs_in("id-ana", &ana);
    internal(setup.present("id-ben", &ben));
    // The others are listed, enrolled and administered beside it.
    assert_eq!(setup.totp.accounts().unwrap().len(), 2);
    let eva = setup.enrol("id-eva");
    setup.signs_in("id-eva", &eva);
    setup.table.write(good);
    setup.signs_in("id-ben", &ben);
}

/// Writes a second record under `id-ben`, with the key of `id-ana`.
fn double(setup: &Setup) {
    let mut records = setup.table.records();
    let mut second = records[0].clone();
    second.name = "id-ben".to_owned();
    records.push(second);
    setup.table.write(records);
}

#[test]
fn two_enrolments_of_one_id_at_start_up_close_that_account_alone() {
    let before = Setup::new();
    let (ana, ben) = (before.enrol("id-ana"), before.enrol("id-ben"));
    double(&before);
    let setup = before.started_again();
    setup.signs_in("id-ana", &ana);
    internal(setup.present("id-ben", &ben));
    internal(setup.present("id-ben", &ana));
    let reason = "another record has the same name";
    assert_eq!(setup.refused(), [pair("id-ben", reason)]);
}

#[test]
fn two_enrolments_of_one_id_while_running_close_that_account_alone() {
    let setup = Setup::new();
    let (ana, ben) = (setup.enrol("id-ana"), setup.enrol("id-ben"));
    double(&setup);
    internal(setup.present("id-ben", &ben));
    internal(setup.present("id-ben", &ana));
    setup.signs_in("id-ana", &ana);
    assert_eq!(setup.totp.accounts().unwrap().len(), 2);
    // Removing the account takes both, so neither is left to sign in.
    setup.totp.remove("id-ben".to_owned()).unwrap();
    assert_eq!(setup.table.records().len(), 1);
}

#[test]
fn a_bad_enrolment_is_held_and_nobody_sets_up_another_in_its_place() {
    let setup = Setup::new();
    setup.enrol("id-ana");
    setup.edit("id-ana", damage);
    let before = setup.table.records();
    for proved_current in [false, true] {
        internal(setup.totp.put(AccountPut {
            proved_current,
            ..named("id-ana")
        }));
    }
    for intent in [PutIntent::Create, PutIntent::Change] {
        internal(setup.totp.put(AccountPut {
            intent: Some(intent),
            ..named("id-ana")
        }));
    }
    internal(setup.totp.put(AccountPut {
        secret: Some("123456".to_owned()),
        ..named("id-ana")
    }));
    internal(setup.totp.put(AccountPut {
        disabled: Some(false),
        ..named("id-ana")
    }));
    internal(setup.totp.put(AccountPut {
        unlock: true,
        ..named("id-ana")
    }));
    assert_eq!(setup.table.records(), before, "nothing written");
    let listed = setup.totp.accounts().unwrap();
    assert_eq!(listed.len(), 1, "a first-run rule sees an account");
    assert!(listed[0].is_unreadable());
}

#[test]
fn a_reset_mends_a_bad_enrolment_and_lifts_neither_disabled_nor_its_owner() {
    let setup = Setup::new();
    setup.enrol("id-ana");
    setup.edit("id-ana", |record| {
        damage(record);
        record.disabled = true;
        record.owner = Some("owner-ana".to_owned());
    });
    setup
        .totp
        .put(AccountPut {
            reset: true,
            ..named("id-ana")
        })
        .unwrap();
    let ana = setup.totp.accounts().unwrap().remove(0);
    assert_eq!((ana.reset, ana.unreadable), (Some(true), None));
    assert_eq!(ana.disabled, Some(true), "a reset does not enable");
    assert_eq!(ana.owner.as_deref(), Some("owner-ana"));
    let begun = setup.totp.put(AccountPut {
        owner: Some("owner-ana".to_owned()),
        ..named("id-ana")
    });
    assert!(coqui_access::error::is_disabled(&begun.unwrap_err()));
}

#[test]
fn a_bad_enrolment_waiting_stops_nobody_else() {
    let setup = Setup::new();
    setup.totp.put(named("id-ana")).unwrap();
    let mut waiting = setup.pending.load().unwrap().records.remove(0);
    waiting.digits = 40;
    setup.pending.put(waiting).unwrap();
    let ben = setup.enrol("id-ben");
    setup.signs_in("id-ben", &ben);
    internal(setup.totp.put(AccountPut {
        secret: Some("123456".to_owned()),
        ..named("id-ana")
    }));
    assert_eq!(setup.totp.waiting().unwrap()[0].shown, "id-ana");
    setup.totp.remove("id-ana".to_owned()).unwrap();
    setup.enrol("id-ana");
}
