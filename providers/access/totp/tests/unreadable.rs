//! Enrolments sealed in a database and read again under another key: every one is held and
//! cannot be read, and no answer about one says "not enrolled".

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use coqui_access::guatiao::Status;
use coqui_access::guatiao::library::ProviderError;
use coqui_access::{AccountPut, Accounts, Attempt, Authenticator, Verdict};
use coqui_access_kit::Sealer;
use coqui_access_kit::db::{AccessTables, TableNames};
use coqui_access_totp::{PendingTotp, TotpAccounts, TotpRecord};
use coqui_db::records::{RecordSchema, Store};
use coqui_db::{Location, Settings};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

const START: i64 = 1_700_000_000;
const OLD: &[u8] = b"the old sealing key, thirty-two bytes long";
const NEW: &[u8] = b"the new sealing key, thirty-two bytes long";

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

/// One database, as each process opens it.
struct Db {
    location: Location,
    _dir: tempfile::TempDir,
}

impl Db {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self {
            location: Location::file(&dir.path().join("access.db")),
            _dir: dir,
        }
    }

    /// The provider over the database, its secrets sealed under `key`.
    fn totp(&self, key: &[u8], clock: Arc<AtomicI64>) -> TotpAccounts {
        let schema = AccessTables::declare(
            RecordSchema::builder("totp_test", 1),
            &TableNames::default(),
        )
        .build()
        .unwrap();
        let store = Store::open(self.location.clone(), &schema, Settings::default()).unwrap();
        let tables = AccessTables::new(Arc::new(store), TableNames::default());
        let sealer = Arc::new(Sealer::new(&[key]).unwrap());
        TotpAccounts::builder()
            .table(Arc::new(
                tables
                    .table::<TotpRecord>("test:totp")
                    .sealed(sealer.clone()),
            ))
            .pending(Arc::new(
                tables
                    .table::<PendingTotp>("test:totp_pending")
                    .sealed(sealer),
            ))
            .clock(move || clock.load(Ordering::SeqCst))
            .build()
            .unwrap()
    }
}

fn named(name: &str) -> AccountPut {
    AccountPut {
        name: name.to_owned(),
        ..AccountPut::default()
    }
}

/// Enrols `name` and answers its key.
fn enrol(totp: &TotpAccounts, name: &str, now: i64) -> Vec<u8> {
    let link = totp.put(named(name)).unwrap().secret.unwrap();
    let secret = link
        .split("secret=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let key = data_encoding::BASE32_NOPAD
        .decode(secret.as_bytes())
        .unwrap();
    totp.put(AccountPut {
        secret: Some(code(&key, now)),
        ..named(name)
    })
    .unwrap();
    key
}

fn present(totp: &TotpAccounts, name: &str, code: &str) -> Result<Verdict, ProviderError> {
    totp.authenticate(Attempt {
        name: Some(name.to_owned()),
        secret: Some(code.to_owned()),
        ..Attempt::default()
    })
}

/// "Could not find out": never `Unknown`, `Invalid`, not found or a refusal of the request.
fn internal<T: std::fmt::Debug>(answer: Result<T, ProviderError>) {
    let refused = answer.expect_err("an unreadable enrolment answered");
    assert_eq!(refused.status, Status::GUATIAO_ERR_INTERNAL, "{refused:?}");
}

#[test]
fn an_enrolment_sealed_under_a_key_no_longer_given_is_held_and_refused() {
    let db = Db::new();
    let clock = Arc::new(AtomicI64::new(START));
    let before = db.totp(OLD, clock.clone());
    let ana = enrol(&before, "id-ana", START);
    enrol(&before, "id-ben", START);
    before.put(named("id-cat")).unwrap();
    drop(before);

    clock.store(START + 60, Ordering::SeqCst);
    let totp = db.totp(NEW, clock.clone());
    // Listed, enrolled and refused; nothing else known of them.
    let listed = totp.accounts().unwrap();
    assert_eq!(listed.len(), 2, "{listed:?}");
    for (info, name) in listed.iter().zip(["id-ana", "id-ben"]) {
        assert_eq!((info.name.as_str(), info.id.as_str()), (name, name));
        assert_eq!(info.unreadable, Some(true));
        assert_eq!((info.disabled, info.reset), (None, None));
    }
    // The waiting enrolment is listed by its name too.
    let waiting = totp.waiting().unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].shown, "id-cat");

    // Every answer about a named account: could not find out.
    internal(present(&totp, "id-ana", &code(&ana, START + 60)));
    internal(totp.authenticate(Attempt {
        name: Some("id-ana".to_owned()),
        secret: Some("AAAAA-BBBBB".to_owned()),
        method: Some(coqui_access::methods::RECOVERY_CODE.to_owned()),
        ..Attempt::default()
    }));
    internal(totp.put(named("id-ana")));
    internal(totp.put(AccountPut {
        proved_current: true,
        ..named("id-ana")
    }));
    internal(totp.put(AccountPut {
        secret: Some("123456".to_owned()),
        ..named("id-ana")
    }));
    internal(totp.put(AccountPut {
        disabled: Some(true),
        ..named("id-ana")
    }));
    internal(totp.put(AccountPut {
        unlock: true,
        ..named("id-ana")
    }));
    internal(totp.put(AccountPut {
        secret: Some("123456".to_owned()),
        ..named("id-cat")
    }));
    // Somebody never enrolled is still nobody.
    assert_eq!(
        present(&totp, "id-dan", "123456").unwrap(),
        Verdict::Unknown
    );

    // The administrator's ways out: a reset keeps the mark, a removal takes it all.
    totp.put(AccountPut {
        reset: true,
        ..named("id-ana")
    })
    .unwrap();
    let ana_now = totp
        .accounts()
        .unwrap()
        .into_iter()
        .find(|info| info.name == "id-ana")
        .unwrap();
    assert_eq!((ana_now.reset, ana_now.unreadable), (Some(true), None));
    assert_eq!(
        present(&totp, "id-ana", &code(&ana, START + 60)).unwrap(),
        Verdict::Unknown,
        "a reset account holds no factor"
    );
    let again = enrol(&totp, "id-ana", START + 60);
    clock.store(START + 120, Ordering::SeqCst);
    assert!(matches!(
        present(&totp, "id-ana", &code(&again, START + 120)).unwrap(),
        Verdict::Valid(_)
    ));
    totp.remove("id-ben".to_owned()).unwrap();
    totp.remove("id-cat".to_owned()).unwrap();
    assert_eq!(totp.accounts().unwrap().len(), 1);
    assert!(totp.waiting().unwrap().is_empty());
}
