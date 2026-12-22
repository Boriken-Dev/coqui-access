//! Passkeys sealed in a database and read again under another key: every account is held and
//! cannot be read, and no answer about one says "nobody" or "no passkey".

mod support;

use std::sync::Arc;

use coqui_access::guatiao::Status;
use coqui_access::guatiao::library::ProviderError;
use coqui_access::{
    AccountPut, Accounts, Attempt, Authenticator, ChallengeRequest, Challenger, Directory, Lookup,
    Verdict,
};
use coqui_access_kit::Sealer;
use coqui_access_kit::db::{AccessTables, TableNames};
use coqui_access_passkey::{Ceremony, PasskeyAccount, Passkeys, PendingRegistration};
use coqui_db::records::{RecordSchema, Store};
use coqui_db::{Location, Settings};
use support::{Device, ORIGIN, RP_ID};

const OLD: &[u8] = b"the old sealing key, thirty-two bytes long";
const NEW: &[u8] = b"the new sealing key, thirty-two bytes long";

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

    /// The provider over the database, every table sealed under `key`.
    fn passkeys(&self, key: &[u8]) -> Passkeys {
        let schema = AccessTables::declare(
            RecordSchema::builder("passkey_test", 1),
            &TableNames::default(),
        )
        .build()
        .unwrap();
        let store = Store::open(self.location.clone(), &schema, Settings::default()).unwrap();
        let tables = AccessTables::new(Arc::new(store), TableNames::default());
        let sealer = Arc::new(Sealer::new(&[key]).unwrap());
        Passkeys::builder()
            .rp_id(RP_ID)
            .origin(ORIGIN)
            .table(Arc::new(
                tables
                    .table::<PasskeyAccount>("test:passkeys")
                    .sealed(sealer.clone()),
            ))
            .pending(Arc::new(
                tables
                    .table::<PendingRegistration>("test:passkey_pending")
                    .sealed(sealer.clone()),
            ))
            .ceremonies(Arc::new(
                tables
                    .table::<Ceremony>("test:passkey_ceremonies")
                    .sealed(sealer),
            ))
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

async fn enrol(passkeys: &Passkeys, name: &str, device: &mut Device) {
    let options = passkeys.put(named(name)).unwrap().secret.unwrap();
    let answer = device.register(ORIGIN, &options).await.unwrap();
    passkeys
        .put(AccountPut {
            secret: Some(answer),
            ..named(name)
        })
        .unwrap();
}

fn challenge(passkeys: &Passkeys, name: Option<&str>) -> Result<String, ProviderError> {
    passkeys
        .challenge(ChallengeRequest {
            method: Some("passkey".to_owned()),
            name: name.map(str::to_owned),
            peer: None,
        })
        .map(|challenge| challenge.options)
}

/// "Could not find out": never `Unknown`, `Invalid`, not found or a refusal of the request.
fn internal<T: std::fmt::Debug>(answer: Result<T, ProviderError>) {
    let refused = answer.expect_err("an unreadable account answered");
    assert_eq!(refused.status, Status::GUATIAO_ERR_INTERNAL, "{refused:?}");
}

#[tokio::test]
async fn an_account_sealed_under_a_key_no_longer_given_is_held_and_refused() {
    let db = Db::new();
    let before = db.passkeys(OLD);
    let (mut ana, mut ben) = (Device::new(), Device::new());
    enrol(&before, "ana", &mut ana).await;
    enrol(&before, "ben", &mut ben).await;
    let credential = before.accounts().unwrap()[0].credentials.clone().unwrap()[0]
        .id
        .clone();
    before.put(named("cat")).unwrap();
    drop(before);

    let passkeys = db.passkeys(NEW);
    let listed = passkeys.accounts().unwrap();
    assert_eq!(listed.len(), 2, "{listed:?}");
    for (info, name) in listed.iter().zip(["ana", "ben"]) {
        assert_eq!(info.name, name);
        assert_eq!(info.unreadable, Some(true));
        assert_eq!(info.credentials, None);
    }
    assert_eq!(passkeys.waiting().unwrap()[0].shown, "cat");

    // A named account: could not find out, whatever is asked of it.
    internal(challenge(&passkeys, Some("ana")));
    for by in ["name", "id"] {
        internal(passkeys.lookup(Lookup {
            by: by.to_owned(),
            value: "ana".to_owned(),
            ..Lookup::default()
        }));
    }
    internal(passkeys.put(named("ana")));
    internal(passkeys.put(AccountPut {
        secret: Some("{}".to_owned()),
        ..named("ana")
    }));
    internal(passkeys.put(AccountPut {
        disabled: Some(true),
        ..named("ana")
    }));
    internal(passkeys.put(AccountPut {
        secret: Some(format!("remove:{credential}")),
        ..named("ana")
    }));
    internal(passkeys.put(AccountPut {
        secret: Some(format!("label:{credential}")),
        display_name: Some("phone".to_owned()),
        ..named("ana")
    }));
    internal(passkeys.put(AccountPut {
        secret: Some("{}".to_owned()),
        ..named("cat")
    }));

    // With no name: the passkey presented matches nobody read, and may be one of theirs.
    let options = challenge(&passkeys, None).unwrap();
    let answer = ana.authenticate(ORIGIN, &options).await.unwrap();
    internal(passkeys.authenticate(Attempt {
        method: Some("passkey".to_owned()),
        challenge: Some(support::challenge_of(&options)),
        secret: Some(answer),
        ..Attempt::default()
    }));

    // The administrator's ways out: a reset takes the account whole, a removal too.
    passkeys
        .put(AccountPut {
            reset: true,
            ..named("ana")
        })
        .unwrap();
    passkeys.remove("ben".to_owned()).unwrap();
    passkeys.remove("cat".to_owned()).unwrap();
    assert!(passkeys.accounts().unwrap().is_empty());
    assert!(passkeys.waiting().unwrap().is_empty());
    // And then the name is free, and a passkey of nobody's is nobody's.
    let options = challenge(&passkeys, None).unwrap();
    let answer = ana.authenticate(ORIGIN, &options).await.unwrap();
    assert_eq!(
        passkeys
            .authenticate(Attempt {
                method: Some("passkey".to_owned()),
                challenge: Some(support::challenge_of(&options)),
                secret: Some(answer),
                ..Attempt::default()
            })
            .unwrap(),
        Verdict::Invalid
    );
    enrol(&passkeys, "ana", &mut Device::new()).await;
}
