//! A person with a one-time code, the sealing key replaced without the old one, the right
//! password: the host decides from what the providers list who has a code, as the sign-in
//! page says, and the person is asked for the code or refused, never let in on the password.

use std::sync::Arc;

use coqui_access::{
    AccountInfo, AccountPut, Accounts, Attempt, Authenticator, Directory, Factor, Person,
    SignInContext, SignInDecision, SignInPolicy, Verdict, methods, purposes,
};
use coqui_access_kit::Sealer;
use coqui_access_kit::db::{AccessTables, TableNames};
use coqui_access_password::{AccountRecord, PasswordAccounts};
use coqui_access_signin::{RuleDef, SignInRules};
use coqui_access_totp::{PendingTotp, TotpAccounts, TotpRecord};
use coqui_db::records::{RecordSchema, Store};
use coqui_db::{Location, Settings};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

const OLD: &[u8] = b"the old sealing key, thirty-two bytes long";
const NEW: &[u8] = b"the new sealing key, thirty-two bytes long";
const PASSWORD: &str = "correct horse battery";

fn code(key: &[u8]) -> String {
    let now = coqui_access_kit::unix_now();
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(key).unwrap();
    mac.update(&((now / 30) as u64).to_be_bytes());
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

/// What a host runs: its providers over one database and its rules.
struct Host {
    passwords: PasswordAccounts,
    codes: TotpAccounts,
    rules: SignInRules,
}

impl Host {
    /// The host's process, its one-time code secrets sealed under `key`.
    fn start(location: &Location, key: &[u8]) -> Self {
        let schema =
            AccessTables::declare(RecordSchema::builder("host", 1), &TableNames::default())
                .build()
                .unwrap();
        let store = Store::open(location.clone(), &schema, Settings::default()).unwrap();
        let tables = AccessTables::new(Arc::new(store), TableNames::default());
        let sealer = Arc::new(Sealer::new(&[key]).unwrap());
        Self {
            passwords: PasswordAccounts::builder()
                .table(Arc::new(tables.table::<AccountRecord>("host:passwords")))
                .argon2(coqui_access_kit::Argon2Params::new(64, 1, 1).unwrap())
                .build()
                .unwrap(),
            codes: TotpAccounts::builder()
                .table(Arc::new(
                    tables
                        .table::<TotpRecord>("host:totp")
                        .sealed(sealer.clone()),
                ))
                .pending(Arc::new(
                    tables
                        .table::<PendingTotp>("host:totp_pending")
                        .sealed(sealer),
                ))
                .build()
                .unwrap(),
            // Who has a code is asked for it; everybody else signs in with a password.
            rules: SignInRules::builder()
                .rule(RuleDef::new([["password", "totp"]]).subjects(["group:has-code"]))
                .rule(RuleDef::new([["password"]]))
                .build()
                .unwrap(),
        }
    }

    /// Whether `person` holds a code, from what the provider lists: an account it cannot read
    /// holds one (`AccountInfo::unreadable`), one an administrator reset does not.
    fn has_code(&self, person: &Person) -> bool {
        let listed = self
            .codes
            .accounts()
            .expect("the codes could not be listed");
        listed.iter().any(|info: &AccountInfo| {
            info.name == person.id && (info.is_unreadable() || info.reset != Some(true))
        })
    }

    fn decide(&self, person: &Person, done: &[&str]) -> SignInDecision {
        let mut person = person.clone();
        if self.has_code(&person) {
            person.groups.push("has-code".to_owned());
        }
        self.rules
            .decide(SignInContext {
                purpose: purposes::SIGN_IN.to_owned(),
                done: done
                    .iter()
                    .map(|method| Factor {
                        method: (*method).to_owned(),
                        provider: None,
                        person: Some(person.id.clone()),
                    })
                    .collect(),
                person: Some(person),
                ..SignInContext::default()
            })
            .unwrap()
    }

    /// The password step: who it names.
    fn password(&self, name: &str) -> Person {
        let Verdict::Valid(lookup) = self
            .passwords
            .authenticate(Attempt {
                name: Some(name.to_owned()),
                secret: Some(PASSWORD.to_owned()),
                ..Attempt::default()
            })
            .unwrap()
        else {
            panic!("the right password was refused");
        };
        self.passwords.lookup(lookup).unwrap().unwrap()
    }

    /// The code step: `true` when the code is taken, `false` refused, an error when the
    /// provider could not find out (and the host refuses the sign-in).
    fn code(&self, person: &Person, code: &str) -> Result<bool, String> {
        self.codes
            .authenticate(Attempt {
                name: Some(person.id.clone()),
                secret: Some(code.to_owned()),
                method: Some(methods::TOTP.to_owned()),
                ..Attempt::default()
            })
            .map(|verdict| matches!(verdict, Verdict::Valid(_)))
            .map_err(|error| error.message.to_string())
    }
}

#[test]
fn a_code_that_cannot_be_read_is_asked_for_or_refused_never_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let location = Location::file(&dir.path().join("host.db"));
    let before = Host::start(&location, OLD);
    before
        .passwords
        .put(AccountPut {
            name: "ana".to_owned(),
            secret: Some(PASSWORD.to_owned()),
            ..AccountPut::default()
        })
        .unwrap();
    let ana = before.password("ana");
    let link = before
        .codes
        .put(AccountPut {
            name: ana.id.clone(),
            ..AccountPut::default()
        })
        .unwrap()
        .secret
        .unwrap();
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
    before
        .codes
        .put(AccountPut {
            name: ana.id.clone(),
            secret: Some(code(&key)),
            ..AccountPut::default()
        })
        .unwrap();
    // Before: the password alone is not enough.
    let asked = before.decide(&ana, &["password"]);
    assert!(!asked.complete);
    drop(before);

    // The key is replaced and the old one not kept.
    let host = Host::start(&location, NEW);
    let ana = host.password("ana");
    let decided = host.decide(&ana, &["password"]);
    assert!(
        !decided.complete,
        "the password alone let in a person who has a code"
    );
    assert!(
        decided
            .methods
            .iter()
            .any(|offer| offer.method == methods::TOTP),
        "{decided:?}"
    );
    // The right code cannot be checked: the provider could not find out, so the host refuses.
    let presented = host.code(&ana, &code(&key));
    assert!(presented.is_err(), "{presented:?}");
    // Nor can anyone set a code up in its place.
    assert!(
        host.codes
            .put(AccountPut {
                name: ana.id.clone(),
                ..AccountPut::default()
            })
            .is_err()
    );
}
