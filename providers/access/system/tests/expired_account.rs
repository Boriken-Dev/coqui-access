//! A lookup asks PAM: an account that has expired is not found, and is with the check off.
//!
//! Ignored by default. `COQUI_ACCESS_TEST_SYSTEM_USER` names a throwaway account made for the
//! purpose and expired with `chage -E 0`, never a real one; the service `coqui-access` has its
//! file. Under `pam_unix` it needs root.
#![cfg(target_os = "linux")]

use coqui_access::{Directory, Lookup};
use coqui_access_system::{AccountCheck, SystemAccounts};

#[test]
#[ignore = "needs an expired OS account named by COQUI_ACCESS_TEST_SYSTEM_USER"]
fn an_expired_account_is_nobody_unless_the_check_is_off() {
    let user = std::env::var("COQUI_ACCESS_TEST_SYSTEM_USER")
        .expect("COQUI_ACCESS_TEST_SYSTEM_USER names the account");
    let lookup = |check| {
        SystemAccounts::builder()
            .account_check(check)
            .build()
            .expect("the provider builds")
            .lookup(Lookup {
                by: "name".to_owned(),
                value: user.clone(),
                ..Lookup::default()
            })
            .expect("an answer")
            .map(|person| person.name)
    };
    assert_eq!(lookup(AccountCheck::Off), Some(user.clone()), "it is there");
    assert_eq!(lookup(AccountCheck::Pam), None);
}
