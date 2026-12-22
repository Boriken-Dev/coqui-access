//! Helpers the provider's tests share: building a provider against a stand-in's address, a
//! sign-in attempt, and a bound on how long a call may take.

#![allow(dead_code)]

use std::thread;
use std::time::{Duration, Instant};

use coqui_access::guatiao::{FromValue, Map};
use coqui_access::{Attempt, Verdict};
use coqui_access_ldap::{LdapAccounts, LdapAccountsConfig};
use guatiao_builder::Described;

/// Waits until `done` holds, up to `limit`.
pub fn wait_for(limit: Duration, done: impl Fn() -> bool) -> bool {
    let until = Instant::now() + limit;
    while Instant::now() < until {
        if done() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    done()
}

/// A provider for `url` with a search account, from the settings in `more`.
pub fn provider(url: &str, more: impl FnOnce(&mut Map)) -> LdapAccounts {
    build(url, true, more)
}

/// A provider for `url` whose search account binds anonymously.
pub fn anonymous_provider(url: &str, more: impl FnOnce(&mut Map)) -> LdapAccounts {
    build(url, false, more)
}

fn build(url: &str, credentials: bool, more: impl FnOnce(&mut Map)) -> LdapAccounts {
    let mut value = Map::new();
    value.set("url", url.to_owned());
    value.set("base", "dc=example,dc=test".to_owned());
    if credentials {
        value.set("bind", "uid=search,dc=example,dc=test".to_owned());
        value.set("bind_password", "search-secret".to_owned());
    }
    more(&mut value);
    let config = Described::<LdapAccountsConfig>::from_value(&value.into())
        .expect("the test configuration matches the provider schema")
        .0;
    LdapAccounts::new(config).expect("the test configuration is valid")
}

pub fn attempt(name: &str, secret: &str) -> Attempt {
    Attempt {
        name: Some(name.to_owned()),
        secret: Some(secret.to_owned()),
        headers: Vec::new(),
        peer: None,
        secure: Some(false),
        certificate: None,
        certificates: None,
        method: None,
        challenge: None,
    }
}

/// A login. The stand-in's directory holds nobody, so a login that gets an answer is
/// `Verdict::Unknown`.
pub fn login(
    accounts: &LdapAccounts,
    name: &str,
) -> Result<Verdict, coqui_access::guatiao::library::ProviderError> {
    use coqui_access::Authenticator;
    accounts.authenticate(attempt(name, "pw"))
}

/// Runs `work` on its own thread and gives its result, or panics if it has not finished
/// within `limit`: a login that should have timed out fails the test instead of hanging it.
pub fn within<T: Send + 'static>(
    limit: Duration,
    what: &str,
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (sender, receiver) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(work());
    });
    receiver
        .recv_timeout(limit)
        .unwrap_or_else(|_| panic!("{what} was still waiting after {limit:?}"))
}
