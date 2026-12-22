//! Every step of a login has a limit, and a step that runs out of it fails the login with an
//! error that names the directory and the step, against a directory that accepts TCP and then
//! answers nothing (or, for the search, answers the bind and nothing more).

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use coqui_access::guatiao::Status;
use coqui_access::{Directory, Lookup};
use coqui_access_ldap::test_support::{Behaviour, LdapStandIn};
use support::{login, provider, within};

/// A login runs on its own thread; this is how long a test waits for one before it calls the
/// login hung, well past the one-second limits the tests set.
const HUNG: Duration = Duration::from_secs(8);

#[test]
fn a_directory_that_never_answers_the_bind_times_out_within_the_setting_and_names_the_step() {
    let stub = LdapStandIn::start();
    stub.set_behaviour(Behaviour::Silent);
    // The step's own setting wins over the default for every step.
    let accounts = Arc::new(provider(&stub.url(), |value| {
        value.set("timeout_seconds", 30_u32);
        value.set("bind_timeout_seconds", 1_u32);
    }));
    let started = Instant::now();
    let error = within(
        HUNG,
        "a login against a directory that never answers the bind",
        {
            let accounts = Arc::clone(&accounts);
            move || login(&accounts, "ana")
        },
    )
    .expect_err("a bind that gets no answer is an error, never an empty success");
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_secs(5),
        "the bind limit is one second, and the login waited {waited:?}"
    );
    assert_eq!(error.status, Status::GUATIAO_ERR_INTERNAL);
    let message = error.message().to_owned();
    assert!(
        message.contains("127.0.0.1"),
        "names the directory: {message}"
    );
    assert!(
        message.contains("bind timed out after 1 s"),
        "names the step and the limit: {message}"
    );
    assert!(!message.contains("search-secret"), "no secret: {message}");
}

#[test]
fn a_search_that_gets_no_answer_times_out_within_the_default_and_names_the_step() {
    let stub = LdapStandIn::start();
    stub.set_behaviour(Behaviour::BindThenSilent);
    // Only the default is set: every step takes it.
    let accounts = Arc::new(provider(&stub.url(), |value| {
        value.set("timeout_seconds", 1_u32);
    }));
    let started = Instant::now();
    let error = within(HUNG, "a login whose search is never answered", {
        let accounts = Arc::clone(&accounts);
        move || login(&accounts, "ana")
    })
    .expect_err("a search that gets no answer is an error");
    assert!(started.elapsed() < Duration::from_secs(5));
    let message = error.message().to_owned();
    assert!(
        message.contains("127.0.0.1") && message.contains("search timed out after 1 s"),
        "{message}"
    );
    // A lookup is a search too, and fails the same way.
    let lookup = within(HUNG, "a lookup whose search is never answered", move || {
        accounts.lookup(Lookup {
            by: "name".to_owned(),
            value: "ana".to_owned(),
            ..Lookup::default()
        })
    })
    .expect_err("a lookup that gets no answer is an error, never nobody");
    assert!(lookup.message().contains("search timed out after 1 s"));
}

#[test]
fn a_tls_handshake_that_never_completes_times_out_and_names_the_step() {
    let stub = LdapStandIn::start();
    stub.set_behaviour(Behaviour::Silent);
    let url = stub.url().replacen("ldap://", "ldaps://", 1);
    let accounts = Arc::new(provider(&url, |value| {
        value.set("timeout_seconds", 30_u32);
        value.set("tls_timeout_seconds", 1_u32);
    }));
    let started = Instant::now();
    let error = within(
        HUNG,
        "a login whose TLS handshake is never answered",
        move || login(&accounts, "ana"),
    )
    .expect_err("a handshake that gets no answer is an error");
    assert!(started.elapsed() < Duration::from_secs(5));
    let message = error.message().to_owned();
    assert!(
        message.contains("127.0.0.1") && message.contains("tls timed out after 1 s"),
        "{message}"
    );
}

#[test]
fn a_refused_connection_names_the_directory_and_the_connect_step() {
    // A port nothing listens on: bound, noted and released.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let accounts = provider(&format!("ldap://127.0.0.1:{port}"), |_| {});
    let error = within(HUNG, "a login to a port nobody listens on", move || {
        login(&accounts, "ana")
    })
    .expect_err("a refused connection is an error");
    let message = error.message().to_owned();
    assert!(
        message.contains("directory 127.0.0.1: connect failed"),
        "{message}"
    );
}
