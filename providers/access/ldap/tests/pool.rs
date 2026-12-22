//! The search account's connections are a bounded pool: never more than `pool_size`, checked
//! before they are reused, closed when idle, and never left bound as a person.

mod support;

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use coqui_access::guatiao::Status;
use coqui_access::{Authenticator, Verdict};
use coqui_access_ldap::test_support::{Behaviour, Entry, LdapStandIn};
use support::{anonymous_provider, attempt, login, provider, wait_for, within};

const HUNG: Duration = Duration::from_secs(20);

const SEARCH_ACCOUNT: &str = "uid=search,dc=example,dc=test";
const PERSON: &str = "cn=ana,dc=example,dc=test";

fn answering(delay: Duration) -> LdapStandIn {
    let stand_in = LdapStandIn::start();
    stand_in.set_behaviour(Behaviour::Answers { delay });
    stand_in
}

/// A directory holding the search account and `ana`, whose password is `right`.
fn directory() -> LdapStandIn {
    LdapStandIn::with_people(vec![
        Entry {
            dn: SEARCH_ACCOUNT.to_owned(),
            password: "search-secret".to_owned(),
            attributes: Vec::new(),
        },
        Entry {
            dn: PERSON.to_owned(),
            password: "right".to_owned(),
            attributes: vec![("sAMAccountName".to_owned(), vec!["ana".to_owned()])],
        },
    ])
}

#[test]
fn the_pool_never_exceeds_its_size_under_concurrent_logins() {
    let stub = answering(Duration::from_millis(30));
    let accounts = Arc::new(provider(&stub.url(), |value| {
        value.set("pool_size", 3_u32);
        value.set("pool_wait_seconds", 15_u32);
    }));
    let workers: Vec<_> = (0..12)
        .map(|worker| {
            let accounts = Arc::clone(&accounts);
            thread::spawn(move || {
                for round in 0..3 {
                    let verdict = login(&accounts, &format!("user{worker}-{round}"))
                        .expect("a login waits for a connection and then gets its answer");
                    assert_eq!(verdict, Verdict::Unknown);
                }
            })
        })
        .collect();
    within(HUNG, "twelve workers' logins", move || {
        for worker in workers {
            worker.join().unwrap();
        }
    });
    assert!(
        stub.peak() <= 3,
        "{} connections were open at once with pool_size 3",
        stub.peak()
    );
    assert!(
        stub.accepted() <= 3,
        "connections are reused: {} were opened for 36 logins",
        stub.accepted()
    );
    assert!(stub.searches() >= 36);
}

#[test]
fn a_login_waits_a_bounded_time_for_a_free_connection_and_names_the_pool() {
    let stub = answering(Duration::from_secs(3));
    let accounts = Arc::new(provider(&stub.url(), |value| {
        value.set("pool_size", 1_u32);
        value.set("pool_wait_seconds", 1_u32);
        value.set("timeout_seconds", 10_u32);
    }));
    let holder = {
        let accounts = Arc::clone(&accounts);
        thread::spawn(move || login(&accounts, "slow"))
    };
    assert!(
        wait_for(Duration::from_secs(5), || stub.searches() >= 1),
        "the first login holds the only connection"
    );
    let started = Instant::now();
    let error = within(HUNG, "a login waiting for the only connection", {
        let accounts = Arc::clone(&accounts);
        move || login(&accounts, "waiting")
    })
    .expect_err("a login that finds the pool full for the whole wait fails");
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_secs(3),
        "the wait is one second: {waited:?}"
    );
    assert_eq!(error.status, Status::GUATIAO_ERR_INTERNAL);
    let message = error.message().to_owned();
    assert!(
        message.contains("127.0.0.1") && message.contains("pool timed out after 1 s"),
        "{message}"
    );
    assert_eq!(
        within(HUNG, "the login that held the connection", move || {
            holder.join().unwrap()
        })
        .unwrap(),
        Verdict::Unknown
    );
    assert_eq!(stub.accepted(), 1, "the waiting login opened nothing");
}

#[test]
fn a_dead_pooled_connection_is_replaced_by_the_next_login() {
    let stub = answering(Duration::ZERO);
    let accounts = provider(&stub.url(), |_| {});
    assert_eq!(login(&accounts, "ana").unwrap(), Verdict::Unknown);
    assert_eq!(login(&accounts, "ana").unwrap(), Verdict::Unknown);
    assert_eq!(stub.accepted(), 1, "the second login reuses the connection");
    // The directory goes away from under the idle connection, as a restart or a firewall's
    // idle timeout would do it.
    stub.drop_connections();
    assert!(wait_for(Duration::from_secs(5), || stub.live() == 0));
    assert_eq!(
        login(&accounts, "ana").unwrap(),
        Verdict::Unknown,
        "the dead connection is replaced, not reported as the directory being down"
    );
    assert_eq!(stub.accepted(), 2);
    assert_eq!(stub.live(), 1);
}

#[test]
fn a_login_after_the_pool_idles_works() {
    let stub = answering(Duration::ZERO);
    let accounts = provider(&stub.url(), |value| {
        value.set("pool_idle_seconds", 1_u32);
    });
    assert_eq!(login(&accounts, "ana").unwrap(), Verdict::Unknown);
    assert_eq!(stub.live(), 1);
    assert!(
        wait_for(Duration::from_secs(10), || stub.live() == 0),
        "the idle connection is closed without anyone asking for it"
    );
    assert_eq!(login(&accounts, "ana").unwrap(), Verdict::Unknown);
    assert_eq!(stub.accepted(), 2);
}

#[test]
fn with_no_idle_time_every_login_opens_and_closes_its_own_connection() {
    let stub = answering(Duration::ZERO);
    let accounts = provider(&stub.url(), |value| {
        value.set("pool_idle_seconds", 0_u32);
    });
    for _ in 0..2 {
        assert_eq!(login(&accounts, "ana").unwrap(), Verdict::Unknown);
    }
    assert_eq!(stub.accepted(), 2);
    assert!(wait_for(Duration::from_secs(5), || stub.live() == 0));
}

#[test]
fn a_connection_a_person_bound_on_is_bound_as_the_search_account_before_it_is_reused() {
    let stub = directory();
    let accounts = provider(&stub.url(), |_| {});
    let right = accounts.authenticate(attempt("ana", "right")).unwrap();
    assert!(matches!(right, Verdict::Valid(_)), "{right:?}");
    let wrong = accounts.authenticate(attempt("ana", "wrong")).unwrap();
    assert_eq!(wrong, Verdict::Invalid);
    assert_eq!(stub.accepted(), 1, "both logins used the one connection");
    // Each login: the search account, the person, the search account again. Whatever the
    // person's bind answered, the connection was never left as the person: the last bind
    // on it is the search account's.
    assert_eq!(stub.binds(), 5);
    assert_eq!(stub.binds_as(SEARCH_ACCOUNT), 3);
    assert_eq!(stub.binds_as(PERSON), 2);
}

#[test]
fn an_anonymous_search_account_is_bound_anonymously_again_after_a_person() {
    let stub = directory();
    let accounts = anonymous_provider(&stub.url(), |_| {});
    for _ in 0..2 {
        let verdict = accounts.authenticate(attempt("ana", "right")).unwrap();
        assert!(matches!(verdict, Verdict::Valid(_)), "{verdict:?}");
    }
    // An anonymous search account sends no bind of its own; after a person's bind the
    // connection is made anonymous again, and so serves the next login.
    assert_eq!(stub.binds(), 4);
    assert_eq!(stub.binds_as(PERSON), 2);
    assert_eq!(stub.binds_as(""), 2);
    assert_eq!(stub.accepted(), 1);
}
