//! The directory stand-in other crates' tests use: what it answers to a bind and a search, what
//! it counts, how it is told to misbehave, and that dropping it leaves nothing behind.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use coqui_access_ldap::test_support::{Behaviour, Entry, LdapStandIn};
use ldap3::{LdapConn, LdapError, Scope, SearchEntry};

mod support;
use support::wait_for;

const BASE: &str = "dc=example,dc=test";

fn person(name: &str, password: &str, attributes: &[(&str, &[&str])]) -> Entry {
    Entry {
        dn: format!("cn={name},ou=people,{BASE}"),
        password: password.to_owned(),
        attributes: attributes
            .iter()
            .map(|(attribute, values)| {
                (
                    (*attribute).to_owned(),
                    values.iter().map(|value| (*value).to_owned()).collect(),
                )
            })
            .collect(),
        ..Entry::default()
    }
}

fn people() -> Vec<Entry> {
    vec![
        person(
            "ana",
            "ana-secret",
            &[
                ("sAMAccountName", &["ana"]),
                ("mail", &["ana@example.test"]),
                ("memberOf", &["cn=ops", "cn=dev"]),
            ],
        ),
        person(
            "ben",
            "ben-secret",
            &[("sAMAccountName", &["ben"]), ("memberOf", &["cn=dev"])],
        ),
        Entry {
            dn: format!("cn=search,{BASE}"),
            password: "search-secret".to_owned(),
            ..Entry::default()
        },
    ]
}

fn connect(stand_in: &LdapStandIn) -> LdapConn {
    let mut conn = LdapConn::new(&stand_in.url()).expect("a connection to the stand-in");
    conn.with_timeout(Duration::from_secs(5));
    conn
}

fn found(
    conn: &mut LdapConn,
    base: &str,
    scope: Scope,
    filter: &str,
    attributes: Vec<&str>,
) -> Vec<SearchEntry> {
    let (entries, _) = conn
        .search(base, scope, filter, attributes)
        .expect("an answer")
        .success()
        .expect("a successful search");
    let mut entries: Vec<_> = entries.into_iter().map(SearchEntry::construct).collect();
    entries.sort_by(|a, b| a.dn.cmp(&b.dn));
    entries
}

fn names(entries: &[SearchEntry]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| entry.attrs["sAMAccountName"][0].clone())
        .collect()
}

#[test]
fn a_bind_is_checked_against_the_entrys_password() {
    let stand_in = LdapStandIn::with_people(people());
    let mut conn = connect(&stand_in);
    let ana = format!("cn=ana,ou=people,{BASE}");
    assert_eq!(conn.simple_bind(&ana, "ana-secret").unwrap().rc, 0);
    assert_eq!(conn.simple_bind(&ana, "wrong").unwrap().rc, 49);
    assert_eq!(
        conn.simple_bind(&ana, "").unwrap().rc,
        49,
        "a name with no password is not an anonymous bind"
    );
    assert_eq!(
        conn.simple_bind(&ana, "ben-secret").unwrap().rc,
        49,
        "another person's password is wrong"
    );
    assert_eq!(
        conn.simple_bind(&format!("cn=nobody,{BASE}"), "ana-secret")
            .unwrap()
            .rc,
        49,
        "an unknown name answers as a wrong password does"
    );
    assert_eq!(conn.simple_bind("", "").unwrap().rc, 0, "anonymous");
}

#[test]
fn start_accepts_any_bind_and_finds_nobody_until_people_are_set() {
    let stand_in = LdapStandIn::start();
    let mut conn = connect(&stand_in);
    assert_eq!(conn.simple_bind("cn=x,dc=y", "anything").unwrap().rc, 0);
    assert!(found(&mut conn, BASE, Scope::Subtree, "(objectClass=*)", vec![]).is_empty());
    stand_in.set_people(people());
    let ana = format!("cn=ana,ou=people,{BASE}");
    assert_eq!(conn.simple_bind(&ana, "anything").unwrap().rc, 49);
    assert_eq!(conn.simple_bind(&ana, "ana-secret").unwrap().rc, 0);
}

#[test]
fn binds_are_counted_by_the_name_they_were_made_as() {
    let stand_in = LdapStandIn::with_people(people());
    let mut conn = connect(&stand_in);
    let ana = format!("cn=ana,ou=people,{BASE}");
    let _ = conn.simple_bind(&ana, "ana-secret").unwrap();
    let _ = conn.simple_bind(&ana, "wrong").unwrap();
    let _ = conn.simple_bind(&format!("cn=nobody,{BASE}"), "x").unwrap();
    let _ = conn.simple_bind("", "").unwrap();
    assert_eq!(stand_in.binds(), 4);
    assert_eq!(stand_in.binds_as(&ana), 2, "whatever the answer was");
    assert_eq!(
        stand_in.binds_as(&ana.to_uppercase()),
        2,
        "names compare without regard to case"
    );
    assert_eq!(stand_in.binds_as(&format!("cn=nobody,{BASE}")), 1);
    assert_eq!(stand_in.binds_as(""), 1);
    assert_eq!(stand_in.binds_as(&format!("cn=ben,ou=people,{BASE}")), 0);
    assert_eq!(stand_in.searches(), 0);
}

#[test]
fn a_search_is_answered_by_each_filter_form() {
    let stand_in = LdapStandIn::with_people(people());
    let mut conn = connect(&stand_in);
    let mut search = |filter: &str| {
        let entries = found(
            &mut conn,
            BASE,
            Scope::Subtree,
            filter,
            vec!["sAMAccountName"],
        );
        entries
            .iter()
            .filter(|entry| entry.attrs.contains_key("sAMAccountName"))
            .map(|entry| entry.attrs["sAMAccountName"][0].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(search("(sAMAccountName=ana)"), ["ana"], "equality");
    assert_eq!(
        search("(samaccountname=ANA)"),
        ["ana"],
        "without regard to case"
    );
    assert_eq!(
        search("(memberOf=cn=dev)"),
        ["ana", "ben"],
        "any of an attribute's values"
    );
    assert_eq!(search("(mail=*)"), ["ana"], "presence");
    assert_eq!(search("(sAMAccountName=nobody)"), Vec::<String>::new());
    assert_eq!(
        search("(&(memberOf=cn=dev)(memberOf=cn=ops))"),
        ["ana"],
        "and"
    );
    assert_eq!(
        search("(|(sAMAccountName=ana)(sAMAccountName=ben))"),
        ["ana", "ben"],
        "or"
    );
    assert_eq!(search("(&(memberOf=cn=dev)(!(mail=*)))"), ["ben"], "not");
    assert_eq!(
        search("(&)"),
        ["ana", "ben"],
        "an empty and holds for everyone"
    );
    assert_eq!(
        search("(|)"),
        Vec::<String>::new(),
        "an empty or holds for no one"
    );
    assert_eq!(
        search(r"(sAMAccountName=\61na)"),
        ["ana"],
        "an escaped value is compared as the character"
    );
    assert_eq!(stand_in.searches(), 11);
}

#[test]
fn a_filter_it_does_not_know_is_an_error_and_never_everybody() {
    let stand_in = LdapStandIn::with_people(people());
    let mut conn = connect(&stand_in);
    for filter in [
        "(sAMAccountName=a*)",
        "(sAMAccountName>=a)",
        "(sAMAccountName~=ana)",
        "(&(sAMAccountName=ana)(sAMAccountName=a*))",
        "(!(mail=a*))",
    ] {
        let result = conn
            .search(BASE, Scope::Subtree, filter, vec!["*"])
            .expect("an answer")
            .success();
        match result {
            Err(LdapError::LdapResult { result }) => assert_eq!(result.rc, 2, "{filter}"),
            other => panic!("{filter} was answered with {other:?}"),
        }
    }
}

#[test]
fn only_the_attributes_asked_for_come_back() {
    let stand_in = LdapStandIn::with_people(people());
    let mut conn = connect(&stand_in);
    let filter = "(sAMAccountName=ana)";
    let only = found(&mut conn, BASE, Scope::Subtree, filter, vec!["mail"]);
    assert_eq!(only.len(), 1);
    assert_eq!(only[0].dn, format!("cn=ana,ou=people,{BASE}"));
    assert_eq!(only[0].attrs.keys().collect::<Vec<_>>(), ["mail"]);
    assert_eq!(only[0].attrs["mail"], ["ana@example.test"]);
    let case = found(&mut conn, BASE, Scope::Subtree, filter, vec!["MEMBEROF"]);
    assert_eq!(
        case[0].attrs["memberOf"],
        ["cn=ops", "cn=dev"],
        "in the stored order"
    );
    let all = found(&mut conn, BASE, Scope::Subtree, filter, vec!["*"]);
    assert_eq!(all[0].attrs.len(), 3);
    let none_listed = found(&mut conn, BASE, Scope::Subtree, filter, vec![]);
    assert_eq!(
        none_listed[0].attrs.len(),
        3,
        "no list means every attribute"
    );
    let nothing = found(&mut conn, BASE, Scope::Subtree, filter, vec!["1.1"]);
    assert_eq!(nothing.len(), 1);
    assert!(nothing[0].attrs.is_empty(), "1.1 asks for no attribute");
}

#[test]
fn the_base_and_the_scope_choose_which_entries_are_searched() {
    let stand_in = LdapStandIn::with_people(people());
    let mut conn = connect(&stand_in);
    let any = "(objectClass=*)";
    let with_class: Vec<Entry> = people()
        .into_iter()
        .map(|mut entry| {
            entry
                .attributes
                .push(("objectClass".to_owned(), vec!["person".to_owned()]));
            entry
        })
        .collect();
    stand_in.set_people(with_class);
    let dns = |entries: Vec<SearchEntry>| entries.into_iter().map(|e| e.dn).collect::<Vec<_>>();
    let ou = format!("ou=people,{BASE}");
    let ana = format!("cn=ana,{ou}");
    assert_eq!(
        dns(found(&mut conn, BASE, Scope::Subtree, any, vec![])).len(),
        3
    );
    assert_eq!(
        dns(found(&mut conn, &ou, Scope::Subtree, any, vec![])),
        [ana.clone(), format!("cn=ben,{ou}")]
    );
    assert_eq!(
        dns(found(
            &mut conn,
            &ou.to_uppercase(),
            Scope::OneLevel,
            any,
            vec![]
        )),
        [ana.clone(), format!("cn=ben,{ou}")],
        "a base compares without regard to case"
    );
    assert_eq!(
        dns(found(&mut conn, BASE, Scope::OneLevel, any, vec![])),
        [format!("cn=search,{BASE}")],
        "one level is the base's direct children"
    );
    assert_eq!(dns(found(&mut conn, &ana, Scope::Base, any, vec![])), [ana]);
    assert!(found(&mut conn, &ou, Scope::Base, any, vec![]).is_empty());
    assert!(found(&mut conn, "dc=elsewhere", Scope::Subtree, any, vec![]).is_empty());
    assert!(
        found(&mut conn, &format!("x{ou}"), Scope::Subtree, any, vec![]).is_empty(),
        "a base is a whole name, not the end of one"
    );
    assert_eq!(
        dns(found(&mut conn, "", Scope::Subtree, any, vec![])).len(),
        3
    );
}

#[test]
fn people_set_while_running_are_seen_by_connections_already_open() {
    let stand_in = LdapStandIn::with_people(people());
    let mut conn = connect(&stand_in);
    let mut listed = || {
        names(&found(
            &mut conn,
            BASE,
            Scope::Subtree,
            "(sAMAccountName=*)",
            vec![],
        ))
    };
    assert_eq!(listed(), ["ana", "ben"]);
    stand_in.set_people(vec![person(
        "cy",
        "cy-secret",
        &[("sAMAccountName", &["cy"])],
    )]);
    assert_eq!(listed(), ["cy"]);
    let mut other = connect(&stand_in);
    assert_eq!(
        other
            .simple_bind(&format!("cn=cy,ou=people,{BASE}"), "cy-secret")
            .unwrap()
            .rc,
        0
    );
    assert_eq!(
        other
            .simple_bind(&format!("cn=ana,ou=people,{BASE}"), "ana-secret")
            .unwrap()
            .rc,
        49,
        "a person who was removed no longer binds"
    );
}

#[test]
fn a_search_waits_for_the_delay_and_a_bind_does_not() {
    let stand_in = LdapStandIn::start();
    stand_in.set_behaviour(Behaviour::Answers {
        delay: Duration::from_millis(400),
    });
    let mut conn = connect(&stand_in);
    let started = Instant::now();
    assert_eq!(conn.simple_bind("", "").unwrap().rc, 0);
    assert!(started.elapsed() < Duration::from_millis(300));
    let _ = found(&mut conn, BASE, Scope::Subtree, "(a=b)", vec![]);
    assert!(started.elapsed() >= Duration::from_millis(400));
}

#[test]
fn a_silent_stand_in_answers_nothing_and_still_counts() {
    let stand_in = LdapStandIn::start();
    stand_in.set_behaviour(Behaviour::Silent);
    let mut conn = connect(&stand_in);
    conn.with_timeout(Duration::from_millis(300));
    assert!(matches!(
        conn.simple_bind("cn=x", "y"),
        Err(LdapError::Timeout { .. })
    ));
    assert!(wait_for(Duration::from_secs(5), || stand_in.binds() == 1));
    assert_eq!(stand_in.binds_as("cn=x"), 1);
    // A timeout applies to the one operation after it.
    conn.with_timeout(Duration::from_millis(300));
    assert!(matches!(
        conn.search(BASE, Scope::Subtree, "(a=b)", vec!["*"]),
        Err(LdapError::Timeout { .. })
    ));
    assert!(wait_for(Duration::from_secs(5), || stand_in.searches() == 1));
}

#[test]
fn bind_then_silent_answers_a_bind_and_nothing_after_it() {
    let stand_in = LdapStandIn::with_people(people());
    stand_in.set_behaviour(Behaviour::BindThenSilent);
    let mut conn = connect(&stand_in);
    assert_eq!(
        conn.simple_bind(&format!("cn=search,{BASE}"), "search-secret")
            .unwrap()
            .rc,
        0
    );
    assert_eq!(
        conn.simple_bind(&format!("cn=search,{BASE}"), "wrong")
            .unwrap()
            .rc,
        49,
        "a bind is still judged"
    );
    conn.with_timeout(Duration::from_millis(300));
    assert!(matches!(
        conn.search(BASE, Scope::Subtree, "(sAMAccountName=ana)", vec!["*"]),
        Err(LdapError::Timeout { .. })
    ));
    stand_in.set_behaviour(Behaviour::Answers {
        delay: Duration::ZERO,
    });
    let mut again = connect(&stand_in);
    assert_eq!(
        found(
            &mut again,
            BASE,
            Scope::Subtree,
            "(sAMAccountName=ana)",
            vec![]
        )
        .len(),
        1
    );
}

#[test]
fn counts_follow_connections_and_dropped_connections_end_on_every_platform() {
    let stand_in = LdapStandIn::with_people(people());
    let mut first = connect(&stand_in);
    let mut second = connect(&stand_in);
    let _ = first.simple_bind("", "").unwrap();
    let _ = second.simple_bind("", "").unwrap();
    assert_eq!(stand_in.accepted(), 2);
    assert_eq!(stand_in.live(), 2);
    assert_eq!(stand_in.peak(), 2);
    stand_in.drop_connections();
    assert!(
        wait_for(Duration::from_secs(5), || stand_in.live() == 0),
        "the stand-in's side of each connection ended, with the client still holding its own"
    );
    assert_eq!(stand_in.peak(), 2);
    assert!(
        first.simple_bind("", "").is_err(),
        "the client sees the connection closed"
    );
    // It keeps listening.
    let mut third = connect(&stand_in);
    assert_eq!(third.simple_bind("", "").unwrap().rc, 0);
    assert_eq!(stand_in.accepted(), 3);
    assert_eq!(stand_in.live(), 1);
    assert_eq!(stand_in.peak(), 2);
}

#[test]
fn the_port_is_one_the_system_picked_on_loopback_and_two_stand_ins_differ() {
    let one = LdapStandIn::start();
    let two = LdapStandIn::start();
    assert!(one.url().starts_with("ldap://127.0.0.1:"));
    assert_ne!(one.url(), two.url());
}

#[test]
fn dropping_it_frees_its_port_closes_its_connections_and_ends_its_threads() {
    let stand_in = LdapStandIn::with_people(people());
    let address = stand_in.url().replacen("ldap://", "", 1);
    let mut held = TcpStream::connect(&address).unwrap();
    held.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // A search whose answer is far away: dropping the stand-in does not wait for it.
    stand_in.set_behaviour(Behaviour::Answers {
        delay: Duration::from_secs(60),
    });
    let mut waiting = connect(&stand_in);
    let search = thread::spawn(move || {
        waiting.with_timeout(Duration::from_secs(30));
        waiting
            .search(BASE, Scope::Subtree, "(a=b)", vec!["*"])
            .map(|_| ())
    });
    assert!(wait_for(Duration::from_secs(5), || stand_in.searches() == 1));
    let started = Instant::now();
    drop(stand_in);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "dropping took {:?}",
        started.elapsed()
    );
    let mut byte = [0_u8; 1];
    match held.read(&mut byte) {
        Ok(0) => {}
        Err(error)
            if error.kind() != ErrorKind::TimedOut && error.kind() != ErrorKind::WouldBlock => {}
        other => panic!("an open connection was not closed: {other:?}"),
    }
    assert!(search.join().unwrap().is_err(), "the waiting search ended");
    assert!(
        TcpStream::connect(&address).is_err(),
        "nothing listens on the port any more"
    );
    // The port can be had again.
    let port: u16 = address.rsplit(':').next().unwrap().parse().unwrap();
    drop(TcpListener::bind(("127.0.0.1", port)).expect("the port is free"));
}

/// A BER element with a length of any size.
fn encode(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(u8::try_from(content.len()).unwrap());
    } else {
        let length = u32::try_from(content.len()).unwrap().to_be_bytes();
        out.push(0x84);
        out.extend(length);
    }
    out.extend_from_slice(content);
    out
}

fn search_message(filter: &[u8]) -> Vec<u8> {
    let mut content = encode(0x04, b"");
    for field in [[0x0a, 0x01, 0x02], [0x0a, 0x01, 0x00]] {
        content.extend(field);
    }
    for field in [[0x02, 0x01, 0x00], [0x02, 0x01, 0x00], [0x01, 0x01, 0x00]] {
        content.extend(field);
    }
    content.extend(filter);
    content.extend(encode(0x30, &[]));
    let mut body = vec![0x02, 0x01, 0x07];
    body.extend(encode(0x63, &content));
    encode(0x30, &body)
}

/// Whether the peer ends the connection, within a few seconds.
fn ends(stream: &mut TcpStream) -> bool {
    stream
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    let mut buffer = [0_u8; 256];
    while Instant::now() < until {
        match stream.read(&mut buffer) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(error)
                if error.kind() == ErrorKind::TimedOut || error.kind() == ErrorKind::WouldBlock => {
            }
            Err(_) => return true,
        }
    }
    false
}

#[test]
fn malformed_input_ends_that_connection_and_nothing_else() {
    let stand_in = LdapStandIn::with_people(people());
    let address = stand_in.url().replacen("ldap://", "", 1);
    let mut good = connect(&stand_in);
    assert_eq!(good.simple_bind("", "").unwrap().rc, 0);
    let long_filter = {
        let mut filter = encode(0x87, b"a");
        for _ in 0..1000 {
            filter = encode(0xa2, &filter);
        }
        search_message(&filter)
    };
    let truncated_filter = {
        let mut message = search_message(&encode(0x87, b"a"));
        message.truncate(message.len() - 4);
        message
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("not BER", b"GET / HTTP/1.1\r\n\r\n".to_vec()),
        (
            "a huge length, then a close",
            vec![0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
        (
            "a length of length of nine",
            vec![0x30, 0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        ),
        (
            "a length longer than what follows, then a close",
            vec![0x30, 0x84, 0x7f, 0xff, 0xff, 0xff, 1, 2],
        ),
        ("an empty message", vec![0x30, 0x00]),
        (
            "a message without an id",
            vec![0x30, 0x03, 0x04, 0x01, 0x00],
        ),
        (
            "a bind without its parts",
            vec![0x30, 0x05, 0x02, 0x01, 0x01, 0x60, 0x00],
        ),
        ("a search cut short, then a close", truncated_filter),
        (
            "a high tag number",
            vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x7f, 0x01, 0x00],
        ),
    ];
    for (what, bytes) in cases {
        let mut stream = TcpStream::connect(&address).unwrap();
        stream.write_all(&bytes).unwrap();
        if what.ends_with("then a close") {
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
        assert!(ends(&mut stream), "{what}: the connection stayed open");
    }
    // A filter nested too deep for the stand-in is answered as an unknown filter is, and
    // the connection stays usable.
    let mut stream = TcpStream::connect(&address).unwrap();
    stream.write_all(&long_filter).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut answer = [0_u8; 14];
    stream.read_exact(&mut answer).unwrap();
    assert_eq!(&answer[..2], [0x30, 0x0c]);
    assert_eq!(&answer[5..6], [0x65], "a search result");
    assert_eq!(answer[9], 2, "protocol error");
    // The stand-in serves on, and counts only what it understood.
    assert_eq!(good.simple_bind("", "").unwrap().rc, 0);
    let mut fresh = connect(&stand_in);
    assert_eq!(
        found(
            &mut fresh,
            BASE,
            Scope::Subtree,
            "(sAMAccountName=ben)",
            vec![]
        )
        .len(),
        1
    );
}

#[test]
fn ldap_owner_asks_for_entry_uuid_by_name_and_distinguishes_recreation_from_rename() {
    use coqui_access::{Authenticator, Directory, Lookup, Verdict};

    let stand_in = LdapStandIn::with_people(vec![
        Entry {
            dn: format!("cn=search,{BASE}"),
            password: "search-secret".to_owned(),
            ..Entry::default()
        },
        Entry {
            dn: format!("cn=alice,ou=people,{BASE}"),
            password: "pw".to_owned(),
            attributes: vec![
                ("sAMAccountName".to_owned(), vec!["alice".to_owned()]),
                (
                    "entryUUID".to_owned(),
                    vec!["550E8400-E29B-41D4-A716-446655440000".to_owned()],
                ),
            ],
            operational: vec!["entryUUID".to_owned()],
            ..Entry::default()
        },
        Entry {
            dn: format!("cn=bob,ou=people,{BASE}"),
            password: "pw".to_owned(),
            attributes: vec![("sAMAccountName".to_owned(), vec!["bob".to_owned()])],
            binary: vec![(
                "objectGUID".to_owned(),
                vec![vec![
                    0x10, 0xb8, 0xa7, 0x6b, 0xad, 0x9d, 0xd1, 0x11, 0x80, 0xb4, 0x00, 0xc0, 0x4f,
                    0xd4, 0x30, 0xc8,
                ]],
            )],
            ..Entry::default()
        },
        Entry {
            dn: format!("cn=plain,ou=people,{BASE}"),
            password: "pw".to_owned(),
            attributes: vec![("sAMAccountName".to_owned(), vec!["plain".to_owned()])],
            ..Entry::default()
        },
    ]);

    // Operational `entryUUID` is omitted for empty/wildcard attribute lists on the wire.
    let mut raw = connect(&stand_in);
    raw.simple_bind(&format!("cn=search,{BASE}"), "search-secret")
        .unwrap();
    let wildcard = found(
        &mut raw,
        BASE,
        Scope::Subtree,
        "(sAMAccountName=alice)",
        vec!["*"],
    );
    assert!(!wildcard[0].attrs.contains_key("entryUUID"));
    let named = found(
        &mut raw,
        BASE,
        Scope::Subtree,
        "(sAMAccountName=alice)",
        vec!["entryUUID"],
    );
    assert!(named[0].attrs.contains_key("entryUUID"));

    let accounts = support::anonymous_provider(&stand_in.url(), |map| {
        map.set("bind", format!("cn=search,{BASE}"));
        map.set("bind_password", "search-secret");
        map.set("allow_cleartext_password", true);
        map.set("cache", false);
    });

    // `entryUUID` asked by name by provider -> lowercase `uuid:...`, `Person::id` stays DN.
    let alice = accounts
        .lookup(Lookup {
            by: "name".to_owned(),
            value: "alice".to_owned(),
            ..Lookup::default()
        })
        .unwrap()
        .unwrap();
    assert_eq!(alice.id, format!("cn=alice,ou=people,{BASE}"));
    assert_eq!(
        alice.owner.as_deref(),
        Some("uuid:550e8400-e29b-41d4-a716-446655440000")
    );
    // Authenticate also carries `owner` on Verdict::Valid(Lookup).
    assert!(matches!(
        accounts.authenticate(support::attempt("alice", "pw")).unwrap(),
        Verdict::Valid(lookup)
            if lookup.owner.as_deref() == Some("uuid:550e8400-e29b-41d4-a716-446655440000")
    ));

    // Binary `objectGUID` via `Entry::binary`.
    let bob = accounts
        .lookup(Lookup {
            by: "name".to_owned(),
            value: "bob".to_owned(),
            ..Lookup::default()
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        bob.owner.as_deref(),
        Some("uuid:6ba7b810-9dad-11d1-80b4-00c04fd430c8")
    );

    // Entry with neither attribute has `owner: None`.
    let plain = accounts
        .lookup(Lookup {
            by: "name".to_owned(),
            value: "plain".to_owned(),
            ..Lookup::default()
        })
        .unwrap()
        .unwrap();
    assert_eq!(plain.owner, None);

    // Deleted and recreated at the same DN -> another owner; renamed/moved -> same owner.
    stand_in.set_people(vec![
        Entry {
            dn: format!("cn=search,{BASE}"),
            password: "search-secret".to_owned(),
            ..Entry::default()
        },
        Entry {
            dn: format!("cn=alice,ou=people,{BASE}"),
            password: "pw2".to_owned(),
            attributes: vec![
                ("sAMAccountName".to_owned(), vec!["alice".to_owned()]),
                (
                    "entryUUID".to_owned(),
                    vec!["11111111-2222-3333-4444-555555555555".to_owned()],
                ),
            ],
            operational: vec!["entryUUID".to_owned()],
            ..Entry::default()
        },
        Entry {
            dn: format!("cn=bob-moved,ou=other,{BASE}"),
            password: "pw".to_owned(),
            attributes: vec![("sAMAccountName".to_owned(), vec!["bob-moved".to_owned()])],
            binary: vec![(
                "objectGUID".to_owned(),
                vec![vec![
                    0x10, 0xb8, 0xa7, 0x6b, 0xad, 0x9d, 0xd1, 0x11, 0x80, 0xb4, 0x00, 0xc0, 0x4f,
                    0xd4, 0x30, 0xc8,
                ]],
            )],
            ..Entry::default()
        },
    ]);

    let recreated = accounts
        .lookup(Lookup {
            by: "name".to_owned(),
            value: "alice".to_owned(),
            ..Lookup::default()
        })
        .unwrap()
        .unwrap();
    assert_eq!(recreated.id, alice.id);
    assert_ne!(recreated.owner, alice.owner);
    assert_eq!(
        recreated.owner.as_deref(),
        Some("uuid:11111111-2222-3333-4444-555555555555")
    );

    let moved = accounts
        .lookup(Lookup {
            by: "name".to_owned(),
            value: "bob-moved".to_owned(),
            ..Lookup::default()
        })
        .unwrap()
        .unwrap();
    assert_ne!(moved.id, bob.id);
    assert_eq!(moved.owner, bob.owner);
}
