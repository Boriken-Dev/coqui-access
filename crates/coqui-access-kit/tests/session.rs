//! Tests for `coqui_access_kit::session`, run identically over `MemoryTable` and (with
//! feature `db` or `db-sqlite`) `DbTable` on SQLite, and on PostgreSQL in the tests named `postgres`, which run
//! with `--ignored` and `COQUI_ACCESS_TEST_POSTGRES_URL` naming a server whose user may make schemas.

mod support;

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Barrier};

use coqui_access::{Factor, Person, methods, purposes};
use coqui_access_kit::session::{
    Checked, Issued, Marks, SessionError, SessionLimits, SessionRecord, Sessions, SignedIn, Which,
};
use coqui_access_kit::{Table, secret};
use sha2::{Digest, Sha256};
use support::{CountingTable, MemoryFactory, StoreFactory};

const START: i64 = 1_700_000_000;

fn factor(method: &str) -> Factor {
    Factor {
        method: method.to_owned(),
        provider: Some("local".to_owned()),
        person: Some("id-ana".to_owned()),
    }
}

fn signed_in(person: &str, methods_used: &[&str]) -> SignedIn {
    SignedIn::new(person, methods_used.iter().map(|m| factor(m)).collect())
        .name(format!("Name of {person}"))
}

fn with_clock(
    table: Arc<dyn Table<SessionRecord>>,
    limits: SessionLimits,
    now: &Arc<AtomicI64>,
) -> Sessions {
    let clock = now.clone();
    Sessions::new(table, limits)
        .unwrap()
        .clock(move || clock.load(Ordering::SeqCst))
}

fn token_verification_and_no_secret_in_table_debug_or_errors(
    factory: &dyn StoreFactory<SessionRecord>,
) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let sessions = with_clock(table.clone(), SessionLimits::default(), &now);

    let Issued {
        token: token1,
        session: s1,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    let Issued {
        token: token2,
        session: _s2,
        ..
    } = sessions
        .issue(signed_in("ben", &[methods::PASSWORD]))
        .unwrap();
    let (id1, secret1) = token1.split_once('.').unwrap();
    let (_id2, secret2) = token2.split_once('.').unwrap();
    assert_eq!(id1, s1.id);

    // Good token stands, and resume builds expected SignInContext.
    let Checked::Stands(standing) = sessions.check(&token1).unwrap() else {
        panic!("expected standing session");
    };
    assert_eq!(standing.person(), "ana");
    assert_eq!(standing.id(), s1.id);
    assert_eq!(standing.steps(), &[factor(methods::PASSWORD)]);
    let person = Person {
        id: "id-ana".to_owned(),
        name: "ana".to_owned(),
        ..Person::default()
    };
    let ctx = standing.resume(person);
    assert_eq!(ctx.purpose, purposes::RESUME);
    assert_eq!(ctx.done, standing.steps());
    assert_eq!(ctx.time_unix, Some(START));

    // Changed by one character, cut, empty, very long, another session's secret, or id alone.
    let mut flipped = secret1.as_bytes().to_vec();
    flipped[0] = if flipped[0] == b'a' { b'b' } else { b'a' };
    let flipped = format!("{id1}.{}", String::from_utf8(flipped).unwrap());
    let cut = format!("{id1}.{}", &secret1[..secret1.len() / 2]);
    let very_long = format!("{id1}.{}", "x".repeat(100_000));
    let other_secret = format!("{id1}.{secret2}");
    for bad in [
        flipped.as_str(),
        cut.as_str(),
        "",
        ".",
        &format!("{id1}."),
        &format!(".{secret1}"),
        very_long.as_str(),
        other_secret.as_str(),
        id1,
    ] {
        assert!(
            matches!(sessions.check(bad).unwrap(), Checked::Gone),
            "bad token should be Gone"
        );
        assert!(!sessions.end(bad).unwrap());
    }

    // Nothing of the secret is in the table, in Debug, or in an error.
    let stored = table.get(id1).unwrap().unwrap();
    let stored_dbg = format!("{stored:?}");
    let sess_dbg = format!("{sessions:?}");
    let stand_dbg = format!("{standing:?}");
    let all_dbg = format!("{stored_dbg} {sess_dbg} {stand_dbg}");
    assert!(!all_dbg.contains(secret1));
    assert!(
        !all_dbg.contains(&secret::hash(secret1, Some("session"))),
        "secret hash must not appear in Debug"
    );
    let _ = stored_dbg;
}

fn fixed_end_and_idle_time_each_alone_and_both_and_neither(
    factory: &dyn StoreFactory<SessionRecord>,
) {
    assert!(matches!(
        Sessions::new(
            factory.fresh(),
            SessionLimits::default().per_person(Some(0))
        ),
        Err(SessionError::Refused(_))
    ));

    // Neither lasts_s nor idle_s is refused by new.
    assert!(matches!(
        Sessions::new(
            factory.fresh(),
            SessionLimits::default().lasts_s(None).idle_s(None),
        ),
        Err(SessionError::Refused(_))
    ));

    // Fixed end alone: never moved on by use or touch.
    let now = Arc::new(AtomicI64::new(START));
    let fixed = with_clock(
        factory.fresh(),
        SessionLimits::default().lasts_s(Some(100)).idle_s(None),
        &now,
    );
    let Issued {
        token: tok_fix,
        session: s_fix,
        ..
    } = fixed.issue(signed_in("ana", &[methods::PASSWORD])).unwrap();
    assert_eq!(s_fix.until, Some(START + 100));
    now.store(START + 99, Ordering::SeqCst);
    let Checked::Stands(st) = fixed.check(&tok_fix).unwrap() else {
        panic!();
    };
    assert_eq!(st.ends(), Some(START + 100));
    fixed.touch(st.id(), st.person()).unwrap();
    now.store(START + 100, Ordering::SeqCst);
    assert!(matches!(fixed.check(&tok_fix).unwrap(), Checked::Gone));

    // Idle time alone: moves on by use and ends at idle_s.
    now.store(START, Ordering::SeqCst);
    let idle = with_clock(
        factory.fresh(),
        SessionLimits::default().lasts_s(None).idle_s(Some(120)),
        &now,
    );
    let Issued {
        token: tok_idle,
        session: s_idle,
        ..
    } = idle.issue(signed_in("ana", &[methods::PASSWORD])).unwrap();
    assert_eq!(s_idle.until, None);
    now.store(START + 100, Ordering::SeqCst);
    let Checked::Stands(st) = idle.check(&tok_idle).unwrap() else {
        panic!();
    };
    assert_eq!(st.ends(), Some(START + 220));
    now.store(START + 219, Ordering::SeqCst);
    assert!(matches!(idle.check(&tok_idle).unwrap(), Checked::Stands(_)));
    now.store(START + 219 + 120, Ordering::SeqCst);
    assert!(matches!(idle.check(&tok_idle).unwrap(), Checked::Gone));

    // Both fixed end and idle time: whichever comes first ends it.
    now.store(START, Ordering::SeqCst);
    let both = with_clock(
        factory.fresh(),
        SessionLimits::default()
            .lasts_s(Some(200))
            .idle_s(Some(100)),
        &now,
    );
    let Issued { token: tok_b1, .. } = both.issue(signed_in("ana", &[methods::PASSWORD])).unwrap();
    let Issued { token: tok_b2, .. } = both.issue(signed_in("ben", &[methods::PASSWORD])).unwrap();
    now.store(START + 80, Ordering::SeqCst);
    assert!(matches!(both.check(&tok_b2).unwrap(), Checked::Stands(_)));
    now.store(START + 100, Ordering::SeqCst);
    assert!(matches!(both.check(&tok_b1).unwrap(), Checked::Gone));
    now.store(START + 150, Ordering::SeqCst);
    let Checked::Stands(st) = both.check(&tok_b2).unwrap() else {
        panic!();
    };
    assert_eq!(st.ends(), Some(START + 200));
    now.store(START + 200, Ordering::SeqCst);
    assert!(matches!(both.check(&tok_b2).unwrap(), Checked::Gone));
}

fn check_and_standing_write_nothing(factory: &dyn StoreFactory<SessionRecord>) {
    let raw = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let issuer = with_clock(raw.clone(), SessionLimits::default(), &now);
    let Issued {
        token,
        session: sess,
        ..
    } = issuer
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();

    let counting = Arc::new(CountingTable::new(raw.clone()));
    let reader = with_clock(counting.clone(), SessionLimits::default(), &now);

    let refusing = Arc::new(CountingTable::new(raw));
    refusing.refuse_writes.store(true, Ordering::SeqCst);
    let reader_refusing = with_clock(refusing.clone(), SessionLimits::default(), &now);

    now.store(START + 10_000, Ordering::SeqCst);
    let c1 = reader.check(&token).unwrap();
    let s1 = reader.standing(&sess.id).unwrap();
    let c2 = reader_refusing.check(&token).unwrap();
    let s2 = reader_refusing.standing(&sess.id).unwrap();

    assert_eq!(counting.writes(), 0);
    assert!(matches!(c1, Checked::Stands(_)));
    assert!(matches!(s1, Checked::Stands(_)));
    assert!(matches!(c2, Checked::Stands(_)));
    assert!(matches!(s2, Checked::Stands(_)));
}

fn is_due_once_across_hundred_threads_retried_on_failure_and_touch_never_revives(
    factory: &dyn StoreFactory<SessionRecord>,
) {
    let raw = factory.fresh();
    let table = Arc::new(CountingTable::new(raw));
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default().lasts_s(None).idle_s(Some(1_200));
    // interval = 1200 / 10 = 120s.
    let sessions = Arc::new(with_clock(table.clone(), limits, &now));
    let Issued {
        token,
        session: sess,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();

    // Advance by 120s: 100 threads ask check() + is_due() at once, exactly 1 gets true.
    now.store(START + 120, Ordering::SeqCst);
    let barrier = Arc::new(Barrier::new(100));
    let due_count: usize = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..100)
            .map(|_| {
                let sessions = sessions.clone();
                let token = token.clone();
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    let Checked::Stands(st) = sessions.check(&token).unwrap() else {
                        panic!("session must stand");
                    };
                    usize::from(st.is_due())
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert_eq!(due_count, 1);

    // Touch succeeds at START + 120: not due again until START + 240.
    sessions.touch(&sess.id, "ana").unwrap();
    now.store(START + 239, Ordering::SeqCst);
    let Checked::Stands(st) = sessions.check(&token).unwrap() else {
        panic!();
    };
    assert!(!st.is_due());

    now.store(START + 240, Ordering::SeqCst);
    let Checked::Stands(st) = sessions.check(&token).unwrap() else {
        panic!();
    };
    assert!(st.is_due());

    // Failing touch does not change check/standing answer and becomes due again 1 minute later.
    table.refuse_writes.store(true, Ordering::SeqCst);
    assert!(sessions.touch(&sess.id, "ana").is_err());
    assert!(matches!(
        sessions.check(&token).unwrap(),
        Checked::Stands(_)
    ));
    now.store(START + 299, Ordering::SeqCst);
    let Checked::Stands(st) = sessions.check(&token).unwrap() else {
        panic!();
    };
    assert!(!st.is_due());
    now.store(START + 300, Ordering::SeqCst);
    let Checked::Stands(st) = sessions.check(&token).unwrap() else {
        panic!();
    };
    assert!(st.is_due());

    table.refuse_writes.store(false, Ordering::SeqCst);
    sessions.touch(&sess.id, "ana").unwrap();

    // End the session; touch never brings it back.
    assert!(sessions.end(&token).unwrap());
    now.store(START + 310, Ordering::SeqCst);
    sessions.touch(&sess.id, "ana").unwrap();
    assert!(matches!(sessions.check(&token).unwrap(), Checked::Gone));
    assert!(matches!(
        sessions.standing(&sess.id).unwrap(),
        Checked::Gone
    ));

    // Without idle_s, touch is due once an hour (3600s).
    now.store(START, Ordering::SeqCst);
    let no_idle = with_clock(
        factory.fresh(),
        SessionLimits::default().lasts_s(Some(86_400)).idle_s(None),
        &now,
    );
    let Issued { token: tok_hr, .. } = no_idle.issue(signed_in("ana", &[methods::KEY])).unwrap();
    now.store(START + 3599, Ordering::SeqCst);
    let Checked::Stands(st) = no_idle.check(&tok_hr).unwrap() else {
        panic!();
    };
    assert!(!st.is_due());
    now.store(START + 3600, Ordering::SeqCst);
    let Checked::Stands(st) = no_idle.check(&tok_hr).unwrap() else {
        panic!();
    };
    assert!(st.is_due());
}

fn host_never_touching_keeps_in_process_but_second_sessions_ends_at_idle(
    factory: &dyn StoreFactory<SessionRecord>,
) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default().lasts_s(None).idle_s(Some(100));
    let first = with_clock(table.clone(), limits, &now);
    let second = with_clock(table, limits, &now);

    let Issued { token, .. } = first.issue(signed_in("ana", &[methods::PASSWORD])).unwrap();
    // First process checks at +80s without calling touch.
    now.store(START + 80, Ordering::SeqCst);
    assert!(matches!(first.check(&token).unwrap(), Checked::Stands(_)));

    // At +120s (> idle_s 100s from START, < 100s from +80s): first keeps it, second ends it.
    now.store(START + 120, Ordering::SeqCst);
    assert!(matches!(first.check(&token).unwrap(), Checked::Stands(_)));
    assert!(matches!(second.check(&token).unwrap(), Checked::Gone));
}

fn per_person_eviction_programs_apart_off_and_concurrent(
    factory: &dyn StoreFactory<SessionRecord>,
) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default().per_person(Some(2));
    let sessions = with_clock(table, limits, &now);

    let Issued {
        token: p1,
        session: s1,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    now.store(START + 10, Ordering::SeqCst);
    let Issued {
        token: p2,
        session: s2,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    // Use p1 at +20 so p2 is now the one unused longest.
    now.store(START + 20, Ordering::SeqCst);
    assert!(matches!(sessions.check(&p1).unwrap(), Checked::Stands(_)));

    // Programs are counted apart: 2 program sessions do not evict page sessions.
    let Issued { token: prog1, .. } = sessions
        .issue(signed_in("ana", &[methods::KEY]).program(true))
        .unwrap();
    let Issued { token: prog2, .. } = sessions
        .issue(signed_in("ana", &[methods::KEY]).program(true))
        .unwrap();
    assert!(matches!(sessions.check(&p2).unwrap(), Checked::Stands(_)));
    // Use p1 later at +25 so p2 is now the one unused longest.
    now.store(START + 25, Ordering::SeqCst);
    assert!(matches!(sessions.check(&p1).unwrap(), Checked::Stands(_)));

    // A 3rd page session evicts p2 (unused longest).
    now.store(START + 30, Ordering::SeqCst);
    let Issued {
        token: p3,
        session: s3,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    assert!(matches!(sessions.check(&p2).unwrap(), Checked::Gone));
    assert!(matches!(sessions.check(&p1).unwrap(), Checked::Stands(_)));
    assert!(matches!(sessions.check(&p3).unwrap(), Checked::Stands(_)));
    assert!(matches!(
        sessions.check(&prog1).unwrap(),
        Checked::Stands(_)
    ));
    assert!(matches!(
        sessions.check(&prog2).unwrap(),
        Checked::Stands(_)
    ));
    let listed = sessions.list("ana").unwrap();
    let ids: Vec<&str> = listed.iter().map(|s| s.id.as_str()).collect();
    assert!(!ids.contains(&s2.id.as_str()));
    assert!(ids.contains(&s1.id.as_str()));
    assert!(ids.contains(&s3.id.as_str()));

    // per_person off: many sessions allowed.
    let off = with_clock(
        factory.fresh(),
        SessionLimits::default().per_person(None),
        &now,
    );
    for _ in 0..30 {
        off.issue(signed_in("ana", &[methods::PASSWORD])).unwrap();
    }
    assert_eq!(off.list("ana").unwrap().len(), 30);

    // Concurrent issues never leave more than the bound.
    let bounded = Arc::new(with_clock(
        factory.fresh(),
        SessionLimits::default().per_person(Some(3)),
        &now,
    ));
    let barrier = Arc::new(Barrier::new(16));
    std::thread::scope(|scope| {
        for _ in 0..16 {
            let bounded = bounded.clone();
            let barrier = barrier.clone();
            scope.spawn(move || {
                barrier.wait();
                bounded
                    .issue(signed_in("crowd", &[methods::PASSWORD]))
                    .unwrap();
            });
        }
    });
    assert_eq!(bounded.list("crowd").unwrap().len(), 3);
}

fn per_person_eviction_in_one_second_ends_the_first_issued(
    factory: &dyn StoreFactory<SessionRecord>,
) {
    let now = Arc::new(AtomicI64::new(START));
    let sessions = with_clock(
        factory.fresh(),
        SessionLimits::default().per_person(Some(3)),
        &now,
    );
    let tokens: Vec<String> = (0..8)
        .map(|_| {
            sessions
                .issue(signed_in("ana", &[methods::PASSWORD]))
                .unwrap()
                .token
        })
        .collect();
    let standing: Vec<bool> = tokens
        .iter()
        .map(|token| matches!(sessions.check(token).unwrap(), Checked::Stands(_)))
        .collect();
    assert_eq!(
        standing,
        [false, false, false, false, false, true, true, true],
        "the three issued last stand"
    );
}

fn every_which_and_end_id(factory: &dyn StoreFactory<SessionRecord>) {
    let now = Arc::new(AtomicI64::new(START));
    let sessions = with_clock(factory.fresh(), SessionLimits::default(), &now);

    // Password session that merely carried a certificate as a mark (not a step).
    let Issued {
        token: tok_pw_with_cert_mark,
        session: s_pw_mark,
        ..
    } = sessions
        .issue(
            signed_in("ana", &[methods::PASSWORD])
                .marks(Marks::default().certificate("sha256:carried")),
        )
        .unwrap();
    let Issued {
        token: tok_cert_keep,
        session: s_cert_keep,
        ..
    } = sessions
        .issue(
            signed_in("ana", &[methods::CERTIFICATE])
                .marks(Marks::default().certificate("sha256:keep")),
        )
        .unwrap();
    let Issued {
        token: tok_cert_drop,
        ..
    } = sessions
        .issue(
            signed_in("ana", &[methods::CERTIFICATE])
                .marks(Marks::default().certificate("sha256:drop")),
        )
        .unwrap();
    let Issued { token: tok_pk1, .. } = sessions
        .issue(signed_in("ana", &[methods::PASSKEY]).marks(Marks::default().passkey("cred-1")))
        .unwrap();
    let Issued { token: tok_pk2, .. } = sessions
        .issue(signed_in("ana", &[methods::PASSKEY]).marks(Marks::default().passkey("cred-2")))
        .unwrap();
    let Issued {
        token: tok_totp, ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD, methods::TOTP]))
        .unwrap();
    let Issued { token: tok_rec, .. } = sessions
        .issue(signed_in(
            "ana",
            &[methods::PASSWORD, methods::RECOVERY_CODE],
        ))
        .unwrap();

    // Another person's sessions must stay untouched by everything.
    let Issued {
        token: tok_bob,
        session: s_bob,
        ..
    } = sessions
        .issue(
            signed_in(
                "bob",
                &[
                    methods::PASSWORD,
                    methods::CERTIFICATE,
                    methods::PASSKEY,
                    methods::TOTP,
                ],
            )
            .marks(
                Marks::default()
                    .certificate("sha256:drop")
                    .passkey("cred-1"),
            ),
        )
        .unwrap();

    // end_id with another person's id ends nothing.
    assert!(!sessions.end_id("ana", &s_bob.id).unwrap());
    assert!(matches!(
        sessions.check(&tok_bob).unwrap(),
        Checked::Stands(_)
    ));

    // Certificate { keep }: ends cert-drop, spares cert-keep and password-with-carried-cert.
    assert_eq!(
        sessions
            .end_all(
                "ana",
                Which::Certificate {
                    keep: Some("sha256:keep")
                }
            )
            .unwrap(),
        1
    );
    assert!(matches!(
        sessions.check(&tok_cert_drop).unwrap(),
        Checked::Gone
    ));
    assert!(matches!(
        sessions.check(&tok_cert_keep).unwrap(),
        Checked::Stands(_)
    ));
    assert!(matches!(
        sessions.check(&tok_pw_with_cert_mark).unwrap(),
        Checked::Stands(_)
    ));

    // Passkey(Some("cred-1")): ends only cred-1, leaves cred-2.
    assert_eq!(
        sessions
            .end_all("ana", Which::Passkey(Some("cred-1")))
            .unwrap(),
        1
    );
    assert!(matches!(sessions.check(&tok_pk1).unwrap(), Checked::Gone));
    assert!(matches!(
        sessions.check(&tok_pk2).unwrap(),
        Checked::Stands(_)
    ));

    // Code: ends both totp and recovery_code.
    assert_eq!(sessions.end_all("ana", Which::Code).unwrap(), 2);
    assert!(matches!(sessions.check(&tok_totp).unwrap(), Checked::Gone));
    assert!(matches!(sessions.check(&tok_rec).unwrap(), Checked::Gone));

    // Password: ends pw_with_cert_mark (already ended totp/rec).
    assert_eq!(sessions.end_all("ana", Which::Password).unwrap(), 1);
    assert!(matches!(
        sessions.check(&tok_pw_with_cert_mark).unwrap(),
        Checked::Gone
    ));

    // Issue another for ana, then EveryBut keeps only s_cert_keep.
    let Issued {
        token: tok_extra, ..
    } = sessions.issue(signed_in("ana", &[methods::KEY])).unwrap();
    assert_eq!(
        sessions
            .end_all("ana", Which::EveryBut(&s_cert_keep.id))
            .unwrap(),
        2
    );
    assert!(matches!(
        sessions.check(&tok_cert_keep).unwrap(),
        Checked::Stands(_)
    ));
    assert!(matches!(sessions.check(&tok_pk2).unwrap(), Checked::Gone));
    assert!(matches!(sessions.check(&tok_extra).unwrap(), Checked::Gone));

    // end_id of ana's own id works.
    assert!(!sessions.end_id("ana", &s_pw_mark.id).unwrap());
    assert!(sessions.end_id("ana", &s_cert_keep.id).unwrap());
    assert!(matches!(
        sessions.check(&tok_cert_keep).unwrap(),
        Checked::Gone
    ));

    // Certificate { keep: None } and Passkey(None) end all of those steps.
    let Issued { token: tok_c, .. } = sessions
        .issue(
            signed_in("ana", &[methods::CERTIFICATE])
                .marks(Marks::default().certificate("sha256:any")),
        )
        .unwrap();
    let Issued { token: tok_p, .. } = sessions
        .issue(signed_in("ana", &[methods::PASSKEY]).marks(Marks::default().passkey("cred-any")))
        .unwrap();
    assert_eq!(
        sessions
            .end_all("ana", Which::Certificate { keep: None })
            .unwrap(),
        1
    );
    assert!(matches!(sessions.check(&tok_c).unwrap(), Checked::Gone));
    assert_eq!(sessions.end_all("ana", Which::Passkey(None)).unwrap(), 1);
    assert!(matches!(sessions.check(&tok_p).unwrap(), Checked::Gone));

    // Every ends ana's sessions; bob's stays.
    let Issued {
        token: tok_last, ..
    } = sessions.issue(signed_in("ana", &[methods::KEY])).unwrap();
    assert_eq!(sessions.end_all("ana", Which::Every).unwrap(), 1);
    assert!(matches!(sessions.check(&tok_last).unwrap(), Checked::Gone));
    assert!(matches!(
        sessions.check(&tok_bob).unwrap(),
        Checked::Stands(_)
    ));
}

fn future_times_and_password_within(factory: &dyn StoreFactory<SessionRecord>) {
    let now = Arc::new(AtomicI64::new(START + 60));
    let sessions = with_clock(factory.fresh(), SessionLimits::default(), &now);
    let Issued { token: tok, .. } = sessions
        .issue(
            signed_in("ana", &[methods::PASSWORD]).marks(Marks::default().password_at(START + 60)),
        )
        .unwrap();

    // Clock set back by <= 60s: still stands, but password_within with future password_at is false.
    now.store(START, Ordering::SeqCst);
    let Checked::Stands(st) = sessions.check(&tok).unwrap() else {
        panic!("within 60s skew must stand");
    };
    assert!(!st.password_within(300));

    // Clock set back by > 60s (61s): Gone.
    now.store(START - 1, Ordering::SeqCst);
    assert!(matches!(sessions.check(&tok).unwrap(), Checked::Gone));

    // `seen` moved ahead by touch, then clock set back > 60s: Gone even when `issued` is <= now.
    now.store(START + 200, Ordering::SeqCst);
    let Checked::Stands(st) = sessions.check(&tok).unwrap() else {
        panic!();
    };
    sessions.touch(st.id(), st.person()).unwrap();
    now.store(START + 139, Ordering::SeqCst);
    assert!(matches!(sessions.check(&tok).unwrap(), Checked::Gone));

    // Normal password_within boundaries.
    now.store(START + 200, Ordering::SeqCst);
    let Checked::Stands(st) = sessions.check(&tok).unwrap() else {
        panic!();
    };
    assert!(st.password_within(140));
    assert!(!st.password_within(139));
}

fn unavailable_table_is_never_gone_and_person_is_any_text_without_nul(
    factory: &dyn StoreFactory<SessionRecord>,
) {
    let raw = factory.fresh();
    let table = Arc::new(CountingTable::new(raw));
    let now = Arc::new(AtomicI64::new(START));
    let sessions = with_clock(table.clone(), SessionLimits::default(), &now);

    let p1 = "ana one\nline";
    let p2 = "ana two\nline";
    let Issued {
        token: tok1,
        session: s1,
        ..
    } = sessions.issue(signed_in(p1, &[methods::PASSWORD])).unwrap();
    let Issued {
        token: tok2,
        session: _s2,
        ..
    } = sessions.issue(signed_in(p2, &[methods::PASSWORD])).unwrap();

    assert_eq!(sessions.list(p1).unwrap().len(), 1);
    assert_eq!(sessions.list(p1).unwrap()[0].id, s1.id);
    assert_eq!(sessions.list(p2).unwrap().len(), 1);
    assert_ne!(
        sessions.list(p1).unwrap()[0].id,
        sessions.list(p2).unwrap()[0].id
    );

    // The same on every table: a person holding NUL is refused, and a token holding one is nobody's.
    assert!(matches!(
        sessions.issue(signed_in("ana\0", &[methods::PASSWORD])),
        Err(SessionError::Refused(_))
    ));
    assert!(matches!(sessions.check("a\0b.c").unwrap(), Checked::Gone));
    assert!(matches!(sessions.standing("a\0b").unwrap(), Checked::Gone));

    table.fail_reads.store(true, Ordering::SeqCst);
    assert!(matches!(
        sessions.check(&tok1),
        Err(SessionError::Unavailable(_))
    ));
    assert!(matches!(
        sessions.standing(&s1.id),
        Err(SessionError::Unavailable(_))
    ));
    assert!(matches!(
        sessions.list(p1),
        Err(SessionError::Unavailable(_))
    ));
    table.fail_reads.store(false, Ordering::SeqCst);

    // Invalid read errors from the table are also Unavailable, never Refused or Gone.
    table.invalid_reads.store(true, Ordering::SeqCst);
    assert!(matches!(
        sessions.check(&tok1),
        Err(SessionError::Unavailable(_))
    ));
    assert!(matches!(
        sessions.standing(&s1.id),
        Err(SessionError::Unavailable(_))
    ));
    assert!(matches!(
        sessions.list(p1),
        Err(SessionError::Unavailable(_))
    ));
    table.invalid_reads.store(false, Ordering::SeqCst);
    assert!(matches!(sessions.check(&tok2).unwrap(), Checked::Stands(_)));
}

fn issue_stores_before_evicting(factory: &dyn StoreFactory<SessionRecord>) {
    // Failed store does not evict an existing session.
    let raw = factory.fresh();
    let table = Arc::new(CountingTable::new(raw.clone()));
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default()
        .lasts_s(Some(100))
        .idle_s(None)
        .per_person(Some(2));
    let sessions = with_clock(table.clone(), limits, &now);

    let Issued {
        token: p1,
        session: _s1,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    now.store(START + 50, Ordering::SeqCst);
    let Issued {
        token: p2,
        session: _s2,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();

    table.fail_put_new.store(true, Ordering::SeqCst);
    assert!(matches!(
        sessions.issue(signed_in("ana", &[methods::PASSWORD])),
        Err(SessionError::Unavailable(_))
    ));
    table.fail_put_new.store(false, Ordering::SeqCst);
    assert!(matches!(sessions.check(&p1).unwrap(), Checked::Stands(_)));
    assert!(matches!(sessions.check(&p2).unwrap(), Checked::Stands(_)));
}

fn per_person_removes_expired_and_does_not_count_them(factory: &dyn StoreFactory<SessionRecord>) {
    let raw = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default()
        .lasts_s(Some(100))
        .idle_s(None)
        .per_person(Some(2));
    let sessions = with_clock(raw.clone(), limits, &now);

    let Issued {
        token: p1,
        session: s1,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    now.store(START + 50, Ordering::SeqCst);
    let Issued {
        token: p2,
        session: _s2,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();

    // Expired session (even if checked more recently than a live one) is removed and does not
    // count toward per_person.
    now.store(START + 90, Ordering::SeqCst);
    assert!(matches!(sessions.check(&p1).unwrap(), Checked::Stands(_)));
    now.store(START + 100, Ordering::SeqCst);
    let third = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    assert!(third.ended.is_empty(), "what ran out ended by itself");
    let p3 = third.token;
    assert!(matches!(sessions.check(&p2).unwrap(), Checked::Stands(_)));
    assert!(matches!(sessions.check(&p3).unwrap(), Checked::Stands(_)));
    assert_eq!(raw.get(&s1.id).unwrap(), None);
}

fn sweep_removes_expired_forgets_process_state_and_runs_hourly_on_issue(
    factory: &dyn StoreFactory<SessionRecord>,
) {
    let raw = factory.fresh();
    let table = Arc::new(CountingTable::new(raw.clone()));
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default()
        .lasts_s(Some(200))
        .idle_s(Some(100));
    let sessions = with_clock(table.clone(), limits, &now);

    let Issued {
        token: tok_fixed,
        session: s_fixed,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    let Issued {
        token: _tok_idle,
        session: s_idle,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    let Issued {
        token: tok_mem,
        session: s_mem,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    let Issued {
        token: tok_gone,
        session: s_gone,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();

    // Check tok_fixed, tok_mem, tok_gone at +80s without touching.
    now.store(START + 80, Ordering::SeqCst);
    assert!(matches!(
        sessions.check(&tok_fixed).unwrap(),
        Checked::Stands(_)
    ));
    assert!(matches!(
        sessions.check(&tok_mem).unwrap(),
        Checked::Stands(_)
    ));
    assert!(matches!(
        sessions.check(&tok_gone).unwrap(),
        Checked::Stands(_)
    ));

    // Check tok_fixed again at +120s (still alive).
    now.store(START + 120, Ordering::SeqCst);
    assert!(matches!(
        sessions.check(&tok_fixed).unwrap(),
        Checked::Stands(_)
    ));

    // Remove s_gone directly from the underlying table (simulating another process).
    let gone_record = raw.get(&s_gone.id).unwrap().unwrap();
    assert!(raw.remove(&s_gone.id).unwrap());

    // sweep() removes only s_idle (1 write), keeps s_fixed and s_mem, and forgets s_gone.
    let writes_before = table.writes();
    assert_eq!(sessions.sweep().unwrap(), 1);
    assert_eq!(table.writes() - writes_before, 1);
    assert_eq!(raw.get(&s_idle.id).unwrap(), None);
    assert!(matches!(
        sessions.check(&tok_fixed).unwrap(),
        Checked::Stands(_)
    ));
    assert!(matches!(
        sessions.check(&tok_mem).unwrap(),
        Checked::Stands(_)
    ));

    // If the old record for s_gone (with seen = START) reappears, the process forgot its
    // +80s in-memory use, so it is now seen as idle and Gone.
    raw.put(gone_record).unwrap();
    assert!(matches!(sessions.check(&tok_gone).unwrap(), Checked::Gone));
    assert!(raw.remove(&s_gone.id).unwrap());

    // At +180s s_mem is idle; at +200s s_fixed hits until; sweep removes both in one write.
    now.store(START + 200, Ordering::SeqCst);
    let writes_before = table.writes();
    assert_eq!(sessions.sweep().unwrap(), 2);
    assert_eq!(table.writes() - writes_before, 1);
    assert_eq!(raw.get(&s_mem.id).unwrap(), None);
    assert_eq!(raw.get(&s_fixed.id).unwrap(), None);

    // issue() sweeps at most once an hour and ignores a failing sweep.
    let raw2 = factory.fresh();
    let table2 = Arc::new(CountingTable::new(raw2.clone()));
    let now2 = Arc::new(AtomicI64::new(START));
    let sessions2 = with_clock(
        table2.clone(),
        SessionLimits::default()
            .lasts_s(Some(100))
            .idle_s(None)
            .per_person(None),
        &now2,
    );
    let Issued {
        token: _t_exp,
        session: s_exp,
        ..
    } = sessions2
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();

    // Before 1 hour passes, issue does not sweep expired sessions.
    now2.store(START + 3599, Ordering::SeqCst);
    let _ = sessions2
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    assert!(raw2.get(&s_exp.id).unwrap().is_some());

    // After 1 hour passes, a failing sweep does not fail issue.
    now2.store(START + 3600, Ordering::SeqCst);
    table2.fail_sweeps.store(true, Ordering::SeqCst);
    let Issued { token: tok_ok, .. } = sessions2
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    assert!(matches!(
        sessions2.check(&tok_ok).unwrap(),
        Checked::Stands(_)
    ));
    assert!(raw2.get(&s_exp.id).unwrap().is_some());

    // One hour later with sweep working, expired sessions are swept by issue.
    table2.fail_sweeps.store(false, Ordering::SeqCst);
    now2.store(START + 7200, Ordering::SeqCst);
    let _ = sessions2
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    assert_eq!(raw2.get(&s_exp.id).unwrap(), None);
}

fn a_new_session_stands_when_the_old_ones_cannot_be_trimmed(
    factory: &dyn StoreFactory<SessionRecord>,
) {
    let table = Arc::new(CountingTable::new(factory.fresh()));
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default().per_person(Some(1));
    let sessions = with_clock(table.clone(), limits, &now);
    let issue = || sessions.issue(signed_in("ana", &[methods::PASSWORD]));
    let held = || sessions.list("ana").unwrap().len();
    issue().unwrap();

    for broken in [&table.fail_removes, &table.fail_of_account] {
        now.fetch_add(1, Ordering::SeqCst);
        broken.store(true, Ordering::SeqCst);
        let issued = issue().expect("the session was stored");
        broken.store(false, Ordering::SeqCst);
        assert!(matches!(
            issued.trim_error,
            Some(SessionError::Unavailable(_))
        ));
        assert!(issued.ended.is_empty());
        let token = issued.token;
        assert!(matches!(
            sessions.check(&token).unwrap(),
            Checked::Stands(_)
        ));
        assert_eq!(held(), 2);

        // The next sign-in takes away what was left over.
        now.fetch_add(1, Ordering::SeqCst);
        let next = issue().unwrap();
        assert_eq!(next.trim_error, None);
        assert_eq!(next.ended.len(), 2);
        assert_eq!(next.ended[1].id, issued.session.id);
        assert_eq!(held(), 1);
    }
}

fn a_limit_of_no_seconds_is_refused(factory: &dyn StoreFactory<SessionRecord>) {
    for limits in [
        SessionLimits::default().lasts_s(Some(0)),
        SessionLimits::default().idle_s(Some(0)),
    ] {
        assert!(matches!(
            Sessions::new(factory.fresh(), limits),
            Err(SessionError::Refused(_))
        ));
    }
}

/// What a host holds of a token it gave out before it had sessions.
fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

const OLD: &str = "3q2-7wEjRWeJq83vASNFZ4mrze8BI0VniavN7wEjRWc";

fn stands(sessions: &Sessions, token: &str) -> bool {
    matches!(sessions.check(token).unwrap(), Checked::Stands(_))
}

fn an_imported_token_opens_its_session_as_an_issued_one_would(
    factory: &dyn StoreFactory<SessionRecord>,
) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default()
        .lasts_s(Some(100_000))
        .idle_s(Some(300));
    let sessions = with_clock(table.clone(), limits, &now);

    // A prefix and 32 random bytes as base64url, which hold no dot.
    let prefixed = secret::generate("app_").unwrap();
    assert!(prefixed.len() == 47 && !prefixed.contains('.'));
    // With a dot, with several, and longer than an issued token may be.
    let dotted = format!("{}.{}", &prefixed[..20], &prefixed[20..]);
    let long = "A".repeat(4_000);
    for token in [
        prefixed.as_str(),
        &dotted,
        "old.0123456789abcdef0123456789",
        "a.b.c.d0123456789",
        &long,
    ] {
        let session = sessions
            .import(
                digest(token),
                signed_in("ana", &[methods::PASSWORD]),
                START - 5_000,
                START - 100,
                None,
            )
            .unwrap();
        assert_eq!(session.issued, START - 5_000);
        assert_eq!(session.seen, START - 100);
        assert_eq!(session.until, Some(START + 95_000));
        assert_eq!(
            sessions.list("ana").unwrap(),
            std::slice::from_ref(&session)
        );
        let written = secret::hash_bytes(token.as_bytes());
        assert!(!session.id.contains(&written), "an id is no digest");

        let Checked::Stands(standing) = sessions.check(token).unwrap() else {
            panic!("the old token opens its session");
        };
        assert_eq!(standing.person(), "ana");
        assert_eq!(standing.id(), session.id);
        assert!(matches!(
            sessions.standing(&session.id).unwrap(),
            Checked::Stands(_)
        ));
        let stored = format!("{:?}", table.get(&session.id).unwrap().unwrap());
        assert!(!stored.contains(token) && !stored.contains(&written));

        assert!(sessions.end(token).unwrap());
        assert!(!stands(&sessions, token));
        assert!(!sessions.end(token).unwrap());
    }

    // Idle from when the token was last used, and touched as any session.
    let session = sessions
        .import(
            digest(OLD),
            signed_in("ana", &[methods::PASSWORD]),
            START - 5_000,
            START - 100,
            None,
        )
        .unwrap();
    now.store(START + 199, Ordering::SeqCst);
    assert_eq!(sessions.list("ana").unwrap()[0].seen, START - 100);
    now.store(START + 200, Ordering::SeqCst);
    assert!(sessions.list("ana").unwrap().is_empty());
    assert!(!stands(&sessions, OLD));
    now.store(START + 199, Ordering::SeqCst);
    sessions.touch(&session.id, "ana").unwrap();
    now.store(START + 498, Ordering::SeqCst);
    assert_eq!(sessions.list("ana").unwrap()[0].seen, START + 199);
    now.store(START + 499, Ordering::SeqCst);
    assert!(!stands(&sessions, OLD));
    assert_eq!(sessions.sweep().unwrap(), 1);
}

fn an_imports_last_use_is_kept_between_its_issue_and_now(
    factory: &dyn StoreFactory<SessionRecord>,
) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let idle = with_clock(
        table.clone(),
        SessionLimits::default()
            .lasts_s(Some(10_000))
            .idle_s(Some(300)),
        &now,
    );
    let who = || signed_in("ana", &[methods::PASSWORD]);
    for (token, issued, seen, kept) in [
        ("as given", START - 900, START - 299, START - 299),
        ("before the issue", START - 50, START - 1_000, START - 50),
        ("after now", START - 50, START + 500, START),
        ("issued by a clock ahead", START + 60, START + 60, START),
    ] {
        let session = idle
            .import(digest(token), who(), issued, seen, None)
            .unwrap();
        assert_eq!(session.seen, kept, "{token}");
    }

    let held = table.load().unwrap().records.len();
    for (issued, seen) in [
        (START - 900, START - 300),
        (START - 900, START - 901),
        (START - 300, i64::MIN),
    ] {
        let refused = idle.import(digest("idle"), who(), issued, seen, None);
        assert!(
            matches!(refused, Err(SessionError::Refused(_))),
            "{refused:?}"
        );
    }
    assert_eq!(table.load().unwrap().records.len(), held);

    // With no idle limit an old use is no refusal.
    let fixed = with_clock(factory.fresh(), SessionLimits::default(), &now);
    let session = fixed
        .import(digest("old"), who(), START - 9_000, START - 8_000, None)
        .unwrap();
    assert_eq!(session.seen, START - 8_000);

    // `per_person` ends the one unused longest, by the use each was imported with.
    let two = with_clock(
        factory.fresh(),
        SessionLimits::default().per_person(Some(2)),
        &now,
    );
    two.import(digest("unused"), who(), START - 200, START - 150, None)
        .unwrap();
    two.import(digest("used"), who(), START - 900, START - 10, None)
        .unwrap();
    two.issue(who()).unwrap();
    assert!(!stands(&two, "unused") && stands(&two, "used"));
}

fn an_import_ends_at_the_earlier_end_and_refuses_what_has_run_out(
    factory: &dyn StoreFactory<SessionRecord>,
) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let fixed = with_clock(
        table.clone(),
        SessionLimits::default().lasts_s(Some(1_000)),
        &now,
    );
    let endless = with_clock(
        table.clone(),
        SessionLimits::default().lasts_s(None).idle_s(Some(60)),
        &now,
    );
    let who = || signed_in("ana", &[methods::PASSWORD]);
    let ends = |sessions: &Sessions, token: &str, until| {
        sessions
            .import(digest(token), who(), START - 100, START, until)
            .unwrap()
            .until
    };
    assert_eq!(ends(&fixed, "one", None), Some(START + 900));
    assert_eq!(ends(&fixed, "two", Some(START + 50)), Some(START + 50));
    assert_eq!(
        ends(&fixed, "three", Some(START + 5_000)),
        Some(START + 900)
    );
    assert_eq!(ends(&endless, "four", None), None);
    assert_eq!(ends(&endless, "five", Some(START + 10)), Some(START + 10));
    // An issue time within the clock skew is taken.
    fixed
        .import(digest("six"), who(), START + 60, START, None)
        .unwrap();

    let held = table.load().unwrap().records.len();
    let refused = [
        fixed.import(digest("a"), who(), START - 100, START, Some(START)),
        fixed.import(digest("b"), who(), START - 1_000, START, None),
        fixed.import(digest("c"), who(), START - 1_000, START, Some(START + 50)),
        fixed.import(digest("d"), who(), START + 61, START, None),
        fixed.import(digest("e"), signed_in("a\0na", &[]), START, START, None),
        endless.import(digest("f"), who(), START - 100, START, Some(START - 1)),
    ];
    for refused in refused {
        assert!(
            matches!(refused, Err(SessionError::Refused(_))),
            "{refused:?}"
        );
    }
    assert_eq!(table.load().unwrap().records.len(), held);

    // The record alone, for a host that adds it itself: refused the same, and nothing is written.
    let record = |token: &str, issued, until| {
        fixed.import_record(digest(token), who(), issued, START, until)
    };
    for refused in [
        record("a", START - 100, Some(START)),
        record("b", START - 1_000, None),
        record("d", START + 61, None),
    ] {
        assert!(
            matches!(refused, Err(SessionError::Refused(_))),
            "{refused:?}"
        );
    }
    let carried = record("g", START - 100, None).unwrap();
    assert_eq!(table.load().unwrap().records.len(), held);
    table.put_new(carried).unwrap();
    assert!(stands(&fixed, "g"));
}

fn a_digest_imported_again_answers_the_session_it_has(factory: &dyn StoreFactory<SessionRecord>) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let sessions = with_clock(table.clone(), SessionLimits::default(), &now);
    let first = sessions
        .import(
            digest(OLD),
            signed_in("ana", &[methods::PASSWORD]),
            START - 10,
            START - 5,
            Some(START + 1_000),
        )
        .unwrap();
    now.store(START + 500, Ordering::SeqCst);
    let again = sessions
        .import(digest(OLD), signed_in("ben", &[]), START, START + 500, None)
        .unwrap();
    assert_eq!(again, first);
    assert_eq!(table.load().unwrap().records.len(), 1);
    assert!(sessions.list("ben").unwrap().is_empty());

    // Signed out, it is not remembered: the same import brings it back.
    assert!(sessions.end(OLD).unwrap());
    sessions
        .import(digest(OLD), signed_in("ana", &[]), START, START, None)
        .unwrap();
    assert!(stands(&sessions, OLD));

    // Run again after the session was used on: what was held then would be refused now.
    let idle = with_clock(
        factory.fresh(),
        SessionLimits::default().idle_s(Some(300)),
        &now,
    );
    let carried = |seen| idle.import(digest(OLD), signed_in("ana", &[]), START, seen, None);
    let first = carried(START + 500).unwrap();
    now.store(START + 700, Ordering::SeqCst);
    idle.touch(&first.id, "ana").unwrap();
    now.store(START + 900, Ordering::SeqCst);
    let again = carried(START + 500).expect("a held session is answered");
    assert_eq!((again.id, again.seen), (first.id, START + 700));
}

fn neither_an_imported_nor_an_issued_session_opens_the_others_way(
    factory: &dyn StoreFactory<SessionRecord>,
) {
    let now = Arc::new(AtomicI64::new(START));
    let sessions = with_clock(factory.fresh(), SessionLimits::default(), &now);
    let Issued {
        token: issued,
        session,
        ..
    } = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    let (id, secret) = issued.split_once('.').unwrap();
    let imported = sessions
        .import(digest(OLD), signed_in("ana", &[]), START, START, None)
        .unwrap();
    let written = secret::hash_bytes(OLD.as_bytes());

    for part in [OLD, &written, secret, "x", &imported.id] {
        let forged = format!("{}.{part}", imported.id);
        assert!(!stands(&sessions, &forged), "an imported record by its id");
        assert!(!sessions.end(&forged).unwrap());
    }
    for alone in [
        "",
        ".",
        secret,
        id,
        &imported.id,
        &written,
        &format!("{id}{secret}"),
        &format!("{id}.{OLD}"),
        &session.id,
    ] {
        assert!(!stands(&sessions, alone));
        assert!(!sessions.end(alone).unwrap());
    }
    assert!(stands(&sessions, &issued));
    assert!(stands(&sessions, OLD));
}

fn an_import_evicts_nothing_and_counts_like_any_session(factory: &dyn StoreFactory<SessionRecord>) {
    let now = Arc::new(AtomicI64::new(START));
    let sessions = with_clock(
        factory.fresh(),
        SessionLimits::default().per_person(Some(1)),
        &now,
    );
    let Issued { token: issued, .. } = sessions.issue(signed_in("ana", &[methods::TOTP])).unwrap();
    let carry = |token: &str, steps: &[&str]| {
        sessions
            .import(digest(token), signed_in("ana", steps), START, START, None)
            .unwrap()
    };
    carry("first", &[methods::PASSWORD]);
    carry("second", &[methods::PASSWORD]);
    assert_eq!(sessions.list("ana").unwrap().len(), 3);
    assert!(stands(&sessions, &issued) && stands(&sessions, "first"));

    // Ended by cause and by id as issued ones are.
    assert_eq!(sessions.end_all("ana", Which::Password).unwrap(), 2);
    assert!(!stands(&sessions, "first") && stands(&sessions, &issued));
    let third = carry("third", &[]);
    assert!(sessions.end_id("ana", &third.id).unwrap());
    carry("fourth", &[]);
    assert_eq!(sessions.end_all("ana", Which::Every).unwrap(), 2);

    // The next sign-in counts what was carried over.
    carry("fifth", &[]);
    now.store(START + 1, Ordering::SeqCst);
    let Issued { token: next, .. } = sessions.issue(signed_in("ana", &[])).unwrap();
    assert!(stands(&sessions, &next) && !stands(&sessions, "fifth"));
}

fn issue_says_which_sessions_it_ended(factory: &dyn StoreFactory<SessionRecord>) {
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default().per_person(Some(2));
    let sessions = with_clock(factory.fresh(), limits, &now);
    let who = || signed_in("ana", &[methods::PASSWORD]);
    let first = sessions.issue(who()).unwrap();
    let second = sessions.issue(who()).unwrap();
    // Programs are counted apart, so one ends nothing.
    let program = sessions.issue(who().program(true)).unwrap();
    for issued in [&first, &second, &program] {
        assert!(issued.ended.is_empty());
        assert_eq!(issued.trim_error, None);
    }
    // Issued in one second, and each says which was first.
    assert_eq!(first.session.issued, second.session.issued);
    assert!(first.session.order.unwrap() < second.session.order.unwrap());

    now.store(START + 1, Ordering::SeqCst);
    let third = sessions.issue(who()).unwrap();
    assert_eq!(third.ended, std::slice::from_ref(&first.session));
    assert_eq!(third.trim_error, None);
    let secret = third.token.split_once('.').unwrap().1;
    assert!(!format!("{third:?}").contains(secret));

    let Checked::Stands(standing) = sessions.check(&third.token).unwrap() else {
        panic!("expected a standing session");
    };
    assert_eq!(standing.name(), "Name of ana");
    assert_eq!(standing.issued(), START + 1);
}

fn a_shorter_lifetime_reaches_sessions_already_issued(factory: &dyn StoreFactory<SessionRecord>) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let of = |lasts| {
        let limits = SessionLimits::default().lasts_s(Some(lasts));
        with_clock(table.clone(), limits, &now)
    };
    let ends = |sessions: &Sessions, token: &str| match sessions.check(token).unwrap() {
        Checked::Stands(standing) => standing.ends(),
        Checked::Gone => None,
    };
    let (long, longer, short) = (of(1_000), of(10_000), of(100));
    let who = || signed_in("ana", &[methods::PASSWORD]);
    let old = long.issue(who()).unwrap();
    assert_eq!(old.session.until, Some(START + 1_000));
    let endless = with_clock(
        table.clone(),
        SessionLimits::default().lasts_s(None).idle_s(Some(10_000)),
        &now,
    );
    let unbounded = endless.issue(signed_in("ben", &[])).unwrap();
    assert_eq!(unbounded.session.until, None);
    let carried = "carried-0123456789abcdef0123456789";
    long.import(digest(carried), signed_in("cy", &[]), START, START, None)
        .unwrap();

    now.store(START + 99, Ordering::SeqCst);
    assert_eq!(ends(&short, &old.token), Some(START + 100));
    assert_eq!(ends(&short, &unbounded.token), Some(START + 100));
    assert_eq!(short.list("ana").unwrap()[0].until, Some(START + 100));
    let again = short.import(digest(carried), signed_in("cy", &[]), START, START, None);
    assert_eq!(again.unwrap().until, Some(START + 100));
    assert!(short.gone(&[&old.session.id]).unwrap().is_empty());

    now.store(START + 100, Ordering::SeqCst);
    assert_eq!(ends(&short, &old.token), None);
    assert!(matches!(
        short.standing(&old.session.id).unwrap(),
        Checked::Gone
    ));
    assert!(short.list("ana").unwrap().is_empty());
    assert_eq!(short.gone(&[&old.session.id]).unwrap(), [&old.session.id]);
    short.touch(&old.session.id, "ana").unwrap();
    assert_eq!(long.list("ana").unwrap()[0].seen, START, "not touched");

    // The end recorded is not rewritten, and a longer lifetime does not pass it.
    assert_eq!(ends(&longer, &old.token), Some(START + 1_000));
    assert_eq!(longer.list("ana").unwrap()[0].until, Some(START + 1_000));
    assert_eq!(short.sweep().unwrap(), 3);
    assert_eq!(ends(&long, &old.token), None);

    // What the shorter lifetime ran out is not among those a sign-in ended.
    now.store(START, Ordering::SeqCst);
    let old = long.issue(who()).unwrap();
    now.store(START + 100, Ordering::SeqCst);
    let one = SessionLimits::default()
        .lasts_s(Some(100))
        .per_person(Some(1));
    let next = with_clock(table.clone(), one, &now).issue(who()).unwrap();
    assert!(next.ended.is_empty());
    assert_eq!(table.get(&old.session.id).unwrap(), None);
    now.store(START + 999, Ordering::SeqCst);
    assert_eq!(ends(&longer, &old.token), None, "removed");
}

fn gone_names_the_sessions_that_no_longer_stand(factory: &dyn StoreFactory<SessionRecord>) {
    let table = Arc::new(CountingTable::new(factory.fresh()));
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default()
        .lasts_s(Some(1_000))
        .idle_s(Some(100));
    let sessions = with_clock(table.clone(), limits, &now);
    let issue = |person| sessions.issue(signed_in(person, &[])).unwrap();
    let kept = issue("ana");
    let ended = issue("ana");
    let idle = issue("ben");
    assert!(sessions.end(&ended.token).unwrap());

    now.store(START + 60, Ordering::SeqCst);
    assert!(matches!(
        sessions.check(&kept.token).unwrap(),
        Checked::Stands(_)
    ));
    // Asking is not a use: `idle` runs out all the same.
    let both = [&kept.session.id, &idle.session.id];
    assert!(sessions.gone(&both).unwrap().is_empty());

    now.store(START + 110, Ordering::SeqCst);
    let ids = [
        kept.session.id.as_str(),
        &ended.session.id,
        "nobody",
        &idle.session.id,
        &ended.session.id,
    ];
    let (reads, writes) = (table.loads(), table.writes());
    assert_eq!(sessions.gone(&ids).unwrap(), ids[1..]);
    assert_eq!(table.loads() - reads, 1, "one read of the table");
    assert_eq!(table.writes(), writes);

    table.fail_reads.store(true, Ordering::SeqCst);
    assert!(matches!(
        sessions.gone(&ids),
        Err(SessionError::Unavailable(_))
    ));
    let none: [&str; 0] = [];
    assert!(sessions.gone(&none).unwrap().is_empty());
}

/// Every test over the tables `$make` makes, each with the attributes given.
macro_rules! session_tests {
    ([$(#[$attr:meta])*] $make:expr) => {
        session_tests! { @each [$(#[$attr])*] $make;
            token_verification_and_no_secret_in_table_debug_or_errors,
            fixed_end_and_idle_time_each_alone_and_both_and_neither,
            check_and_standing_write_nothing,
            is_due_once_across_hundred_threads_retried_on_failure_and_touch_never_revives,
            host_never_touching_keeps_in_process_but_second_sessions_ends_at_idle,
            per_person_eviction_programs_apart_off_and_concurrent,
            per_person_eviction_in_one_second_ends_the_first_issued,
            every_which_and_end_id,
            future_times_and_password_within,
            unavailable_table_is_never_gone_and_person_is_any_text_without_nul,
            issue_stores_before_evicting,
            per_person_removes_expired_and_does_not_count_them,
            sweep_removes_expired_forgets_process_state_and_runs_hourly_on_issue,
            a_new_session_stands_when_the_old_ones_cannot_be_trimmed,
            a_limit_of_no_seconds_is_refused,
            an_imported_token_opens_its_session_as_an_issued_one_would,
            an_imports_last_use_is_kept_between_its_issue_and_now,
            an_import_ends_at_the_earlier_end_and_refuses_what_has_run_out,
            a_digest_imported_again_answers_the_session_it_has,
            neither_an_imported_nor_an_issued_session_opens_the_others_way,
            an_import_evicts_nothing_and_counts_like_any_session,
            issue_says_which_sessions_it_ended,
            a_shorter_lifetime_reaches_sessions_already_issued,
            gone_names_the_sessions_that_no_longer_stand,
        }
    };
    (@each $attrs:tt $make:expr; $($name:ident),* $(,)?) => {
        $(session_tests! { @one $attrs $make; $name })*
    };
    (@one [$(#[$attr:meta])*] $make:expr; $name:ident) => {
        #[test]
        $(#[$attr])*
        fn $name() {
            crate::$name(&$make);
        }
    };
}

mod memory {
    use coqui_access_kit::{MemoryTable, Snapshot, SourceError};

    use super::*;

    session_tests!([] super::MemoryFactory);

    /// A table that holds each of its records twice.
    struct Twice(MemoryTable<SessionRecord>);

    impl Table<SessionRecord> for Twice {
        fn load(&self) -> Result<Snapshot<SessionRecord>, SourceError> {
            let mut snapshot = self.0.load()?;
            snapshot.records.extend(snapshot.records.clone());
            Ok(snapshot)
        }

        fn put_new(&self, record: SessionRecord) -> Result<(), SourceError> {
            self.0.put_new(record)
        }
    }

    #[test]
    fn two_records_of_one_id_stand_for_nobody() {
        let table = Arc::new(Twice(MemoryTable::new()));
        let sessions = Sessions::new(table, SessionLimits::default()).unwrap();
        let issued = sessions.issue(signed_in("ana", &[])).unwrap();
        assert!(sessions.check(&issued.token).is_err());
        let ids = [&issued.session.id];
        assert_eq!(sessions.gone(&ids).unwrap(), ids);
    }
}

#[cfg(feature = "db-sqlite")]
mod db {
    use std::borrow::Cow;

    use coqui_access::guatiao::{FromValue, ToValue};
    use coqui_access_kit::Keyed;

    use super::*;
    use crate::support::db::DbFactory;

    const KIND: &str = "test:sessions";

    #[derive(Debug, Clone, PartialEq, Eq, ToValue, FromValue)]
    #[map(crate = ::coqui_access::guatiao)]
    struct CorruptSession {
        id: String,
        person: String,
    }

    impl Keyed for CorruptSession {
        fn key(&self) -> Cow<'_, str> {
            Cow::Borrowed(&self.id)
        }

        fn account(&self) -> Option<Cow<'_, str>> {
            Some(Cow::Borrowed(&self.person))
        }
    }

    /// The marks as a record kept them before `certificate_pinned` was.
    #[derive(Debug, Clone, ToValue, FromValue)]
    #[map(crate = ::coqui_access::guatiao)]
    struct EarlierMarks {
        password_at: Option<i64>,
        certificate: Option<String>,
        passkey: Option<String>,
        code_made: Option<i64>,
        origin: Option<String>,
    }

    /// A sign-in as a record kept it before `certificate_pinned` was.
    #[derive(Debug, Clone, ToValue, FromValue)]
    #[map(crate = ::coqui_access::guatiao)]
    struct EarlierSignedIn {
        person: String,
        steps: Vec<Factor>,
        marks: EarlierMarks,
    }

    /// A session as a record kept it before `order` and `certificate_pinned` were.
    #[derive(Debug, Clone, ToValue, FromValue)]
    #[map(crate = ::coqui_access::guatiao)]
    struct EarlierSession {
        id: String,
        secret_hash: String,
        signed_in: EarlierSignedIn,
        issued: i64,
        seen: i64,
        until: Option<i64>,
    }

    impl Keyed for EarlierSession {
        fn key(&self) -> Cow<'_, str> {
            Cow::Borrowed(&self.id)
        }

        fn account(&self) -> Option<Cow<'_, str>> {
            Some(Cow::Borrowed(&self.signed_in.person))
        }
    }

    session_tests!([] DbFactory::sqlite("session_test", "sessions.db", "test:sessions"));

    #[test]
    fn a_session_written_before_the_new_marks_reads_back_with_them_unsaid() {
        let db = DbFactory::sqlite("session_test", "sessions.db", "test:sessions");
        let earlier = db.tables.table::<EarlierSession>(KIND);
        for (id, issued) in [("earlier-1", START), ("earlier-2", START)] {
            earlier
                .put(EarlierSession {
                    id: id.to_owned(),
                    secret_hash: secret::hash("not-a-token", Some("session")),
                    signed_in: EarlierSignedIn {
                        person: "ana".to_owned(),
                        steps: vec![factor(methods::CERTIFICATE)],
                        marks: EarlierMarks {
                            password_at: None,
                            certificate: Some("sha256:cert1".to_owned()),
                            passkey: None,
                            code_made: None,
                            origin: None,
                        },
                    },
                    issued,
                    seen: issued,
                    until: Some(START + 3_600),
                })
                .unwrap();
        }
        let now = Arc::new(AtomicI64::new(START));
        let sessions = with_clock(
            Arc::new(db.tables.table::<SessionRecord>(KIND)),
            SessionLimits::default().per_person(Some(2)),
            &now,
        );
        let Checked::Stands(standing) = sessions.standing("earlier-1").unwrap() else {
            panic!("a session written before stands");
        };
        assert_eq!(
            standing.marks().certificate.as_deref(),
            Some("sha256:cert1")
        );
        assert_eq!(standing.marks().certificate_pinned, None);

        // One issued in the same second as the two written before passes the bound: one of
        // those goes, never the new one.
        let Issued { token, .. } = sessions
            .issue(signed_in("ana", &[methods::PASSWORD]))
            .unwrap();
        assert!(matches!(
            sessions.check(&token).unwrap(),
            Checked::Stands(_)
        ));
        assert_eq!(sessions.list("ana").unwrap().len(), 2);
    }

    #[test]
    fn unreadable_session_and_remove_account_on_sqlite() {
        let db = DbFactory::sqlite("session_test", "sessions.db", "test:sessions");
        let table = Arc::new(db.tables.table::<SessionRecord>(KIND));
        let now = Arc::new(AtomicI64::new(START));
        let sessions = with_clock(table.clone(), SessionLimits::default(), &now);

        let Issued {
            token: tok_good, ..
        } = sessions
            .issue(signed_in("ana", &[methods::PASSWORD]))
            .unwrap();
        let Issued { token: tok_bob, .. } = sessions
            .issue(signed_in("bob", &[methods::PASSWORD]))
            .unwrap();

        // Plant an unreadable record owned by ana and one owned by bob.
        let corrupt = db.tables.table::<CorruptSession>(KIND);
        corrupt
            .put(CorruptSession {
                id: "bad-ana".to_owned(),
                person: "ana".to_owned(),
            })
            .unwrap();
        corrupt
            .put(CorruptSession {
                id: "bad-bob".to_owned(),
                person: "bob".to_owned(),
            })
            .unwrap();

        // Unreadable is Unavailable for its own id and absent from list.
        assert!(matches!(
            sessions.standing("bad-ana"),
            Err(SessionError::Unavailable(_))
        ));
        let list_ana = sessions.list("ana").unwrap();
        assert_eq!(list_ana.len(), 1);
        assert!(matches!(
            sessions.check(&tok_good).unwrap(),
            Checked::Stands(_)
        ));

        assert_eq!(
            sessions
                .gone(&["bad-ana", tok_good.split('.').next().unwrap()])
                .unwrap(),
            ["bad-ana"]
        );

        // end_all(Every) takes ana's unreadable record too, leaving bob's intact.
        assert_eq!(sessions.end_all("ana", Which::Every).unwrap(), 2);
        assert!(matches!(
            sessions.standing("bad-ana").unwrap(),
            Checked::Gone
        ));
        assert!(matches!(sessions.check(&tok_good).unwrap(), Checked::Gone));
        assert!(matches!(
            sessions.standing("bad-bob"),
            Err(SessionError::Unavailable(_))
        ));

        // AccessTables::remove_account takes bob's readable and unreadable sessions.
        let removed = db.tables.remove_account(&["bob"]).unwrap();
        assert_eq!(removed.total(), 2);
        assert!(matches!(sessions.check(&tok_bob).unwrap(), Checked::Gone));
        assert!(matches!(
            sessions.standing("bad-bob").unwrap(),
            Checked::Gone
        ));
    }

    mod postgres {
        use super::DbFactory;

        session_tests!(
            [#[ignore = "PostgreSQL: set COQUI_ACCESS_TEST_POSTGRES_URL and pass --ignored"]]
            DbFactory::postgres("session_test", "test:sessions")
        );
    }
}
