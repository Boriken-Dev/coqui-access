//! Tests for `coqui_access_kit::session`, run identically over `MemoryTable` and (with
//! feature `db`) `DbTable` on SQLite, and on PostgreSQL in the tests named `postgres`, which run
//! with `--ignored` and `COQUI_ACCESS_TEST_POSTGRES_URL` naming a server whose user may make schemas.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use coqui_access::{Factor, Person, methods, purposes};
use coqui_access_kit::session::{
    Checked, Marks, SessionError, SessionLimits, SessionRecord, Sessions, SignedIn, Which,
};
use coqui_access_kit::{MemoryTable, Revision, Snapshot, SourceError, Table, UpdateOne, secret};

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

trait StoreFactory {
    fn fresh(&self) -> Arc<dyn Table<SessionRecord>>;
}

struct MemoryFactory;

impl StoreFactory for MemoryFactory {
    fn fresh(&self) -> Arc<dyn Table<SessionRecord>> {
        Arc::new(MemoryTable::new())
    }
}

struct CountingTable {
    inner: Arc<dyn Table<SessionRecord>>,
    writes: AtomicUsize,
    refuse_writes: AtomicBool,
    fail_put_new: AtomicBool,
    fail_removes: AtomicBool,
    fail_of_account: AtomicBool,
    fail_reads: AtomicBool,
    invalid_reads: AtomicBool,
    fail_sweeps: AtomicBool,
}

impl CountingTable {
    fn new(inner: Arc<dyn Table<SessionRecord>>) -> Self {
        Self {
            inner,
            writes: AtomicUsize::new(0),
            refuse_writes: AtomicBool::new(false),
            fail_put_new: AtomicBool::new(false),
            fail_removes: AtomicBool::new(false),
            fail_of_account: AtomicBool::new(false),
            fail_reads: AtomicBool::new(false),
            invalid_reads: AtomicBool::new(false),
            fail_sweeps: AtomicBool::new(false),
        }
    }

    fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }

    fn check_read(&self) -> Result<(), SourceError> {
        if self.invalid_reads.load(Ordering::SeqCst) {
            Err(SourceError::invalid("corrupt session table"))
        } else if self.fail_reads.load(Ordering::SeqCst) {
            Err(SourceError::unavailable("table read failed"))
        } else {
            Ok(())
        }
    }

    fn check_write(&self) -> Result<(), SourceError> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        if self.refuse_writes.load(Ordering::SeqCst) {
            Err(SourceError::unavailable("table write refused"))
        } else {
            Ok(())
        }
    }
}

impl Table<SessionRecord> for CountingTable {
    fn load(&self) -> Result<Snapshot<SessionRecord>, SourceError> {
        self.check_read()?;
        self.inner.load()
    }

    fn changes_since(
        &self,
        since: Revision,
    ) -> Result<Option<Snapshot<SessionRecord>>, SourceError> {
        self.check_read()?;
        self.inner.changes_since(since)
    }

    fn put(&self, record: SessionRecord) -> Result<(), SourceError> {
        self.check_write()?;
        self.inner.put(record)
    }

    fn put_new(&self, record: SessionRecord) -> Result<(), SourceError> {
        self.check_write()?;
        if self.fail_put_new.load(Ordering::SeqCst) {
            return Err(SourceError::unavailable("put_new failed"));
        }
        self.inner.put_new(record)
    }

    fn remove(&self, key: &str) -> Result<bool, SourceError> {
        self.check_write()?;
        if self.fail_removes.load(Ordering::SeqCst) {
            return Err(SourceError::unavailable("remove failed"));
        }
        self.inner.remove(key)
    }

    fn update_one(
        &self,
        key: &str,
        make: &mut UpdateOne<'_, SessionRecord>,
    ) -> Result<(), SourceError> {
        self.check_read()?;
        self.check_write()?;
        self.inner.update_one(key, make)
    }

    fn get(&self, key: &str) -> Result<Option<SessionRecord>, SourceError> {
        self.check_read()?;
        self.inner.get(key)
    }

    fn of_account(&self, account: &str) -> Result<Vec<SessionRecord>, SourceError> {
        self.check_read()?;
        if self.fail_of_account.load(Ordering::SeqCst) {
            return Err(SourceError::unavailable("of_account failed"));
        }
        self.inner.of_account(account)
    }

    fn remove_account(&self, account: &str) -> Result<usize, SourceError> {
        self.check_write()?;
        self.inner.remove_account(account)
    }

    fn remove_where(
        &self,
        condition: &mut dyn FnMut(&SessionRecord) -> bool,
    ) -> Result<usize, SourceError> {
        self.check_read()?;
        if self.fail_sweeps.load(Ordering::SeqCst) {
            return Err(SourceError::unavailable("sweep write refused"));
        }
        if self.refuse_writes.load(Ordering::SeqCst) {
            self.writes.fetch_add(1, Ordering::SeqCst);
            return Err(SourceError::unavailable("table write refused"));
        }
        let removed = self.inner.remove_where(condition)?;
        if removed > 0 {
            self.writes.fetch_add(1, Ordering::SeqCst);
        }
        Ok(removed)
    }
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

fn token_verification_and_no_secret_in_table_debug_or_errors(factory: &dyn StoreFactory) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let sessions = with_clock(table.clone(), SessionLimits::default(), &now);

    let (token1, s1) = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    let (token2, _s2) = sessions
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

fn fixed_end_and_idle_time_each_alone_and_both_and_neither(factory: &dyn StoreFactory) {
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
    let (tok_fix, s_fix) = fixed.issue(signed_in("ana", &[methods::PASSWORD])).unwrap();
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
    let (tok_idle, s_idle) = idle.issue(signed_in("ana", &[methods::PASSWORD])).unwrap();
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
    let (tok_b1, _) = both.issue(signed_in("ana", &[methods::PASSWORD])).unwrap();
    let (tok_b2, _) = both.issue(signed_in("ben", &[methods::PASSWORD])).unwrap();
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

fn check_and_standing_write_nothing(factory: &dyn StoreFactory) {
    let raw = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let issuer = with_clock(raw.clone(), SessionLimits::default(), &now);
    let (token, sess) = issuer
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
    factory: &dyn StoreFactory,
) {
    let raw = factory.fresh();
    let table = Arc::new(CountingTable::new(raw));
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default().lasts_s(None).idle_s(Some(1_200));
    // interval = 1200 / 10 = 120s.
    let sessions = Arc::new(with_clock(table.clone(), limits, &now));
    let (token, sess) = sessions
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
    let (tok_hr, _) = no_idle.issue(signed_in("ana", &[methods::KEY])).unwrap();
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
    factory: &dyn StoreFactory,
) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default().lasts_s(None).idle_s(Some(100));
    let first = with_clock(table.clone(), limits, &now);
    let second = with_clock(table, limits, &now);

    let (token, _) = first.issue(signed_in("ana", &[methods::PASSWORD])).unwrap();
    // First process checks at +80s without calling touch.
    now.store(START + 80, Ordering::SeqCst);
    assert!(matches!(first.check(&token).unwrap(), Checked::Stands(_)));

    // At +120s (> idle_s 100s from START, < 100s from +80s): first keeps it, second ends it.
    now.store(START + 120, Ordering::SeqCst);
    assert!(matches!(first.check(&token).unwrap(), Checked::Stands(_)));
    assert!(matches!(second.check(&token).unwrap(), Checked::Gone));
}

fn per_person_eviction_programs_apart_off_and_concurrent(factory: &dyn StoreFactory) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default().per_person(Some(2));
    let sessions = with_clock(table, limits, &now);

    let (p1, s1) = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    now.store(START + 10, Ordering::SeqCst);
    let (p2, s2) = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    // Use p1 at +20 so p2 is now the one unused longest.
    now.store(START + 20, Ordering::SeqCst);
    assert!(matches!(sessions.check(&p1).unwrap(), Checked::Stands(_)));

    // Programs are counted apart: 2 program sessions do not evict page sessions.
    let (prog1, _) = sessions
        .issue(signed_in("ana", &[methods::KEY]).program(true))
        .unwrap();
    let (prog2, _) = sessions
        .issue(signed_in("ana", &[methods::KEY]).program(true))
        .unwrap();
    assert!(matches!(sessions.check(&p2).unwrap(), Checked::Stands(_)));
    // Use p1 later at +25 so p2 is now the one unused longest.
    now.store(START + 25, Ordering::SeqCst);
    assert!(matches!(sessions.check(&p1).unwrap(), Checked::Stands(_)));

    // A 3rd page session evicts p2 (unused longest).
    now.store(START + 30, Ordering::SeqCst);
    let (p3, s3) = sessions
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

fn every_which_and_end_id(factory: &dyn StoreFactory) {
    let now = Arc::new(AtomicI64::new(START));
    let sessions = with_clock(factory.fresh(), SessionLimits::default(), &now);

    // Password session that merely carried a certificate as a mark (not a step).
    let (tok_pw_with_cert_mark, s_pw_mark) = sessions
        .issue(
            signed_in("ana", &[methods::PASSWORD])
                .marks(Marks::default().certificate("sha256:carried")),
        )
        .unwrap();
    let (tok_cert_keep, s_cert_keep) = sessions
        .issue(
            signed_in("ana", &[methods::CERTIFICATE])
                .marks(Marks::default().certificate("sha256:keep")),
        )
        .unwrap();
    let (tok_cert_drop, _) = sessions
        .issue(
            signed_in("ana", &[methods::CERTIFICATE])
                .marks(Marks::default().certificate("sha256:drop")),
        )
        .unwrap();
    let (tok_pk1, _) = sessions
        .issue(signed_in("ana", &[methods::PASSKEY]).marks(Marks::default().passkey("cred-1")))
        .unwrap();
    let (tok_pk2, _) = sessions
        .issue(signed_in("ana", &[methods::PASSKEY]).marks(Marks::default().passkey("cred-2")))
        .unwrap();
    let (tok_totp, _) = sessions
        .issue(signed_in("ana", &[methods::PASSWORD, methods::TOTP]))
        .unwrap();
    let (tok_rec, _) = sessions
        .issue(signed_in(
            "ana",
            &[methods::PASSWORD, methods::RECOVERY_CODE],
        ))
        .unwrap();

    // Another person's sessions must stay untouched by everything.
    let (tok_bob, s_bob) = sessions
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
    let (tok_extra, _) = sessions.issue(signed_in("ana", &[methods::KEY])).unwrap();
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
    let (tok_c, _) = sessions
        .issue(
            signed_in("ana", &[methods::CERTIFICATE])
                .marks(Marks::default().certificate("sha256:any")),
        )
        .unwrap();
    let (tok_p, _) = sessions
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
    let (tok_last, _) = sessions.issue(signed_in("ana", &[methods::KEY])).unwrap();
    assert_eq!(sessions.end_all("ana", Which::Every).unwrap(), 1);
    assert!(matches!(sessions.check(&tok_last).unwrap(), Checked::Gone));
    assert!(matches!(
        sessions.check(&tok_bob).unwrap(),
        Checked::Stands(_)
    ));
}

fn future_times_and_password_within(factory: &dyn StoreFactory) {
    let now = Arc::new(AtomicI64::new(START + 60));
    let sessions = with_clock(factory.fresh(), SessionLimits::default(), &now);
    let (tok, _) = sessions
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

fn unavailable_table_is_never_gone_and_person_is_any_text_without_nul(factory: &dyn StoreFactory) {
    let raw = factory.fresh();
    let table = Arc::new(CountingTable::new(raw));
    let now = Arc::new(AtomicI64::new(START));
    let sessions = with_clock(table.clone(), SessionLimits::default(), &now);

    let p1 = "ana one\nline";
    let p2 = "ana two\nline";
    let (tok1, s1) = sessions.issue(signed_in(p1, &[methods::PASSWORD])).unwrap();
    let (tok2, _s2) = sessions.issue(signed_in(p2, &[methods::PASSWORD])).unwrap();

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

fn issue_stores_before_evicting(factory: &dyn StoreFactory) {
    // Failed store does not evict an existing session.
    let raw = factory.fresh();
    let table = Arc::new(CountingTable::new(raw.clone()));
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default()
        .lasts_s(Some(100))
        .idle_s(None)
        .per_person(Some(2));
    let sessions = with_clock(table.clone(), limits, &now);

    let (p1, _s1) = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    now.store(START + 50, Ordering::SeqCst);
    let (p2, _s2) = sessions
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

fn per_person_removes_expired_and_does_not_count_them(factory: &dyn StoreFactory) {
    let raw = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default()
        .lasts_s(Some(100))
        .idle_s(None)
        .per_person(Some(2));
    let sessions = with_clock(raw.clone(), limits, &now);

    let (p1, s1) = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    now.store(START + 50, Ordering::SeqCst);
    let (p2, _s2) = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();

    // Expired session (even if checked more recently than a live one) is removed and does not
    // count toward per_person.
    now.store(START + 90, Ordering::SeqCst);
    assert!(matches!(sessions.check(&p1).unwrap(), Checked::Stands(_)));
    now.store(START + 100, Ordering::SeqCst);
    let (p3, _s3) = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    assert!(matches!(sessions.check(&p2).unwrap(), Checked::Stands(_)));
    assert!(matches!(sessions.check(&p3).unwrap(), Checked::Stands(_)));
    assert_eq!(raw.get(&s1.id).unwrap(), None);
}

fn sweep_removes_expired_forgets_process_state_and_runs_hourly_on_issue(
    factory: &dyn StoreFactory,
) {
    let raw = factory.fresh();
    let table = Arc::new(CountingTable::new(raw.clone()));
    let now = Arc::new(AtomicI64::new(START));
    let limits = SessionLimits::default()
        .lasts_s(Some(200))
        .idle_s(Some(100));
    let sessions = with_clock(table.clone(), limits, &now);

    let (tok_fixed, s_fixed) = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    let (_tok_idle, s_idle) = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    let (tok_mem, s_mem) = sessions
        .issue(signed_in("ana", &[methods::PASSWORD]))
        .unwrap();
    let (tok_gone, s_gone) = sessions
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
    let (_t_exp, s_exp) = sessions2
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
    let (tok_ok, _) = sessions2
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

fn a_new_session_stands_when_the_old_ones_cannot_be_trimmed(factory: &dyn StoreFactory) {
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
        let (token, _) = issue().expect("the session was stored");
        broken.store(false, Ordering::SeqCst);
        assert!(matches!(
            sessions.check(&token).unwrap(),
            Checked::Stands(_)
        ));
        assert_eq!(held(), 2);

        // The next sign-in takes away what was left over.
        now.fetch_add(1, Ordering::SeqCst);
        issue().unwrap();
        assert_eq!(held(), 1);
    }
}

fn a_limit_of_no_seconds_is_refused(factory: &dyn StoreFactory) {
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
            every_which_and_end_id,
            future_times_and_password_within,
            unavailable_table_is_never_gone_and_person_is_any_text_without_nul,
            issue_stores_before_evicting,
            per_person_removes_expired_and_does_not_count_them,
            sweep_removes_expired_forgets_process_state_and_runs_hourly_on_issue,
            a_new_session_stands_when_the_old_ones_cannot_be_trimmed,
            a_limit_of_no_seconds_is_refused,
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
    session_tests!([] super::MemoryFactory);
}

#[cfg(feature = "db")]
mod db {
    use std::borrow::Cow;
    use std::sync::atomic::AtomicUsize;

    use coqui_access::guatiao::{FromValue, ToValue};
    use coqui_access_kit::Keyed;
    use coqui_access_kit::db::{AccessTables, TableNames};
    use coqui_db::records::{RecordSchema, Store};
    use coqui_db::testing::TestSchema;
    use coqui_db::{Location, Settings};

    use super::*;

    const KIND: &str = "test:sessions";
    const POSTGRES: &str = "COQUI_ACCESS_TEST_POSTGRES_URL";

    struct DbFactory {
        tables: AccessTables,
        next_kind: AtomicUsize,
        // Dropped after the store opened on it.
        _place: Place,
    }

    enum Place {
        Directory { _dir: tempfile::TempDir },
        Schema { _schema: TestSchema },
    }

    impl DbFactory {
        fn sqlite() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let location = Location::file(&dir.path().join("sessions.db"));
            Self::open(location, Place::Directory { _dir: dir })
        }

        fn postgres() -> Self {
            let server = std::env::var(POSTGRES)
                .unwrap_or_else(|_| panic!("{POSTGRES} names no PostgreSQL server for this test"));
            let schema = TestSchema::create(&server).unwrap();
            Self::open(schema.location(), Place::Schema { _schema: schema })
        }

        fn open(location: Location, place: Place) -> Self {
            let schema = AccessTables::declare(
                RecordSchema::builder("session_test", 1),
                &TableNames::default(),
            )
            .build()
            .unwrap();
            let store = Store::open(location, &schema, Settings::default()).unwrap();
            Self {
                tables: AccessTables::new(Arc::new(store), TableNames::default()),
                next_kind: AtomicUsize::new(0),
                _place: place,
            }
        }
    }

    impl StoreFactory for DbFactory {
        fn fresh(&self) -> Arc<dyn Table<SessionRecord>> {
            let n = self.next_kind.fetch_add(1, Ordering::SeqCst);
            let kind: &'static str = Box::leak(format!("test:sessions:{n}").into_boxed_str());
            Arc::new(self.tables.table::<SessionRecord>(kind))
        }
    }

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

    session_tests!([] DbFactory::sqlite());

    #[test]
    fn unreadable_session_and_remove_account_on_sqlite() {
        let db = DbFactory::sqlite();
        let table = Arc::new(db.tables.table::<SessionRecord>(KIND));
        let now = Arc::new(AtomicI64::new(START));
        let sessions = with_clock(table.clone(), SessionLimits::default(), &now);

        let (tok_good, _) = sessions
            .issue(signed_in("ana", &[methods::PASSWORD]))
            .unwrap();
        let (tok_bob, _) = sessions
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
            DbFactory::postgres()
        );
    }
}
