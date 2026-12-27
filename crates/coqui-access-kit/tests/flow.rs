//! Tests for `coqui_access_kit::flow`, run identically over `MemoryTable` and (with feature
//! `db` or `db-sqlite`) `DbTable` on SQLite, and on PostgreSQL in the tests named `postgres`, which run with
//! `--ignored` and `COQUI_ACCESS_TEST_POSTGRES_URL` naming a server whose user may make schemas.

mod support;

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use coqui_access::guatiao::Value;
use coqui_access::guatiao::library::ProviderError;
use coqui_access::{
    Factor, Offer, Person, SignInContext, SignInDecision, SignInPolicy, methods, purposes,
};
use coqui_access_kit::flow::{
    Flow, FlowError, FlowLimits, Found, Marks, Next, OtherPerson, SignedIn, Tried, WaitingRecord,
};
use coqui_access_kit::session::{Checked, Issued, SessionLimits, SessionRecord, Sessions};
use coqui_access_kit::{
    MemoryTable, Snapshot, SourceError, Table, Throttle, ThrottleLimits, UpdateOne, secret,
};
use support::{CountingTable, MemoryFactory, StoreFactory};

const START: i64 = 1_700_000_000;

fn factor(method: &str, provider: Option<&str>, person: Option<&str>) -> Factor {
    Factor {
        method: method.to_owned(),
        provider: provider.map(str::to_owned),
        person: person.map(str::to_owned),
    }
}

fn ana() -> Person {
    Person {
        id: "id-ana".to_owned(),
        name: "ana".to_owned(),
        ..Person::default()
    }
}

fn base_context() -> SignInContext {
    SignInContext {
        purpose: purposes::SIGN_IN.to_owned(),
        address: Some("198.51.100.10".to_owned()),
        ..SignInContext::default()
    }
}

fn with_clock(
    table: Arc<dyn Table<WaitingRecord>>,
    limits: FlowLimits,
    now: &Arc<AtomicI64>,
) -> Flow {
    let clock = now.clone();
    Flow::new(table, limits)
        .unwrap()
        .clock(move || clock.load(Ordering::SeqCst))
}

fn offer(method: &str, providers: &[&str]) -> Offer {
    Offer {
        method: method.to_owned(),
        providers: providers.iter().map(|p| (*p).to_owned()).collect(),
    }
}

fn complete_decision() -> SignInDecision {
    SignInDecision {
        complete: true,
        methods: Vec::new(),
        rule: Some("ok".to_owned()),
        ..SignInDecision::default()
    }
}

fn more_decision(offers: Vec<Offer>) -> SignInDecision {
    SignInDecision {
        complete: false,
        methods: offers,
        rule: Some("more".to_owned()),
        ..SignInDecision::default()
    }
}

fn refused_decision() -> SignInDecision {
    SignInDecision {
        complete: false,
        methods: Vec::new(),
        rule: Some("refused".to_owned()),
        ..SignInDecision::default()
    }
}

/// Test policy requiring all chains in `chains` (each a list of method words); if `ordered_key_after_totp`
/// is true, presenting `key` without `totp` is a refusal.
struct TestPolicy {
    chains: Vec<Vec<&'static str>>,
    key_requires_totp: bool,
}

impl SignInPolicy for TestPolicy {
    fn decide(&self, context: SignInContext) -> Result<SignInDecision, ProviderError> {
        let done: Vec<&str> = context.done.iter().map(|f| f.method.as_str()).collect();
        if self.key_requires_totp && done.contains(&methods::KEY) && !done.contains(&methods::TOTP)
        {
            return Ok(refused_decision());
        }
        let complete = self
            .chains
            .iter()
            .any(|chain| chain.iter().all(|m| done.contains(m)));
        if complete {
            return Ok(complete_decision());
        }
        let mut offers = Vec::new();
        for chain in &self.chains {
            if done.iter().all(|m| chain.contains(m)) {
                for method in chain {
                    if !done.contains(method) && !offers.iter().any(|o: &Offer| o.method == *method)
                    {
                        offers.push(offer(method, &["local"]));
                    }
                }
            }
        }
        Ok(more_decision(offers))
    }
}

fn step_in_order_one_two_and_three_steps(factory: &dyn StoreFactory<WaitingRecord>) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let flow = with_clock(table.clone(), FlowLimits::default(), &now);
    let sessions = Sessions::new(
        Arc::new(MemoryTable::<SessionRecord>::new()),
        SessionLimits::default(),
    )
    .unwrap()
    .clock({
        let now = now.clone();
        move || now.load(Ordering::SeqCst)
    });
    let throttle = Throttle::new(ThrottleLimits::default()).clock({
        let now = now.clone();
        move || now.load(Ordering::SeqCst)
    });

    // 1. One step is enough.
    let one_policy = TestPolicy {
        chains: vec![vec![methods::PASSWORD]],
        key_requires_totp: false,
    };
    let step = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            )
            .marks(Marks::default().password_at(START)),
        )
        .unwrap();
    let decision = one_policy
        .decide(step.context(ana(), base_context()))
        .unwrap();
    let Next::Complete { who, note } = flow.settle(step, &decision).unwrap() else {
        panic!("expected immediate completion");
    };
    assert_eq!(note, Value::null());
    assert!(table.load().unwrap().records.is_empty());
    let Issued {
        token: sess_tok,
        session: sess,
        ..
    } = sessions.issue(who).unwrap();
    assert_eq!(sess.signed_in.steps.len(), 1);
    assert!(matches!(
        sessions.check(&sess_tok).unwrap(),
        Checked::Stands(_)
    ));

    // 2. Two steps needed.
    let two_policy = TestPolicy {
        chains: vec![vec![methods::PASSWORD, methods::TOTP]],
        key_requires_totp: false,
    };
    let step = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            ),
        )
        .unwrap();
    let decision = two_policy
        .decide(step.context(ana(), base_context()))
        .unwrap();
    let Next::More {
        token,
        offers,
        ends,
    } = flow.settle(step, &decision).unwrap()
    else {
        panic!("expected More");
    };
    assert_eq!(offers, vec![offer(methods::TOTP, &["local"])]);
    assert_eq!(ends, START + 300);

    now.store(START + 50, Ordering::SeqCst);
    let Found::Waits(waiting) = flow.find("sign_in", &token).unwrap() else {
        panic!("expected Waits");
    };
    assert_eq!(waiting.tries_left(), 5);
    assert_eq!(waiting.ends(), START + 300);
    let d_wait = two_policy
        .decide(waiting.context(ana(), base_context()))
        .unwrap();
    assert_eq!(d_wait.methods, vec![offer(methods::TOTP, &["local"])]);

    let attempt = throttle.begin_step("id-ana").unwrap();
    let Tried::Held(trying) = flow.begin_try(waiting).unwrap() else {
        panic!("expected Held");
    };
    assert_eq!(trying.tries_left(), 4);
    let step2 = trying
        .pass(
            factor(methods::TOTP, Some("local"), Some("id-ana")),
            Marks::default().code_made(1_600_000_000),
        )
        .unwrap()
        .lasts_s(900); // Ignored on later steps: end time stays START + 300.
    throttle.succeeded(attempt);
    let d_step2 = two_policy
        .decide(step2.context(ana(), base_context()))
        .unwrap();
    let Next::Complete { who, .. } = flow.settle(step2, &d_step2).unwrap() else {
        panic!("expected Complete");
    };
    assert_eq!(who.steps.len(), 2);
    assert_eq!(who.marks.code_made, Some(1_600_000_000));
    let Issued { session: sess2, .. } = sessions.issue(who).unwrap();
    assert_eq!(sess2.signed_in.steps.len(), 2);

    // 3. Three steps needed, with custom lasts_s on the first step.
    now.store(START, Ordering::SeqCst);
    let three_policy = TestPolicy {
        chains: vec![vec![
            methods::PASSWORD,
            methods::TOTP,
            methods::RECOVERY_CODE,
        ]],
        key_requires_totp: false,
    };
    let step = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            ),
        )
        .unwrap()
        .lasts_s(600);
    let d1 = three_policy
        .decide(step.context(ana(), base_context()))
        .unwrap();
    let Next::More { token, ends, .. } = flow.settle(step, &d1).unwrap() else {
        panic!();
    };
    assert_eq!(ends, START + 600);

    // Step 2: TOTP.
    now.store(START + 100, Ordering::SeqCst);
    let Found::Waits(w) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!();
    };
    let s2 = t
        .pass(
            factor(methods::TOTP, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    let d2 = three_policy
        .decide(s2.context(ana(), base_context()))
        .unwrap();
    let Next::More {
        token: token2,
        offers,
        ends: ends2,
    } = flow.settle(s2, &d2).unwrap()
    else {
        panic!("expected More after 2nd of 3 steps");
    };
    assert_eq!(token2, token);
    assert_eq!(ends2, START + 600);
    assert_eq!(offers, vec![offer(methods::RECOVERY_CODE, &["local"])]);

    // Step 3: recovery_code.
    now.store(START + 599, Ordering::SeqCst);
    let Found::Waits(w) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    assert_eq!(w.tries_left(), 4);
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!();
    };
    let s3 = t
        .pass(
            factor(methods::RECOVERY_CODE, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    let d3 = three_policy
        .decide(s3.context(ana(), base_context()))
        .unwrap();
    let Next::Complete { who, .. } = flow.settle(s3, &d3).unwrap() else {
        panic!("expected Complete after 3rd step");
    };
    assert_eq!(who.steps.len(), 3);
    assert!(sessions.issue(who).is_ok());

    // Stepped::lasts_s(0) is Refused on first step.
    let zero_step = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            ),
        )
        .unwrap()
        .lasts_s(0);
    assert!(matches!(
        flow.settle(zero_step, &more_decision(vec![offer(methods::TOTP, &[])])),
        Err(FlowError::Refused(_))
    ));
}

fn find_rules_errors_debug_and_writes_nothing(factory: &dyn StoreFactory<WaitingRecord>) {
    let raw = factory.fresh();
    let counting = Arc::new(CountingTable::new(raw.clone()));
    let now = Arc::new(AtomicI64::new(START));
    let flow = with_clock(counting.clone(), FlowLimits::default(), &now);

    let secret_note = Value::from("secret-marker-note-42");
    let step = flow
        .first(
            "sign_in/browser",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            ),
        )
        .unwrap()
        .note(secret_note.clone());
    let Next::More { token, ends, .. } = flow
        .settle(step, &more_decision(vec![offer(methods::TOTP, &[])]))
        .unwrap()
    else {
        panic!();
    };
    let digest = secret::hash(&token, Some("flow"));
    assert_eq!(raw.get(&token).unwrap(), None);
    assert!(raw.get(&digest).unwrap().is_some());

    // find writes nothing, even with refuse_writes set.
    let refusing = Arc::new(CountingTable::new(raw.clone()));
    refusing.refuse_writes.store(true, Ordering::SeqCst);
    let reader_refusing = with_clock(refusing, FlowLimits::default(), &now);
    let writes_before = counting.writes();
    let Found::Waits(waiting) = flow.find("sign_in/browser", &token).unwrap() else {
        panic!();
    };
    assert_eq!(counting.writes(), writes_before);
    assert!(matches!(
        reader_refusing.find("sign_in/browser", &token).unwrap(),
        Found::Waits(_)
    ));

    // Token of another what, unknown, empty, very long, or holding NUL is Gone.
    let long_tok = "x".repeat(2_000);
    let nul_tok = format!("{token}\0");
    assert!(matches!(
        flow.find("sign_in/program", &token).unwrap(),
        Found::Gone
    ));
    assert!(matches!(
        flow.find("sign_in/browser", "unknown-token").unwrap(),
        Found::Gone
    ));
    assert!(matches!(
        flow.find("sign_in/browser", "").unwrap(),
        Found::Gone
    ));
    assert!(matches!(
        flow.find("sign_in/browser", &long_tok).unwrap(),
        Found::Gone
    ));
    assert!(matches!(
        flow.find("sign_in/browser", &nul_tok).unwrap(),
        Found::Gone
    ));
    assert!(!flow.end(&nul_tok).unwrap());
    assert!(!flow.end("").unwrap());
    assert!(!flow.end(&long_tok).unwrap());

    // Invalid `what`: Refused from writing calls, Gone from find.
    let long_what = "w".repeat(257);
    for bad_what in ["", long_what.as_str(), "a\0b"] {
        assert!(matches!(flow.find(bad_what, &token).unwrap(), Found::Gone));
        assert!(matches!(
            flow.first(
                bad_what,
                SignedIn::new("ana", vec![factor(methods::PASSWORD, None, Some("id-ana"))]),
            ),
            Err(FlowError::Refused(_))
        ));
        assert!(matches!(
            flow.copy(&waiting, bad_what, None),
            Err(FlowError::Refused(_))
        ));
        assert!(matches!(
            flow.hand_over(waiting.clone(), bad_what, None),
            Err(FlowError::Refused(_))
        ));
    }

    // Debug of every type prints no token, digest or note.
    let record = raw.get(&digest).unwrap().unwrap();
    let Found::Waits(w_dbg) = flow.find("sign_in/browser", &token).unwrap() else {
        panic!();
    };
    let Tried::Held(t_dbg) = flow.begin_try(w_dbg.clone()).unwrap() else {
        panic!();
    };
    let s_dbg = t_dbg
        .pass(
            factor(methods::TOTP, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    let more_next = Next::More {
        token: token.clone(),
        offers: vec![offer(methods::TOTP, &[])],
        ends,
    };
    let complete_next = Next::Complete {
        who: s_dbg.who().clone(),
        note: secret_note,
    };
    let all_dbg =
        format!("{flow:?} {record:?} {w_dbg:?} {s_dbg:?} {more_next:?} {complete_next:?}");
    assert!(!all_dbg.contains(&token), "token leaked in Debug");
    assert!(!all_dbg.contains(&digest), "digest leaked in Debug");
    assert!(
        !all_dbg.contains("secret-marker-note-42"),
        "note leaked in Debug"
    );

    // Table read errors are Unavailable, never Gone.
    counting.fail_reads.store(true, Ordering::SeqCst);
    assert!(matches!(
        flow.find("sign_in/browser", &token),
        Err(FlowError::Unavailable(_))
    ));
    counting.fail_reads.store(false, Ordering::SeqCst);

    counting.invalid_reads.store(true, Ordering::SeqCst);
    assert!(matches!(
        flow.find("sign_in/browser", &token),
        Err(FlowError::Unavailable(_))
    ));
    counting.invalid_reads.store(false, Ordering::SeqCst);

    // Expired token is Gone (and find still writes nothing).
    now.store(ends, Ordering::SeqCst);
    let writes_before = counting.writes();
    assert!(matches!(
        flow.find("sign_in/browser", &token).unwrap(),
        Found::Gone
    ));
    assert_eq!(counting.writes(), writes_before);
    assert!(matches!(flow.begin_try(waiting).unwrap(), Tried::Ended));
}

fn tries_counting_concurrency_not_judged_dropped_and_changed_limits(
    factory: &dyn StoreFactory<WaitingRecord>,
) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));

    // Limits of 0 are Refused.
    for limits in [
        FlowLimits::default().lasts_s(0),
        FlowLimits::default().tries(0),
        FlowLimits::default().per_person(Some(0)),
    ] {
        assert!(matches!(
            Flow::new(table.clone(), limits),
            Err(FlowError::Refused(_))
        ));
    }

    let flow = with_clock(table.clone(), FlowLimits::default().tries(5), &now);
    let start_one = |f: &Flow| {
        let step = f
            .first(
                "sign_in",
                SignedIn::new(
                    "ana",
                    vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
                ),
            )
            .unwrap();
        let Next::More { token, .. } = f
            .settle(step, &more_decision(vec![offer(methods::TOTP, &[])]))
            .unwrap()
        else {
            panic!();
        };
        token
    };

    // 4 dropped tries, then the 5th completes.
    let tok1 = start_one(&flow);
    for expected_left in [4, 3, 2, 1] {
        let Found::Waits(w) = flow.find("sign_in", &tok1).unwrap() else {
            panic!();
        };
        let Tried::Held(t) = flow.begin_try(w).unwrap() else {
            panic!();
        };
        assert_eq!(t.tries_left(), expected_left);
        // Drop `t`: stays counted.
    }
    let Found::Waits(w5) = flow.find("sign_in", &tok1).unwrap() else {
        panic!();
    };
    assert_eq!(w5.tries_left(), 1);
    let Tried::Held(t5) = flow.begin_try(w5).unwrap() else {
        panic!();
    };
    assert_eq!(t5.tries_left(), 0);
    let s5 = t5
        .pass(
            factor(methods::TOTP, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    assert!(matches!(
        flow.settle(s5, &complete_decision()).unwrap(),
        Next::Complete { .. }
    ));

    // 5 dropped tries, then the 6th is Ended.
    let tok2 = start_one(&flow);
    for _ in 0..5 {
        let Found::Waits(w) = flow.find("sign_in", &tok2).unwrap() else {
            panic!();
        };
        let Tried::Held(_t) = flow.begin_try(w).unwrap() else {
            panic!();
        };
    }
    let Found::Waits(w6) = flow.find("sign_in", &tok2).unwrap() else {
        panic!();
    };
    assert_eq!(w6.tries_left(), 0);
    assert!(matches!(flow.begin_try(w6).unwrap(), Tried::Ended));

    // `not_judged` gives one try back, once.
    let tok_nj = start_one(&flow);
    let Found::Waits(w) = flow.find("sign_in", &tok_nj).unwrap() else {
        panic!();
    };
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!();
    };
    assert_eq!(t.tries_left(), 4);
    flow.not_judged(t).unwrap();
    let Found::Waits(w_after) = flow.find("sign_in", &tok_nj).unwrap() else {
        panic!();
    };
    assert_eq!(w_after.tries_left(), 5);
    // `not_judged` after end is a harmless Ok(()).
    let Tried::Held(t_end) = flow.begin_try(w_after).unwrap() else {
        panic!();
    };
    assert!(flow.end(&tok_nj).unwrap());
    flow.not_judged(t_end).unwrap();

    // 100 threads at begin_try get exactly `tries` between them, and one of them can complete.
    let flow_arc = Arc::new(with_clock(
        table.clone(),
        FlowLimits::default().tries(5),
        &now,
    ));
    let tok_race = start_one(&flow_arc);
    let Found::Waits(w_race) = flow_arc.find("sign_in", &tok_race).unwrap() else {
        panic!();
    };
    let barrier = Arc::new(Barrier::new(100));
    let held: Vec<coqui_access_kit::flow::Trying> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..100)
            .map(|_| {
                let flow_arc = flow_arc.clone();
                let w = w_race.clone();
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    match flow_arc.begin_try(w).unwrap() {
                        Tried::Held(trying) => Some(trying),
                        Tried::Ended => None,
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .collect()
    });
    assert_eq!(held.len(), 5);
    let mut held_iter = held.into_iter();
    let winner = held_iter.next().unwrap();
    drop(held_iter);
    let s_win = winner
        .pass(
            factor(methods::TOTP, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    assert!(matches!(
        flow_arc.settle(s_win, &complete_decision()).unwrap(),
        Next::Complete { .. }
    ));

    // A new Flow with other limits over the same table: end time stays, tries are judged by the new Flow.
    let tok_lim = start_one(&flow);
    let Found::Waits(w) = flow.find("sign_in", &tok_lim).unwrap() else {
        panic!();
    };
    let _ = flow.begin_try(w).unwrap(); // 1 used
    let Found::Waits(w) = flow.find("sign_in", &tok_lim).unwrap() else {
        panic!();
    };
    let _ = flow.begin_try(w).unwrap(); // 2 used

    // Lower tries to 2: next try is Ended, even though original Flow had 5; original lasts_s 300 stays.
    let stricter = with_clock(
        table.clone(),
        FlowLimits::default().lasts_s(900).tries(2),
        &now,
    );
    let Found::Waits(w_strict) = stricter.find("sign_in", &tok_lim).unwrap() else {
        panic!();
    };
    assert_eq!(w_strict.ends(), START + 300);
    assert_eq!(w_strict.tries_left(), 0);
    assert!(matches!(
        stricter.begin_try(w_strict).unwrap(),
        Tried::Ended
    ));

    // Raise tries to 4: 2 more tries are available.
    let looser = with_clock(table, FlowLimits::default().lasts_s(10).tries(4), &now);
    let Found::Waits(w_loose) = looser.find("sign_in", &tok_lim).unwrap() else {
        panic!();
    };
    assert_eq!(w_loose.ends(), START + 300);
    assert_eq!(w_loose.tries_left(), 2);
    assert!(matches!(looser.begin_try(w_loose).unwrap(), Tried::Held(_)));
}

fn person_checks_on_first_and_pass(factory: &dyn StoreFactory<WaitingRecord>) {
    let now = Arc::new(AtomicI64::new(START));
    let flow = with_clock(factory.fresh(), FlowLimits::default(), &now);

    // `first` refuses empty steps, step naming nobody, steps of two people, and NUL in SignedIn::person.
    assert!(matches!(
        flow.first("sign_in", SignedIn::new("ana", Vec::new())),
        Err(FlowError::Refused(_))
    ));
    assert!(matches!(
        flow.first(
            "sign_in",
            SignedIn::new("ana", vec![factor(methods::PASSWORD, None, None)]),
        ),
        Err(FlowError::Refused(_))
    ));
    assert!(matches!(
        flow.first(
            "sign_in",
            SignedIn::new("ana", vec![factor(methods::PASSWORD, None, Some(""))]),
        ),
        Err(FlowError::Refused(_))
    ));
    assert!(matches!(
        flow.first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![
                    factor(methods::PASSWORD, None, Some("id-ana")),
                    factor(methods::TOTP, None, Some("id-bob")),
                ],
            ),
        ),
        Err(FlowError::Refused(_))
    ));
    assert!(matches!(
        flow.first(
            "sign_in",
            SignedIn::new(
                "ana\0",
                vec![factor(methods::PASSWORD, None, Some("id-ana"))]
            ),
        ),
        Err(FlowError::Refused(_))
    ));

    // `first` accepts multiple steps naming the same person.
    let multi = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![
                    factor(methods::PASSWORD, Some("local"), Some("id-ana")),
                    factor(methods::TOTP, Some("local"), Some("id-ana")),
                ],
            ),
        )
        .unwrap();
    let Next::More { token, .. } = flow
        .settle(multi, &more_decision(vec![offer(methods::KEY, &[])]))
        .unwrap()
    else {
        panic!();
    };

    // `pass` refuses another person and a step naming nobody.
    for bad_person in [None, Some(""), Some("id-bob")] {
        let Found::Waits(w) = flow.find("sign_in", &token).unwrap() else {
            panic!();
        };
        let Tried::Held(t) = flow.begin_try(w).unwrap() else {
            panic!();
        };
        let err = t
            .pass(
                factor(methods::KEY, Some("local"), bad_person),
                Marks::default(),
            )
            .unwrap_err();
        let _: OtherPerson = err.clone();
        assert!(matches!(FlowError::from(err), FlowError::Refused(_)));
    }
}

fn concurrent_right_steps_produce_again_and_refusal_produces_again(
    factory: &dyn StoreFactory<WaitingRecord>,
) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let flow = with_clock(table.clone(), FlowLimits::default(), &now);

    // Case A: both decide More on their own step alone; settling one after the other gives
    // Again on the second, and settling Again completes with all 3 steps.
    let policy_more = TestPolicy {
        chains: vec![vec![methods::PASSWORD, methods::TOTP, methods::KEY]],
        key_requires_totp: false,
    };
    let s1 = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            ),
        )
        .unwrap();
    let d1 = policy_more
        .decide(s1.context(ana(), base_context()))
        .unwrap();
    let Next::More { token, .. } = flow.settle(s1, &d1).unwrap() else {
        panic!();
    };

    let Found::Waits(w1) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    let Found::Waits(w2) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    let Tried::Held(t1) = flow.begin_try(w1).unwrap() else {
        panic!();
    };
    let Tried::Held(t2) = flow.begin_try(w2).unwrap() else {
        panic!();
    };

    let step_totp = t1
        .pass(
            factor(methods::TOTP, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    let step_key = t2
        .pass(
            factor(methods::KEY, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();

    let d_totp = policy_more
        .decide(step_totp.context(ana(), base_context()))
        .unwrap();
    let d_key = policy_more
        .decide(step_key.context(ana(), base_context()))
        .unwrap();
    assert!(!d_totp.complete && !d_totp.methods.is_empty());
    assert!(!d_key.complete && !d_key.methods.is_empty());

    let Next::More { offers, .. } = flow.settle(step_totp, &d_totp).unwrap() else {
        panic!("first settle should return More");
    };
    assert_eq!(offers, vec![offer(methods::KEY, &["local"])]);

    let Next::Again(merged) = flow.settle(step_key, &d_key).unwrap() else {
        panic!("second settle must return Again with both steps");
    };
    assert_eq!(merged.who().steps.len(), 3);
    let d_both = policy_more
        .decide(merged.context(ana(), base_context()))
        .unwrap();
    assert!(d_both.complete);
    let Next::Complete { who, .. } = flow.settle(merged, &d_both).unwrap() else {
        panic!("settling Again must complete");
    };
    assert_eq!(who.steps.len(), 3);
    assert!(table.load().unwrap().records.is_empty());

    // Case B: second's own decision was a Refusal, yet another step arrived first -> Again, not Refused.
    let policy_refuses_key_first = TestPolicy {
        chains: vec![vec![methods::PASSWORD, methods::TOTP, methods::KEY]],
        key_requires_totp: true,
    };
    let s1 = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            ),
        )
        .unwrap();
    let d_b1 = policy_refuses_key_first
        .decide(s1.context(ana(), base_context()))
        .unwrap();
    let Next::More { token: tok_b, .. } = flow.settle(s1, &d_b1).unwrap() else {
        panic!();
    };
    let Found::Waits(w1) = flow.find("sign_in", &tok_b).unwrap() else {
        panic!();
    };
    let Found::Waits(w2) = flow.find("sign_in", &tok_b).unwrap() else {
        panic!();
    };
    let Tried::Held(t1) = flow.begin_try(w1).unwrap() else {
        panic!();
    };
    let Tried::Held(t2) = flow.begin_try(w2).unwrap() else {
        panic!();
    };
    let step_totp = t1
        .pass(
            factor(methods::TOTP, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    let step_key = t2
        .pass(
            factor(methods::KEY, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    let d_totp = policy_refuses_key_first
        .decide(step_totp.context(ana(), base_context()))
        .unwrap();
    let d_key = policy_refuses_key_first
        .decide(step_key.context(ana(), base_context()))
        .unwrap();
    assert!(!d_key.complete && d_key.methods.is_empty());

    assert!(matches!(
        flow.settle(step_totp, &d_totp).unwrap(),
        Next::More { .. }
    ));
    let Next::Again(merged) = flow.settle(step_key, &d_key).unwrap() else {
        panic!("refusal with unseen concurrent step must return Again");
    };
    let d_both = policy_refuses_key_first
        .decide(merged.context(ana(), base_context()))
        .unwrap();
    assert!(d_both.complete);
    let Next::Complete { who, .. } = flow.settle(merged, &d_both).unwrap() else {
        panic!();
    };
    assert_eq!(who.steps.len(), 3);

    // Non-concurrent refusal removes the record and returns Refused.
    let s1 = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            ),
        )
        .unwrap();
    let Next::More { token: tok_ref, .. } = flow
        .settle(s1, &more_decision(vec![offer(methods::TOTP, &[])]))
        .unwrap()
    else {
        panic!();
    };
    let Found::Waits(w) = flow.find("sign_in", &tok_ref).unwrap() else {
        panic!();
    };
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!();
    };
    let s = t
        .pass(
            factor(methods::KEY, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    assert!(matches!(
        flow.settle(s, &refused_decision()).unwrap(),
        Next::Refused
    ));
    assert!(matches!(
        flow.find("sign_in", &tok_ref).unwrap(),
        Found::Gone
    ));
}

fn race_two_flows(flow_a: &Flow, flow_b: &Flow, table: &dyn Table<WaitingRecord>, rounds: usize) {
    let policy = TestPolicy {
        chains: vec![vec![methods::PASSWORD, methods::TOTP, methods::KEY]],
        key_requires_totp: false,
    };
    for _ in 0..rounds {
        let s1 = flow_a
            .first(
                "sign_in",
                SignedIn::new(
                    "ana",
                    vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
                ),
            )
            .unwrap();
        let d1 = policy.decide(s1.context(ana(), base_context())).unwrap();
        let Next::More { token, .. } = flow_a.settle(s1, &d1).unwrap() else {
            panic!();
        };

        let Found::Waits(wa) = flow_a.find("sign_in", &token).unwrap() else {
            panic!();
        };
        let Found::Waits(wb) = flow_b.find("sign_in", &token).unwrap() else {
            panic!();
        };
        let Tried::Held(ta) = flow_a.begin_try(wa).unwrap() else {
            panic!();
        };
        let Tried::Held(tb) = flow_b.begin_try(wb).unwrap() else {
            panic!();
        };
        let step_a = ta
            .pass(
                factor(methods::TOTP, Some("local"), Some("id-ana")),
                Marks::default(),
            )
            .unwrap();
        let step_b = tb
            .pass(
                factor(methods::KEY, Some("local"), Some("id-ana")),
                Marks::default(),
            )
            .unwrap();

        let barrier = Barrier::new(2);
        let run_side =
            |flow: &Flow, mut step: coqui_access_kit::flow::Stepped| -> Option<SignedIn> {
                barrier.wait();
                loop {
                    let d = policy.decide(step.context(ana(), base_context())).unwrap();
                    match flow.settle(step, &d).unwrap() {
                        Next::Complete { who, .. } => return Some(who),
                        Next::Again(merged) => step = merged,
                        Next::More { .. } | Next::Ended | Next::Refused => return None,
                    }
                }
            };
        let (res_a, res_b) = std::thread::scope(|scope| {
            let ha = scope.spawn(|| run_side(flow_a, step_a));
            let hb = scope.spawn(|| run_side(flow_b, step_b));
            (ha.join().unwrap(), hb.join().unwrap())
        });
        let winners: Vec<SignedIn> = [res_a, res_b].into_iter().flatten().collect();
        assert_eq!(winners.len(), 1, "exactly one thread must complete");
        assert_eq!(winners[0].steps.len(), 3, "both steps must be recorded");
        assert!(table.load().unwrap().records.is_empty());
    }
}

fn two_flows_concurrent_again_loop_many_rounds(factory: &dyn StoreFactory<WaitingRecord>) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let flow_a = with_clock(table.clone(), FlowLimits::default(), &now);
    let flow_b = with_clock(table.clone(), FlowLimits::default(), &now);
    race_two_flows(&flow_a, &flow_b, table.as_ref(), 20);
}

fn hundred_threads_compete_for_complete_hand_over_and_end(
    factory: &dyn StoreFactory<WaitingRecord>,
) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let flow = Arc::new(with_clock(table.clone(), FlowLimits::default(), &now));

    let make_waiting = || {
        let s = flow
            .first(
                "sign_in",
                SignedIn::new(
                    "ana",
                    vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
                ),
            )
            .unwrap();
        let Next::More { token, .. } = flow
            .settle(s, &more_decision(vec![offer(methods::TOTP, &[])]))
            .unwrap()
        else {
            panic!();
        };
        token
    };

    // 1. Complete for 1 of 100 threads settling the same sign-in.
    let tok_comp = make_waiting();
    let flow_unbounded = Arc::new(with_clock(
        table.clone(),
        FlowLimits::default().tries(200),
        &now,
    ));
    let steps: Vec<_> = (0..100)
        .map(|_| {
            let Found::Waits(w) = flow_unbounded.find("sign_in", &tok_comp).unwrap() else {
                panic!();
            };
            let Tried::Held(t) = flow_unbounded.begin_try(w).unwrap() else {
                panic!();
            };
            t.pass(
                factor(methods::TOTP, Some("local"), Some("id-ana")),
                Marks::default(),
            )
            .unwrap()
        })
        .collect();
    let barrier = Arc::new(Barrier::new(100));
    let completed: usize = std::thread::scope(|scope| {
        let handles: Vec<_> = steps
            .into_iter()
            .map(|step| {
                let flow_unbounded = flow_unbounded.clone();
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    match flow_unbounded.settle(step, &complete_decision()).unwrap() {
                        Next::Complete { .. } => 1,
                        Next::Ended => 0,
                        other => panic!("unexpected outcome: {other:?}"),
                    }
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert_eq!(completed, 1);
    assert!(table.load().unwrap().records.is_empty());

    // 2. hand_over for 1 of 100 threads.
    let tok_hand = make_waiting();
    let Found::Waits(w_hand) = flow.find("sign_in", &tok_hand).unwrap() else {
        panic!();
    };
    let barrier = Arc::new(Barrier::new(100));
    let handed: Vec<String> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..100)
            .map(|_| {
                let flow = flow.clone();
                let w = w_hand.clone();
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    flow.hand_over(w, "handoff", None).unwrap()
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .collect()
    });
    assert_eq!(handed.len(), 1);
    assert!(matches!(
        flow.find("sign_in", &tok_hand).unwrap(),
        Found::Gone
    ));
    assert!(matches!(
        flow.find("handoff", &handed[0]).unwrap(),
        Found::Waits(_)
    ));
    assert!(flow.end(&handed[0]).unwrap());

    // 3. end for 1 of 100 threads.
    let tok_end = make_waiting();
    let barrier = Arc::new(Barrier::new(100));
    let ended: usize = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..100)
            .map(|_| {
                let flow = flow.clone();
                let tok = tok_end.clone();
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    usize::from(flow.end(&tok).unwrap())
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert_eq!(ended, 1);
    assert!(matches!(
        flow.find("sign_in", &tok_end).unwrap(),
        Found::Gone
    ));
}

/// A table where `between` runs just before each removal: what another thread may do between the
/// moment a sign-in is won and the moment its record goes.
struct Between {
    inner: Arc<dyn Table<WaitingRecord>>,
    between: Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl Table<WaitingRecord> for Between {
    fn load(&self) -> Result<Snapshot<WaitingRecord>, SourceError> {
        self.inner.load()
    }

    fn put(&self, record: WaitingRecord) -> Result<(), SourceError> {
        self.inner.put(record)
    }

    fn put_new(&self, record: WaitingRecord) -> Result<(), SourceError> {
        self.inner.put_new(record)
    }

    fn remove(&self, key: &str) -> Result<bool, SourceError> {
        let between = self.between.lock().unwrap().take();
        if let Some(between) = between {
            between();
        }
        self.inner.remove(key)
    }

    fn update_one(
        &self,
        key: &str,
        make: &mut UpdateOne<'_, WaitingRecord>,
    ) -> Result<(), SourceError> {
        self.inner.update_one(key, make)
    }
}

fn a_sign_in_won_is_not_swept_or_trimmed_from_under_its_winner(
    factory: &dyn StoreFactory<WaitingRecord>,
) {
    let now = Arc::new(AtomicI64::new(START));
    let inner = factory.fresh();
    let table = Arc::new(Between {
        inner: inner.clone(),
        between: Mutex::new(None),
    });
    let flow = with_clock(table.clone(), FlowLimits::default(), &now);
    let begin = |flow: &Flow| {
        let step = flow
            .first(
                "sign_in",
                SignedIn::new(
                    "id-ana",
                    vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
                ),
            )
            .unwrap();
        match flow
            .settle(step, &more_decision(vec![offer(methods::TOTP, &[])]))
            .unwrap()
        {
            Next::More { token, .. } => token,
            other => panic!("{other:?}"),
        }
    };
    let found = |token: &str| match flow.find("sign_in", token).unwrap() {
        Found::Waits(waiting) => waiting,
        Found::Gone => panic!("gone"),
    };
    // Another process on the table sweeps, and the same person begins to sign in elsewhere.
    let meanwhile = || {
        let other = with_clock(inner.clone(), FlowLimits::default(), &now);
        Box::new(move || {
            other.sweep().unwrap();
            begin(&other);
        }) as Box<dyn Fn() + Send>
    };

    let token = begin(&flow);
    let Tried::Held(trying) = flow.begin_try(found(&token)).unwrap() else {
        panic!();
    };
    let step = trying
        .pass(
            factor(methods::TOTP, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    *table.between.lock().unwrap() = Some(meanwhile());
    let next = flow.settle(step, &complete_decision()).unwrap();
    assert!(matches!(next, Next::Complete { .. }), "{next:?}");

    let token = begin(&flow);
    let waiting = found(&token);
    *table.between.lock().unwrap() = Some(meanwhile());
    assert!(flow.hand_over(waiting, "handoff", None).unwrap().is_some());

    // One a host ends in that moment (a new password, say) is not completed.
    let token = begin(&flow);
    let waiting = found(&token);
    let ending = with_clock(inner.clone(), FlowLimits::default(), &now);
    *table.between.lock().unwrap() = Some(Box::new(move || {
        ending.end_all("id-ana").unwrap();
    }));
    assert!(flow.hand_over(waiting, "handoff", None).unwrap().is_none());

    // What was closed and left behind goes when its time is up.
    now.fetch_add(100_000, Ordering::SeqCst);
    flow.sweep().unwrap();
    assert!(inner.load().unwrap().records.is_empty());
}

fn copy_and_hand_over_rules(factory: &dyn StoreFactory<WaitingRecord>) {
    let table = factory.fresh();
    let now = Arc::new(AtomicI64::new(START));
    let flow = with_clock(
        table.clone(),
        FlowLimits::default()
            .lasts_s(300)
            .tries(5)
            .per_person(Some(1)),
        &now,
    );

    let s = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            ),
        )
        .unwrap()
        .note(Value::from("gen-1"));
    let Next::More {
        token: tok_first, ..
    } = flow
        .settle(s, &more_decision(vec![offer(methods::TOTP, &[])]))
        .unwrap()
    else {
        panic!();
    };

    // Spend 2 tries on first.
    for _ in 0..2 {
        let Found::Waits(w) = flow.find("sign_in", &tok_first).unwrap() else {
            panic!();
        };
        let _ = flow.begin_try(w).unwrap();
    }

    // Copy at +100s with lasts_s = Some(600) (ends at +700, past first's +300), at per_person = 1.
    now.store(START + 100, Ordering::SeqCst);
    let Found::Waits(w_first) = flow.find("sign_in", &tok_first).unwrap() else {
        panic!();
    };
    assert_eq!(w_first.tries_left(), 3);
    let tok_copy = flow
        .copy(&w_first, "enrol/s1", Some(600))
        .unwrap()
        .expect("copy must succeed");

    // First goes on, is NOT pushed out at per_person = 1, and copy carries tries_used, note, new ends.
    let Found::Waits(w_first_after) = flow.find("sign_in", &tok_first).unwrap() else {
        panic!("first must not be pushed out by its copy at per_person = 1");
    };
    assert_eq!(w_first_after.ends(), START + 300);
    assert_eq!(w_first_after.tries_left(), 3);
    let Found::Waits(w_copy) = flow.find("enrol/s1", &tok_copy).unwrap() else {
        panic!();
    };
    assert_eq!(w_copy.ends(), START + 700);
    assert_eq!(w_copy.tries_left(), 3);
    assert_eq!(w_copy.note(), &Value::from("gen-1"));
    assert_eq!(w_copy.who().steps.len(), 1);

    // At +350s: first has run out, copy still waits.
    now.store(START + 350, Ordering::SeqCst);
    assert!(matches!(
        flow.find("sign_in", &tok_first).unwrap(),
        Found::Gone
    ));
    assert!(matches!(
        flow.find("enrol/s1", &tok_copy).unwrap(),
        Found::Waits(_)
    ));
    assert!(
        flow.copy(&w_first_after, "enrol/s2", None)
            .unwrap()
            .is_none()
    );

    // hand_over ends copy and yields a new token with tries_left and note intact.
    let Found::Waits(w_copy) = flow.find("enrol/s1", &tok_copy).unwrap() else {
        panic!();
    };
    let tok_hand = flow
        .hand_over(w_copy, "handoff", Some(120))
        .unwrap()
        .expect("hand_over must succeed");
    assert!(matches!(
        flow.find("enrol/s1", &tok_copy).unwrap(),
        Found::Gone
    ));
    let Found::Waits(w_hand) = flow.find("handoff", &tok_hand).unwrap() else {
        panic!();
    };
    assert_eq!(w_hand.tries_left(), 3);
    assert_eq!(w_hand.ends(), START + 350 + 120);
    assert_eq!(w_hand.note(), &Value::from("gen-1"));

    // hand_over on a gone record returns None.
    assert!(
        flow.hand_over(w_first_after, "handoff2", None)
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        flow.copy(&w_hand, "x", Some(0)),
        Err(FlowError::Refused(_))
    ));
    assert!(matches!(
        flow.hand_over(w_hand, "x", Some(0)),
        Err(FlowError::Refused(_))
    ));
}

fn marks_merge_and_certificate_mark_rule(factory: &dyn StoreFactory<WaitingRecord>) {
    let now = Arc::new(AtomicI64::new(START));
    let flow = with_clock(factory.fresh(), FlowLimits::default(), &now);

    // 1. Certificate step's mark stays through a password step that sets another certificate mark.
    let s1 = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::CERTIFICATE, Some("mtls"), Some("id-ana"))],
            )
            .marks(Marks::default().certificate("sha256:cert1").origin("o1")),
        )
        .unwrap();
    let Next::More { token, .. } = flow
        .settle(s1, &more_decision(vec![offer(methods::PASSWORD, &[])]))
        .unwrap()
    else {
        panic!();
    };
    let Found::Waits(w) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!();
    };
    let s2 = t
        .pass(
            factor(methods::PASSWORD, Some("local"), Some("id-ana")),
            Marks::default()
                .certificate("sha256:carried")
                .password_at(START + 10),
        )
        .unwrap();
    let Next::Complete { who, .. } = flow.settle(s2, &complete_decision()).unwrap() else {
        panic!();
    };
    assert_eq!(who.marks.certificate.as_deref(), Some("sha256:cert1"));
    assert_eq!(who.marks.password_at, Some(START + 10));
    assert_eq!(who.marks.origin.as_deref(), Some("o1"));

    // 2. Password's carried certificate mark IS replaced by a certificate step's mark, and what a
    // step leaves out stays.
    let s1 = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            )
            .marks(
                Marks::default()
                    .certificate("sha256:carried")
                    .password_at(START),
            ),
        )
        .unwrap();
    let Next::More { token, .. } = flow
        .settle(s1, &more_decision(vec![offer(methods::CERTIFICATE, &[])]))
        .unwrap()
    else {
        panic!();
    };
    let Found::Waits(w) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!();
    };
    let s2 = t
        .pass(
            factor(methods::CERTIFICATE, Some("mtls"), Some("id-ana")),
            Marks::default().certificate("sha256:cert2"),
        )
        .unwrap();
    let Next::More { .. } = flow
        .settle(s2, &more_decision(vec![offer(methods::TOTP, &[])]))
        .unwrap()
    else {
        panic!();
    };
    let Found::Waits(w) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!();
    };
    let s3 = t
        .pass(
            factor(methods::CERTIFICATE, Some("mtls2"), Some("id-ana")),
            Marks::default().origin("o2"), // leaves out certificate -> "sha256:cert2" stays
        )
        .unwrap();
    let Next::Complete { who, .. } = flow.settle(s3, &complete_decision()).unwrap() else {
        panic!();
    };
    assert_eq!(who.marks.certificate.as_deref(), Some("sha256:cert2"));
    assert_eq!(who.marks.password_at, Some(START));
    assert_eq!(who.marks.origin.as_deref(), Some("o2"));
}

/// Passes one later step on the waiting sign-in `token` and settles it with `decision`.
fn pass_one(
    flow: &Flow,
    token: &str,
    step: Factor,
    marks: Marks,
    decision: &SignInDecision,
) -> Next {
    let Found::Waits(w) = flow.find("sign_in", token).unwrap() else {
        panic!("the sign-in waits");
    };
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!("a try is held");
    };
    flow.settle(t.pass(step, marks).unwrap(), decision).unwrap()
}

fn certificate_pinned_goes_with_its_certificate(factory: &dyn StoreFactory<WaitingRecord>) {
    let now = Arc::new(AtomicI64::new(START));
    let flow = with_clock(factory.fresh(), FlowLimits::default(), &now);
    let cert = |provider| factor(methods::CERTIFICATE, Some(provider), Some("id-ana"));
    let password = || factor(methods::PASSWORD, Some("local"), Some("id-ana"));

    // A certificate step pinned by its fingerprint keeps its mark through a password step whose
    // request carried another certificate, said not pinned.
    let s1 = flow
        .first(
            "sign_in",
            SignedIn::new("ana", vec![cert("mtls")]).marks(
                Marks::default()
                    .certificate("sha256:cert1")
                    .certificate_pinned(true),
            ),
        )
        .unwrap();
    let Next::More { token, .. } = flow
        .settle(s1, &more_decision(vec![offer(methods::PASSWORD, &[])]))
        .unwrap()
    else {
        panic!();
    };
    let Next::Complete { who, .. } = pass_one(
        &flow,
        &token,
        password(),
        Marks::default()
            .certificate("sha256:carried")
            .certificate_pinned(false),
        &complete_decision(),
    ) else {
        panic!();
    };
    assert_eq!(who.marks.certificate.as_deref(), Some("sha256:cert1"));
    assert_eq!(who.marks.certificate_pinned, Some(true));

    // A password first, its request's certificate said pinned; the certificate step's own
    // certificate replaces it and its mark with it, and a later certificate step that says
    // nothing of how it was accepted leaves the mark unsaid.
    let s1 = flow
        .first(
            "sign_in",
            SignedIn::new("ana", vec![password()]).marks(
                Marks::default()
                    .certificate("sha256:carried")
                    .certificate_pinned(true),
            ),
        )
        .unwrap();
    let Next::More { token, .. } = flow
        .settle(s1, &more_decision(vec![offer(methods::CERTIFICATE, &[])]))
        .unwrap()
    else {
        panic!();
    };
    let Next::More { .. } = pass_one(
        &flow,
        &token,
        cert("mtls"),
        Marks::default()
            .certificate("sha256:cert2")
            .certificate_pinned(false),
        &more_decision(vec![offer(methods::TOTP, &[])]),
    ) else {
        panic!();
    };
    let Found::Waits(w) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    assert_eq!(w.who().marks.certificate.as_deref(), Some("sha256:cert2"));
    assert_eq!(w.who().marks.certificate_pinned, Some(false));
    let Next::Complete { who, .. } = pass_one(
        &flow,
        &token,
        cert("mtls2"),
        Marks::default().certificate("sha256:cert3"),
        &complete_decision(),
    ) else {
        panic!();
    };
    assert_eq!(who.marks.certificate.as_deref(), Some("sha256:cert3"));
    assert_eq!(who.marks.certificate_pinned, None);
}

fn note_kept_and_returned_on_complete(factory: &dyn StoreFactory<WaitingRecord>) {
    let now = Arc::new(AtomicI64::new(START));
    let flow = with_clock(factory.fresh(), FlowLimits::default(), &now);

    let s1 = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            ),
        )
        .unwrap()
        .note(Value::from(7));
    let Next::More { token, .. } = flow
        .settle(s1, &more_decision(vec![offer(methods::TOTP, &[])]))
        .unwrap()
    else {
        panic!();
    };

    // Step 2 sets no note: note 7 stays.
    let Found::Waits(w) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    assert_eq!(w.note(), &Value::from(7));
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!();
    };
    let s2 = t
        .pass(
            factor(methods::TOTP, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    let Next::More { .. } = flow
        .settle(s2, &more_decision(vec![offer(methods::KEY, &[])]))
        .unwrap()
    else {
        panic!();
    };

    // Step 3 replaces note with 9, then step 4 sets none and completes with 9.
    let Found::Waits(w) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    assert_eq!(w.note(), &Value::from(7));
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!();
    };
    let s3 = t
        .pass(
            factor(methods::KEY, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap()
        .note(Value::from(9));
    let Next::More { .. } = flow
        .settle(s3, &more_decision(vec![offer(methods::PASSKEY, &[])]))
        .unwrap()
    else {
        panic!();
    };

    let Found::Waits(w) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    assert_eq!(w.note(), &Value::from(9));
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!();
    };
    let s4 = t
        .pass(
            factor(methods::PASSKEY, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    let Next::Complete { note, .. } = flow.settle(s4, &complete_decision()).unwrap() else {
        panic!();
    };
    assert_eq!(note, Value::from(9));
}

fn same_method_by_same_provider_replaces_by_other_stands_beside(
    factory: &dyn StoreFactory<WaitingRecord>,
) {
    let now = Arc::new(AtomicI64::new(START));
    let flow = with_clock(factory.fresh(), FlowLimits::default(), &now);

    let s1 = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("p1"), Some("id-ana"))],
            ),
        )
        .unwrap();
    let Next::More { token, .. } = flow
        .settle(s1, &more_decision(vec![offer(methods::PASSWORD, &[])]))
        .unwrap()
    else {
        panic!();
    };

    // Same method, same provider: replaces.
    let Found::Waits(w) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!();
    };
    let s2 = t
        .pass(
            factor(methods::PASSWORD, Some("p1"), Some("id-ana")),
            Marks::default().password_at(START + 5),
        )
        .unwrap();
    assert_eq!(s2.who().steps.len(), 1);
    let Next::More { .. } = flow
        .settle(s2, &more_decision(vec![offer(methods::PASSWORD, &[])]))
        .unwrap()
    else {
        panic!();
    };

    // Same method, another provider: stands beside.
    let Found::Waits(w) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    assert_eq!(w.who().steps.len(), 1);
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!();
    };
    let s3 = t
        .pass(
            factor(methods::PASSWORD, Some("p2"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    let Next::Complete { who, .. } = flow.settle(s3, &complete_decision()).unwrap() else {
        panic!();
    };
    assert_eq!(who.steps.len(), 2);
    assert_eq!(who.steps[0].provider.as_deref(), Some("p1"));
    assert_eq!(who.steps[1].provider.as_deref(), Some("p2"));
}

fn keep_with_complete_and_collect_once(factory: &dyn StoreFactory<WaitingRecord>) {
    let now = Arc::new(AtomicI64::new(START));
    let flow = Arc::new(with_clock(factory.fresh(), FlowLimits::default(), &now));
    let policy = TestPolicy {
        chains: vec![vec![methods::PASSWORD, methods::TOTP]],
        key_requires_totp: false,
    };

    let step = flow
        .first(
            "collect",
            SignedIn::new(
                "ana",
                vec![
                    factor(methods::PASSWORD, Some("local"), Some("id-ana")),
                    factor(methods::TOTP, Some("local"), Some("id-ana")),
                ],
            )
            .marks(Marks::default().password_at(START)),
        )
        .unwrap()
        .note(Value::from("done"));
    let decision = policy.decide(step.context(ana(), base_context())).unwrap();
    assert!(decision.complete);
    let token = flow.keep(step).unwrap();

    // Two frames race to collect the finished sign-in; only one gets end() == true.
    let barrier = Arc::new(Barrier::new(2));
    let collected: Vec<Option<SignedIn>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let flow = flow.clone();
                let tok = token.clone();
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    let Found::Waits(w) = flow.find("collect", &tok).unwrap() else {
                        return None;
                    };
                    if flow.end(&tok).unwrap() {
                        Some(w.who().clone())
                    } else {
                        None
                    }
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let winners: Vec<SignedIn> = collected.into_iter().flatten().collect();
    assert_eq!(winners.len(), 1);
    assert_eq!(winners[0].steps.len(), 2);

    // keep on a Later step fails with Refused if the record has already ended.
    let s1 = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            ),
        )
        .unwrap();
    let tok_gone = flow.keep(s1).unwrap();
    let Found::Waits(w) = flow.find("sign_in", &tok_gone).unwrap() else {
        panic!();
    };
    let Tried::Held(t) = flow.begin_try(w).unwrap() else {
        panic!();
    };
    assert!(flow.end(&tok_gone).unwrap());
    let s2 = t
        .pass(
            factor(methods::TOTP, Some("local"), Some("id-ana")),
            Marks::default(),
        )
        .unwrap();
    assert!(matches!(flow.keep(s2), Err(FlowError::Refused(_))));
}

fn per_person_eviction_and_trim_failure(factory: &dyn StoreFactory<WaitingRecord>) {
    let raw = factory.fresh();
    let table = Arc::new(CountingTable::new(raw.clone()));
    let now = Arc::new(AtomicI64::new(START));
    let flow = with_clock(
        table.clone(),
        FlowLimits::default().lasts_s(100).per_person(Some(2)),
        &now,
    );

    let keep_one = |f: &Flow, person: &str| {
        let s = f
            .first(
                "sign_in",
                SignedIn::new(
                    person,
                    vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
                ),
            )
            .unwrap();
        f.keep(s).unwrap()
    };

    // Oldest goes when per_person is exceeded.
    let t1 = keep_one(&flow, "ana");
    now.store(START + 10, Ordering::SeqCst);
    let t2 = keep_one(&flow, "ana");
    now.store(START + 20, Ordering::SeqCst);
    let t3 = keep_one(&flow, "ana");
    assert!(matches!(flow.find("sign_in", &t1).unwrap(), Found::Gone));
    assert!(matches!(
        flow.find("sign_in", &t2).unwrap(),
        Found::Waits(_)
    ));
    assert!(matches!(
        flow.find("sign_in", &t3).unwrap(),
        Found::Waits(_)
    ));

    // Stored before trimming: fail_put_new leaves t2 and t3 intact.
    table.fail_put_new.store(true, Ordering::SeqCst);
    assert!(matches!(
        flow.keep(
            flow.first(
                "sign_in",
                SignedIn::new(
                    "ana",
                    vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
                ),
            )
            .unwrap(),
        ),
        Err(FlowError::Unavailable(_))
    ));
    table.fail_put_new.store(false, Ordering::SeqCst);
    assert!(matches!(
        flow.find("sign_in", &t2).unwrap(),
        Found::Waits(_)
    ));
    assert!(matches!(
        flow.find("sign_in", &t3).unwrap(),
        Found::Waits(_)
    ));

    // Trim failure does not fail the new store; next store trims the excess.
    for broken in [&table.fail_removes, &table.fail_of_account] {
        now.fetch_add(1, Ordering::SeqCst);
        broken.store(true, Ordering::SeqCst);
        let kept = keep_one(&flow, "ana");
        broken.store(false, Ordering::SeqCst);
        assert!(matches!(
            flow.find("sign_in", &kept).unwrap(),
            Found::Waits(_)
        ));
        assert_eq!(raw.of_account("ana").unwrap().len(), 3);
        now.fetch_add(1, Ordering::SeqCst);
        let _ = keep_one(&flow, "ana");
        assert_eq!(raw.of_account("ana").unwrap().len(), 2);
    }

    // Expired record does not count toward per_person and is removed by trim.
    now.store(START + 120, Ordering::SeqCst); // both previous ones (begun <= START + 24, ends <= START + 124)
    let f2 = with_clock(
        factory.fresh(),
        FlowLimits::default().lasts_s(100).per_person(Some(2)),
        &now,
    );
    let e1 = keep_one(&f2, "ana"); // ends +220
    now.store(START + 170, Ordering::SeqCst);
    let e2 = keep_one(&f2, "ana"); // ends +270
    now.store(START + 220, Ordering::SeqCst); // e1 is now expired; e2 stands
    let e3 = keep_one(&f2, "ana");
    assert!(matches!(f2.find("sign_in", &e1).unwrap(), Found::Gone));
    assert!(matches!(f2.find("sign_in", &e2).unwrap(), Found::Waits(_)));
    assert!(matches!(f2.find("sign_in", &e3).unwrap(), Found::Waits(_)));

    // per_person = None: many allowed.
    let unbounded = with_clock(
        factory.fresh(),
        FlowLimits::default().per_person(None),
        &now,
    );
    for _ in 0..20 {
        let tok = keep_one(&unbounded, "ana");
        assert!(matches!(
            unbounded.find("sign_in", &tok).unwrap(),
            Found::Waits(_)
        ));
    }
}

fn per_person_eviction_in_one_second_ends_the_first_issued(
    factory: &dyn StoreFactory<WaitingRecord>,
) {
    let now = Arc::new(AtomicI64::new(START));
    let flow = with_clock(
        factory.fresh(),
        FlowLimits::default().per_person(Some(3)),
        &now,
    );
    let tokens: Vec<String> = (0..8)
        .map(|_| {
            let step = flow
                .first(
                    "sign_in",
                    SignedIn::new(
                        "ana",
                        vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
                    ),
                )
                .unwrap();
            flow.keep(step).unwrap()
        })
        .collect();
    let waiting: Vec<bool> = tokens
        .iter()
        .map(|token| matches!(flow.find("sign_in", token).unwrap(), Found::Waits(_)))
        .collect();
    assert_eq!(
        waiting,
        [false, false, false, false, false, true, true, true],
        "the three begun last wait"
    );
}

fn future_begun_clock_skew(factory: &dyn StoreFactory<WaitingRecord>) {
    let now = Arc::new(AtomicI64::new(START + 60));
    let flow = with_clock(factory.fresh(), FlowLimits::default(), &now);
    let s = flow
        .first(
            "sign_in",
            SignedIn::new(
                "ana",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            ),
        )
        .unwrap();
    let token = flow.keep(s).unwrap();

    // Clock back by 60s: still waits.
    now.store(START, Ordering::SeqCst);
    assert!(matches!(
        flow.find("sign_in", &token).unwrap(),
        Found::Waits(_)
    ));

    // Clock back by 61s (> 60s): Gone, and begin_try is Ended.
    let Found::Waits(w) = flow.find("sign_in", &token).unwrap() else {
        panic!();
    };
    now.store(START - 1, Ordering::SeqCst);
    assert!(matches!(flow.find("sign_in", &token).unwrap(), Found::Gone));
    assert!(matches!(flow.begin_try(w).unwrap(), Tried::Ended));
}

fn end_all_and_sweep_and_hourly_sweep(factory: &dyn StoreFactory<WaitingRecord>) {
    let raw = factory.fresh();
    let table = Arc::new(CountingTable::new(raw.clone()));
    let now = Arc::new(AtomicI64::new(START));
    let flow = with_clock(
        table.clone(),
        FlowLimits::default().lasts_s(100).per_person(None),
        &now,
    );

    let keep_one = |f: &Flow, person: &str| {
        let s = f
            .first(
                "sign_in",
                SignedIn::new(
                    person,
                    vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
                ),
            )
            .unwrap();
        f.keep(s).unwrap()
    };

    // end_all removes ana's records and leaves bob's; NUL returns 0.
    let a1 = keep_one(&flow, "ana");
    let a2 = keep_one(&flow, "ana");
    let b1 = keep_one(&flow, "bob");
    assert_eq!(flow.end_all("ana\0").unwrap(), 0);
    assert_eq!(flow.end_all("ana").unwrap(), 2);
    assert!(matches!(flow.find("sign_in", &a1).unwrap(), Found::Gone));
    assert!(matches!(flow.find("sign_in", &a2).unwrap(), Found::Gone));
    assert!(matches!(
        flow.find("sign_in", &b1).unwrap(),
        Found::Waits(_)
    ));

    // sweep removes expired records in one write, keeping active ones.
    let _exp1 = keep_one(&flow, "ana");
    let _exp2 = keep_one(&flow, "ana");
    now.store(START + 100, Ordering::SeqCst);
    let _ = flow.end(&b1).unwrap();
    let active = keep_one(&flow, "bob");
    let writes_before = table.writes();
    assert_eq!(flow.sweep().unwrap(), 2);
    assert_eq!(table.writes() - writes_before, 1);
    assert!(matches!(
        flow.find("sign_in", &active).unwrap(),
        Found::Waits(_)
    ));

    // settle and keep sweep at most once an hour and ignore sweep errors.
    let raw2 = factory.fresh();
    let table2 = Arc::new(CountingTable::new(raw2.clone()));
    let now2 = Arc::new(AtomicI64::new(START));
    let flow2 = with_clock(
        table2.clone(),
        FlowLimits::default().lasts_s(100).per_person(None),
        &now2,
    );
    let tok_exp = keep_one(&flow2, "ana");
    let dig_exp = secret::hash(&tok_exp, Some("flow"));
    assert!(raw2.get(&dig_exp).unwrap().is_some());

    // At +3599s: keep does not sweep yet.
    now2.store(START + 3599, Ordering::SeqCst);
    let _ = keep_one(&flow2, "bob");
    assert!(raw2.get(&dig_exp).unwrap().is_some());

    // At +3600s: failing sweep does not fail settle or keep.
    now2.store(START + 3600, Ordering::SeqCst);
    table2.fail_sweeps.store(true, Ordering::SeqCst);
    let s = flow2
        .first(
            "sign_in",
            SignedIn::new(
                "bob",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            ),
        )
        .unwrap();
    assert!(matches!(
        flow2
            .settle(s, &more_decision(vec![offer(methods::TOTP, &[])]))
            .unwrap(),
        Next::More { .. }
    ));
    assert!(raw2.get(&dig_exp).unwrap().is_some());

    // One hour later with sweep working, settle sweeps the expired record.
    table2.fail_sweeps.store(false, Ordering::SeqCst);
    now2.store(START + 7200, Ordering::SeqCst);
    let s2 = flow2
        .first(
            "sign_in",
            SignedIn::new(
                "bob",
                vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
            ),
        )
        .unwrap();
    assert!(matches!(
        flow2
            .settle(s2, &more_decision(vec![offer(methods::TOTP, &[])]))
            .unwrap(),
        Next::More { .. }
    ));
    assert_eq!(raw2.get(&dig_exp).unwrap(), None);
}

macro_rules! flow_tests {
    ([$(#[$attr:meta])*] $make:expr) => {
        flow_tests! { @each [$(#[$attr])*] $make;
            step_in_order_one_two_and_three_steps,
            find_rules_errors_debug_and_writes_nothing,
            tries_counting_concurrency_not_judged_dropped_and_changed_limits,
            person_checks_on_first_and_pass,
            concurrent_right_steps_produce_again_and_refusal_produces_again,
            two_flows_concurrent_again_loop_many_rounds,
            hundred_threads_compete_for_complete_hand_over_and_end,
            a_sign_in_won_is_not_swept_or_trimmed_from_under_its_winner,
            copy_and_hand_over_rules,
            marks_merge_and_certificate_mark_rule,
            certificate_pinned_goes_with_its_certificate,
            note_kept_and_returned_on_complete,
            same_method_by_same_provider_replaces_by_other_stands_beside,
            keep_with_complete_and_collect_once,
            per_person_eviction_and_trim_failure,
            per_person_eviction_in_one_second_ends_the_first_issued,
            future_begun_clock_skew,
            end_all_and_sweep_and_hourly_sweep,
        }
    };
    (@each $attrs:tt $make:expr; $($name:ident),* $(,)?) => {
        $(flow_tests! { @one $attrs $make; $name })*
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
    flow_tests!([] super::MemoryFactory);
}

#[cfg(feature = "db-sqlite")]
mod db {
    use std::borrow::Cow;

    use coqui_access::guatiao::{FromValue, ToValue};
    use coqui_access_kit::Keyed;

    use super::*;
    use crate::support::db::DbFactory;

    const KIND: &str = "test:flow";

    #[derive(Debug, Clone, PartialEq, Eq, ToValue, FromValue)]
    #[map(crate = ::coqui_access::guatiao)]
    struct CorruptWaiting {
        digest: String,
        person: String,
    }

    impl Keyed for CorruptWaiting {
        fn key(&self) -> Cow<'_, str> {
            Cow::Borrowed(&self.digest)
        }

        fn account(&self) -> Option<Cow<'_, str>> {
            Some(Cow::Borrowed(&self.person))
        }
    }

    fn unreadable_and_remove_account(db: &DbFactory) {
        let table = Arc::new(db.tables.table::<WaitingRecord>(KIND));
        let now = Arc::new(AtomicI64::new(START));
        let flow = with_clock(table, FlowLimits::default(), &now);

        let tok_ana = flow
            .keep(
                flow.first(
                    "sign_in",
                    SignedIn::new(
                        "ana",
                        vec![factor(methods::PASSWORD, Some("local"), Some("id-ana"))],
                    ),
                )
                .unwrap(),
            )
            .unwrap();
        let tok_bob = flow
            .keep(
                flow.first(
                    "sign_in",
                    SignedIn::new(
                        "bob",
                        vec![factor(methods::PASSWORD, Some("local"), Some("id-bob"))],
                    ),
                )
                .unwrap(),
            )
            .unwrap();

        let bad_ana_tok = "bad-ana-token";
        let bad_bob_tok = "bad-bob-token";
        let corrupt = db.tables.table::<CorruptWaiting>(KIND);
        corrupt
            .put(CorruptWaiting {
                digest: secret::hash(bad_ana_tok, Some("flow")),
                person: "ana".to_owned(),
            })
            .unwrap();
        corrupt
            .put(CorruptWaiting {
                digest: secret::hash(bad_bob_tok, Some("flow")),
                person: "bob".to_owned(),
            })
            .unwrap();

        // Unreadable record returns Unavailable, never Gone.
        assert!(matches!(
            flow.find("sign_in", bad_ana_tok),
            Err(FlowError::Unavailable(_))
        ));

        // end_all takes ana's readable and unreadable records, leaving bob's.
        assert_eq!(flow.end_all("ana").unwrap(), 2);
        assert!(matches!(
            flow.find("sign_in", &tok_ana).unwrap(),
            Found::Gone
        ));
        assert!(matches!(
            flow.find("sign_in", bad_ana_tok).unwrap(),
            Found::Gone
        ));
        assert!(matches!(
            flow.find("sign_in", bad_bob_tok),
            Err(FlowError::Unavailable(_))
        ));

        // AccessTables::remove_account takes bob's readable and unreadable records.
        let removed = db.tables.remove_account(&["bob"]).unwrap();
        assert_eq!(removed.total(), 2);
        assert!(matches!(
            flow.find("sign_in", &tok_bob).unwrap(),
            Found::Gone
        ));
        assert!(matches!(
            flow.find("sign_in", bad_bob_tok).unwrap(),
            Found::Gone
        ));
    }

    fn two_stores_concurrent_again_loop(db: &DbFactory) {
        let one = db.open_another();
        let two = db.open_another();
        let t1 = Arc::new(one.table::<WaitingRecord>("test:flow:two_stores"));
        let t2 = Arc::new(two.table::<WaitingRecord>("test:flow:two_stores"));
        let now = Arc::new(AtomicI64::new(START));
        let flow_a = with_clock(t1.clone(), FlowLimits::default(), &now);
        let flow_b = with_clock(t2, FlowLimits::default(), &now);
        race_two_flows(&flow_a, &flow_b, t1.as_ref(), 20);
    }

    flow_tests!([] DbFactory::sqlite("flow_test", "flow.db", "test:flow"));

    #[test]
    fn unreadable_and_remove_account_sqlite() {
        unreadable_and_remove_account(&DbFactory::sqlite("flow_test", "flow.db", "test:flow"));
    }

    #[test]
    fn two_stores_concurrent_again_loop_sqlite() {
        two_stores_concurrent_again_loop(&DbFactory::sqlite("flow_test", "flow.db", "test:flow"));
    }

    mod postgres {
        use super::*;

        flow_tests!(
            [#[ignore = "PostgreSQL: set COQUI_ACCESS_TEST_POSTGRES_URL and pass --ignored"]]
            DbFactory::postgres("flow_test", "test:flow")
        );

        #[test]
        #[ignore = "PostgreSQL: set COQUI_ACCESS_TEST_POSTGRES_URL and pass --ignored"]
        fn unreadable_and_remove_account_postgres() {
            unreadable_and_remove_account(&DbFactory::postgres("flow_test", "test:flow"));
        }

        #[test]
        #[ignore = "PostgreSQL: set COQUI_ACCESS_TEST_POSTGRES_URL and pass --ignored"]
        fn two_stores_concurrent_again_loop_postgres() {
            two_stores_concurrent_again_loop(&DbFactory::postgres("flow_test", "test:flow"));
        }
    }
}
