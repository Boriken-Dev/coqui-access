//! `coqui_access_kit::pairing` over memory and database tables.

mod support;

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use coqui_access::{Factor, methods};
use coqui_access_kit::pairing::{
    ASKED, About, Approved, Approver, Approvers, Asked, Asking, Lookup, OFFERED, Offered,
    PairingError, PairingLimits, PairingRecord, Pairings, Polled, Request, Stands, State,
};
use coqui_access_kit::session::{
    Checked, Issued, SessionLimits, SessionRecord, Sessions, SignedIn, StandingSession, Which,
};
use coqui_access_kit::{Keyed, MemoryTable, Table};
use guatiao_serde::{Presentation, Walked};
use support::{CountingTable, MemoryFactory, StoreFactory};

const START: i64 = 1_700_000_000;
const ANA: Approver<'static> = Approver::Person("ana");
const BOB: Approver<'static> = Approver::Person("bob");
/// No code holds a U.
const WRONG: &str = "UUUUUU";

struct Always(bool);

impl Stands for Always {
    fn stands(&self, _: &str, _: Option<&str>) -> Result<bool, PairingError> {
        Ok(self.0)
    }
}

/// Gives its answer once as many ask as the barrier waits for, each having read the request.
struct Together(Barrier, bool);

impl Stands for Together {
    fn stands(&self, _: &str, _: Option<&str>) -> Result<bool, PairingError> {
        self.0.wait();
        Ok(self.1)
    }
}

struct CannotTell;

impl Stands for CannotTell {
    fn stands(&self, _: &str, _: Option<&str>) -> Result<bool, PairingError> {
        Err(PairingError::Unavailable("cannot tell".to_owned()))
    }
}

fn open(
    table: Arc<dyn Table<PairingRecord>>,
    limits: PairingLimits,
    now: &Arc<AtomicI64>,
) -> Pairings {
    let now = now.clone();
    Pairings::new(table, limits)
        .unwrap()
        .clock(move || now.load(Ordering::SeqCst))
}

struct Rig {
    table: Arc<dyn Table<PairingRecord>>,
    pairings: Pairings,
    now: Arc<AtomicI64>,
}

impl Rig {
    fn new(factory: &dyn StoreFactory<PairingRecord>, limits: PairingLimits) -> Self {
        let table = factory.fresh();
        let now = Arc::new(AtomicI64::new(START));
        let pairings = open(table.clone(), limits, &now);
        Self {
            table,
            pairings,
            now,
        }
    }

    fn advance(&self, seconds: i64) {
        self.now.fetch_add(seconds, Ordering::SeqCst);
    }

    fn ask(&self, address: Option<IpAddr>) -> Asked {
        asked(self.pairings.ask(device("television", address)).unwrap())
    }

    fn found(&self, by: &Approver<'_>, asked: &Asked) -> Request {
        found(&self.pairings, by, asked)
    }

    fn poll(&self, asked: &Asked) -> Polled {
        self.pairings.poll(&asked.token, &Always(true)).unwrap()
    }

    fn waits(&self, asked: &Asked) -> bool {
        matches!(self.poll(asked), Polled::Waiting { .. })
    }
}

fn device(name: &str, address: Option<IpAddr>) -> About<'_> {
    About { name, address }
}

fn ip(text: &str) -> Option<IpAddr> {
    Some(text.parse().unwrap())
}

fn asked(answer: Asking) -> Asked {
    match answer {
        Asking::Asked(asked) => asked,
        full @ Asking::Full { .. } => panic!("expected a request, got {full:?}"),
    }
}

fn code_of(asked: &Asked) -> &str {
    asked.code.as_ref().unwrap().as_str()
}

/// The request's id, which its token starts with.
fn id_of(asked: &Asked) -> &str {
    asked.token.split_once('.').unwrap().0
}

fn found(pairings: &Pairings, by: &Approver<'_>, asked: &Asked) -> Request {
    match pairings.find(by, None, code_of(asked)).unwrap() {
        Lookup::Found(request) => request,
        other => panic!("expected the request, got {other:?}"),
    }
}

fn approved(polled: Polled) -> Approved {
    match polled {
        Polled::Approved(approved) => approved,
        other => panic!("expected an approval, got {other:?}"),
    }
}

fn sessions() -> Sessions {
    Sessions::new(
        Arc::new(MemoryTable::<SessionRecord>::new()),
        SessionLimits::default(),
    )
    .unwrap()
}

fn step(method: &str, provider: Option<&str>, person: &str) -> Factor {
    Factor {
        method: method.to_owned(),
        provider: provider.map(str::to_owned),
        person: Some(person.to_owned()),
    }
}

fn password(person: &str) -> SignedIn {
    SignedIn::new(person, vec![step(methods::PASSWORD, None, person)])
}

fn standing(sessions: &Sessions, who: SignedIn) -> StandingSession {
    let Issued { token, .. } = sessions.issue(who).unwrap();
    match sessions.check(&token).unwrap() {
        Checked::Stands(session) => session,
        Checked::Gone => panic!("a session just issued stands"),
    }
}

fn state(rig: &Rig, by: &Approver<'_>, id: &str) -> Option<State> {
    rig.pairings
        .request(by, id)
        .unwrap()
        .map(|request| request.state)
}

fn refused<T: std::fmt::Debug>(answer: Result<T, PairingError>) {
    assert!(
        matches!(answer, Err(PairingError::Refused(_))),
        "expected a refusal, got {answer:?}"
    );
}

fn unavailable<T: std::fmt::Debug>(answer: Result<T, PairingError>) {
    assert!(
        matches!(answer, Err(PairingError::Unavailable(_))),
        "expected unavailable, got {answer:?}"
    );
}

fn a_device_asks_and_a_person_approves(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let sessions = sessions();
    let session = standing(&sessions, password("ana"));
    let ana = Approver::Session(&session);

    let asked = rig.ask(ip("192.0.2.7"));
    assert_eq!(asked.ends, START + 300);
    assert_eq!(asked.left_s, 300);
    assert_eq!(asked.again_s, 3);
    assert_eq!(code_of(&asked).len(), 6);
    assert_eq!(
        rig.pairings.poll(&asked.token, &sessions).unwrap(),
        Polled::Waiting {
            ends: START + 300,
            left_s: 300,
            again_s: 3,
        }
    );

    let typed = code_of(&asked).to_lowercase();
    let typed = format!(" {}-{} ", &typed[..3], &typed[3..]);
    let Lookup::Found(request) = rig.pairings.find(&ana, ip("192.0.2.9"), &typed).unwrap() else {
        panic!("the code is found");
    };
    assert_eq!(request.id, id_of(&asked));
    assert_eq!(request.device, "television");
    assert_eq!(request.address, ip("192.0.2.7"));
    assert_eq!(request.code, asked.code);
    assert_eq!((request.made, request.ends), (START, START + 300));
    assert_eq!(request.state, State::Waiting);
    // Looking approves nothing.
    assert!(rig.waits(&asked));

    assert!(rig.pairings.approve(&ana, &request).unwrap());
    assert!(!rig.pairings.approve(&ana, &request).unwrap());
    assert_eq!(state(&rig, &ana, &request.id), Some(State::Approved));

    let approved = approved(rig.pairings.poll(&asked.token, &sessions).unwrap());
    assert_eq!(approved.person, "ana");
    assert_eq!(approved.by_session.as_deref(), Some(session.id()));
    assert_eq!(approved.device, "television");
    let signed_in = &approved.signed_in;
    assert_eq!(signed_in.person, "ana");
    assert_eq!(signed_in.name, "television");
    assert_eq!(signed_in.marks.origin.as_deref(), Some("television"));
    assert_eq!(signed_in.marks.password_at, None);
    assert!(!signed_in.program);
    assert_eq!(
        signed_in.steps,
        vec![step(methods::APPROVED, Some(ASKED), "ana")]
    );
    assert_eq!(rig.poll(&asked), Polled::Gone);
    assert_eq!(state(&rig, &ana, &request.id), Some(State::Fetched));

    let Issued {
        session: issued, ..
    } = sessions.issue(approved.signed_in).unwrap();
    assert!(rig.pairings.signed_in(&asked.token, &issued.id).unwrap());
    assert!(!rig.pairings.signed_in(&asked.token, &issued.id).unwrap());
    assert_eq!(state(&rig, &ana, &request.id), Some(State::SignedIn));
    // What was settled stays past the end.
    rig.advance(300);
    assert_eq!(state(&rig, &ana, &request.id), Some(State::SignedIn));
}

fn a_fetch_just_before_the_end_may_still_be_reported(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let asked = rig.ask(None);
    assert!(
        rig.pairings
            .approve(&ANA, &rig.found(&ANA, &asked))
            .unwrap()
    );
    // Nothing is fetched, so nothing is signed in.
    assert!(!rig.pairings.signed_in(&asked.token, "s").unwrap());
    rig.advance(299);
    approved(rig.poll(&asked));
    rig.advance(10);
    assert!(rig.pairings.signed_in(&asked.token, "s").unwrap());
}

fn every_answer_says_how_many_seconds_are_left(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let offered = rig.pairings.offer(&ANA).unwrap();
    assert_eq!((offered.ends, offered.left_s), (START + 300, 300));
    let asked = rig.ask(None);
    let denied = rig.ask(None);

    rig.advance(100);
    let found = rig.found(&ANA, &asked);
    assert_eq!((found.ends, found.left_s), (START + 300, 200));
    let to_deny = rig.found(&ANA, &denied);
    rig.advance(50);
    let shown = rig.pairings.request(&ANA, &found.id).unwrap().unwrap();
    assert_eq!((shown.ends, shown.left_s), (START + 300, 150));
    let of_offer = rig.pairings.request(&ANA, &offered.id).unwrap().unwrap();
    assert_eq!(of_offer.left_s, 150);
    assert_eq!(
        rig.poll(&asked),
        Polled::Waiting {
            ends: START + 300,
            left_s: 150,
            again_s: 3,
        }
    );

    // A request read earlier is approved or denied while its time runs, whatever it says is
    // left.
    rig.advance(149);
    assert!(rig.pairings.approve(&ANA, &found).unwrap());
    let to_deny = Request {
        left_s: 0,
        ..to_deny
    };
    assert!(rig.pairings.deny(&ANA, &to_deny).unwrap());

    for past in [1, 60] {
        rig.advance(past);
        let over = rig.pairings.request(&ANA, &offered.id).unwrap().unwrap();
        assert_eq!((over.state, over.left_s), (State::Ended, 0));
    }
}

fn an_offer_is_taken_once_and_approved(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let offered = rig.pairings.offer(&ANA).unwrap();
    assert_eq!(offered.ends, START + 300);

    let untaken = rig.pairings.request(&ANA, &offered.id).unwrap().unwrap();
    assert_eq!(untaken.device, "");
    assert_eq!(untaken.state, State::Waiting);
    // Nothing to approve until a device took it, and the offer is no token.
    assert!(!rig.pairings.approve(&ANA, &untaken).unwrap());
    assert_eq!(
        rig.pairings.poll(&offered.offer, &Always(true)).unwrap(),
        Polled::Gone
    );

    let telephone = device("telephone", ip("2001:db8::1"));
    rig.advance(40);
    let asked = rig
        .pairings
        .take(&offered.offer, telephone)
        .unwrap()
        .unwrap();
    assert_eq!(asked.code, None);
    // The request ends when the offer did: what is left counts from the take.
    assert_eq!((asked.ends, asked.left_s), (START + 300, 260));
    assert!(
        rig.pairings
            .take(&offered.offer, telephone)
            .unwrap()
            .is_none()
    );
    assert!(rig.waits(&asked));
    // The request the page showed before a device took it is not this one.
    assert!(!rig.pairings.approve(&ANA, &untaken).unwrap());

    let request = rig.pairings.request(&ANA, &offered.id).unwrap().unwrap();
    assert_eq!(request.device, "telephone");
    assert_eq!(request.address, ip("2001:db8::1"));
    assert_eq!(request.code, None);
    assert!(rig.pairings.approve(&ANA, &request).unwrap());
    let approved = approved(rig.poll(&asked));
    assert_eq!(approved.by_session, None);
    assert_eq!(
        approved.signed_in.steps,
        vec![step(methods::APPROVED, Some(OFFERED), "ana")]
    );
    assert_eq!(rig.poll(&asked), Polled::Gone);

    // An offer withdrawn before anybody took it is taken by nobody.
    let withdrawn = rig.pairings.offer(&ANA).unwrap();
    let untaken = rig.pairings.request(&ANA, &withdrawn.id).unwrap().unwrap();
    assert!(!rig.pairings.deny(&BOB, &untaken).unwrap());
    assert!(rig.pairings.deny(&ANA, &untaken).unwrap());
    assert!(
        rig.pairings
            .take(&withdrawn.offer, telephone)
            .unwrap()
            .is_none()
    );

    for garbage in ["", "nothing", "a.b", &format!("{}.wrong", offered.id)] {
        assert!(rig.pairings.take(garbage, telephone).unwrap().is_none());
    }
}

fn a_person_approves_only_for_themselves(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());

    let offered = rig.pairings.offer(&ANA).unwrap();
    let asked = rig
        .pairings
        .take(&offered.offer, device("telephone", None))
        .unwrap()
        .unwrap();
    let request = rig.pairings.request(&ANA, &offered.id).unwrap().unwrap();
    assert_eq!(rig.pairings.request(&BOB, &offered.id).unwrap(), None);
    assert!(!rig.pairings.approve(&BOB, &request).unwrap());
    assert!(!rig.pairings.deny(&BOB, &request).unwrap());
    assert!(rig.waits(&asked));

    let asked = rig.ask(None);
    let by_ana = rig.found(&ANA, &asked);
    let by_bob = rig.found(&BOB, &asked);
    assert!(rig.pairings.approve(&BOB, &by_bob).unwrap());
    assert_eq!(rig.pairings.request(&ANA, &by_ana.id).unwrap(), None);
    assert!(!rig.pairings.approve(&ANA, &by_ana).unwrap());
    assert!(!rig.pairings.deny(&ANA, &by_ana).unwrap());
    assert_eq!(
        rig.pairings.find(&ANA, None, code_of(&asked)).unwrap(),
        Lookup::NotFound
    );
    assert_eq!(rig.found(&BOB, &asked).state, State::Approved);
    assert_eq!(approved(rig.poll(&asked)).person, "bob");

    refused(rig.pairings.offer(&Approver::Person("")));
    refused(rig.pairings.request(&Approver::Person("a\0b"), &by_bob.id));
    refused(
        rig.pairings
            .find(&Approver::Person(""), None, code_of(&asked)),
    );
}

fn approving_names_the_device_shown(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let asked = rig.ask(ip("192.0.2.7"));
    let request = rig.found(&ANA, &asked);

    let mut other = request.clone();
    other.device = "other".to_owned();
    assert!(!rig.pairings.approve(&ANA, &other).unwrap());
    assert!(!rig.pairings.deny(&ANA, &other).unwrap());
    let mut other = request.clone();
    other.address = ip("192.0.2.8");
    assert!(!rig.pairings.approve(&ANA, &other).unwrap());
    assert!(!rig.pairings.deny(&ANA, &other).unwrap());
    let mut other = request.clone();
    other.id = "person:code:0".to_owned();
    assert!(!rig.pairings.approve(&ANA, &other).unwrap());
    assert_eq!(rig.pairings.request(&ANA, &other.id).unwrap(), None);
    assert!(rig.waits(&asked));
}

fn after_deny_cancel_or_the_end_an_approval_does_nothing(
    factory: &dyn StoreFactory<PairingRecord>,
) {
    let rig = Rig::new(factory, PairingLimits::default());

    let denied = rig.ask(None);
    let request = rig.found(&ANA, &denied);
    assert!(rig.pairings.deny(&ANA, &request).unwrap());
    assert!(!rig.pairings.deny(&ANA, &request).unwrap());
    assert!(!rig.pairings.approve(&ANA, &request).unwrap());
    assert_eq!(rig.poll(&denied), Polled::Denied);
    assert_eq!(rig.poll(&denied), Polled::Denied);
    assert!(!rig.pairings.cancel(&denied.token).unwrap());

    let taken_back = rig.ask(None);
    let request = rig.found(&ANA, &taken_back);
    assert!(rig.pairings.approve(&ANA, &request).unwrap());
    assert!(rig.pairings.deny(&ANA, &request).unwrap());
    assert_eq!(rig.poll(&taken_back), Polled::Denied);

    let cancelled = rig.ask(None);
    let request = rig.found(&ANA, &cancelled);
    assert!(
        !rig.pairings
            .cancel(&format!("{}.wrong", request.id))
            .unwrap()
    );
    assert!(rig.pairings.cancel(&cancelled.token).unwrap());
    assert!(!rig.pairings.cancel(&cancelled.token).unwrap());
    assert!(!rig.pairings.approve(&ANA, &request).unwrap());
    assert!(!rig.pairings.deny(&ANA, &request).unwrap());
    assert_eq!(rig.poll(&cancelled), Polled::Gone);
    assert_eq!(state(&rig, &ANA, &request.id), Some(State::Ended));
    assert_eq!(
        rig.pairings.find(&ANA, None, code_of(&cancelled)).unwrap(),
        Lookup::NotFound
    );

    let cancelled_late = rig.ask(None);
    let request = rig.found(&ANA, &cancelled_late);
    assert!(rig.pairings.approve(&ANA, &request).unwrap());
    assert!(rig.pairings.cancel(&cancelled_late.token).unwrap());
    assert_eq!(rig.poll(&cancelled_late), Polled::Gone);

    let ended = rig.ask(None);
    let approved_then_ended = rig.ask(None);
    let offered = rig.pairings.offer(&ANA).unwrap();
    let request = rig.found(&ANA, &ended);
    let other = rig.found(&ANA, &approved_then_ended);
    assert!(rig.pairings.approve(&ANA, &other).unwrap());
    rig.advance(299);
    assert!(rig.waits(&ended));
    rig.found(&ANA, &ended);
    rig.advance(1);
    assert!(!rig.pairings.approve(&ANA, &request).unwrap());
    assert!(!rig.pairings.deny(&ANA, &request).unwrap());
    assert!(!rig.pairings.cancel(&ended.token).unwrap());
    assert_eq!(rig.poll(&ended), Polled::Gone);
    assert_eq!(rig.poll(&approved_then_ended), Polled::Gone);
    assert_eq!(state(&rig, &ANA, &other.id), Some(State::Ended));
    assert_eq!(
        rig.pairings.find(&ANA, None, code_of(&ended)).unwrap(),
        Lookup::NotFound
    );
    assert!(
        rig.pairings
            .take(&offered.offer, device("late", None))
            .unwrap()
            .is_none()
    );
}

fn the_approver_must_still_stand(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let sessions = sessions();
    let session = standing(&sessions, password("ana"));
    let ana = Approver::Session(&session);

    let approve = |by: &Approver<'_>| {
        let asked = rig.ask(None);
        let request = rig.found(by, &asked);
        assert!(rig.pairings.approve(by, &request).unwrap());
        (asked, request.id)
    };

    // A person without a session does not stand for `Sessions`.
    let (asked, _) = approve(&ANA);
    assert_eq!(
        rig.pairings.poll(&asked.token, &sessions).unwrap(),
        Polled::Denied
    );

    let (asked, id) = approve(&ana);
    unavailable(rig.pairings.poll(&asked.token, &CannotTell));
    assert_eq!(state(&rig, &ana, &id), Some(State::Approved));
    assert!(sessions.end_id("ana", session.id()).unwrap());
    assert_eq!(
        rig.pairings.poll(&asked.token, &sessions).unwrap(),
        Polled::Denied
    );
    assert_eq!(state(&rig, &ana, &id), Some(State::Denied));
    // Settled: standing again changes nothing.
    assert_eq!(rig.poll(&asked), Polled::Denied);
}

fn who_may_approve(factory: &dyn StoreFactory<PairingRecord>) {
    for approvers in [Approvers::Never, Approvers::Offered, Approvers::Any] {
        let rig = Rig::new(factory, PairingLimits::default().approvers(approvers));
        let sessions = sessions();

        // A key or a script has nobody there; a person's own app does.
        for method in [
            methods::KEY,
            methods::CERTIFICATE,
            methods::NEGOTIATE,
            methods::PROXY,
        ] {
            let steps = vec![step(method, None, "ana")];
            let program = standing(&sessions, SignedIn::new("ana", steps).program(true));
            let program = Approver::Session(&program);
            let asked = rig.ask(None);
            let request = rig.found(&program, &asked);
            refused(rig.pairings.offer(&program));
            refused(rig.pairings.approve(&program, &request));
            refused(rig.pairings.deny(&program, &request));
            assert!(rig.waits(&asked), "{method}");
        }
        let app = standing(&sessions, password("ana").program(true));
        let app = Approver::Session(&app);
        let asked = rig.ask(None);
        let request = rig.found(&app, &asked);
        rig.pairings.offer(&app).unwrap();
        assert!(rig.pairings.approve(&app, &request).unwrap());

        // An app that was itself signed in by pairing is held to `approvers` like any device.
        let steps = vec![step(methods::APPROVED, Some(OFFERED), "ana")];
        let paired = standing(&sessions, SignedIn::new("ana", steps).program(true));
        let offered = rig.pairings.offer(&Approver::Session(&paired));
        if approvers == Approvers::Never {
            refused(offered);
        } else {
            offered.unwrap();
        }

        for provider in [Some(ASKED), Some(OFFERED), None] {
            let steps = vec![step(methods::APPROVED, provider, "ana")];
            let session = standing(&sessions, SignedIn::new("ana", steps));
            let by = Approver::Session(&session);
            let asked = rig.ask(None);
            let request = rig.found(&by, &asked);
            let may = match approvers {
                Approvers::Never => false,
                Approvers::Offered => provider == Some(OFFERED),
                Approvers::Any => true,
            };
            if may {
                rig.pairings.offer(&by).unwrap();
                assert!(rig.pairings.approve(&by, &request).unwrap());
            } else {
                refused(rig.pairings.offer(&by));
                refused(rig.pairings.approve(&by, &request));
                refused(rig.pairings.deny(&by, &request));
                assert!(rig.waits(&asked), "{approvers:?} {provider:?}");
            }
        }
    }
}

fn a_telephone_approves_the_next_television_and_it_does_not(
    factory: &dyn StoreFactory<PairingRecord>,
) {
    let rig = Rig::new(
        factory,
        PairingLimits::default().approvers(Approvers::Offered),
    );
    let sessions = sessions();
    let page = standing(&sessions, password("ana"));
    let page = Approver::Session(&page);

    let offered = rig.pairings.offer(&page).unwrap();
    let telephone = rig
        .pairings
        .take(&offered.offer, device("telephone", None))
        .unwrap()
        .unwrap();
    let request = rig.pairings.request(&page, &offered.id).unwrap().unwrap();
    assert!(rig.pairings.approve(&page, &request).unwrap());
    let approval = approved(rig.pairings.poll(&telephone.token, &sessions).unwrap());
    let telephone = standing(&sessions, approval.signed_in);
    let telephone = Approver::Session(&telephone);

    let television = rig.ask(None);
    let request = rig.found(&telephone, &television);
    assert!(rig.pairings.approve(&telephone, &request).unwrap());
    let approval = approved(rig.pairings.poll(&television.token, &sessions).unwrap());
    let television = standing(&sessions, approval.signed_in);
    refused(rig.pairings.offer(&Approver::Session(&television)));
}

fn a_device_name_is_checked(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let offered = rig.pairings.offer(&ANA).unwrap();
    let long = "a".repeat(65);
    for name in [
        "",
        "   ",
        long.as_str(),
        "a\nb",
        "a\0b",
        "a\u{202e}b",
        "a\u{2066}b",
        "a\u{200f}b",
    ] {
        refused(rig.pairings.ask(device(name, None)));
        refused(rig.pairings.take(&offered.offer, device(name, None)));
    }
    let longest = "\u{e9}".repeat(64);
    asked(rig.pairings.ask(device(&longest, None)).unwrap());
    // A refused name took nothing.
    assert!(
        rig.pairings
            .take(&offered.offer, device(&longest, None))
            .unwrap()
            .is_some()
    );
}

fn a_code_has_the_length_asked_for(factory: &dyn StoreFactory<PairingRecord>) {
    for (length, reason) in [
        (0, "code_length must be at least 1"),
        (257, "code_length must be at most 256"),
        (u32::MAX, "code_length must be at most 256"),
    ] {
        let limits = PairingLimits::default().code_length(length);
        assert_eq!(
            Pairings::new(factory.fresh(), limits).unwrap_err(),
            PairingError::Refused(reason.to_owned()),
            "{length}"
        );
    }
    for length in [1, 32, 256] {
        let rig = Rig::new(factory, PairingLimits::default().code_length(length));
        let asked = rig.ask(None);
        assert_eq!(code_of(&asked).len(), usize::try_from(length).unwrap());
        rig.found(&ANA, &asked);
    }
}

fn wrong_codes_are_counted_by_person_and_address(factory: &dyn StoreFactory<PairingRecord>) {
    let limits = PairingLimits::default()
        .wrong_codes(3)
        .wrong_codes_address(5)
        .lasts_s(2000);
    let rig = Rig::new(factory, limits);
    let asked = rig.ask(None);
    let code = code_of(&asked);
    let here = ip("192.0.2.1");
    let find = |by: &Approver<'_>, from, code: &str| rig.pairings.find(by, from, code).unwrap();
    let found = |answer| matches!(answer, Lookup::Found(_));
    let refused_for = |seconds| Lookup::Refused {
        clears_in: Duration::from_secs(seconds),
    };

    assert_eq!(find(&ANA, here, WRONG), Lookup::NotFound);
    assert_eq!(find(&ANA, here, "no code at all"), Lookup::NotFound);
    // Right codes count for nothing.
    for _ in 0..5 {
        assert!(found(find(&ANA, here, code)));
    }
    assert_eq!(find(&ANA, here, WRONG), Lookup::NotFound);
    // The person, wherever they are.
    for from in [here, ip("192.0.2.2"), None] {
        assert_eq!(find(&ANA, from, code), refused_for(900));
    }

    // The address, at its own limit, whoever types there.
    assert!(found(find(&BOB, here, code)));
    for _ in 0..2 {
        assert_eq!(find(&BOB, here, WRONG), Lookup::NotFound);
    }
    let carol = Approver::Person("carol");
    for from in [here, ip("::ffff:192.0.2.1")] {
        assert_eq!(find(&BOB, from, code), refused_for(900));
        assert_eq!(find(&carol, from, code), refused_for(900));
    }
    // A lookup the address refused costs the person nothing: Bob has one try left.
    assert_eq!(find(&BOB, ip("192.0.2.4"), WRONG), Lookup::NotFound);
    assert_eq!(find(&BOB, ip("192.0.2.4"), code), refused_for(900));
    // One the person refused costs the address nothing: it still takes five.
    let there = ip("192.0.2.3");
    for _ in 0..8 {
        assert_eq!(find(&ANA, there, WRONG), refused_for(900));
    }
    let dan = Approver::Person("dan");
    for by in [&carol, &carol, &carol, &dan, &dan] {
        assert_eq!(find(by, there, WRONG), Lookup::NotFound);
    }
    assert_eq!(find(&dan, there, code), refused_for(900));
    // Ids are as they are written.
    assert!(found(find(&Approver::Person("Ana"), None, code)));

    rig.advance(899);
    assert_eq!(find(&ANA, here, code), refused_for(1));
    rig.advance(1);
    assert!(found(find(&ANA, here, code)));
}

fn one_persons_wrong_codes_leave_a_colleague_free(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let asked = rig.ask(None);
    let office = ip("192.0.2.1");
    for _ in 0..5 {
        assert_eq!(
            rig.pairings.find(&ANA, office, WRONG).unwrap(),
            Lookup::NotFound
        );
    }
    assert!(matches!(
        rig.pairings.find(&ANA, office, code_of(&asked)).unwrap(),
        Lookup::Refused { .. }
    ));
    assert_eq!(
        rig.pairings.find(&BOB, office, WRONG).unwrap(),
        Lookup::NotFound
    );
    assert!(matches!(
        rig.pairings.find(&BOB, office, code_of(&asked)).unwrap(),
        Lookup::Found(_)
    ));
}

fn an_ipv6_network_is_one_address(factory: &dyn StoreFactory<PairingRecord>) {
    let limits = PairingLimits::default()
        .wrong_codes_address(2)
        .per_address(2);
    let rig = Rig::new(factory, limits);
    let people = ["a", "b", "c"].map(Approver::Person);
    for (by, from) in people.iter().zip(["2001:db8::1", "2001:db8::2"]) {
        assert_eq!(
            rig.pairings.find(by, ip(from), WRONG).unwrap(),
            Lookup::NotFound
        );
    }
    assert!(matches!(
        rig.pairings
            .find(&people[2], ip("2001:db8::3"), WRONG)
            .unwrap(),
        Lookup::Refused { .. }
    ));
    assert_eq!(
        rig.pairings
            .find(&people[2], ip("2001:db8:0:1::1"), WRONG)
            .unwrap(),
        Lookup::NotFound
    );

    let first = rig.ask(ip("2001:db8::1"));
    let second = rig.ask(ip("2001:db8::2"));
    let elsewhere = rig.ask(ip("2001:db8:0:1::1"));
    let third = rig.ask(ip("2001:db8::3"));
    assert_eq!(rig.poll(&first), Polled::Gone);
    for held in [&second, &elsewhere, &third] {
        assert!(rig.waits(held));
    }
}

fn an_ipv6_48_is_one_address_for_waiting_most(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default().waiting_most(4));
    // The oldest of all, which would be the one to go if each /64 counted alone.
    let elsewhere = rig.ask(ip("192.0.2.1"));
    let mut mine = Vec::new();
    for subnet in 1..=12 {
        rig.advance(1);
        mine.push(rig.ask(ip(&format!("2001:db8:1:{subnet}::1"))));
        if subnet > 3 {
            assert_eq!(rig.poll(&mine[mine.len() - 4]), Polled::Gone);
        }
    }
    assert!(rig.waits(&elsewhere));
    assert!(mine[9..].iter().all(|asked| rig.waits(asked)));
    // A newcomer from elsewhere takes a place of the /48 too.
    rig.advance(1);
    let newcomer = rig.ask(ip("2001:db8:2::1"));
    assert_eq!(rig.poll(&mine[9]), Polled::Gone);
    assert!(rig.waits(&elsewhere) && rig.waits(&newcomer));
}

fn one_address_holds_only_its_own_places(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default().per_address(3));
    let here = ip("192.0.2.1");
    let other = rig.ask(ip("192.0.2.2"));
    let mut mine = Vec::new();
    for _ in 0..3 {
        rig.advance(1);
        mine.push(rig.ask(here));
    }
    assert!(mine.iter().all(|asked| rig.waits(asked)));

    rig.advance(1);
    mine.push(rig.ask(here));
    assert_eq!(rig.poll(&mine[0]), Polled::Gone);
    assert!(mine[1..].iter().all(|asked| rig.waits(asked)));
    assert!(rig.waits(&other));

    // One looked at is never the one to go.
    rig.found(&ANA, &mine[1]);
    rig.advance(1);
    mine.push(rig.ask(here));
    assert!(rig.waits(&mine[1]));
    assert_eq!(rig.poll(&mine[2]), Polled::Gone);

    for held in [&mine[3], &mine[4]] {
        rig.found(&ANA, held);
    }
    assert_eq!(
        rig.pairings.ask(device("tv", here)).unwrap(),
        Asking::Full {
            // The soonest of this address's own ends: made at +2, now at +5.
            again_in: Duration::from_secs(297),
        }
    );
    // Others are not refused with it.
    rig.ask(ip("192.0.2.3"));
    rig.ask(None);
}

fn the_address_with_the_most_loses_its_oldest(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default().waiting_most(4));
    let mut held = Vec::new();
    for address in ["192.0.2.2", "192.0.2.1", "192.0.2.1", "192.0.2.3"] {
        held.push(rig.ask(ip(address)));
        rig.advance(1);
    }
    assert!(held.iter().all(|asked| rig.waits(asked)));

    held.push(rig.ask(ip("192.0.2.4")));
    assert_eq!(rig.poll(&held[1]), Polled::Gone);
    for at in [0, 2, 3, 4] {
        assert!(rig.waits(&held[at]), "{at}");
    }

    // Each holds one now: the oldest of them goes.
    rig.advance(1);
    held.push(rig.ask(ip("192.0.2.5")));
    assert_eq!(rig.poll(&held[0]), Polled::Gone);
    for at in [2, 3, 4, 5] {
        assert!(rig.waits(&held[at]), "{at}");
    }

    // One looked at stays, and the next oldest goes.
    rig.found(&ANA, &held[2]);
    rig.advance(1);
    held.push(rig.ask(ip("192.0.2.6")));
    assert_eq!(rig.poll(&held[3]), Polled::Gone);
    assert!(rig.waits(&held[2]));
}

fn a_request_from_no_address_is_safe_for_its_first_minute(
    factory: &dyn StoreFactory<PairingRecord>,
) {
    let rig = Rig::new(factory, PairingLimits::default().waiting_most(3));
    let held = [rig.ask(None), rig.ask(None), rig.ask(None)];
    let full = |seconds| Asking::Full {
        again_in: Duration::from_secs(seconds),
    };
    let ask = || rig.pairings.ask(device("tv", None)).unwrap();
    assert_eq!(ask(), full(60));
    // A newcomer with an address pushes none of them out either.
    assert_eq!(
        rig.pairings.ask(device("tv", ip("192.0.2.1"))).unwrap(),
        full(60)
    );
    rig.advance(59);
    assert_eq!(ask(), full(1));
    assert!(held.iter().all(|asked| rig.waits(asked)));
    rig.advance(1);
    let newcomer = asked(ask());
    assert_eq!(rig.poll(&held[0]), Polled::Gone);
    for asked in [&held[1], &held[2], &newcomer] {
        assert!(rig.waits(asked));
    }
}

fn a_flood_of_addresses_leaves_the_young_of_no_address(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default().waiting_most(3));
    let unknown = [rig.ask(None), rig.ask(None)];
    let mut last = rig.ask(ip("192.0.2.1"));
    for host in 2..10 {
        let next = rig.ask(ip(&format!("192.0.2.{host}")));
        assert_eq!(rig.poll(&last), Polled::Gone);
        last = next;
    }
    assert!(unknown.iter().all(|asked| rig.waits(asked)));
    assert!(rig.waits(&last));
}

fn a_cancelled_request_holds_its_place_and_goes_first(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default().per_address(2));
    let here = ip("192.0.2.1");
    let first = rig.ask(here);
    rig.advance(1);
    let second = rig.ask(here);
    assert!(rig.pairings.cancel(&second.token).unwrap());
    let third = rig.ask(here);
    assert!(rig.waits(&first) && rig.waits(&third));
    assert_eq!(rig.table.get(id_of(&second)).unwrap(), None);
}

fn offers_are_neither_counted_nor_pushed_out(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(
        factory,
        PairingLimits::default().waiting_most(2).per_address(1),
    );
    let offered = rig.pairings.offer(&ANA).unwrap();
    rig.advance(1);
    let first = rig.ask(ip("192.0.2.1"));
    let second = rig.ask(ip("192.0.2.2"));
    assert!(rig.waits(&first) && rig.waits(&second));
    rig.ask(ip("192.0.2.3"));
    assert!(
        rig.pairings
            .take(&offered.offer, device("telephone", ip("192.0.2.1")))
            .unwrap()
            .is_some()
    );
}

fn take_offer(rig: &Rig, offered: &Offered) -> Option<Asked> {
    rig.pairings
        .take(&offered.offer, device("telephone", None))
        .unwrap()
}

fn offer_each_second(rig: &Rig) -> Offered {
    rig.advance(1);
    rig.pairings.offer(&ANA).unwrap()
}

fn one_more_offer_ends_the_persons_oldest(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default().per_address(3));
    let bobs = rig.pairings.offer(&BOB).unwrap();
    let mine: Vec<Offered> = (0..4).map(|_| offer_each_second(&rig)).collect();
    assert_eq!(rig.pairings.request(&ANA, &mine[0].id).unwrap(), None);
    assert!(take_offer(&rig, &mine[0]).is_none());
    for offered in &mine[1..] {
        assert_eq!(state(&rig, &ANA, &offered.id), Some(State::Waiting));
    }
    assert!(take_offer(&rig, &bobs).is_some());
}

fn offers_end_finished_first_then_unapproved_then_approved(
    factory: &dyn StoreFactory<PairingRecord>,
) {
    let rig = Rig::new(factory, PairingLimits::default().per_address(3));
    let approve = |offered: &Offered| {
        let asked = take_offer(&rig, offered).unwrap();
        let request = rig.pairings.request(&ANA, &offered.id).unwrap().unwrap();
        assert!(rig.pairings.approve(&ANA, &request).unwrap());
        asked
    };
    let held = |offered: &Offered| rig.table.get(&offered.id).unwrap().is_some();

    let approved_first = offer_each_second(&rig);
    let approved_device = approve(&approved_first);
    let waiting = offer_each_second(&rig);
    let denied = offer_each_second(&rig);
    let request = rig.pairings.request(&ANA, &denied.id).unwrap().unwrap();
    assert!(rig.pairings.deny(&ANA, &request).unwrap());

    // The finished one, though the newest.
    let next = offer_each_second(&rig);
    assert!(!held(&denied) && held(&approved_first) && held(&waiting));
    // Then the oldest nobody approved, though an approved one is older.
    let another = offer_each_second(&rig);
    assert!(!held(&waiting) && held(&approved_first) && held(&next));
    // Then the oldest approved: every one left is.
    approve(&next);
    approve(&another);
    let last = offer_each_second(&rig);
    assert!(!held(&approved_first));
    assert!(held(&next) && held(&another) && held(&last));
    assert_eq!(rig.poll(&approved_device), Polled::Gone);
}

fn withdrawn_offers_go_first_and_add_nothing(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default().per_address(2));
    let deny = |offered: &Offered| {
        let request = rig.pairings.request(&ANA, &offered.id).unwrap().unwrap();
        assert!(rig.pairings.deny(&ANA, &request).unwrap());
    };
    let oldest = offer_each_second(&rig);
    let withdrawn = offer_each_second(&rig);
    deny(&withdrawn);
    let newer = offer_each_second(&rig);
    assert_eq!(rig.pairings.request(&ANA, &withdrawn.id).unwrap(), None);
    assert_eq!(state(&rig, &ANA, &oldest.id), Some(State::Waiting));
    assert_eq!(state(&rig, &ANA, &newer.id), Some(State::Waiting));

    // Offers withdrawn, or taken and given up, in a loop fill nothing.
    for turn in 0..20 {
        let offered = offer_each_second(&rig);
        if turn % 2 == 0 {
            deny(&offered);
        } else {
            let asked = take_offer(&rig, &offered).unwrap();
            assert!(rig.pairings.cancel(&asked.token).unwrap());
        }
    }
    assert_eq!(rig.table.load().unwrap().records.len(), 2);
}

fn an_offer_taken_shows_which_device_took_it(factory: &dyn StoreFactory<PairingRecord>) {
    // Codes as long as a comparison code, so that looking one up could find it.
    let rig = Rig::new(factory, PairingLimits::default().code_length(4));
    let offered = rig.pairings.offer(&ANA).unwrap();
    let untaken = rig.pairings.request(&ANA, &offered.id).unwrap().unwrap();
    assert_eq!(untaken.compare, None);

    // Somebody who saw the offer takes it first, under the name of the person's telephone.
    let thief = device("Ana's telephone", ip("198.51.100.66"));
    let thief = rig.pairings.take(&offered.offer, thief).unwrap().unwrap();
    let own = device("Ana's telephone", ip("192.0.2.5"));
    assert!(rig.pairings.take(&offered.offer, own).unwrap().is_none());

    let compare = thief.compare.expect("a device that took an offer has one");
    assert_eq!(thief.code, None);
    assert_eq!(compare.as_str().len(), 4);
    assert!(
        compare
            .as_str()
            .bytes()
            .all(|byte| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&byte))
    );
    let shown = rig.pairings.request(&ANA, &offered.id).unwrap().unwrap();
    assert_eq!(shown.compare.as_ref(), Some(&compare));
    assert_eq!(shown.code, None);
    assert_eq!(
        rig.pairings.find(&ANA, None, compare.as_str()).unwrap(),
        Lookup::NotFound
    );

    let asked = rig.ask(None);
    assert_eq!(asked.compare, None);
    assert_eq!(rig.found(&ANA, &asked).compare, None);
}

fn a_credential_change_ends_the_devices_it_approved(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let sessions = sessions();
    let page = standing(&sessions, password("ana"));
    let by = Approver::Session(&page);
    let asked = rig.ask(None);
    let request = rig.found(&by, &asked);
    assert!(rig.pairings.approve(&by, &request).unwrap());
    let approval = approved(rig.pairings.poll(&asked.token, &sessions).unwrap());

    for which in [
        Which::Password,
        Which::Certificate { keep: None },
        Which::Certificate {
            keep: Some("sha256:kept"),
        },
        Which::Passkey(None),
        Which::Passkey(Some("credential")),
        Which::Code,
    ] {
        let Issued { token, .. } = sessions.issue(approval.signed_in.clone()).unwrap();
        sessions.end_all("ana", which).unwrap();
        assert!(
            matches!(sessions.check(&token).unwrap(), Checked::Gone),
            "the device outlives end_all({which:?})"
        );
    }
    // The one kept by name stays.
    let Issued {
        token,
        session: kept,
        ..
    } = sessions.issue(approval.signed_in).unwrap();
    sessions.end_all("ana", Which::EveryBut(&kept.id)).unwrap();
    assert!(matches!(
        sessions.check(&token).unwrap(),
        Checked::Stands(_)
    ));
}

fn what_one_person_looked_at_shelters_only_four(factory: &dyn StoreFactory<PairingRecord>) {
    let limits = PairingLimits::default().waiting_most(8).per_address(2);
    let rig = Rig::new(factory, limits);
    let mut held = Vec::new();
    for subnet in 0..4 {
        for host in 1..3 {
            rig.advance(1);
            let asked = rig.ask(ip(&format!("2001:db8:1:{subnet}::{host}")));
            rig.found(&ANA, &asked);
            held.push(asked);
        }
    }
    // The list is full of what one person looked at, and a stranger elsewhere still gets in.
    let stranger = rig.ask(ip("192.0.2.77"));
    assert!(rig.waits(&stranger));
    assert_eq!(rig.poll(&held[0]), Polled::Gone);
    assert!(held[1..].iter().all(|asked| rig.waits(asked)));
    // Each further one takes the oldest of those past the newest four.
    for host in 1..4 {
        rig.ask(ip(&format!("198.51.100.{host}")));
    }
    assert!(held[4..].iter().all(|asked| rig.waits(asked)));
}

fn a_neighbour_who_looks_keeps_nobody_out(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let shared = ip("192.0.2.1");
    for _ in 0..16 {
        let asked = rig.ask(shared);
        rig.found(&ANA, &asked);
    }
    let neighbour = rig.ask(shared);
    assert!(rig.waits(&neighbour));
}

fn a_cancelled_request_is_never_sheltered(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default().per_address(1));
    let here = ip("192.0.2.1");
    let asked = rig.ask(here);
    rig.found(&ANA, &asked);
    assert!(rig.pairings.cancel(&asked.token).unwrap());
    let again = rig.ask(here);
    assert!(rig.waits(&again));
}

fn an_id_alone_neither_shows_nor_approves_a_request(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let asked = rig.ask(ip("192.0.2.1"));
    let id = id_of(&asked);
    // Everything a page shows of the request, without its code.
    let guessed = Request {
        id: id.to_owned(),
        device: "television".to_owned(),
        address: ip("192.0.2.1"),
        code: None,
        compare: None,
        made: START,
        ends: START + 300,
        left_s: 300,
        state: State::Waiting,
    };
    let answers_nothing = |by: &Approver<'_>| {
        assert_eq!(rig.pairings.request(by, id).unwrap(), None);
        assert!(!rig.pairings.approve(by, &guessed).unwrap());
        assert!(!rig.pairings.deny(by, &guessed).unwrap());
        assert!(rig.waits(&asked));
    };
    answers_nothing(&BOB);

    let by_ana = rig.found(&ANA, &asked);
    answers_nothing(&BOB);
    assert_eq!(state(&rig, &ANA, id), Some(State::Waiting));

    // Whoever typed the code last answers it; typing it again takes it back.
    rig.found(&BOB, &asked);
    answers_nothing(&ANA);
    rig.found(&ANA, &asked);
    answers_nothing(&BOB);
    assert!(rig.pairings.approve(&ANA, &by_ana).unwrap());
}

fn finished_requests_count_against_the_bounds(factory: &dyn StoreFactory<PairingRecord>) {
    let limits = PairingLimits::default().waiting_most(4).per_address(2);
    let rig = Rig::new(factory, limits);
    let records = || {
        let held = rig.table.load().unwrap().records;
        let request = |record: &&PairingRecord| !record.key().contains(':');
        held.iter().filter(request).count()
    };
    for _ in 0..20 {
        let asked = rig.ask(ip("192.0.2.1"));
        let request = rig.found(&ANA, &asked);
        assert!(rig.pairings.deny(&ANA, &request).unwrap());
    }
    assert_eq!(records(), 2, "denied requests");
    for _ in 0..20 {
        let offered = rig.pairings.offer(&ANA).unwrap();
        take_offer(&rig, &offered).unwrap();
        let request = rig.pairings.request(&ANA, &offered.id).unwrap().unwrap();
        assert!(rig.pairings.approve(&ANA, &request).unwrap());
    }
    // The two denied requests, and as many offers as one person holds.
    assert_eq!(records(), 4, "approved offers");
}

fn a_finished_request_goes_first(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default().per_address(2));
    let here = ip("192.0.2.1");
    let waiting = rig.ask(here);
    rig.advance(1);
    let fetched = rig.ask(here);
    let request = rig.found(&ANA, &fetched);
    assert!(rig.pairings.approve(&ANA, &request).unwrap());
    approved(rig.poll(&fetched));
    rig.advance(1);
    let third = rig.ask(here);
    assert!(rig.waits(&waiting) && rig.waits(&third));
    assert!(!rig.pairings.signed_in(&fetched.token, "session").unwrap());

    // Also before those of the address holding the most.
    let rig = Rig::new(factory, PairingLimits::default().waiting_most(3));
    let busy = [rig.ask(here), rig.ask(here)];
    rig.advance(1);
    let done = rig.ask(ip("192.0.2.2"));
    let request = rig.found(&ANA, &done);
    assert!(rig.pairings.deny(&ANA, &request).unwrap());
    rig.ask(ip("192.0.2.3"));
    assert_eq!(rig.poll(&done), Polled::Gone);
    assert!(busy.iter().all(|asked| rig.waits(asked)));
}

fn an_approved_request_holds_a_place(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default().per_address(6));
    let here = ip("192.0.2.1");
    let approved_six: Vec<Asked> = (0..6)
        .map(|_| {
            rig.advance(1);
            let asked = rig.ask(here);
            let request = rig.found(&ANA, &asked);
            assert!(rig.pairings.approve(&ANA, &request).unwrap());
            asked
        })
        .collect();
    // The newest four of them stay: of the two older, one goes as any request would.
    rig.ask(here);
    assert_eq!(rig.poll(&approved_six[0]), Polled::Gone);
    for asked in &approved_six[1..] {
        approved(rig.poll(asked));
    }
}

fn a_clock_that_jumped_back_removes_no_request(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default().per_address(1));
    let here = ip("192.0.2.1");
    let asked = rig.ask(here);
    let request = rig.found(&ANA, &asked);
    assert!(rig.pairings.approve(&ANA, &request).unwrap());
    let offered = rig.pairings.offer(&ANA).unwrap();

    rig.advance(-61);
    // Neither of these takes the place of one from ahead, and nothing removes it.
    let meanwhile = rig.ask(here);
    rig.pairings.offer(&ANA).unwrap();
    rig.pairings.sweep().unwrap();
    rig.advance(61);

    assert!(rig.waits(&meanwhile));
    assert!(take_offer(&rig, &offered).is_some());
    approved(rig.poll(&asked));
}

fn a_record_more_than_a_day_ahead_is_removed(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    rig.ask(None);
    rig.advance(-86_400);
    assert_eq!(rig.pairings.sweep().unwrap(), 0);
    rig.advance(-1);
    assert_eq!(rig.pairings.sweep().unwrap(), 1);
}

fn a_name_shows_something_and_breaks_no_line(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let unseen = [
        ' ', '\u{3000}', '\u{00ad}', '\u{034f}', '\u{115f}', '\u{1160}', '\u{17b4}', '\u{17b5}',
        '\u{180b}', '\u{180f}', '\u{200b}', '\u{200d}', '\u{2060}', '\u{2064}', '\u{2800}',
        '\u{3164}', '\u{fe00}', '\u{fe0f}', '\u{feff}', '\u{ffa0}',
    ];
    for c in unseen {
        refused(rig.pairings.ask(device(&format!("{c}{c}"), None)));
    }
    refused(
        rig.pairings
            .ask(device(&unseen.iter().collect::<String>(), None)),
    );
    for name in [
        "tv\u{2028}Verified",
        "tv\u{2029}Verified",
        "tv\u{e0000}",
        "tv\u{e0041}",
        "tv\u{e007f}",
    ] {
        refused(rig.pairings.ask(device(name, None)));
    }
    // Joiners and selectors inside a name that shows something.
    for name in [
        "\u{1f469}\u{200d}\u{1f4bb}",
        "Ana's \u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467} tv",
        "\u{2764}\u{fe0f}",
        "tele\u{00ad}vision",
    ] {
        asked(rig.pairings.ask(device(name, None)).unwrap());
    }
}

fn a_fetched_request_is_not_shown_as_ended(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let asked = rig.ask(None);
    let request = rig.found(&ANA, &asked);
    assert!(rig.pairings.approve(&ANA, &request).unwrap());
    approved(rig.poll(&asked));
    // The host has not said it signed in, and a session may exist all the same.
    rig.advance(300);
    assert_eq!(state(&rig, &ANA, &request.id), Some(State::Fetched));
    assert_eq!(rig.poll(&asked), Polled::Gone);
    assert!(!rig.pairings.cancel(&asked.token).unwrap());
    assert!(!rig.pairings.deny(&ANA, &request).unwrap());
}

fn poll_and_signed_in_check_the_secret_and_not_only_the_id(
    factory: &dyn StoreFactory<PairingRecord>,
) {
    let rig = Rig::new(factory, PairingLimits::default());
    let asked = rig.ask(None);
    // The id is what the approving page is given.
    let forged = format!("{}.{}", id_of(&asked), "x".repeat(43));
    let poll = || rig.pairings.poll(&forged, &Always(true)).unwrap();
    assert_eq!(poll(), Polled::Gone);
    let request = rig.found(&ANA, &asked);
    assert!(rig.pairings.approve(&ANA, &request).unwrap());
    assert_eq!(poll(), Polled::Gone);
    approved(rig.poll(&asked));
    assert!(!rig.pairings.signed_in(&forged, "session").unwrap());
    assert_eq!(state(&rig, &ANA, &request.id), Some(State::Fetched));
    assert!(rig.pairings.signed_in(&asked.token, "session").unwrap());
}

fn only_the_approvers_own_session_stands(factory: &dyn StoreFactory<PairingRecord>) {
    let _rig = Rig::new(factory, PairingLimits::default());
    let sessions = sessions();
    let session = standing(&sessions, password("ana"));
    let id = Some(session.id());
    assert_eq!(sessions.stands("ana", id), Ok(true));
    assert_eq!(sessions.stands("eve", id), Ok(false));
    assert_eq!(sessions.stands("ana", None), Ok(false));
}

/// Answers yes after the clock has passed the request's end.
struct Slow(Arc<AtomicI64>);

impl Stands for Slow {
    fn stands(&self, _: &str, _: Option<&str>) -> Result<bool, PairingError> {
        self.0.fetch_add(300, Ordering::SeqCst);
        Ok(true)
    }
}

fn an_approval_is_not_handed_out_after_the_end(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let asked = rig.ask(None);
    let request = rig.found(&ANA, &asked);
    assert!(rig.pairings.approve(&ANA, &request).unwrap());
    let slow = Slow(rig.now.clone());
    assert_eq!(
        rig.pairings.poll(&asked.token, &slow).unwrap(),
        Polled::Gone
    );
    assert_eq!(state(&rig, &ANA, &request.id), Some(State::Ended));
}

fn an_offer_removes_what_ended(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    for _ in 0..3 {
        rig.ask(None);
    }
    rig.advance(300);
    rig.pairings.offer(&ANA).unwrap();
    assert_eq!(rig.table.load().unwrap().records.len(), 1);
}

fn a_record_from_the_future_is_not_there(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let asked = rig.ask(None);
    let offered = rig.pairings.offer(&ANA).unwrap();
    let request = rig.found(&ANA, &asked);
    let fetched = rig.ask(None);
    let other = rig.found(&ANA, &fetched);
    assert!(rig.pairings.approve(&ANA, &other).unwrap());
    approved(rig.poll(&fetched));

    rig.advance(-60);
    assert!(rig.waits(&asked));
    rig.advance(-1);
    assert_eq!(rig.poll(&asked), Polled::Gone);
    assert_eq!(rig.pairings.request(&ANA, &request.id).unwrap(), None);
    assert_eq!(
        rig.pairings.find(&ANA, None, code_of(&asked)).unwrap(),
        Lookup::NotFound
    );
    assert!(!rig.pairings.approve(&ANA, &request).unwrap());
    assert!(!rig.pairings.deny(&ANA, &request).unwrap());
    assert!(!rig.pairings.cancel(&asked.token).unwrap());
    assert!(!rig.pairings.signed_in(&fetched.token, "session").unwrap());
    assert!(
        rig.pairings
            .take(&offered.offer, device("tv", None))
            .unwrap()
            .is_none()
    );
    rig.advance(61);
    assert!(rig.waits(&asked));
    assert!(rig.pairings.signed_in(&fetched.token, "session").unwrap());
}

// What was settled keeps its state past the end, and its code still finds nothing.
fn a_settled_request_past_its_end_is_not_found(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let denied = rig.ask(None);
    let fetched = rig.ask(None);
    let request = rig.found(&ANA, &denied);
    assert!(rig.pairings.deny(&ANA, &request).unwrap());
    let request = rig.found(&ANA, &fetched);
    assert!(rig.pairings.approve(&ANA, &request).unwrap());
    approved(rig.poll(&fetched));
    // Whoever settled one still finds it while it lasts.
    rig.advance(299);
    assert_eq!(rig.found(&ANA, &denied).state, State::Denied);
    assert_eq!(rig.found(&ANA, &fetched).state, State::Fetched);
    rig.advance(1);
    for asked in [&denied, &fetched] {
        assert_eq!(
            rig.pairings.find(&ANA, None, code_of(asked)).unwrap(),
            Lookup::NotFound
        );
    }
}

fn an_ipv4_mapped_address_is_the_ipv4_one(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let asked = rig.ask(ip("::ffff:192.0.2.7"));
    let request = rig.found(&ANA, &asked);
    assert_eq!(request.address, ip("192.0.2.7"), "asked");

    let offered = rig.pairings.offer(&ANA).unwrap();
    let telephone = device("telephone", ip("::ffff:192.0.2.8"));
    assert!(
        rig.pairings
            .take(&offered.offer, telephone)
            .unwrap()
            .is_some()
    );
    let request = rig.pairings.request(&ANA, &offered.id).unwrap().unwrap();
    assert_eq!(request.address, ip("192.0.2.8"), "taken");
}

fn both_polls_of_a_refused_approval_hear_denied(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let asked = rig.ask(None);
    let request = rig.found(&ANA, &asked);
    assert!(rig.pairings.approve(&ANA, &request).unwrap());
    // Both read the approval before either writes: one writes the denial, the other loses.
    let gone = Together(Barrier::new(2), false);
    let polled: Vec<Polled> = thread::scope(|scope| {
        let threads: Vec<_> = (0..2)
            .map(|_| scope.spawn(|| rig.pairings.poll(&asked.token, &gone).unwrap()))
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect()
    });
    assert_eq!(polled, [Polled::Denied, Polled::Denied]);
}

fn sweep_removes_what_ended(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    rig.ask(None);
    rig.pairings.offer(&ANA).unwrap();
    assert_eq!(
        rig.pairings.find(&ANA, None, WRONG).unwrap(),
        Lookup::NotFound
    );
    assert_eq!(rig.pairings.sweep().unwrap(), 0);
    rig.advance(300);
    assert_eq!(rig.pairings.sweep().unwrap(), 2);
    rig.advance(599);
    assert_eq!(rig.pairings.sweep().unwrap(), 0);
    rig.advance(1);
    assert_eq!(rig.pairings.sweep().unwrap(), 1);
    assert!(rig.table.load().unwrap().records.is_empty());
}

fn the_table_holds_digests_and_debug_shows_no_secret(factory: &dyn StoreFactory<PairingRecord>) {
    let rig = Rig::new(factory, PairingLimits::default());
    let answer = rig.pairings.ask(device("television", None)).unwrap();
    let shown = format!("{answer:?}");
    let asked = asked(answer);
    let offered = rig.pairings.offer(&ANA).unwrap();
    let taken = rig
        .pairings
        .take(
            &rig.pairings.offer(&ANA).unwrap().offer,
            device("telephone", None),
        )
        .unwrap()
        .unwrap();
    let lookup = rig.pairings.find(&ANA, None, code_of(&asked)).unwrap();

    let secret = |text: &str| text.split_once('.').unwrap().1.to_owned();
    let secrets = [
        secret(&asked.token),
        secret(&taken.token),
        secret(&offered.offer),
        code_of(&asked).to_owned(),
    ];
    let records = rig.table.load().unwrap().records;
    let held = records
        .iter()
        .map(|record| serde_json::to_string(&Walked::new(record, Presentation::new())).unwrap())
        .collect::<String>();
    assert!(held.contains("television"), "the check reads the records");
    for secret in &secrets {
        assert!(!held.contains(secret.as_str()), "the table holds a secret");
    }

    let debug = format!(
        "{shown} {asked:?} {offered:?} {taken:?} {lookup:?} {:?} {records:?}",
        rig.pairings
    );
    let digests = secrets.iter().flat_map(|secret| {
        [
            "coqui-access-kit pairing token",
            "coqui-access-kit pairing offer",
            "coqui-access-kit pairing code",
        ]
        .map(|domain| coqui_access_kit::secret::hash(secret, Some(domain)))
    });
    for hidden in secrets.iter().cloned().chain(digests) {
        assert!(!debug.contains(&hidden), "Debug shows a secret: {debug}");
    }
}

/// Two hosts on one table, for what must hold between processes.
fn racing(first: &Pairings, second: &Pairings) {
    let pick = |at: usize| [first, second][at % 2];

    // One take per offer.
    for _ in 0..5 {
        let offered = first.offer(&ANA).unwrap();
        let start = Barrier::new(6);
        let taken = thread::scope(|scope| {
            let threads: Vec<_> = (0..6)
                .map(|at| {
                    let (start, offer) = (&start, &offered.offer);
                    scope.spawn(move || {
                        start.wait();
                        pick(at).take(offer, device("tv", None)).unwrap().is_some()
                    })
                })
                .collect();
            threads
                .into_iter()
                .filter_map(|thread| thread.join().unwrap().then_some(()))
                .count()
        });
        assert_eq!(taken, 1);
    }

    // One approval per request.
    for _ in 0..5 {
        let asked = asked(first.ask(device("tv", None)).unwrap());
        let requests = [found(first, &ANA, &asked), found(second, &ANA, &asked)];
        let start = Barrier::new(2);
        let approved_by: Vec<bool> = thread::scope(|scope| {
            let threads: Vec<_> = [(first, ANA), (second, ANA)]
                .into_iter()
                .zip(&requests)
                .map(|((pairings, by), request)| {
                    let start = &start;
                    scope.spawn(move || {
                        start.wait();
                        pairings.approve(&by, request).unwrap()
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect()
        });
        assert_eq!(approved_by.iter().filter(|done| **done).count(), 1);

        // One approval handed out, both polls having seen it waiting to be fetched.
        let together = Together(Barrier::new(2), true);
        let polled: Vec<Polled> = thread::scope(|scope| {
            let threads: Vec<_> = [first, second]
                .into_iter()
                .map(|pairings| {
                    let (together, token) = (&together, &asked.token);
                    scope.spawn(move || pairings.poll(token, together).unwrap())
                })
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect()
        });
        let handed: Vec<&Approved> = polled
            .iter()
            .filter_map(|polled| match polled {
                Polled::Approved(approved) => Some(approved),
                Polled::Gone => None,
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(handed.len(), 1, "an approval is handed out once");
        assert_eq!(handed[0].person, "ana");
    }
}

/// Limits under requests made at once, on hosts of their own.
fn racing_limits(open: &dyn Fn(&'static str, PairingLimits) -> [Pairings; 2]) {
    fn at_once<T: Send>(hosts: &[Pairings; 2], call: impl Fn(&Pairings) -> T + Sync) -> Vec<T> {
        let start = Barrier::new(12);
        thread::scope(|scope| {
            let threads: Vec<_> = (0..12)
                .map(|at| {
                    let (start, call) = (&start, &call);
                    scope.spawn(move || {
                        start.wait();
                        call(&hosts[at % 2])
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect()
        })
    }

    let hosts = open("test:race-all", PairingLimits::default().waiting_most(4));
    let answers = at_once(&hosts, |pairings| pairings.ask(device("tv", None)).unwrap());
    let held = answers
        .iter()
        .filter(|answer| matches!(answer, Asking::Asked(_)))
        .count();
    assert_eq!(held, 4, "waiting_most was passed");

    let hosts = open("test:race-address", PairingLimits::default().per_address(3));
    let answers = at_once(&hosts, |pairings| {
        asked(pairings.ask(device("tv", ip("192.0.2.1"))).unwrap())
    });
    let waiting = answers
        .iter()
        .filter(|asked| {
            matches!(
                hosts[0].poll(&asked.token, &Always(true)).unwrap(),
                Polled::Waiting { .. }
            )
        })
        .count();
    assert_eq!(waiting, 3, "per_address was passed");

    let hosts = open("test:race-offers", PairingLimits::default().per_address(3));
    let offers = at_once(&hosts, |pairings| pairings.offer(&ANA).unwrap());
    let held = offers
        .iter()
        .filter(|offered| hosts[0].request(&ANA, &offered.id).unwrap().is_some())
        .count();
    assert_eq!(held, 3, "the bound on offers was passed");

    let hosts = open("test:race-wrong", PairingLimits::default());
    let answers = at_once(&hosts, |pairings| {
        pairings.find(&ANA, ip("192.0.2.1"), WRONG).unwrap()
    });
    let looked = answers
        .iter()
        .filter(|answer| **answer == Lookup::NotFound)
        .count();
    assert_eq!(looked, 5, "wrong_codes was passed");

    let hosts = open(
        "test:race-wrong-address",
        PairingLimits::default().wrong_codes_address(4),
    );
    let next = AtomicUsize::new(0);
    let answers = at_once(&hosts, |pairings| {
        let person = format!("person-{}", next.fetch_add(1, Ordering::SeqCst));
        pairings
            .find(&Approver::Person(&person), ip("192.0.2.1"), WRONG)
            .unwrap()
    });
    let looked = answers
        .iter()
        .filter(|answer| **answer == Lookup::NotFound)
        .count();
    assert_eq!(looked, 4, "wrong_codes_address was passed");
}

macro_rules! pairing_tests {
    ([$(#[$attr:meta])*] $make:expr) => {
        pairing_tests! { @each [$(#[$attr])*] $make;
            a_device_asks_and_a_person_approves,
            a_fetch_just_before_the_end_may_still_be_reported,
            every_answer_says_how_many_seconds_are_left,
            an_offer_is_taken_once_and_approved,
            a_person_approves_only_for_themselves,
            approving_names_the_device_shown,
            after_deny_cancel_or_the_end_an_approval_does_nothing,
            the_approver_must_still_stand,
            who_may_approve,
            a_telephone_approves_the_next_television_and_it_does_not,
            a_device_name_is_checked,
            a_code_has_the_length_asked_for,
            wrong_codes_are_counted_by_person_and_address,
            one_persons_wrong_codes_leave_a_colleague_free,
            an_ipv6_network_is_one_address,
            an_ipv6_48_is_one_address_for_waiting_most,
            one_address_holds_only_its_own_places,
            the_address_with_the_most_loses_its_oldest,
            a_request_from_no_address_is_safe_for_its_first_minute,
            a_flood_of_addresses_leaves_the_young_of_no_address,
            a_cancelled_request_holds_its_place_and_goes_first,
            offers_are_neither_counted_nor_pushed_out,
            one_more_offer_ends_the_persons_oldest,
            offers_end_finished_first_then_unapproved_then_approved,
            withdrawn_offers_go_first_and_add_nothing,
            a_record_from_the_future_is_not_there,
            a_settled_request_past_its_end_is_not_found,
            an_ipv4_mapped_address_is_the_ipv4_one,
            both_polls_of_a_refused_approval_hear_denied,
            an_offer_taken_shows_which_device_took_it,
            a_credential_change_ends_the_devices_it_approved,
            what_one_person_looked_at_shelters_only_four,
            a_neighbour_who_looks_keeps_nobody_out,
            a_cancelled_request_is_never_sheltered,
            an_id_alone_neither_shows_nor_approves_a_request,
            finished_requests_count_against_the_bounds,
            a_finished_request_goes_first,
            an_approved_request_holds_a_place,
            a_clock_that_jumped_back_removes_no_request,
            a_record_more_than_a_day_ahead_is_removed,
            a_name_shows_something_and_breaks_no_line,
            a_fetched_request_is_not_shown_as_ended,
            poll_and_signed_in_check_the_secret_and_not_only_the_id,
            only_the_approvers_own_session_stands,
            an_approval_is_not_handed_out_after_the_end,
            an_offer_removes_what_ended,
            sweep_removes_what_ended,
            the_table_holds_digests_and_debug_shows_no_secret
        }
    };
    (@each $attrs:tt $make:expr; $($name:ident),*) => {
        $( pairing_tests! { @one $attrs $make; $name } )*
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
    use coqui_access_kit::table::{Mutate, Snapshot, SourceError, UpdateOne};

    use super::*;

    pairing_tests!([] MemoryFactory);

    fn two_hosts(limits: PairingLimits) -> [Pairings; 2] {
        let table: Arc<dyn Table<PairingRecord>> = Arc::new(MemoryTable::new());
        let now = Arc::new(AtomicI64::new(START));
        [open(table.clone(), limits, &now), open(table, limits, &now)]
    }

    #[test]
    fn requests_made_at_once_are_answered_once() {
        let [first, second] = two_hosts(PairingLimits::default());
        racing(&first, &second);
    }

    #[test]
    fn requests_made_at_once_pass_no_limit() {
        racing_limits(&|_, limits| two_hosts(limits));
    }

    #[test]
    fn a_failing_table_is_unavailable() {
        let table = Arc::new(CountingTable::<PairingRecord>::new(Arc::new(
            MemoryTable::new(),
        )));
        let now = Arc::new(AtomicI64::new(START));
        let pairings = open(table.clone(), PairingLimits::default(), &now);
        let asked = ask_one(&pairings);
        let approving = ask_one(&pairings);
        let offered = pairings.offer(&ANA).unwrap();
        let request = found(&pairings, &ANA, &asked);
        let other = found(&pairings, &ANA, &approving);
        assert!(pairings.approve(&ANA, &other).unwrap());

        for reads in [&table.fail_reads, &table.invalid_reads] {
            reads.store(true, Ordering::SeqCst);
            unavailable(pairings.ask(device("tv", None)));
            unavailable(pairings.offer(&ANA));
            unavailable(pairings.take(&offered.offer, device("tv", None)));
            unavailable(pairings.poll(&asked.token, &Always(true)));
            unavailable(pairings.signed_in(&asked.token, "s"));
            unavailable(pairings.cancel(&asked.token));
            unavailable(pairings.request(&ANA, &request.id));
            unavailable(pairings.approve(&ANA, &request));
            unavailable(pairings.deny(&ANA, &request));
            unavailable(pairings.sweep());
            // What could not be looked at is not counted as a wrong code.
            for _ in 0..10 {
                unavailable(pairings.find(&ANA, None, code_of(&asked)));
            }
            reads.store(false, Ordering::SeqCst);
        }

        table.refuse_writes.store(true, Ordering::SeqCst);
        unavailable(pairings.ask(device("tv", None)));
        unavailable(pairings.offer(&ANA));
        unavailable(pairings.take(&offered.offer, device("tv", None)));
        unavailable(pairings.cancel(&asked.token));
        unavailable(pairings.approve(&ANA, &request));
        unavailable(pairings.deny(&ANA, &request));
        unavailable(pairings.find(&ANA, None, code_of(&asked)));
        unavailable(pairings.poll(&approving.token, &Always(true)));
        // A request that waits is only read.
        assert!(matches!(
            pairings.poll(&asked.token, &Always(true)).unwrap(),
            Polled::Waiting { .. }
        ));
        table.refuse_writes.store(false, Ordering::SeqCst);

        approved(pairings.poll(&approving.token, &Always(true)).unwrap());
        assert!(
            pairings
                .take(&offered.offer, device("tv", None))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_text_that_is_no_id_reads_nothing() {
        let table = Arc::new(CountingTable::<PairingRecord>::new(Arc::new(
            MemoryTable::new(),
        )));
        let now = Arc::new(AtomicI64::new(START));
        let pairings = open(table.clone(), PairingLimits::default(), &now);
        table.fail_reads.store(true, Ordering::SeqCst);
        unavailable(pairings.request(&ANA, &"0".repeat(32)));
        for text in ["", "person:code:0123", &"0".repeat(33), &"g".repeat(32)] {
            assert_eq!(pairings.request(&ANA, text).unwrap(), None, "{text}");
        }
    }

    /// Once told to, runs the closure of an `update_one` twice, the second time on a record
    /// gone meanwhile, as a table does when another write overtook the first run.
    #[derive(Default)]
    struct Overtaken {
        inner: MemoryTable<PairingRecord>,
        now: AtomicBool,
    }

    impl Table<PairingRecord> for Overtaken {
        fn load(&self) -> Result<Snapshot<PairingRecord>, SourceError> {
            self.inner.load()
        }

        fn mutate(&self, make: &mut Mutate<'_, PairingRecord>) -> Result<(), SourceError> {
            self.inner.mutate(make)
        }

        fn update_one(
            &self,
            key: &str,
            make: &mut UpdateOne<'_, PairingRecord>,
        ) -> Result<(), SourceError> {
            if !self.now.load(Ordering::SeqCst) {
                return self.inner.update_one(key, make);
            }
            self.inner.update_one(key, &mut |current| {
                make(current)?;
                make(None)
            })
        }
    }

    #[test]
    fn a_write_run_again_answers_for_its_last_run() {
        let table = Arc::new(Overtaken::default());
        let now = Arc::new(AtomicI64::new(START));
        let pairings = open(table.clone(), PairingLimits::default(), &now);
        let asked = ask_one(&pairings);
        let request = found(&pairings, &ANA, &asked);

        table.now.store(true, Ordering::SeqCst);
        assert!(!pairings.approve(&ANA, &request).unwrap());
        assert!(!pairings.cancel(&asked.token).unwrap());
        table.now.store(false, Ordering::SeqCst);
        assert!(matches!(
            pairings.poll(&asked.token, &Always(true)).unwrap(),
            Polled::Waiting { .. }
        ));
    }

    fn ask_one(pairings: &Pairings) -> Asked {
        asked(pairings.ask(device("tv", None)).unwrap())
    }
}

#[cfg(feature = "db-sqlite")]
mod db {
    use std::borrow::Cow;

    use coqui_access::guatiao::{FromValue, ToValue};
    use support::db::DbFactory;

    use super::*;

    const KIND: &str = "test:corrupt";

    /// A record a `PairingRecord` does not read as.
    #[derive(Debug, Clone, ToValue, FromValue)]
    #[map(crate = ::coqui_access::guatiao)]
    struct Corrupt {
        key: String,
        held: String,
    }

    impl Keyed for Corrupt {
        fn key(&self) -> Cow<'_, str> {
            Cow::Borrowed(&self.key)
        }
    }

    fn two_hosts(db: &DbFactory, kind: &'static str, limits: PairingLimits) -> [Pairings; 2] {
        let now = Arc::new(AtomicI64::new(START));
        [db.tables.clone(), db.open_another()]
            .map(|tables| open(Arc::new(tables.table::<PairingRecord>(kind)), limits, &now))
    }

    fn requests_made_at_once(db: &DbFactory) {
        let [first, second] = two_hosts(db, "test:race", PairingLimits::default());
        racing(&first, &second);
        racing_limits(&|kind, limits| two_hosts(db, kind, limits));
    }

    fn an_unreadable_record_is_unavailable(db: &DbFactory) {
        let now = Arc::new(AtomicI64::new(START));
        let table = Arc::new(db.tables.table::<PairingRecord>(KIND));
        let pairings = open(table, PairingLimits::default(), &now);
        let bad = asked(pairings.ask(device("tv", None)).unwrap());
        let good = asked(pairings.ask(device("tv", None)).unwrap());
        let offered = pairings.offer(&ANA).unwrap();
        let request = found(&pairings, &ANA, &bad);

        let corrupt = db.tables.table::<Corrupt>(KIND);
        for key in [id_of(&bad), offered.id.as_str()] {
            corrupt
                .replace(Corrupt {
                    key: key.to_owned(),
                    held: "not a request".to_owned(),
                })
                .unwrap();
        }

        unavailable(pairings.poll(&bad.token, &Always(true)));
        unavailable(pairings.signed_in(&bad.token, "s"));
        unavailable(pairings.cancel(&bad.token));
        unavailable(pairings.request(&ANA, &request.id));
        unavailable(pairings.approve(&ANA, &request));
        unavailable(pairings.deny(&ANA, &request));
        unavailable(pairings.take(&offered.offer, device("tv", None)));
        // The request cannot be approved any more, so its code is a wrong one.
        assert_eq!(
            pairings.find(&ANA, None, code_of(&bad)).unwrap(),
            Lookup::NotFound
        );
        found(&pairings, &ANA, &good);
        asked(pairings.ask(device("tv", None)).unwrap());
    }

    fn an_unreadable_request_leaves_wrong_codes_counted(db: &DbFactory) {
        let now = Arc::new(AtomicI64::new(START));
        let table = Arc::new(db.tables.table::<PairingRecord>(KIND));
        let pairings = open(table, PairingLimits::default(), &now);
        db.tables
            .table::<Corrupt>(KIND)
            .replace(Corrupt {
                key: "0".repeat(32),
                held: "not a request".to_owned(),
            })
            .unwrap();
        let target = asked(pairings.ask(device("tv", None)).unwrap());
        // As the table would be read for it, and not the request's own.
        let other = if code_of(&target).starts_with('0') {
            '1'
        } else {
            '0'
        };
        let wrong = format!("{other}{}", &code_of(&target)[1..]);
        for _ in 0..5 {
            assert_eq!(
                pairings.find(&ANA, ip("192.0.2.1"), &wrong).unwrap(),
                Lookup::NotFound
            );
        }
        assert!(matches!(
            pairings
                .find(&ANA, ip("192.0.2.1"), code_of(&target))
                .unwrap(),
            Lookup::Refused { .. }
        ));
    }

    pairing_tests!([] DbFactory::sqlite("pairing_test", "pairing.db", "test:pairing"));

    fn sqlite() -> DbFactory {
        DbFactory::sqlite("pairing_test", "pairing.db", "test:pairing")
    }

    #[test]
    fn requests_made_at_once_sqlite() {
        requests_made_at_once(&sqlite());
    }

    #[test]
    fn an_unreadable_record_is_unavailable_sqlite() {
        an_unreadable_record_is_unavailable(&sqlite());
    }

    #[test]
    fn an_unreadable_request_leaves_wrong_codes_counted_sqlite() {
        an_unreadable_request_leaves_wrong_codes_counted(&sqlite());
    }

    mod postgres {
        use super::*;

        pairing_tests!(
            [#[ignore = "PostgreSQL: set COQUI_ACCESS_TEST_POSTGRES_URL and pass --ignored"]]
            DbFactory::postgres("pairing_test", "test:pairing")
        );

        fn postgres() -> DbFactory {
            DbFactory::postgres("pairing_test", "test:pairing")
        }

        #[test]
        #[ignore = "PostgreSQL: set COQUI_ACCESS_TEST_POSTGRES_URL and pass --ignored"]
        fn requests_made_at_once_postgres() {
            requests_made_at_once(&postgres());
        }

        #[test]
        #[ignore = "PostgreSQL: set COQUI_ACCESS_TEST_POSTGRES_URL and pass --ignored"]
        fn an_unreadable_record_is_unavailable_postgres() {
            an_unreadable_record_is_unavailable(&postgres());
        }

        #[test]
        #[ignore = "PostgreSQL: set COQUI_ACCESS_TEST_POSTGRES_URL and pass --ignored"]
        fn an_unreadable_request_leaves_wrong_codes_counted_postgres() {
            an_unreadable_request_leaves_wrong_codes_counted(&postgres());
        }
    }
}
