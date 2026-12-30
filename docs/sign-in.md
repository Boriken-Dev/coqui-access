# Sign-in policy

The `coqui_sign_in_policy` kind decides which methods a sign-in may use, from where and how
it is made, and what a sign-in still needs once a step has passed. A deployment writes the
policy as data (the `coqui_signin_rules` provider, below) or supplies a provider of its own, in
any language Guatiao loads. This page is the contract a consumer (a web portal, an API
gateway) follows so that every consumer behaves alike; the shared vectors under
`crates/coqui-access-signin/vectors/` prove it.

## Words

| Group | Words |
| --- | --- |
| Methods | `password`, `certificate`, `proxy`, `key`, `totp`, `recovery_code`, `passkey`, `approved` |
| Purposes | `sign_in`, `resume` (a session that exists is checked again; `done` holds the steps it was opened with), `enrol` (a signed-in person sets up a second step of their own), `enrol_first` (a sign-in that has passed some steps, with no session yet, asks to set up the step it is waiting for) |
| Clients | `browser`, `app`, `api` |

`totp` and `recovery_code` check a code against an account an earlier step already named, so a
policy never offers them before one has (`coqui_access::methods::NEEDS_ACCOUNT`). `passkey` names its own
account and is offered from the start. `approved` is the step of a device that a signed-in person
approved from another one ([Signing a device in](pairing.md)): nobody types it, so a sign-in page has
no field for it. A policy may use method words of its own.

## What the consumer asks

The consumer builds a `SignInContext` and calls `decide`:

| Field | Meaning |
| --- | --- |
| `purpose` | One of the purposes above. |
| `done` | The steps already passed, each `{ method, provider, person }`: the provider is the id that accepted it and the person the `Person::id` it named. Empty before the first. |
| `address` | The client's IP address as the consumer determined it, text, no port. **`None` when it could not be determined, never `0.0.0.0` or another placeholder.** |
| `client`, `service` | The kind of client, and the consumer's own word for what is signed in to (`portal`, `pages`). `client` comes from how the consumer serves the request (the endpoint or listener it arrived on), never from anything the client says about itself; a consumer that sets it so says so with `attributes.client_verified = true` (`SignInContext::with_verified_client`), and one that cannot leaves that out. See [A client kind is a claim unless verified](#a-client-kind-is-a-claim-unless-verified). |
| `time_unix` | When it is asked. |
| `person` | Who the passed steps named, once one did. |
| `attributes` | Anything else the consumer says; a policy reads what it knows. |

The answer is a `SignInDecision`: `complete` (the steps passed are enough), `methods` (what may
be presented next, each `{ method, providers }`, an empty `providers` meaning any provider that
takes the method), and `rule`, the name of the rule that decided, for a log.

`decide` returns `Err` when it could not find out. The consumer then offers nothing and refuses;
it never falls back to allowing.

### Determining the address

The address is the peer of the connection, or, when the connection comes from a proxy the
consumer trusts by address, the address that proxy reports (the first untrusted hop of a
forwarding header, read from the right). If the header is missing, malformed, or every hop is
trusted, the address is unknown: pass `None`. A proxy inside a trusted network must not make
every client look like it is inside it.

## The contract

1. **The page's offer** is `decide` with `done = []` and no `person`. The consumer shows exactly
   those methods and no others.
2. **A presented method is decided again on its own request.** The consumer calls `decide`
   again, with the sign-in's pending state if any, and a method that is not offered is
   answered `403` ("not accepted from here"): no authenticator is asked and no throttle counts it.
3. **Only the offered providers are asked**, in the order the offer lists them; an empty list
   is every provider that takes the method, in the consumer's own order.
4. **A valid factor resolves to a person, and the policy decides again with that person.**
   `complete` opens the session, recording the steps passed. An offer opens a *pending* sign-in:
   kept on the server, short-lived, bound to the browser that began it, with a cap on tries
   of its own. No methods and not complete is refused exactly as a wrong password is (counted
   by the same throttle, the same answer, so nothing tells a wrong password from a policy
   refusal). **Wrong codes of a second factor are counted per `Person::id`**, whatever the
   address and whichever pending sign-in they were given to, and the count outlives the pending
   sign-in: a consumer that counts only per address, or only per pending sign-in, lets a guesser
   start over. After a few, further second-factor attempts for that person are refused without
   asking the authenticator. **The count decays**: it is forgotten after a quiet period the
   consumer sets (the stand-in consumer of the vectors uses 15 minutes), so a refusal is never
   forever and a person is not locked out for good by someone else's guesses. Reaching a code
   needs the first factor, so this guards a person whose password is already known; a throttle
   per address does not stop an attacker who spreads over many addresses, which is why the count
   is per person. The price is that anyone with the password can hold that person's second step
   shut for as long as they keep failing. (`coqui_access_totp` also delays an account under
   wrong codes by itself, and that delay decays too; it is a second line, not a replacement.)
5. **The next factor must name the same person** (`Person::id`). A one-time code is presented
   with `name` set to that id. A factor that names someone else fails. The consumer records the
   person in each `Factor`, and a policy refuses steps that name different people.
6. **A session is decided again when it resumes**, with `purpose = resume` and the steps it was
   opened with, wherever the consumer re-checks it (a token renewal, a page load, a new channel
   on an open session). The person is looked up again at resume, so an account that has been
   removed, disabled or moved to other groups is decided as it is now, not as it was at
   sign-in. A session that is no longer `complete` ends, and the page asks again.

### Throttling before anyone is named

When `password` (or any method that names the person only when it succeeds) is offered before
anyone is named, nothing yet says whose account a guess is against. The consumer therefore
throttles those attempts **per client address and per account name together** (and per address
alone), not per address only, so that one address cannot try every name and many addresses
cannot all try one name without the account's own count rising. The policy cannot do this: it
sees the context, not the attempts.

The answer to the page is `{"methods": [...]}`, and `{"step": "next", "methods": [...]}` while a
sign-in is pending.

## Between the steps of a sign-in

When the first factor passes and the sign-in policy offers more steps, `coqui_access_kit::flow::Flow`
holds the waiting sign-in in a `Table<WaitingRecord>` under the token's digest (domain `"flow"`),
and a browser carries the token in a `SessionCookie::new("__Host-app-pending")` cookie (with
`own_page` on each step). When the policy is satisfied, `Next::Complete { who, .. }` hands
`who` directly to `Sessions::issue`.

> **Ask the throttle before counting a try on the sign-in.** A request held off by
> `Throttle::begin_step` is checked by nobody and must not consume a try of the waiting sign-in.
> If `begin_try` then finds the sign-in ended, give the throttle attempt back (`not_judged`). If
> the authenticator fails to answer, give both back with `not_judged` and tell the caller to
> try again.

> **A directory or policy that cannot answer is "try again", never "start again".** Keep the
> sign-in waiting; a dropped `Stepped` leaves the try counted without ending the sign-in.

```rust
use std::time::Duration;

use coqui_access::{
    Attempt, Authenticator, Directory, Factor, Lookup, Offer, Person, SignInContext, SignInPolicy,
    Verdict, methods, purposes,
};
use coqui_access_kit::Throttle;
use coqui_access_kit::cookie::{SessionCookie, own_page};
use coqui_access_kit::flow::{
    Flow, FlowError, FlowLimits, Found, Marks, Next, OtherPerson, SignedIn, Tried,
};
use coqui_access_kit::session::{SessionError, SessionLimits, Sessions};

struct Gate<'a> {
    flow: &'a Flow,
    sessions: &'a Sessions,
    throttle: &'a Throttle,
    session_cookie: &'a SessionCookie,
    pending_cookie: &'a SessionCookie,
    directory: &'a dyn Directory,
    policy: &'a dyn SignInPolicy,
    authenticator: &'a dyn Authenticator,
    provider_id: &'a str,
}

enum StepOutcome {
    SignedIn(String),
    Next {
        pending_cookie: String,
        methods: Vec<Offer>,
        ends: i64,
    },
    Refused,
    StartAgain,
    TryAgain,
}

enum StepError {
    Flow(FlowError),
    Session(SessionError),
}

impl From<FlowError> for StepError {
    fn from(error: FlowError) -> Self {
        Self::Flow(error)
    }
}

impl From<OtherPerson> for StepError {
    fn from(error: OtherPerson) -> Self {
        Self::Flow(error.into())
    }
}

impl From<SessionError> for StepError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

fn first_step(
    gate: &Gate<'_>,
    person: Person,
    factor: Factor,
    marks: Marks,
    base: SignInContext,
) -> Result<StepOutcome, StepError> {
    let signed_in = SignedIn::new(&person.id, vec![factor])
        .name(&person.name)
        .marks(marks);
    let step = gate.flow.first("sign_in", signed_in)?;
    let Ok(decision) = gate.policy.decide(step.context(person, base)) else {
        return Ok(StepOutcome::TryAgain);
    };
    match gate.flow.settle(step, &decision)? {
        Next::Complete { who, note: _ } => {
            let token = gate.sessions.issue(who)?.token;
            let lasts = Duration::from_secs(SessionLimits::DEFAULT.lasts_s.unwrap_or(0));
            Ok(StepOutcome::SignedIn(
                gate.session_cookie.set(&token, lasts),
            ))
        }
        Next::More {
            token,
            offers,
            ends,
        } => {
            let lasts = Duration::from_secs(FlowLimits::DEFAULT.lasts_s);
            Ok(StepOutcome::Next {
                pending_cookie: gate.pending_cookie.set(&token, lasts),
                methods: offers,
                ends,
            })
        }
        Next::Refused | Next::Ended | Next::Again(_) => Ok(StepOutcome::Refused),
    }
}

fn later_step(
    gate: &Gate<'_>,
    headers: &[(&str, &[u8])],
    code: &str,
    base: SignInContext,
) -> Result<StepOutcome, StepError> {
    if !own_page(headers, &["https://portal.example"]) {
        return Ok(StepOutcome::Refused);
    }
    let Some(token) = gate.pending_cookie.read(headers) else {
        return Ok(StepOutcome::StartAgain);
    };
    let Found::Waits(waiting) = gate.flow.find("sign_in", token)? else {
        return Ok(StepOutcome::StartAgain);
    };
    let Ok(found) = gate.directory.lookup(Lookup {
        by: "id".to_owned(),
        value: waiting.who().person.clone(),
        ..Lookup::default()
    }) else {
        return Ok(StepOutcome::TryAgain);
    };
    let Some(person) = found else {
        return Ok(StepOutcome::StartAgain);
    };
    let base = SignInContext {
        purpose: purposes::SIGN_IN.to_owned(),
        ..base
    };
    let Ok(decision) = gate
        .policy
        .decide(waiting.context(person.clone(), base.clone()))
    else {
        return Ok(StepOutcome::TryAgain);
    };
    if !decision
        .methods
        .iter()
        .any(|offer| offer.method == methods::TOTP)
    {
        return Ok(StepOutcome::Refused);
    }
    let Ok(attempt) = gate.throttle.begin_step(&person.id) else {
        return Ok(StepOutcome::TryAgain);
    };
    let trying = match gate.flow.begin_try(waiting) {
        Ok(Tried::Held(trying)) => trying,
        Ok(Tried::Ended) => {
            gate.throttle.not_judged(attempt);
            return Ok(StepOutcome::StartAgain);
        }
        Err(error) => {
            gate.throttle.not_judged(attempt);
            return Err(error.into());
        }
    };
    let verdict = gate.authenticator.authenticate(Attempt {
        name: Some(person.id.clone()),
        secret: Some(code.to_owned()),
        method: Some(methods::TOTP.to_owned()),
        ..Attempt::default()
    });
    let factor = match verdict {
        Err(_) => {
            gate.throttle.not_judged(attempt);
            gate.flow.not_judged(trying)?;
            return Ok(StepOutcome::TryAgain);
        }
        // Right, and for this person: a code of somebody else's is a wrong one.
        Ok(Verdict::Valid(named)) if named.by == "id" && named.value == person.id => {
            gate.throttle.succeeded(attempt);
            Factor {
                method: methods::TOTP.to_owned(),
                provider: Some(gate.provider_id.to_owned()),
                person: Some(named.value),
            }
        }
        Ok(_) => return Ok(StepOutcome::Refused),
    };
    let mut step = trying.pass(factor, Marks::default())?;
    loop {
        let Ok(decision) = gate
            .policy
            .decide(step.context(person.clone(), base.clone()))
        else {
            return Ok(StepOutcome::TryAgain);
        };
        match gate.flow.settle(step, &decision)? {
            Next::Complete { who, note: _ } => {
                let session_token = gate.sessions.issue(who)?.token;
                let lasts = Duration::from_secs(SessionLimits::DEFAULT.lasts_s.unwrap_or(0));
                return Ok(StepOutcome::SignedIn(
                    gate.session_cookie.set(&session_token, lasts),
                ));
            }
            Next::More {
                token,
                offers,
                ends,
            } => {
                let lasts = Duration::from_secs(FlowLimits::DEFAULT.lasts_s);
                return Ok(StepOutcome::Next {
                    pending_cookie: gate.pending_cookie.set(&token, lasts),
                    methods: offers,
                    ends,
                });
            }
            Next::Again(merged) => step = merged,
            Next::Refused | Next::Ended => return Ok(StepOutcome::StartAgain),
        }
    }
}
```

## After a sign-in: sessions

Once `decide` returns `complete: true`, the consumer records the standing session with
`coqui_access_kit::session::Sessions` and, for browsers, sets a session cookie with
`coqui_access_kit::cookie::SessionCookie`.

> **A session that stands is not yet a sign-in that stands.** `Sessions::check` and
> `Sessions::standing` answer only that the session was issued, has not ended and has not run
> out. Every request still looks the person up again and asks the sign-in policy again through
> `StandingSession::resume`.

> **Never call `Sessions::standing(id)` with an identifier a request merely claims.** `standing`
> skips checking the token's secret and is only for a host that already proved who asks—for
> example, a verified bearer of the host's own naming the session id, or an open stream that
> already authenticated when it opened.

> **`Sessions::check` never writes.** A host that never calls `Sessions::touch` when
> `StandingSession::is_due()` returns `true` keeps the session alive in the current process,
> but another process sharing the table—or the same process after a restart—ends it at
> `idle_s`. Call `touch` off the request thread so requests never wait on a table write.

> **A host that holds streams open closes those of sessions that ended.** `Sessions::issue` answers, in
> `Issued::ended`, the sessions `per_person` ended to make room for the new one; `Sessions::gone(ids)` says
> which of the ids the host holds streams for no longer stand, for any reason, in one read of the table.
> `Issued::trim_error` is set when older sessions could not be removed: the sign-in stands all the same.

> **A shorter `lasts_s` reaches sessions already issued**: each ends at the earlier of its recorded end and
> its issue plus the lifetime now set. A longer one lengthens none past the end it was recorded with.

> **A certificate is checked again only as it was accepted.** A certificate step passes by a pin
> of its fingerprint, a pin of its public key, or a certificate authority. A host that checks a
> session again by asking its directory about the fingerprint alone (after a restart, say) can
> only do so for the first: it sets `Marks::certificate_pinned(true)` at sign-in when it found the
> fingerprint pinned then, `false` otherwise, and asks again only for `Some(true)`.

> **Browser cookie requests need `own_page` on mutations and WebSockets.** A browser sends its
> cookie even from another site's page, so check `coqui_access_kit::cookie::own_page` before
> changing state or opening a stream from a cookie. Pass only origins the host vouches for (its
> configured origin, or one built from `Host` after checking it against the host's own list),
> never an unchecked `Host` header. A bearer token needs none of this.

> **With no TLS, the cookie is another one.** A browser drops a `Secure` cookie from a plain HTTP
> server, so such a host makes its cookie with `SessionCookie::over_plain_http`, under a name with
> no `__Host-` or `__Secure-` prefix, and gives `own_page` its `http://host:port`. That gives up the
> transport: anybody on the network can read the token and replay it.
>
> A host reached both ways holds two cookies, `SessionCookie::new("__Secure-app")` and
> `SessionCookie::over_plain_http("app")`, each with its `path`, and for each request uses only the
> one for how the browser sent it: a believed proxy's scheme where it gave one
> (`coqui_access_claims::forwarded`), else the connection's own. Neither name is read as the other,
> so a cookie set over plain HTTP is not taken on a TLS request. The token itself is not tied to
> either: read off the plain network, it opens its session over TLS too.

```rust
use std::sync::Arc;
use std::time::Duration;

use coqui_access::{Directory, Factor, Lookup, Person, SignInPolicy};
use coqui_access_kit::cookie::{SessionCookie, own_page};
use coqui_access_kit::session::{
    Checked, Marks, SessionError, SessionLimits, Sessions, SignedIn,
};

fn after_sign_in(
    sessions: &Arc<Sessions>,
    cookie: &SessionCookie,
    person: &Person,
    steps: Vec<Factor>,
    marks: Marks,
) -> Result<String, SessionError> {
    let signed_in = SignedIn::new(&person.id, steps)
        .name(&person.name)
        .marks(marks);
    let token = sessions.issue(signed_in)?.token;
    let lasts = Duration::from_secs(SessionLimits::DEFAULT.lasts_s.unwrap_or(0));
    Ok(cookie.set(&token, lasts))
}

fn handle_request(
    sessions: &Arc<Sessions>,
    cookie: &SessionCookie,
    directory: &dyn Directory,
    policy: &dyn SignInPolicy,
    headers: &[(&str, &[u8])],
    mutates_state: bool,
) -> Result<Option<Person>, SessionError> {
    if mutates_state && !own_page(headers, &["https://portal.example"]) {
        return Ok(None);
    }
    let Some(token) = cookie.read(headers) else {
        return Ok(None);
    };
    let Checked::Stands(standing) = sessions.check(token)? else {
        return Ok(None);
    };
    // A directory that cannot answer is not a person who is gone.
    let found = directory
        .lookup(Lookup {
            by: "id".to_owned(),
            value: standing.person().to_owned(),
            ..Lookup::default()
        })
        .map_err(|_| SessionError::Unavailable("the directory did not answer".to_owned()))?;
    let Some(person) = found else {
        return Ok(None);
    };
    let Ok(decision) = policy.decide(standing.resume(person.clone())) else {
        return Err(SessionError::Unavailable(
            "policy could not decide".to_owned(),
        ));
    };
    if !decision.complete {
        return Ok(None);
    }
    if standing.is_due() {
        let sessions = Arc::clone(sessions);
        let id = standing.id().to_owned();
        let account = standing.person().to_owned();
        std::thread::spawn(move || {
            let _ = sessions.touch(&id, &account);
        });
    }
    Ok(Some(person))
}

fn sign_out(
    sessions: &Sessions,
    cookie: &SessionCookie,
    headers: &[(&str, &[u8])],
) -> Result<String, SessionError> {
    if let Some(token) = cookie.read(headers) {
        let _ = sessions.end(token)?;
    }
    Ok(cookie.clear())
}
```

## What a sign-in page asks first

The first request of a sign-in page asks what may be used now, and a page loaded again in the middle of
a sign-in asks it again. `coqui_access_signin::Offered` is the answer, with its meaning the same for every
host (each keeps its routes, status codes and wire format):

- `Offered::first(&decision, usable)` for a sign-in that begins, `Offered::next(&offers, ends, now, usable)` for the
  `Next::More` of a sign-in that waits. `methods` are the decision's, once each, in its order, without what `usable`
  refuses (a passkey on a host that has none). `next` says a sign-in waits; `ends_in_s` is the seconds left, never
  negative.
- `setup(enrolment, may_enrol_first)`, while a one-time code is offered: `allowed` when the person has none and may set
  one up now, `administrator` when they have none and may not, or an administrator took it away. A person who has one,
  or whose state cannot be told, is told nothing.
- `certificate(Some(false))` when the host can tell that the request carried none.

```json
{"methods":["totp"],"next":true,"ends_in_s":30,"setup":"allowed","certificate":true}
```

A refused step is one `Refusal` word: `failed`, `ended`, `not_offered`, `too_many_attempts`, `unavailable`,
`no_certificate`, `certificate_expired`, `certificate_not_enrolled`, `disabled`.

- **`failed` is one answer** for a wrong password, a wrong code, an unknown name and somebody else's credential, so
  the answer never tells which name exists.
- **`disabled` comes only after a right credential**, so it says nothing to someone who does not hold one.
- `ended`: the waiting sign-in is gone; begin again. `unavailable`: try again, and keep the step.

## What a sign-in answers

A host that answers in this shape is read by a ready client. The first question and every step answer one of
three things (`coqui_access_signin::SignInReply`), a map tagged by `kind`; the routes, status codes and wire
format stay the host's.

| `kind` | When | Beside it |
| --- | --- | --- |
| `done` | Signed in; also the first question when somebody already is. | `data`: the host's own, any value, left out when there is none. |
| `more` | A first step (`next` false) or a sign-in that waits. | `Offered`'s fields, and `token` for a host that does not keep the waiting sign-in itself. |
| `refused` | Not accepted, or cannot be answered now. | `reason`, `ended`, and `again_in_s` when there is a wait. |

```json
{"kind":"done","data":{"session":"…"}}
{"kind":"more","methods":["password"],"next":false}
{"kind":"more","methods":["totp"],"next":true,"ends_in_s":300,"token":"…"}
{"kind":"refused","reason":"failed","ended":false}
{"kind":"refused","reason":"too_many_attempts","ended":true,"again_in_s":30}
```

- `reason` is a `Refusal` word above or one of the host's own; a client keeps a word it does not know.
- `ended` says the waiting sign-in went with the refusal. `again_in_s` says how long to wait, for too many
  attempts and for a busy server alike. Both can be true of one answer: the last try was spent, and the next
  sign-in has to wait.
- **A later step is the waiting person's.** The host takes the person from `Waiting::who()`, whatever the method, and
  never from the request: a password that follows another step is checked for that person, and a name sent with it
  means nothing. A step that names its own person, as a certificate and a passkey do, is held to the same one by
  `Trying::pass`. So a client sends a name with a first step only.
- An answer without this shape, as a proxy's own page, is no refusal: the client says that the host could not be
  reached, and keeps the step and what was typed.
- A passkey's first call answers `{"options":"…","handle":"…"}` (`PasskeyChallenge`): `options` is
  `Challenge::options` unread, `handle` whatever the host wants back with the answer. A request for a
  challenge that is refused answers `refused`. A browser holds the `rpId` in the options to the page's site; an
  application with no page has to do it: the host it asked or a domain that host is under, and the host's own
  address as the origin. Taken unchecked, a host could have a passkey sign for another site.
- [Pairing](pairing.md)'s answer to an approved device is **not** this `done`: it is `{"kind":"approved",...}`
  with the host's session beside `kind`, not under `data`.

### Starting again

When a person gives up a call that could sign them in, wait for it to finish before sending `start_again`.
A late `done` may already have set a cookie. Skip `start_again` after an abandoned `offer` or
`passkey_challenge`, which may have answered for a session already open in another tab.

The host ends the waiting sign-in and the session carried by the request's cookie or `Authorization` header,
and clears the cookie. Use the sign-in's purpose to keep the existing session and its cookie when the person
was only asked to prove themselves again before a sensitive action. If the session was sent only in dropped
`data`, nobody holds it and it expires on its own. Apply the host's usual protection against cross-site requests.

### A client written in Dart

The package `coqui_access` (`bindings/dart/coqui_access`) is the client: `package:coqui_access/sign_in.dart`
reads these answers and keeps the waiting sign-in's token, over requests the application sends. The crate's
example `sign_in_server` is a host to try it against.

## The rules provider

`coqui_signin_rules` (the crate `coqui-access-signin`, a library, and `coqui-access-signin-plugin`,
its loadable form) takes ordered rules:

```toml
# From inside 10.0.0.0/8 a password or a certificate; from anywhere else, and when the
# address is not known, the certificate alone.
[[sign_in_policy.config.rule]]
networks = ["10.0.0.0/8"]
allow = [["password"], ["certificate"]]

[[sign_in_policy.config.rule]]
allow = [["certificate"]]
```

A rule has conditions (`purposes`, `networks`, `clients`, `services`, `subjects`) and `allow`, a list
of chains; a chain is a set of methods that must all succeed and name one account. Every
condition left out is true; `purposes` defaults to `sign_in` and `resume`, so a rule for `enrol` is
always written out. `providers` limits who is asked for the methods the rule offers.

### A client kind is a claim unless verified

A caller holding a credential can say it is any kind of client, so a kind the consumer took from
the request (an `Origin` or `Sec-Fetch-*` header, a `User-Agent`, a flag in the body) proves
nothing. A rule that lets one kind in with fewer steps than another, or by a method the others
lack, is then no barrier: the caller names the kind that suits it. The rules provider therefore
reads a `client` the consumer has not marked verified as a claim that can **add steps and never
take any away**: the request is decided as the claim says and again as if no client were given,
and both must be satisfied.

- Before anyone is named, a method is offered only when both decisions offer it (and only the
  providers both allow).
- Once someone is named, the sign-in is complete only when both are; what either still lacks is
  offered, and either one refusing is a refusal.
- A rule with a `clients` condition that asks for more than the same request with no client
  (`["password", "totp"]` for `browser`, `["password"]` for the rest) works as written. One that
  asks for less, or opens a method the rest of the policy does not offer, has no effect for a
  consumer that did not verify its client kind.
- A consumer that fixes the kind by the listener it serves (a portal that only serves a
  browser page, a gateway with a separate endpoint for its apps) marks the context
  `client_verified` and its `clients` rules decide alone, as they read.
- A policy with no `clients` condition is unaffected, and a context with no `client` is the
  "no client" decision itself.

**Evaluation order.** A rule is true, false or unknown; a false condition makes it false, and
`subjects` makes it unknown until a step has named someone.

- *Before anyone is named*, rules are walked in order. The chains of every unknown rule are
  collected, the first true rule's are collected and the walk stops. The offer is the methods
  of what was collected, minus `totp` and `recovery_code`.
- *Once someone is named*, the first true rule alone decides. The sign-in is complete when one of
  its chains is within the steps done. Otherwise the offer is what the chains that hold every step
  done still lack; none such is a refusal. No true rule is a refusal.

**An address that is not known never matches a network**, nor does text that is not an IP
address; an IPv4-mapped IPv6 address is the IPv4 address. Order is the operator's tool: the
strictest rule goes last, where an unknown address falls.

Growing it is data, not code: `["password", "totp"]` in a rule's `allow` asks for a code after the
password, a rule with `subjects = ["group:admins"]` above the others narrows it for a group, and
a rule with `purposes = ["enrol"]` says who may set up a second step. A group subject matches
without regard to case, so `group:Domain Users` reaches a person the directory reports in
`domain users`.

With no policy configured, a consumer uses `SignInRules::single_factor(methods)`: each
configured method alone is enough, from anywhere, and enrolment is an administrator's only.

## Enrolment and recovery

`coqui_access_totp` (the crate `coqui-access-totp`) is the first second step: a one-time code from
an authenticator app, which works in a browser, a desktop app and a command line alike. It is an
`Authenticator` taking `takes::OTP` and an `Accounts` provider; the consumer manages it through the
`Accounts` kind.

- **Enrol.** `put` with a name (the `Person::id`) and no secret begins an enrolment and answers an
  `otpauth://` link, to show as a QR code, and the recovery codes, said once. Nothing is a factor
  yet. `put` again with `secret` set to a code from the app confirms it. A person who rotates
  enrols again, and the old secret keeps working until the new one is confirmed; the provider begins
  that only when `AccountPut::proved_current` says the consumer checked the current code (or a sign-in
  that just used it) in the same request, and refuses it otherwise.
- **Enrolling inside a sign-in.** A person who has no code yet cannot pass a chain that needs one, so a consumer
  may let the sign-in itself set one up, decided under `purpose = enrol_first` with the steps passed. Whoever holds
  those steps can then set up a code for that account, and the real person is shut out: so a policy allows it
  only by a rule that names `enrol_first`, and a deployment writes it for the networks it trusts with that
  (the first factor alone, from inside the office, say). A rule for `enrol` does not allow it.
- **Who may enrol.** The library does not decide; the consumer does. The recommended rule:
  a person may enrol themselves only after a fresh sign-in decided under `purpose = enrol`, which
  needs an `enrol` rule in the policy, so that a password accepted at the office cannot set up a
  factor that a stricter rule outside would later accept. With no `enrol` rule only an
  administrator enrols. An administrator can always enrol or reset anyone.
- **Who has a code, or a passkey.** Ask `coqui_access_signin::enrolment(accounts, key, also, theirs)`
  rather than read `accounts()` yourself. `key` is the name the consumer enrolled the person with. It answers
  `Enrolled` (ask for the factor), `NotEnrolled`, `Reset` (an administrator took it away: a new one may be set up only
  after the first step has passed, and who may take one away is the consumer's to decide) or `CannotTell`: the
  account's record is held and cannot be read or used (sealed under a key no longer given, damaged, sharing an id with
  another), or the provider could not be asked. On `CannotTell` ask for the factor and refuse the sign-in. `unreadable(accounts)` lists such
  accounts for an administrator. Every try at an
  unreadable account is "could not find out", so that person is asked for the code and refused, never
  let in on the password alone, and nobody can set up a code in its place. An administrator resets or
  removes it, or gives the key back. `accounts()` says why in `unreadable_reason` where the record could be read, at every
  call and with no secret in it: a consumer logs it when it changes. Nobody else's account is affected.
- **Sign in.** The consumer presents the code with `method = totp` and `name` set to the id of the
  person the first step named. A policy chain `["password", "totp"]` asks for it.
- **Recover.** Ten recovery codes are made at enrolment, shown once, each good once, and presented
  as `method = recovery_code`. The policy must name the method (`["password", "recovery_code"]`
  in a rule of its own, say), so a deployment can keep recovery inside its network. An
  administrator resets a person with `remove`, after which the person enrols again.
- **Guessing.** A code is one in a million. The consumer counts every wrong code per person (see
  the contract) and caps the tries of a pending sign-in. The provider adds its own delay per
  account: after five wrong codes in a row (a recovery code counts too) the account takes no code
  for 30 s, twice as long with each further wrong one, up to an hour; a right code ends it and an
  administrator's `disabled` toggle resets it. The delay is a default a deployment can lift
  (`Lockout::OFF`, `lockout_after = 0`), and it lets anyone who can name an account keep its owner
  out for up to the longest delay at a time, which the consumer's per-address throttle limits. A
  code is accepted once; a step used, and earlier ones, are refused, also by another process
  sharing the file.
- **Storage.** The secret is kept readable in the table (a time-based code needs it); a file
  source writes it with the owner's permissions only, and holds an operating-system lock on
  `<path>.lock` around every read-modify-write, so processes sharing the file do not lose each
  other's updates.

## Account ownership (`owner`)

A credential enrolled for an account that is deleted later must not open another account later made
under the same name. `AccountPut::owner`, `AccountInfo::owner`, `Lookup::owner`, and `Person::owner`
carry the host's own stable identifier for whose account it is (what it gives `Sessions` and `Flow`;
never reused, no NUL — a host whose OS ids can be reused includes both uid and name):

- **Directories.** `coqui_access_ldap` fills `Person::owner` with the first attribute in
  `owner_attributes` (default `objectGUID` for AD mixed-endian 16-byte GUIDs, then `entryUUID` asked
  for by name), formatted lowercase as `uuid:<text>`, or `None` when neither exists (leaving the host
  with the DN). `coqui_access_system` fills `Person::owner` with the SID on Windows and `<uid>:<name>`
  on Unix; directories with their own random ids leave it `None`.
- **Comparing on sign-in.** When `Verdict::Valid(lookup)` carries `lookup.owner`, the host compares
  it to the account it is signing in and refuses a mismatch. Turn on `owned_only` once existing
  unowned records have been claimed (`AccountPut::claim = true` with `owner` and nothing else) so
  records without an owner cannot open any account.
- **Asking who has a factor.** Pass `coqui_access_signin::enrolment` a `theirs` that compares the owner:
  `|held| held.owner.as_deref().is_none_or(|owner| owner == theirs)`. A record that names nobody counts as
  theirs until it is claimed: taking it for nobody's would let a password alone sign in.
- **Removing an account.** `AccessTables::remove_account` goes by the owner where a record names one, so give
  it the owner beside the name and the id.
- **Enrolling, changing, and replacing.** In `coqui_access_mtls`, `coqui_access_passkey`, and
  `coqui_access_totp`, enrolling with `owner` creates a new record, atomically moves an owner's
  existing record when renamed, or replaces a gone owner's record whole (only at confirmation for
  codes and passkeys), while returning `error::unowned()` over an unowned record and refusing
  `error::disabled()` without lifting an admin disable. `AccountPut::only` replaces every credential
  held by that owner in one atomic write. Changes (`remove:`, `label:`, `disabled`, `groups`,
  `reset`, `unlock`) with an `owner` answer `GUATIAO_ERR_NOT_FOUND` unless the record at `name`
  belongs to that owner. Providers without owners (`coqui_access_password`, `coqui_access_key`)
  refuse `owner`, `only`, and `claim` as `GUATIAO_ERR_UNSUPPORTED`.
- **Client certificates (`coqui_access_mtls`).** Enrols with `max_pins(0)` disabled, configures
  optional waiting-list retention via `waits`, customizes `PinSource::check` identity via `owner_of`,
  removes the last pin with an enabled record (or leaves a disabled record pinless), and rejects a
  certificate whose fingerprint matches one owner while its key pin matches another. Because a
  fingerprint and a `key:` pin are separate texts, a single host should avoid splitting them between
  different owners. After a removal, end open sessions with `Sessions::end_all`.
- **The waiting list of client certificates.** An unknown certificate waits to be accepted, one
  place a source (an IPv4 address or an IPv6 /64) and 16 in all. `waiting_when_total_full` says
  what a newcomer gets once they are taken. `refuse`, the default, keeps those waiting, and
  strangers from enough networks then shut everybody out until entries are accepted or expire.
  `replace-largest-source` drops the oldest entry of the source holding the most, so the list
  stays open and strangers from enough networks can push out those who wait. `waiting_when_full`
  (`refuse` or `replace-oldest`) says the same of a source holding its places.

## Passkeys

`coqui_access_passkey` (the crate `coqui-access-passkey`) is a sign-in with a passkey (WebAuthn): the
browser proves the person to the web origin, and the provider verifies it (`webauthn-rs-core`, pure
RustCrypto). It offers four kinds: `Accounts` (registration), `Challenger` (the sign-in's first call),
`Authenticator` (its second, `takes::PASSKEY`) and `Directory`. The method word is `passkey`. It names its
own account, so a policy may offer it before any step has named someone, and it is not in `NEEDS_ACCOUNT`.

User verification is required by default, so a passkey is the device and the person in one step, the way a
certificate with a PIN is. A rule that offers `["passkey"]` beside `["certificate"]` outside the office is
therefore a sign-in on its own, the owner's rule with the new method:

```toml
[[rule]]
networks = ["10.0.0.0/8"]
allow = [["password"], ["certificate"], ["passkey"]]

[[rule]]
allow = [["certificate"], ["passkey"]]
```

Asking for less (`user_verification = "preferred"` or `"discouraged"`) makes a passkey only something
the person has; the provider allows it and `non_defaults()` lists it.

What the consumer does:

- **Ask for a challenge.** Call `Challenger::challenge` with `method = passkey`, the client's address as
  `peer`, and no `name` for a first step (the browser offers the person's discoverable passkeys, so no name is
  typed). Ask with `name` set to the account only after an earlier step has named it: an unknown or disabled
  account, or one with no passkey, is `NOT_FOUND`, so asking by a typed name leaks which names hold passkeys.
  `error::busy()` (`error::is_busy`) means the source already holds its share of waiting challenges: answer
  "try again later".
- **Keep the challenge.** Keep `Challenge::challenge` in the pending sign-in of that browser, and hand
  `Challenge::options` to the page unread (it is the JSON for `navigator.credentials.get`).
- **Present the answer.** Call `Authenticator::authenticate` with `method = passkey`, `challenge` set to the
  kept value and `secret` set to the browser's answer, the JSON text of `PublicKeyCredential.toJSON()`, again
  unread. A challenge answers one sign-in: the same answer twice, an answer for another challenge and an
  expired one all fail. `Unknown` means the challenge was not issued by this provider, was used already or was
  swept; `Invalid` is every other refusal, and the reason is never said. A success is `Valid` by `id` with the
  claims `passkey.credential`, `passkey.user_verified` and `passkey.synced`.
- **Count each answer** in the per-address throttle, as for a certificate: the provider does not throttle.
  The challenge bounds the work an attacker can ask for: one source holds eight waiting challenges by
  default, and a challenge lives five minutes.
- **Register.** `Accounts::put` with a name and no secret begins a registration and answers the JSON for
  `navigator.credentials.create`; a second `put` with `secret` set to the browser's answer (JSON text, starting
  `{`) confirms it. Who may register is the consumer's, and the rule is the one-time code's: only after a fresh
  sign-in decided under `purpose = enrol`, so the policy needs an `enrol` rule (with none, only an administrator
  registers). A passkey signs in alone wherever a rule offers `["passkey"]`, so what the `enrol` rule accepts is
  from then on enough there: with the rules above, a password accepted at the office must not register a passkey,
  or a stolen password becomes a sign-in from anywhere. Ask for what the strictest rule asks:

  ```toml
  [[rule]]
  purposes = ["enrol"]
  allow = [["certificate"], ["passkey"]]
  ```

  A session already open is not a fresh sign-in: a stolen session cookie would otherwise own the account for
  good. `remove:<id>` and `label:<id>` manage one passkey by the id `AccountInfo::credentials` lists.
- **Recover.** A lost passkey is replaced through the other methods the policy offers, and an
  administrator's `remove` or `reset` takes a person's passkeys away.

Where it keeps things. A host builds one instance per kind, so the registrations waiting and the challenges
are kept in files every instance reads (`<path>.pending`, `<path>.ceremonies` beside `source`); with memory
tables a challenge made by one instance is `Unknown` to another. A counter that does not rise (a copy of the
key is in use) refuses the answer and disables that passkey until it is removed; passkeys that sync between
devices report a counter of 0 and are accepted by default (`reject_synced` refuses them, at registration and at
sign-in, so one registered before it was set signs in no more).

What it does not do: verify EdDSA signatures (the verifier does not; `eddsa` is refused when the provider is
built), or check attestation unless authorities are configured.

## The shared vectors

The `test-support` feature of `coqui-access-signin` exposes `vectors::POLICY` and `vectors::FLOWS`.

- `policy.json`: `{ "cases": [ { name, config, context, expect } ] }`. `config` is the rules
  provider's configuration, `context` a `SignInContext`, and `expect` is `{ methods: [names],
  complete, providers? }`. Any implementation of the policy passes them.
- `flows.json`: scripted sign-ins for a consumer's real endpoint, with stand-in authenticators
  (`password` valid for `alice` with `pw`, the stand-in provider `ldap` rejecting every password
  and `local` accepting; `certificate` and `passkey` naming `alice` or `bob`; `totp` accepting `123456` for the id of
  the person already named). Each step is `{ action: offer | present | resume, address, method?, name?,
  secret?, after_seconds?, expect: { result, methods?, authenticator_calls, throttled, asked? } }` where `result` is
  `methods`, `refused_unasked`, `failed`, `next` or `signed_in`. There is a flow for each of the six
  points of the contract; the crate's own tests run them against a small stand-in consumer.
