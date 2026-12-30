//! A host that answers sign-ins as [`SignInReply`] on 127.0.0.1: the routes the Dart package
//! `bindings/dart/coqui_access` calls. One person who signs in with a password and then a
//! one-time code, everything in memory, no throttle, no TLS: an example, not a server to deploy.
//!
//! ```text
//! cargo run -p coqui-access-signin --example sign_in_server -- [--tries COUNT]
//! ```
//!
//! It writes one line, `{"url": .., "name": .., "password": ..}`, and ends when its standard
//! input closes.
//!
//! Every route is a `POST` of JSON under `/sign-in/`, named after the call: `offer`,
//! `password` `{name, password}`, `code` `{code}` and `start_again`. `token` is in the body of
//! each when a sign-in waits; `Authorization: Bearer <session>` says who is signed in.
//! `start_again` ends the waiting sign-in and the bearer session the request brings. A
//! refusal is answered with status 401, or 429 when it says to wait, and is a reply all the
//! same. `/whoami` answers whose a session is, and `/authenticator` stands for the person's
//! authenticator app: the code it shows now.

use std::error::Error;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use coqui_access::guatiao::{Value, Walk};
use coqui_access::{
    AccountPut, Accounts, Attempt, Authenticator, Directory, Factor, Lookup, Person, SignInContext,
    SignInDecision, SignInPolicy, Verdict, methods, purposes,
};
use coqui_access_kit::flow::{Flow, FlowLimits, Found, Next, Stepped, Tried, Waiting};
use coqui_access_kit::session::{Checked, Marks, SessionLimits, Sessions, SignedIn};
use coqui_access_kit::{Argon2Params, MemoryTable, unix_now};
use coqui_access_password::PasswordAccounts;
use coqui_access_signin::{Offered, Refusal, RuleDef, SignInReply, SignInRules};
use coqui_access_totp::TotpAccounts;
use guatiao_serde::{Presentation, Walked, from_deserializer};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value as Json, json};
use sha1::Sha1;

/// The most bytes of a request's body that are read.
const MOST_BODY: u64 = 64 * 1024;

/// The most bytes of a request's line and headers.
const MOST_HEAD: u64 = 16 * 1024;

/// What the waiting sign-ins of this host are for.
const WHAT: &str = "sign_in";

const NAME: &str = "ana";
const PASSWORD: &str = "correct horse battery";

struct Host {
    passwords: PasswordAccounts,
    codes: TotpAccounts,
    rules: SignInRules,
    flow: Flow,
    sessions: Sessions,
    /// The key of the person's one-time codes, for `/authenticator`.
    key: Vec<u8>,
}

struct Call {
    method: String,
    path: String,
    origin: Option<String>,
    bearer: Option<String>,
    body: Vec<u8>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut limits = FlowLimits::default();
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--tries" => {
                limits = limits.tries(arguments.next().ok_or("a number is missing")?.parse()?);
            }
            other => return Err(format!("unknown argument {other}").into()),
        }
    }

    let host = Arc::new(host(limits)?);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let url = format!("http://{}", listener.local_addr()?);
    println!(
        "{}",
        json!({"url": url, "name": NAME, "password": PASSWORD})
    );
    io::stdout().flush()?;
    thread::spawn(|| {
        // Whoever started this is gone once the pipe closes.
        let _ = io::copy(&mut io::stdin(), &mut io::sink());
        std::process::exit(0);
    });

    for stream in listener.incoming() {
        let stream = stream?;
        let host = host.clone();
        // A connection that breaks is its own matter.
        thread::spawn(move || drop(serve(&host, stream)));
    }
    Ok(())
}

/// The host with its one person, their password and their one-time code set up.
fn host(limits: FlowLimits) -> Result<Host, Box<dyn Error>> {
    let passwords = PasswordAccounts::builder()
        // Cheap costs: an example that starts for every test.
        .argon2(Argon2Params::new(64, 1, 1)?)
        .build()?;
    passwords.put(AccountPut {
        name: NAME.to_owned(),
        secret: Some(PASSWORD.to_owned()),
        ..AccountPut::default()
    })?;
    let person = find(&passwords, "name", NAME)?;

    let codes = TotpAccounts::builder().build()?;
    let link = codes
        .put(AccountPut {
            name: person.id.clone(),
            ..AccountPut::default()
        })?
        .secret
        .ok_or("no enrolment link")?;
    let secret = link
        .split_once("secret=")
        .and_then(|(_, rest)| rest.split('&').next())
        .ok_or("no secret in the link")?;
    let key = data_encoding::BASE32_NOPAD.decode(secret.as_bytes())?;
    // Confirmed with the code before this one, so the present one is still unused.
    codes.put(AccountPut {
        name: person.id.clone(),
        secret: Some(code(&key, unix_now() - 30)),
        ..AccountPut::default()
    })?;

    Ok(Host {
        passwords,
        codes,
        rules: SignInRules::builder()
            .rule(RuleDef::new([["password", "totp"]]))
            .build()?,
        flow: Flow::new(Arc::new(MemoryTable::new()), limits)?,
        sessions: Sessions::new(Arc::new(MemoryTable::new()), SessionLimits::default())?,
        key,
    })
}

/// The six digits an authenticator app shows for `key` at `at`, in Unix seconds.
fn code(key: &[u8], at: i64) -> String {
    let Ok(mut mac) = <Hmac<Sha1> as KeyInit>::new_from_slice(key) else {
        unreachable!("HMAC takes a key of any length")
    };
    mac.update(&(at.unsigned_abs() / 30).to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let number = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    format!("{:06}", number % 1_000_000)
}

fn find(passwords: &PasswordAccounts, by: &str, value: &str) -> Result<Person, Box<dyn Error>> {
    let lookup = Lookup {
        by: by.to_owned(),
        value: value.to_owned(),
        ..Lookup::default()
    };
    Ok(passwords.lookup(lookup)?.ok_or("no such person")?)
}

fn serve(host: &Host, mut stream: TcpStream) -> io::Result<()> {
    // A browser opens connections it may never use.
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let from = stream.peer_addr()?.ip();
    let Some(call) = read_call(&stream)? else {
        return Ok(());
    };
    // Only pages served from this machine may read an answer.
    let allowed = call.origin.as_deref().is_none_or(is_loopback);
    let (status, body) = if !allowed {
        (403, json!("this page may not call here"))
    } else if call.method == "OPTIONS" {
        (204, Json::Null)
    } else if call.method != "POST" {
        (405, json!("POST only"))
    } else {
        match route(host, &call, from) {
            Ok(answer) => answer,
            Err(error) => (500, json!(error.to_string())),
        }
    };
    let body = if status == 204 {
        String::new()
    } else {
        body.to_string()
    };
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\nCache-Control: no-store\r\nVary: Origin\r\n",
        if status < 300 { "OK" } else { "Refused" },
        body.len(),
    );
    if let Some(origin) = call.origin.as_deref().filter(|_| allowed) {
        head.push_str(&format!(
            "Access-Control-Allow-Origin: {origin}\r\n\
             Access-Control-Allow-Methods: POST\r\n\
             Access-Control-Allow-Headers: authorization, content-type\r\n"
        ));
    }
    stream.write_all(format!("{head}\r\n{body}").as_bytes())
}

fn is_loopback(origin: &str) -> bool {
    ["http://localhost:", "http://127.0.0.1:", "http://[::1]:"]
        .iter()
        .any(|start| {
            origin
                .strip_prefix(start)
                .is_some_and(|port| port.parse::<u16>().is_ok())
        })
}

/// One request; `None` for a connection closed before one.
fn read_call(stream: &TcpStream) -> io::Result<Option<Call>> {
    let mut reader = BufReader::new(stream);
    let mut head = (&mut reader).take(MOST_HEAD);
    let mut line = String::new();
    if head.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let mut words = line.split_whitespace();
    let mut call = Call {
        method: words.next().unwrap_or_default().to_owned(),
        path: words.next().unwrap_or_default().to_owned(),
        origin: None,
        bearer: None,
        body: Vec::new(),
    };
    let mut length = 0;
    loop {
        line.clear();
        if head.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let Some((name, value)) = line.trim_end().split_once(':') else {
            break;
        };
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.parse().unwrap_or(0),
            "origin" => call.origin = Some(value.to_owned()),
            "authorization" => {
                call.bearer = value.strip_prefix("Bearer ").map(str::to_owned);
            }
            _ => {}
        }
    }
    reader
        .take(MOST_BODY.min(length))
        .read_to_end(&mut call.body)?;
    Ok(Some(call))
}

/// An answer with the status a host might give it.
fn answer<T: Walk>(reply: &T, status: u16) -> Result<(u16, Json), Box<dyn Error>> {
    Ok((
        status,
        serde_json::to_value(Walked::new(reply, Presentation::new()))?,
    ))
}

fn reply(reply: SignInReply) -> Result<(u16, Json), Box<dyn Error>> {
    let status = match reply {
        SignInReply::Refused {
            again_in_s: Some(_),
            ..
        } => 429,
        SignInReply::Refused { .. } => 401,
        _ => 200,
    };
    answer(&reply, status)
}

fn context(from: IpAddr) -> SignInContext {
    SignInContext {
        purpose: purposes::SIGN_IN.to_owned(),
        address: Some(from.to_string()),
        ..SignInContext::default()
    }
}

fn route(host: &Host, call: &Call, from: IpAddr) -> Result<(u16, Json), Box<dyn Error>> {
    let body: Json = serde_json::from_slice(&call.body)?;
    let text = |key: &str| body[key].as_str().unwrap_or_default();
    let token = text("token");
    match call.path.as_str() {
        "/sign-in/offer" => {
            if signed_in(host, call)?.is_some() {
                return reply(SignInReply::done());
            }
            // A page loaded again in the middle of a step takes it back.
            if let Found::Waits(waiting) = host.flow.find(WHAT, token)? {
                let decision = decide(host, &waiting, from)?;
                return reply(SignInReply::more(Offered::next(
                    &decision.methods,
                    waiting.ends(),
                    unix_now(),
                    |_| true,
                )));
            }
            let decision = host.rules.decide(context(from))?;
            reply(SignInReply::more(Offered::first(&decision, |_| true)))
        }
        "/sign-in/password" => {
            let verdict = host.passwords.authenticate(Attempt {
                name: Some(text("name").to_owned()),
                secret: Some(text("password").to_owned()),
                ..Attempt::default()
            })?;
            let Verdict::Valid(lookup) = verdict else {
                return reply(SignInReply::refused(Refusal::Failed));
            };
            let person = host.passwords.lookup(lookup)?.ok_or("no such person")?;
            let passed = Factor {
                method: methods::PASSWORD.to_owned(),
                provider: None,
                person: Some(person.id.clone()),
            };
            let step = host
                .flow
                .first(WHAT, SignedIn::new(person.id.clone(), vec![passed]))?;
            settle(host, step, person, from)
        }
        "/sign-in/code" => {
            let Found::Waits(waiting) = host.flow.find(WHAT, token)? else {
                return reply(SignInReply::refused(Refusal::Ended));
            };
            let person = find(&host.passwords, "id", &waiting.who().person)?;
            let Tried::Held(trying) = host.flow.begin_try(waiting)? else {
                return reply(SignInReply::refused(Refusal::Ended));
            };
            let verdict = host.codes.authenticate(Attempt {
                name: Some(person.id.clone()),
                secret: Some(text("code").to_owned()),
                method: Some(methods::TOTP.to_owned()),
                ..Attempt::default()
            });
            match verdict {
                Ok(Verdict::Valid(_)) => {
                    let passed = Factor {
                        method: methods::TOTP.to_owned(),
                        provider: None,
                        person: Some(person.id.clone()),
                    };
                    let step = trying.pass(passed, Marks::default())?;
                    settle(host, step, person, from)
                }
                Ok(_) if trying.tries_left() == 0 => {
                    host.flow.end(token)?;
                    // The last try is spent: the sign-in is gone, and the word says why.
                    reply(SignInReply::refused_with(
                        Refusal::TooManyAttempts.as_str(),
                        true,
                        Some(30),
                    ))
                }
                Ok(_) => reply(SignInReply::refused(Refusal::Failed)),
                Err(_) => {
                    host.flow.not_judged(trying)?;
                    reply(SignInReply::refused(Refusal::Unavailable))
                }
            }
        }
        "/sign-in/start_again" => {
            host.flow.end(token)?;
            if let Some(bearer) = call.bearer.as_deref() {
                host.sessions.end(bearer)?;
            }
            Ok((200, Json::Null))
        }
        "/whoami" => match signed_in(host, call)? {
            Some(person) => Ok((200, json!({"person": person}))),
            None => Ok((401, json!("not signed in"))),
        },
        "/authenticator" => Ok((200, json!({"code": code(&host.key, unix_now())}))),
        _ => Ok((404, json!("no such route"))),
    }
}

/// What the rules say of a sign-in that waits.
fn decide(host: &Host, waiting: &Waiting, from: IpAddr) -> Result<SignInDecision, Box<dyn Error>> {
    let person = find(&host.passwords, "id", &waiting.who().person)?;
    Ok(host.rules.decide(waiting.context(person, context(from)))?)
}

/// Settles a step that passed and answers it.
fn settle(
    host: &Host,
    mut step: Stepped,
    person: Person,
    from: IpAddr,
) -> Result<(u16, Json), Box<dyn Error>> {
    loop {
        let decision = host
            .rules
            .decide(step.context(person.clone(), context(from)))?;
        match host.flow.settle(step, &decision)? {
            Next::Complete { who, note: _ } => {
                let issued = host.sessions.issue(who)?;
                let data: Value =
                    from_deserializer(&json!({"session": issued.token}), Presentation::new())?;
                return reply(SignInReply::done_with(data));
            }
            Next::More {
                token,
                offers,
                ends,
            } => {
                return reply(SignInReply::waiting(
                    token,
                    &offers,
                    ends,
                    unix_now(),
                    |_| true,
                ));
            }
            // Another step arrived meanwhile: decide again on all of them.
            Next::Again(again) => step = again,
            Next::Refused => {
                return reply(SignInReply::refused_with(
                    Refusal::NotOffered.as_str(),
                    true,
                    None,
                ));
            }
            Next::Ended => return reply(SignInReply::refused(Refusal::Ended)),
        }
    }
}

/// Whose session the request brings, when it brings one that stands.
fn signed_in(host: &Host, call: &Call) -> Result<Option<String>, Box<dyn Error>> {
    let token = call.bearer.as_deref().unwrap_or_default();
    Ok(match host.sessions.check(token)? {
        Checked::Stands(session) => Some(session.person().to_owned()),
        Checked::Gone => None,
    })
}
