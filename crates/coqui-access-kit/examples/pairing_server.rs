//! A host of `coqui_access_kit::pairing` on 127.0.0.1: the routes a device calls (as the Dart
//! package `bindings/dart/coqui_access` does) and the ones the signed-in person approves with.
//! One person, everything in memory, no TLS: an example, not a server to deploy.
//!
//! ```text
//! cargo run -p coqui-access-kit --example pairing_server -- \
//!     [--lasts SECONDS] [--again SECONDS] [--waiting-most COUNT] [--no-address]
//! ```
//!
//! It writes one line, `{"url": .., "session": ..}`, `session` being that person's token, and
//! ends when its standard input closes.
//!
//! Every route is a `POST` of JSON under `/pairing/`: `ask` `{name}`, `take` `{offer, name}`,
//! `poll` `{token}` and `cancel` `{token}` for a device; `offer` `{}`, `find` `{code}`,
//! `request` `{id}`, and `approve` and `deny` (the request as it was shown) for the person, with
//! `Authorization: Bearer <session>`. `/whoami` answers whose a session is.

use std::error::Error;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use coqui_access::guatiao::{ToValue, Walk};
use coqui_access::{Factor, methods};
use coqui_access_kit::pairing::{
    About, Approver, Asked, Asking, PairingError, PairingLimits, Pairings, Polled, Request,
};
use coqui_access_kit::session::{Checked, SessionLimits, Sessions, SignedIn, StandingSession};
use coqui_access_kit::{MemoryTable, unix_now};
use guatiao_serde::{Presentation, Walked, from_deserializer};
use serde_json::{Value as Json, json};

/// The most bytes of a request's body that are read.
const MOST_BODY: u64 = 64 * 1024;

/// The most bytes of a request's line and headers.
const MOST_HEAD: u64 = 16 * 1024;

struct Host {
    pairings: Pairings,
    sessions: Sessions,
    /// Whether a device's address is known to the host.
    addresses: bool,
}

struct Call {
    method: String,
    path: String,
    origin: Option<String>,
    bearer: Option<String>,
    body: Vec<u8>,
}

/// A status and what is answered with it.
type Answer = Result<Json, (u16, String)>;

fn main() -> Result<(), Box<dyn Error>> {
    let mut limits = PairingLimits::default();
    let mut addresses = true;
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        let mut number = || -> Result<u64, Box<dyn Error>> {
            Ok(arguments.next().ok_or("a number is missing")?.parse()?)
        };
        match argument.as_str() {
            "--lasts" => limits = limits.lasts_s(number()?),
            "--again" => limits = limits.again_s(u32::try_from(number()?)?),
            "--waiting-most" => limits = limits.waiting_most(u32::try_from(number()?)?),
            "--no-address" => addresses = false,
            other => return Err(format!("unknown argument {other}").into()),
        }
    }

    let host = Arc::new(Host {
        pairings: Pairings::new(Arc::new(MemoryTable::new()), limits)?,
        sessions: Sessions::new(Arc::new(MemoryTable::new()), SessionLimits::default())?,
        addresses,
    });
    let password = Factor {
        method: methods::PASSWORD.into(),
        provider: None,
        person: Some("ana".into()),
    };
    let (session, _) = host.sessions.issue(SignedIn::new("ana", vec![password]))?;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let url = format!("http://{}", listener.local_addr()?);
    println!("{}", json!({"url": url, "session": session}));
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
            Ok(body) => (200, body),
            Err((status, reason)) => (status, json!(reason)),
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

fn written<T: Walk + ToValue>(value: &T) -> Answer {
    serde_json::to_value(Walked::new(value, Presentation::new()))
        .map_err(|_| (500, "the answer cannot be written".to_owned()))
}

fn failed(error: PairingError) -> (u16, String) {
    match error {
        PairingError::Refused(reason) => (400, reason),
        PairingError::Unavailable(reason) => (500, reason),
    }
}

fn text<'a>(body: &'a Json, key: &str) -> Result<&'a str, (u16, String)> {
    body[key]
        .as_str()
        .ok_or_else(|| (400, format!("no text `{key}`")))
}

/// What `asked` still lasts, which the device cannot tell from `ends` by its own clock.
fn with_time_left(mut reply: Json, asked: &Asked) -> Json {
    reply["left_s"] = json!(asked.ends.saturating_sub(unix_now()).max(0));
    reply
}

fn route(host: &Host, call: &Call, from: IpAddr) -> Answer {
    let body: Json =
        serde_json::from_slice(&call.body).map_err(|_| (400, "the body is not JSON".to_owned()))?;
    let pairings = &host.pairings;
    let about = |name| About {
        name,
        address: host.addresses.then_some(from),
    };
    match call.path.as_str() {
        "/pairing/ask" => {
            let asking = pairings.ask(about(text(&body, "name")?)).map_err(failed)?;
            let reply = written(&asking)?;
            Ok(match &asking {
                Asking::Asked(asked) => with_time_left(reply, asked),
                Asking::Full { .. } => reply,
            })
        }
        "/pairing/take" => {
            let taken = pairings
                .take(text(&body, "offer")?, about(text(&body, "name")?))
                .map_err(failed)?;
            let reply = written(&taken)?;
            Ok(match &taken {
                Some(asked) => with_time_left(reply, asked),
                None => reply,
            })
        }
        "/pairing/poll" => {
            let token = text(&body, "token")?;
            match pairings.poll(token, &host.sessions).map_err(failed)? {
                // A device gets a session of the host's own, never the approval.
                Polled::Approved(approved) => {
                    let (session, issued) = host
                        .sessions
                        .issue(approved.signed_in)
                        .map_err(|error| (500, error.to_string()))?;
                    pairings.signed_in(token, &issued.id).map_err(failed)?;
                    Ok(json!({"kind": "approved", "session": session}))
                }
                polled => written(&polled),
            }
        }
        "/pairing/cancel" => {
            let cancelled = pairings.cancel(text(&body, "token")?).map_err(failed)?;
            Ok(json!(cancelled))
        }
        path => {
            // The token travels in a header a page of another origin cannot make a browser
            // send, so these need no further origin check. With a cookie they would.
            let session = signed_in(host, call)?;
            person(host, path, &body, &session, from)
        }
    }
}

fn signed_in(host: &Host, call: &Call) -> Result<StandingSession, (u16, String)> {
    let token = call.bearer.as_deref().unwrap_or_default();
    match host.sessions.check(token) {
        Ok(Checked::Stands(session)) => Ok(session),
        Ok(Checked::Gone) => Err((401, "not signed in".to_owned())),
        Err(error) => Err((500, error.to_string())),
    }
}

/// The routes of the person who is signed in.
fn person(host: &Host, path: &str, body: &Json, session: &StandingSession, from: IpAddr) -> Answer {
    let pairings = &host.pairings;
    let by = Approver::Session(session);
    match path {
        "/whoami" => Ok(json!({
            "person": session.person(),
            "device": session.marks().origin,
        })),
        "/pairing/offer" => written(&pairings.offer(&by).map_err(failed)?),
        "/pairing/find" => {
            let code = text(body, "code")?;
            written(&pairings.find(&by, Some(from), code).map_err(failed)?)
        }
        "/pairing/request" => {
            let id = text(body, "id")?;
            written(&pairings.request(&by, id).map_err(failed)?)
        }
        "/pairing/approve" | "/pairing/deny" => {
            // The request the person was shown: another device in its place is refused.
            let shown: Request = from_deserializer(body, Presentation::new())
                .map_err(|_| (400, "not a request".to_owned()))?;
            let done = if path == "/pairing/approve" {
                pairings.approve(&by, &shown)
            } else {
                pairings.deny(&by, &shown)
            };
            Ok(json!(done.map_err(failed)?))
        }
        _ => Err((404, "no such route".to_owned())),
    }
}
