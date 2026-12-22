//! A directory stand-in on a loopback socket: it speaks just enough LDAP to answer a bind and
//! a search with an empty result, or to stay silent, and it counts what it sees.
//!
//! Every connection is served on its own thread. The stand-in reads each request whole and
//! answers by its operation: a bind (`0x60`) with success, a search (`0x63`) with an empty
//! result, an unbind (`0x42`) by closing; what it answers is the [`Behaviour`].

#![allow(dead_code)]

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use coqui_access::guatiao::{FromValue, Map};
use coqui_access::{Attempt, Verdict};
use coqui_access_ldap::{LdapAccounts, LdapAccountsConfig};
use guatiao_builder::Described;

/// What the stand-in answers.
#[derive(Debug, Clone, Copy)]
pub enum Behaviour {
    /// Accepts the connection and reads whatever comes; answers nothing.
    Silent,
    /// Answers a bind and nothing after it.
    BindThenSilent,
    /// Answers every request, a search after `delay`.
    Answers { delay: Duration },
}

#[derive(Default)]
struct Counts {
    accepted: AtomicUsize,
    live: AtomicUsize,
    peak: AtomicUsize,
    ended: AtomicUsize,
    binds: AtomicUsize,
    searches: AtomicUsize,
}

struct Shared {
    behaviour: Mutex<Behaviour>,
    /// The account every search finds, if any.
    account: Mutex<Option<String>>,
    /// The distinguished name of every bind, in order, and what each answered.
    binds_seen: Mutex<Vec<String>>,
    counts: Counts,
    open: Mutex<Vec<TcpStream>>,
    /// Counts the calls to `drop_connections`; a connection older than the count ends.
    generation: AtomicUsize,
    stop: AtomicBool,
}

/// The stand-in; it stops serving when dropped.
pub struct Stub {
    pub port: u16,
    shared: Arc<Shared>,
}

impl Stub {
    pub fn start(behaviour: Behaviour) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new(Shared {
            behaviour: Mutex::new(behaviour),
            account: Mutex::new(None),
            binds_seen: Mutex::new(Vec::new()),
            counts: Counts::default(),
            open: Mutex::new(Vec::new()),
            generation: AtomicUsize::new(0),
            stop: AtomicBool::new(false),
        });
        let serving = Arc::clone(&shared);
        thread::spawn(move || {
            for stream in listener.incoming() {
                if serving.stop.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(stream) = stream else { continue };
                let connection = Arc::clone(&serving);
                thread::spawn(move || serve(&connection, stream));
            }
        });
        Self { port, shared }
    }

    pub fn url(&self) -> String {
        format!("ldap://127.0.0.1:{}", self.port)
    }

    pub fn set(&self, behaviour: Behaviour) {
        *self.shared.behaviour.lock().unwrap() = behaviour;
    }

    /// Makes every search find the account `name` (its DN is `cn=<name>,<base>`). A bind with
    /// the password `wrong` is answered "invalid credentials", any other with success.
    pub fn set_account(&self, name: &str) {
        *self.shared.account.lock().unwrap() = Some(name.to_owned());
    }

    /// The DN of every bind, in the order the stand-in saw them.
    pub fn bind_dns(&self) -> Vec<String> {
        self.shared.binds_seen.lock().unwrap().clone()
    }

    /// Connections accepted so far.
    pub fn accepted(&self) -> usize {
        self.shared.counts.accepted.load(Ordering::SeqCst)
    }

    /// Connections open now.
    pub fn live(&self) -> usize {
        self.shared.counts.live.load(Ordering::SeqCst)
    }

    /// The most connections open at once.
    pub fn peak(&self) -> usize {
        self.shared.counts.peak.load(Ordering::SeqCst)
    }

    /// Connections that ended, from either side.
    pub fn ended(&self) -> usize {
        self.shared.counts.ended.load(Ordering::SeqCst)
    }

    pub fn binds(&self) -> usize {
        self.shared.counts.binds.load(Ordering::SeqCst)
    }

    pub fn searches(&self) -> usize {
        self.shared.counts.searches.load(Ordering::SeqCst)
    }

    /// Closes every connection from the server's side, as a firewall or a restart would.
    pub fn drop_connections(&self) {
        // Windows leaves a read blocked in another thread blocked after `shutdown`, so each
        // serving thread polls this count and ends its own connection.
        self.shared.generation.fetch_add(1, Ordering::SeqCst);
        for stream in self.shared.open.lock().unwrap().drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    /// Waits until `done` holds, up to `limit`.
    pub fn wait_for(&self, limit: Duration, done: impl Fn(&Self) -> bool) -> bool {
        let until = Instant::now() + limit;
        while Instant::now() < until {
            if done(self) {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        done(self)
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.drop_connections();
        // Wakes the accept loop so it sees the flag.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn serve(shared: &Shared, mut stream: TcpStream) {
    let counts = &shared.counts;
    counts.accepted.fetch_add(1, Ordering::SeqCst);
    let live = counts.live.fetch_add(1, Ordering::SeqCst) + 1;
    counts.peak.fetch_max(live, Ordering::SeqCst);
    let born = shared.generation.load(Ordering::SeqCst);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(25)));
    if let Ok(clone) = stream.try_clone() {
        shared.open.lock().unwrap().push(clone);
    }
    let mut wire = Wire {
        stream: &mut stream,
        shared,
        born,
    };
    while let Some(request) = read_request(&mut wire) {
        let behaviour = *shared.behaviour.lock().unwrap();
        match request.operation {
            0x60 => {
                counts.binds.fetch_add(1, Ordering::SeqCst);
                let (dn, password) = bind_credentials(&request.content);
                shared.binds_seen.lock().unwrap().push(dn);
                if !matches!(behaviour, Behaviour::Silent) {
                    let code = if password == "wrong" { 49 } else { 0 };
                    let _ = wire.stream.write_all(&answer(&request.id, 0x61, code));
                }
            }
            0x63 => {
                counts.searches.fetch_add(1, Ordering::SeqCst);
                if let Behaviour::Answers { delay } = behaviour {
                    thread::sleep(delay);
                    if let Some(name) = shared.account.lock().unwrap().clone() {
                        let _ = wire.stream.write_all(&entry(&request.id, &name));
                    }
                    let _ = wire.stream.write_all(&answer(&request.id, 0x65, 0));
                }
            }
            0x42 => break,
            _ => {}
        }
    }
    counts.ended.fetch_add(1, Ordering::SeqCst);
    counts.live.fetch_sub(1, Ordering::SeqCst);
}

/// One request: its operation tag, its message id (the INTEGER's content bytes) and the
/// operation's content.
struct Request {
    operation: u8,
    id: Vec<u8>,
    content: Vec<u8>,
}

/// A connection being read, and what ends it.
struct Wire<'a> {
    stream: &'a mut TcpStream,
    shared: &'a Shared,
    born: usize,
}

impl Wire<'_> {
    /// Fills `buffer`, polling for the end of the connection between waits; `None` when the peer
    /// closed, the stand-in stopped or the connection was dropped.
    fn exact(&mut self, buffer: &mut [u8]) -> Option<()> {
        let mut filled = 0;
        while filled < buffer.len() {
            if self.shared.stop.load(Ordering::SeqCst)
                || self.shared.generation.load(Ordering::SeqCst) != self.born
            {
                return None;
            }
            match self.stream.read(&mut buffer[filled..]) {
                Ok(0) => return None,
                Ok(count) => filled += count,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return None,
            }
        }
        Some(())
    }
}

/// Reads one LDAPMessage; `None` when the peer closed or the message is not BER of the short
/// forms the tests send.
fn read_request(stream: &mut Wire) -> Option<Request> {
    let mut header = [0u8; 2];
    stream.exact(&mut header)?;
    if header[0] != 0x30 {
        return None;
    }
    let length = match header[1] {
        short if short < 0x80 => usize::from(short),
        long => {
            let mut bytes = vec![0u8; usize::from(long & 0x7f)];
            stream.exact(&mut bytes)?;
            bytes
                .iter()
                .fold(0usize, |all, byte| all << 8 | usize::from(*byte))
        }
    };
    let mut body = vec![0u8; length];
    stream.exact(&mut body)?;
    let (&integer, rest) = body.split_first()?;
    let (&id_length, rest) = rest.split_first()?;
    if integer != 0x02 || rest.len() <= usize::from(id_length) {
        return None;
    }
    let (id, rest) = rest.split_at(usize::from(id_length));
    let (&operation, rest) = rest.split_first()?;
    // The operation's own length: a search with a long filter uses the long form.
    let (&first, rest) = rest.split_first()?;
    let content = if first < 0x80 {
        rest
    } else {
        rest.get(usize::from(first & 0x7f)..)?
    };
    Some(Request {
        operation,
        id: id.to_vec(),
        content: content.to_vec(),
    })
}

/// The DN and the password of a simple bind request's content: `02 01 03`, `04 dn`, `80 pw`.
fn bind_credentials(content: &[u8]) -> (String, String) {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let Some(rest) = content.get(3..) else {
        return Default::default();
    };
    let Some((&0x04, rest)) = rest.split_first() else {
        return Default::default();
    };
    let Some((&dn_length, rest)) = rest.split_first() else {
        return Default::default();
    };
    let (dn, rest) = rest.split_at(usize::from(dn_length).min(rest.len()));
    let password = match rest {
        [0x80, length, tail @ ..] => text(&tail[..usize::from(*length).min(tail.len())]),
        _ => String::new(),
    };
    (text(dn), password)
}

/// An LDAPMessage whose protocol operation is `operation` and whose result is `code` with no
/// matched DN and no diagnostic.
fn answer(id: &[u8], operation: u8, code: u8) -> Vec<u8> {
    let mut body = vec![0x02, u8::try_from(id.len()).unwrap()];
    body.extend_from_slice(id);
    body.extend_from_slice(&[operation, 0x07, 0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00]);
    let mut message = vec![0x30, u8::try_from(body.len()).unwrap()];
    message.extend(body);
    message
}

/// A search result entry for the account `name`, with only its `sAMAccountName`.
fn entry(id: &[u8], name: &str) -> Vec<u8> {
    let octets = |tag: u8, bytes: &[u8]| {
        let mut out = vec![tag, u8::try_from(bytes.len()).unwrap()];
        out.extend_from_slice(bytes);
        out
    };
    let dn = format!("cn={name},dc=example,dc=test");
    let mut attribute = octets(0x04, b"sAMAccountName");
    attribute.extend(octets(0x31, &octets(0x04, name.as_bytes())));
    let attributes = octets(0x30, &octets(0x30, &attribute));
    let mut entry = octets(0x04, dn.as_bytes());
    entry.extend(attributes);
    let mut body = vec![0x02, u8::try_from(id.len()).unwrap()];
    body.extend_from_slice(id);
    body.extend(octets(0x64, &entry));
    octets(0x30, &body)
}

/// A provider for `url` with a search account, from the settings in `more`.
pub fn provider(url: &str, more: impl FnOnce(&mut Map)) -> LdapAccounts {
    build(url, true, more)
}

/// A provider for `url` whose search account binds anonymously.
pub fn anonymous_provider(url: &str, more: impl FnOnce(&mut Map)) -> LdapAccounts {
    build(url, false, more)
}

fn build(url: &str, credentials: bool, more: impl FnOnce(&mut Map)) -> LdapAccounts {
    let mut value = Map::new();
    value.set("url", url.to_owned());
    value.set("base", "dc=example,dc=test".to_owned());
    if credentials {
        value.set("bind", "uid=search,dc=example,dc=test".to_owned());
        value.set("bind_password", "search-secret".to_owned());
    }
    more(&mut value);
    let config = Described::<LdapAccountsConfig>::from_value(&value.into())
        .expect("the test configuration matches the provider schema")
        .0;
    LdapAccounts::new(config).expect("the test configuration is valid")
}

pub fn attempt(name: &str, secret: &str) -> Attempt {
    Attempt {
        name: Some(name.to_owned()),
        secret: Some(secret.to_owned()),
        headers: Vec::new(),
        peer: None,
        secure: Some(false),
        certificate: None,
        certificates: None,
        method: None,
        challenge: None,
    }
}

/// A login. The stand-in's directory holds nobody, so a login that gets an answer is
/// `Verdict::Unknown`.
pub fn login(
    accounts: &LdapAccounts,
    name: &str,
) -> Result<Verdict, coqui_access::guatiao::library::ProviderError> {
    use coqui_access::Authenticator;
    accounts.authenticate(attempt(name, "pw"))
}

/// Runs `work` on its own thread and gives its result, or panics if it has not finished
/// within `limit`: a login that should have timed out fails the test instead of hanging it.
pub fn within<T: Send + 'static>(
    limit: Duration,
    what: &str,
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (sender, receiver) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(work());
    });
    receiver
        .recv_timeout(limit)
        .unwrap_or_else(|_| panic!("{what} was still waiting after {limit:?}"))
}
