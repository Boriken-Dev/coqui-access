//! The GSSAPI acceptor against a throwaway MIT KDC in a container.
//!
//! Ignored by default. `COQUI_TEST_KRB5=podman` (or `docker`; `1` means `podman`) builds the
//! image from `tests/container/`, starts the KDC with its port published on loopback, and runs
//! every scenario against it; the container and the image are removed afterwards. The KDC serves
//! one realm, `COQUI.TEST`. The client is the
//! machine's own libgssapi, signing in as accounts of the container whose passwords the test makes
//! up for the run. Nobody's real credential is used.
//!
//! Each scenario runs on its own and a failure is reported with the others, by name.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::ptr;
use std::time::{Duration, Instant};

use coqui_access::{Negotiation, NegotiationStep, Negotiator, Verdict};
use coqui_access_negotiate::{ChannelBinding, Negotiate, NegotiateConfig};
use libgssapi_sys as gss;

const BINDING: &[u8] = b"tls-server-end-point:0123456789abcdef";
const HTTP: &str = "HTTP/localhost@COQUI.TEST";

struct Kdc {
    runtime: String,
    name: String,
    dir: tempfile::TempDir,
}

impl Kdc {
    fn image(&self) -> String {
        format!("{}-image", self.name)
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }
}

impl Drop for Kdc {
    fn drop(&mut self) {
        let _ = Command::new(&self.runtime)
            .args(["rm", "-f", &self.name])
            .output();
        let _ = Command::new(&self.runtime)
            .args(["rmi", "-f", &self.image()])
            .output();
    }
}

fn run(runtime: &str, args: &[&str]) -> Output {
    Command::new(runtime)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("{runtime} {args:?}: {error}"))
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn random_text() -> String {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).expect("a random source");
    data_encoding::HEXLOWER.encode(&bytes)
}

/// The passwords the test made up for the run.
struct Passwords {
    alice: String,
    workstation: String,
}

/// Builds and starts the KDC.
fn start(runtime: &str) -> (Kdc, Passwords) {
    let kdc = Kdc {
        runtime: runtime.to_owned(),
        name: format!("coqui-negotiate-kdc-{}", std::process::id()),
        dir: tempfile::tempdir().unwrap(),
    };
    fs::create_dir_all(kdc.path("out")).unwrap();
    fs::create_dir_all(kdc.path("client")).unwrap();
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/container");
    let built = run(
        runtime,
        &["build", "-t", &kdc.image(), here.to_str().unwrap()],
    );
    assert!(built.status.success(), "build: {}", text(&built));
    let passwords = Passwords {
        alice: random_text(),
        workstation: random_text(),
    };
    let mount = format!("{}:/out:z", kdc.path("out").display());
    let started = run(
        runtime,
        &[
            "run",
            "-d",
            "--name",
            &kdc.name,
            "-e",
            &format!("ALICE_PW={}", passwords.alice),
            "-e",
            &format!("WS_PW={}", passwords.workstation),
            "-e",
            &format!("SHARED_PW={}", random_text()),
            "-p",
            "127.0.0.1::88",
            "-v",
            &mount,
            &kdc.image(),
        ],
    );
    assert!(started.status.success(), "run: {}", text(&started));
    let deadline = Instant::now() + Duration::from_secs(120);
    while !kdc.path("out/ready").exists() {
        let logs = run(runtime, &["logs", &kdc.name]);
        assert!(Instant::now() < deadline, "not ready: {}", text(&logs));
        std::thread::sleep(Duration::from_millis(250));
    }
    let published = run(runtime, &["port", &kdc.name, "88/tcp"]);
    let port: u16 = text(&published)
        .lines()
        .next()
        .and_then(|line| line.rsplit(':').next())
        .and_then(|port| port.trim().parse().ok())
        .unwrap_or_else(|| panic!("no published port: {}", text(&published)));
    fs::write(
        kdc.path("client/krb5.conf"),
        format!(
            "[libdefaults]\n  default_realm = COQUI.TEST\n  dns_lookup_kdc = false\n  \
             dns_lookup_realm = false\n  rdns = false\n  udp_preference_limit = 1\n\
             [realms]\n  COQUI.TEST = {{\n    kdc = 127.0.0.1:{port}\n  }}\n"
        ),
    )
    .unwrap();
    (kdc, passwords)
}

fn oid(contents: &'static [u8]) -> gss::gss_OID_desc {
    gss::gss_OID_desc {
        length: contents.len() as u32,
        elements: contents.as_ptr().cast_mut().cast::<c_void>(),
    }
}

fn buffer(bytes: &[u8]) -> gss::gss_buffer_desc {
    gss::gss_buffer_desc {
        length: bytes.len(),
        value: bytes.as_ptr().cast_mut().cast::<c_void>(),
    }
}

const KRB5: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
const KRB5_MS: [u8; 9] = [0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02];
const SPNEGO: [u8; 6] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
const NT_PRINCIPAL: [u8; 10] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x01];

/// How the client frames its token.
#[derive(Clone, Copy, PartialEq)]
enum Framing {
    /// SPNEGO offering Kerberos, as a browser does.
    Spnego,
    /// A bare Kerberos token, with no SPNEGO around it.
    RawKerberos,
}

fn import(name: &str) -> gss::gss_name_t {
    let mut minor = 0;
    let spec = buffer(name.as_bytes());
    let mut kind = oid(&NT_PRINCIPAL);
    let mut imported = ptr::null_mut();
    // SAFETY: valid buffers and an out-pointer for the call.
    let major = unsafe {
        gss::gss_import_name(
            &mut minor,
            ptr::from_ref(&spec).cast_mut(),
            &mut kind,
            &mut imported,
        )
    };
    assert_eq!(major, 0, "import {name}: {minor}");
    imported
}

/// A client's credential, acquired with the password: nothing on disk.
struct Client(gss::gss_cred_id_t);

impl Client {
    /// `mech` is the mechanism the credential is for: SPNEGO, or Kerberos for a bare token.
    fn new(principal: &str, password: &str, mech: &'static [u8]) -> Self {
        let mut minor = 0;
        let mut name = import(principal);
        let mut desired = oid(mech);
        let mechs = gss::gss_OID_set_desc {
            count: 1,
            elements: &mut desired,
        };
        let secret = buffer(password.as_bytes());
        let mut cred = ptr::null_mut();
        // SAFETY: valid arguments; the credential is released on drop.
        let major = unsafe {
            gss::gss_acquire_cred_with_password(
                &mut minor,
                name,
                ptr::from_ref(&secret).cast_mut(),
                gss::_GSS_C_INDEFINITE,
                ptr::from_ref(&mechs).cast_mut(),
                gss::GSS_C_INITIATE as i32,
                &mut cred,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        assert_eq!(
            major, 0,
            "{principal}'s credential from the KDC: major {major:#x} minor {minor}"
        );
        // SAFETY: released once.
        unsafe {
            gss::gss_release_name(&mut minor, &mut name);
        }
        Self(cred)
    }

    /// An exchange with `target`.
    fn start(&self, target: &str, binding: Option<&[u8]>, framing: Framing) -> Exchange {
        Exchange {
            cred: self.0,
            name: import(target),
            binding: binding.map(<[u8]>::to_vec),
            framing,
            context: ptr::null_mut(),
        }
    }

    /// The first token for `target`, with channel bindings when given.
    fn token(&self, target: &str, binding: Option<&[u8]>) -> Vec<u8> {
        self.start(target, binding, Framing::Spnego)
            .step(&[])
            .expect("a first token")
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let mut minor = 0;
        // SAFETY: released once.
        unsafe {
            gss::gss_release_cred(&mut minor, &mut self.0);
        }
    }
}

/// The client's side of one exchange, kept across legs.
struct Exchange {
    cred: gss::gss_cred_id_t,
    name: gss::gss_name_t,
    binding: Option<Vec<u8>>,
    framing: Framing,
    context: gss::gss_ctx_id_t,
}

impl Exchange {
    /// The next token for the acceptor, given what it last sent; `None` when the client is done.
    fn step(&mut self, input: &[u8]) -> Option<Vec<u8>> {
        let mut minor = 0;
        let mut mech = if self.framing == Framing::RawKerberos {
            oid(&KRB5)
        } else {
            oid(&SPNEGO)
        };
        let mut bindings = self
            .binding
            .as_deref()
            .map(|data| gss::gss_channel_bindings_struct {
                initiator_addrtype: 0,
                initiator_address: buffer(&[]),
                acceptor_addrtype: 0,
                acceptor_address: buffer(&[]),
                application_data: buffer(data),
            });
        let mut incoming = buffer(input);
        let mut output = buffer(&[]);
        // SAFETY: every pointer is valid for the call; the context is deleted on drop.
        let major = unsafe {
            gss::gss_init_sec_context(
                &mut minor,
                self.cred,
                &mut self.context,
                self.name,
                &mut mech,
                2,
                0,
                bindings.as_mut().map_or(ptr::null_mut(), ptr::from_mut),
                if input.is_empty() {
                    ptr::null_mut()
                } else {
                    &mut incoming
                },
                ptr::null_mut(),
                &mut output,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        assert!(
            major == 0 || major == gss::_GSS_S_CONTINUE_NEEDED,
            "init: {major:#x} {minor}"
        );
        let token = if output.value.is_null() || output.length == 0 {
            None
        } else {
            // SAFETY: GSSAPI filled the buffer; copied, then released.
            let bytes = unsafe {
                std::slice::from_raw_parts(output.value.cast::<u8>(), output.length).to_vec()
            };
            Some(bytes)
        };
        if !output.value.is_null() {
            // SAFETY: allocated by GSSAPI, released once.
            unsafe {
                gss::gss_release_buffer(&mut minor, &mut output);
            }
        }
        token
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let mut minor = 0;
        // SAFETY: released once each.
        unsafe {
            gss::gss_release_name(&mut minor, &mut self.name);
            if !self.context.is_null() {
                gss::gss_delete_sec_context(&mut minor, &mut self.context, ptr::null_mut());
            }
        }
    }
}

// --- relabelling a real token ------------------------------------------------------------------

fn encode(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let bytes = content.len().to_be_bytes();
        let significant: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
        out.push(0x80 | significant.len() as u8);
        out.extend(significant);
    }
    out.extend(content);
    out
}

/// A sequence of DER elements, or `None` when `input` is not exactly one.
fn elements(mut input: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut found = Vec::new();
    while !input.is_empty() {
        let (&tag, rest) = input.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (length, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 || rest.len() < count {
                return None;
            }
            let length = rest[..count]
                .iter()
                .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
            (length, &rest[count..])
        };
        if rest.len() < length {
            return None;
        }
        found.push((tag, &rest[..length]));
        input = &rest[length..];
    }
    Some(found)
}

/// Replaces the realm and the service name in the plaintext ticket of a real token, re-encoding
/// every length around them. The encrypted part is untouched, so the key still opens it.
fn relabel(token: &[u8], realm: Option<&str>, name: Option<&[&str]>) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, content) in elements(token).expect("a DER token") {
        out.extend(match tag {
            // Ticket ::= [APPLICATION 1] SEQUENCE { tkt-vno, realm, sname, enc-part }
            0x61 => {
                let (_, sequence) = elements(content).unwrap()[0];
                let mut fields = Vec::new();
                for (field, value) in elements(sequence).unwrap() {
                    fields.extend(match (field, realm, name) {
                        (0xa1, Some(realm), _) => encode(0xa1, &encode(0x1b, realm.as_bytes())),
                        (0xa2, _, Some(parts)) => {
                            let strings: Vec<u8> = parts
                                .iter()
                                .flat_map(|part| encode(0x1b, part.as_bytes()))
                                .collect();
                            let principal = encode(
                                0x30,
                                &[
                                    encode(0xa0, &encode(0x02, &[2])),
                                    encode(0xa1, &encode(0x30, &strings)),
                                ]
                                .concat(),
                            );
                            encode(0xa2, &principal)
                        }
                        _ => encode(field, value),
                    });
                }
                encode(0x61, &encode(0x30, &fields))
            }
            // The mechanism token inside SPNEGO is an OCTET STRING holding another token.
            0x04 if content.first() == Some(&0x60) && elements(content).is_some() => {
                encode(0x04, &relabel(content, realm, name))
            }
            _ if tag & 0x20 != 0 && elements(content).is_some() => {
                encode(tag, &relabel(content, realm, name))
            }
            _ => encode(tag, content),
        });
    }
    out
}

// --- the provider and what it answers ----------------------------------------------------------

fn provider(keytab: &str, names: &[&str], binding: ChannelBinding) -> Negotiate {
    let mut config = NegotiateConfig::default();
    config.keytab = Some(keytab.to_owned());
    config.service_names = names.iter().map(|name| (*name).to_owned()).collect();
    config.channel_binding = binding;
    Negotiate::new(config).expect("the keytab gives acceptor credentials")
}

fn leg(token: Vec<u8>, binding: Option<&[u8]>) -> Negotiation {
    Negotiation {
        token: token.into(),
        channel_binding: binding.map(|data| data.to_vec().into()),
        ..Negotiation::default()
    }
}

fn verdict(step: NegotiationStep) -> Verdict {
    match step {
        NegotiationStep::Done(done) => done.verdict,
        other => panic!("expected the end, got {other:?}"),
    }
}

fn valid_name(step: NegotiationStep) -> String {
    match verdict(step) {
        Verdict::Valid(lookup) => lookup.value,
        other => panic!("expected valid, got {other:?}"),
    }
}

/// What the scenarios share.
struct World {
    keytab: String,
    alice: Client,
    workstation: Client,
}

impl World {
    fn strict(&self) -> Negotiate {
        provider(&self.keytab, &["HTTP/localhost"], ChannelBinding::Required)
    }
}

type Scenario = fn(&World);

/// Everything the first version of this test held: one sign-in, and each rule it is held to.
fn alice_signs_in_through_every_rule(world: &World) {
    let alice = &world.alice;
    let keytab = &world.keytab;

    // The service names a keytab holds are what an empty configuration derives.
    let mut derive = NegotiateConfig::default();
    derive.keytab = Some(keytab.clone());
    let derived = Negotiate::new(derive).unwrap();
    assert_eq!(derived.service_names(), [HTTP]);

    // Valid: alice, with the binding both sides hold.
    let step = world
        .strict()
        .negotiate(leg(alice.token(HTTP, Some(BINDING)), Some(BINDING)))
        .unwrap();
    let NegotiationStep::Done(done) = &step else {
        panic!("expected the end, got {step:?}");
    };
    assert!(
        done.token.is_some(),
        "mutual authentication answers a token"
    );
    assert!(done.expires_unix.is_some_and(|at| at > 0));
    let Verdict::Valid(lookup) = &done.verdict else {
        panic!("expected valid: {step:?}");
    };
    assert_eq!(
        (lookup.by.as_str(), lookup.value.as_str()),
        ("name", "alice")
    );
    let claims = lookup.claims.as_ref().unwrap();
    assert_eq!(claims.get("principal"), ["alice@COQUI.TEST"]);
    assert_eq!(claims.get("realm"), ["COQUI.TEST"]);

    // A binding that does not match: refused by the mechanism.
    let step = world
        .strict()
        .negotiate(leg(
            alice.token(HTTP, Some(b"tls-server-end-point:other")),
            Some(BINDING),
        ))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);

    // No binding from the client: refused when required, taken when sent.
    let step = world
        .strict()
        .negotiate(leg(alice.token(HTTP, None), Some(BINDING)))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);
    let step = provider(keytab, &["HTTP/localhost"], ChannelBinding::WhenSent)
        .negotiate(leg(alice.token(HTTP, None), Some(BINDING)))
        .unwrap();
    assert_eq!(valid_name(step), "alice");
    // With the check off, no binding is asked of the mechanism.
    let step = provider(keytab, &["HTTP/localhost"], ChannelBinding::Off)
        .negotiate(leg(alice.token(HTTP, Some(BINDING)), Some(BINDING)))
        .unwrap();
    assert_eq!(valid_name(step), "alice");

    // A ticket for a service the keytab holds a key for, but this provider does not serve.
    let step = world
        .strict()
        .negotiate(leg(
            alice.token("HOST/localhost@COQUI.TEST", Some(BINDING)),
            Some(BINDING),
        ))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);

    // A replay of a token that was taken.
    let replayed = world.strict();
    let token = alice.token(HTTP, Some(BINDING));
    assert_eq!(
        valid_name(
            replayed
                .negotiate(leg(token.clone(), Some(BINDING)))
                .unwrap()
        ),
        "alice"
    );
    assert_eq!(
        verdict(replayed.negotiate(leg(token, Some(BINDING))).unwrap()),
        Verdict::Invalid
    );

    // One key under two names: the alias is taken only when it is listed.
    let alias = "HTTP/alias.coqui.test@COQUI.TEST";
    let step = world
        .strict()
        .negotiate(leg(alice.token(alias, Some(BINDING)), Some(BINDING)))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);
    let both = provider(
        keytab,
        &["HTTP/localhost", "HTTP/alias.coqui.test"],
        ChannelBinding::Required,
    );
    let step = both
        .negotiate(leg(alice.token(alias, Some(BINDING)), Some(BINDING)))
        .unwrap();
    assert_eq!(valid_name(step), "alice");

    // A garbage token and an unreadable keytab.
    assert_eq!(
        verdict(
            both.negotiate(leg(vec![0x60, 0x03, 0x06, 0x01, 0x01], Some(BINDING)))
                .unwrap()
        ),
        Verdict::Invalid
    );
    let mut missing = NegotiateConfig::default();
    missing.keytab = Some(format!("{keytab}.nope"));
    assert!(Negotiate::new(missing).is_err());
}

/// H1: a ticket whose plaintext realm is rewritten is refused: the realm the service takes
/// tickets for is the realm of the key that opened it, and the realm in the clear is a label.
/// With the realm named in `realms`, the label is still refused.
fn a_rewritten_realm_is_refused(world: &World) {
    let real = world.alice.token(HTTP, Some(BINDING));
    let forged = relabel(&real, Some("OTHER.TEST"), None);
    let step = world
        .strict()
        .negotiate(leg(forged.clone(), Some(BINDING)))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);
    let mut config = NegotiateConfig::default();
    config.keytab = Some(world.keytab.clone());
    config.service_names = vec!["HTTP/localhost".to_owned()];
    config.realms = vec!["COQUI.TEST".to_owned(), "OTHER.TEST".to_owned()];
    let listed = Negotiate::new(config).unwrap();
    let step = listed.negotiate(leg(forged, Some(BINDING))).unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);
}

/// M1: another service's ticket, relabelled as this service's, is refused.
fn a_rewritten_service_name_is_refused(world: &World) {
    let host = world
        .alice
        .token("HOST/localhost@COQUI.TEST", Some(BINDING));
    let forged = relabel(&host, None, Some(&["HTTP", "localhost"]));
    let step = world
        .strict()
        .negotiate(leg(forged.clone(), Some(BINDING)))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid, "relabelled, binding held");
    // Without a binding to hold it to, the key that opened the ticket still decides.
    let step = provider(&world.keytab, &["HTTP/localhost"], ChannelBinding::Off)
        .negotiate(leg(forged, None))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid, "relabelled, no binding");
    // The relabelling of a name this provider serves to another it serves does no harm: the key
    // that opened the ticket is a served name, and so is the label.
    let alias = world
        .alice
        .token("HTTP/alias.coqui.test@COQUI.TEST", Some(BINDING));
    let relabelled = relabel(&alias, None, Some(&["HTTP", "localhost"]));
    let step = world
        .strict()
        .negotiate(leg(relabelled, Some(BINDING)))
        .unwrap();
    assert_eq!(valid_name(step), "alice");
}

fn a_machine_account_is_unknown_unless_admitted(world: &World) {
    let token = world.workstation.token(HTTP, Some(BINDING));
    let step = world.strict().negotiate(leg(token, Some(BINDING))).unwrap();
    assert_eq!(verdict(step), Verdict::Unknown);
    let mut config = NegotiateConfig::default();
    config.keytab = Some(world.keytab.clone());
    config.service_names = vec!["HTTP/localhost".to_owned()];
    config.machine_accounts = true;
    let admitting = Negotiate::new(config).unwrap();
    let token = world.workstation.token(HTTP, Some(BINDING));
    assert_eq!(
        valid_name(admitting.negotiate(leg(token, Some(BINDING))).unwrap()),
        "ws$"
    );
}

fn microsofts_kerberos_oid_is_taken(world: &World) {
    // A Windows client lists Microsoft's Kerberos OID where a browser lists the standard one, and
    // sends the Kerberos token after it. The OIDs have one length, so the list is a byte
    // replacement away: the first OID of the token is the list's.
    let mut token = world.alice.token(HTTP, Some(BINDING));
    let at = token
        .windows(KRB5.len())
        .position(|window| window == KRB5)
        .expect("the mechanism list names Kerberos");
    token[at..at + KRB5.len()].copy_from_slice(&KRB5_MS);
    let step = world.strict().negotiate(leg(token, Some(BINDING))).unwrap();
    assert_eq!(valid_name(step), "alice");
}

fn a_bare_kerberos_token_is_refused_not_an_error(world: &World) {
    let client = Client::new("alice@COQUI.TEST", &world.alice_password(), &KRB5);
    let token = client
        .start(HTTP, Some(BINDING), Framing::RawKerberos)
        .step(&[])
        .unwrap();
    let step = world
        .strict()
        .negotiate(leg(token, Some(BINDING)))
        .expect("a bare Kerberos token is a refusal, not a failure to find out");
    assert_eq!(verdict(step), Verdict::Invalid);
}

/// The mechanism token inside a SPNEGO token: the OCTET STRING that holds a Kerberos token.
fn mech_token(token: &[u8]) -> Option<Vec<u8>> {
    for (tag, content) in elements(token)? {
        if tag == 0x04 && content.first() == Some(&0x60) {
            return Some(content.to_vec());
        }
        if tag & 0x20 != 0
            && let Some(found) = mech_token(content)
        {
            return Some(found);
        }
    }
    None
}

/// An exchange of more than one leg: the client lists a mechanism the acceptor does not take
/// first and sends no token with it, so the acceptor names Kerberos and waits for the token, which
/// the client then sends in a `NegTokenResp`.
fn a_second_leg_continues_the_exchange(world: &World) {
    let ntlm = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
    let mechs = encode(0x30, &[encode(0x06, &ntlm), encode(0x06, &KRB5)].concat());
    let init = encode(
        0x60,
        &[
            encode(0x06, &SPNEGO),
            encode(0xa0, &encode(0x30, &encode(0xa0, &mechs))),
        ]
        .concat(),
    );
    let provider = world.strict();
    let step = provider.negotiate(leg(init, Some(BINDING))).unwrap();
    let NegotiationStep::Continue(next) = step else {
        panic!("expected another leg, got {step:?}");
    };
    // The client's Kerberos token, as the second leg of the exchange.
    let real = world.alice.token(HTTP, Some(BINDING));
    let kerberos = mech_token(&real).expect("a Kerberos token inside the SPNEGO one");
    let response = encode(
        0xa1,
        &encode(
            0x30,
            &[
                encode(0xa0, &encode(0x0a, &[1])),
                encode(0xa2, &encode(0x04, &kerberos)),
            ]
            .concat(),
        ),
    );
    let step = provider
        .negotiate(Negotiation {
            context: Some(next.context.clone()),
            ..leg(response, Some(BINDING))
        })
        .unwrap();
    // The acceptor took the Kerberos token and waits for the client's closing message, which
    // only a client that holds the context can make: a second `Continue`, on the same exchange.
    let NegotiationStep::Continue(last) = step else {
        panic!("expected a second leg to follow, got {step:?}");
    };
    assert_ne!(
        last.context, next.context,
        "each leg has a context of its own"
    );
    // The first leg's context was used up by the second.
    let again = Negotiation {
        context: Some(next.context),
        ..leg(vec![0xa1, 0x00], Some(BINDING))
    };
    assert_eq!(
        verdict(provider.negotiate(again).unwrap()),
        Verdict::Invalid
    );
}

impl World {
    fn alice_password(&self) -> String {
        std::env::var("COQUI_NEGOTIATE_TEST_ALICE").expect("set by the test")
    }
}

#[test]
#[ignore = "needs a container runtime: COQUI_TEST_KRB5=podman"]
fn the_acceptor_against_a_real_kdc() {
    let runtime = match std::env::var("COQUI_TEST_KRB5") {
        Ok(value) if value == "1" => "podman".to_owned(),
        Ok(value) if !value.is_empty() => value,
        _ => panic!("set COQUI_TEST_KRB5=podman (or docker) to run this test"),
    };
    let (kdc, passwords) = start(&runtime);
    // SAFETY: the only test of this process, and the variables are set before GSSAPI is used.
    unsafe {
        std::env::set_var("KRB5_CONFIG", kdc.path("client/krb5.conf"));
        std::env::set_var("COQUI_NEGOTIATE_TEST_ALICE", &passwords.alice);
    }
    let world = World {
        keytab: kdc.path("out/svc.keytab").to_str().unwrap().to_owned(),
        alice: Client::new("alice@COQUI.TEST", &passwords.alice, &SPNEGO),
        workstation: Client::new("ws$@COQUI.TEST", &passwords.workstation, &SPNEGO),
    };
    let scenarios: [(&str, Scenario); 7] = [
        ("every rule", alice_signs_in_through_every_rule),
        ("rewritten realm", a_rewritten_realm_is_refused),
        (
            "rewritten service name",
            a_rewritten_service_name_is_refused,
        ),
        (
            "machine account",
            a_machine_account_is_unknown_unless_admitted,
        ),
        ("Microsoft's OID", microsofts_kerberos_oid_is_taken),
        (
            "bare Kerberos token",
            a_bare_kerberos_token_is_refused_not_an_error,
        ),
        ("second leg", a_second_leg_continues_the_exchange),
    ];
    let mut failed = Vec::new();
    for (name, scenario) in scenarios {
        if let Err(panic) = catch_unwind(AssertUnwindSafe(|| scenario(&world))) {
            let message = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()))
                .unwrap_or_default();
            failed.push(format!("{name}: {message}"));
        }
    }
    assert!(
        failed.is_empty(),
        "scenarios failed:\n{}",
        failed.join("\n")
    );
}
