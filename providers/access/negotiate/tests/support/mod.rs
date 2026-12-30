//! What the tests against a real KDC share: a container runtime, a GSSAPI client, DER, and what a
//! provider answered. Each test uses its part.
#![allow(dead_code)]

use std::ffi::c_void;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::ptr;
use std::time::{Duration, Instant};

use coqui_access::{Negotiation, NegotiationStep, Verdict};
use libgssapi_sys as gss;

pub const BINDING: &[u8] = b"tls-server-end-point:0123456789abcdef";

pub fn run(runtime: &str, args: &[&str]) -> Output {
    Command::new(runtime)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("{runtime} {args:?}: {error}"))
}

pub fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

pub fn random_text() -> String {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).expect("a random source");
    data_encoding::HEXLOWER.encode(&bytes)
}

/// A KDC for `COQUI.TEST` in a container, removed with its image on drop.
pub struct Kdc {
    runtime: String,
    name: String,
    dir: tempfile::TempDir,
}

impl Kdc {
    /// Builds the image of `tests/<directory>/`, starts it with its KDC published on loopback and
    /// waits until it wrote `/out/ready`; `client/krb5.conf` then names that KDC.
    pub fn start(runtime: &str, directory: &str, environment: &[(&str, &str)]) -> Self {
        let kdc = Self {
            runtime: runtime.to_owned(),
            name: format!("coqui-negotiate-{directory}-{}", std::process::id()),
            dir: tempfile::tempdir().unwrap(),
        };
        fs::create_dir_all(kdc.path("out")).unwrap();
        fs::create_dir_all(kdc.path("client")).unwrap();
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(directory);
        let built = run(
            runtime,
            &["build", "-t", &kdc.image(), here.to_str().unwrap()],
        );
        assert!(built.status.success(), "build: {}", text(&built));
        let mount = format!("{}:/out:z", kdc.path("out").display());
        let variables: Vec<String> = environment
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        let image = kdc.image();
        let mut arguments = vec!["run", "-d", "--name", &kdc.name, "--hostname", "dc"];
        for variable in &variables {
            arguments.extend(["-e", variable]);
        }
        arguments.extend(["-p", "127.0.0.1::88", "-v", &mount, &image]);
        let started = run(runtime, &arguments);
        assert!(started.status.success(), "run: {}", text(&started));
        let deadline = Instant::now() + Duration::from_secs(120);
        while !kdc.path("out/ready").exists() {
            let running = run(runtime, &["inspect", "-f", "{{.State.Running}}", &kdc.name]);
            if Instant::now() > deadline || text(&running).trim() != "true" {
                panic!("not ready: {}", text(&run(runtime, &["logs", &kdc.name])));
            }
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
        kdc
    }

    /// Runs a command inside the container.
    pub fn exec(&self, command: &[&str]) -> Output {
        run(
            &self.runtime,
            &[&["exec", self.name.as_str()], command].concat(),
        )
    }

    fn image(&self) -> String {
        format!("{}-image", self.name)
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }
}

impl Drop for Kdc {
    fn drop(&mut self) {
        run(&self.runtime, &["rm", "-f", &self.name]);
        run(&self.runtime, &["rmi", "-f", &self.image()]);
    }
}

/// The container runtime `variable` names, `1` being podman.
pub fn runtime(variable: &str) -> String {
    match std::env::var(variable) {
        Ok(value) if value == "1" => "podman".to_owned(),
        Ok(value) if !value.is_empty() => value,
        _ => panic!("set {variable}=podman (or docker) to run this test"),
    }
}

/// A scenario and the name it is reported by.
pub type Named<World> = (&'static str, fn(&World));

/// Runs every scenario, so that one that fails is reported with the others, by name.
pub fn run_all<World>(world: &World, scenarios: &[Named<World>]) {
    let mut failed = Vec::new();
    for (name, scenario) in scenarios {
        if let Err(panic) = catch_unwind(AssertUnwindSafe(|| scenario(world))) {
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

pub fn oid(contents: &'static [u8]) -> gss::gss_OID_desc {
    gss::gss_OID_desc {
        length: contents.len() as u32,
        elements: contents.as_ptr().cast_mut().cast::<c_void>(),
    }
}

pub fn buffer(bytes: &[u8]) -> gss::gss_buffer_desc {
    gss::gss_buffer_desc {
        length: bytes.len(),
        value: bytes.as_ptr().cast_mut().cast::<c_void>(),
    }
}

pub const KRB5: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
pub const KRB5_MS: [u8; 9] = [0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02];
pub const SPNEGO: [u8; 6] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
pub const NT_PRINCIPAL: [u8; 10] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x01];
/// `GSS_KRB5_NT_ENTERPRISE_NAME`: a name the KDC looks up as a userPrincipalName.
pub const NT_ENTERPRISE: [u8; 10] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x06];

/// How the client frames its token.
#[derive(Clone, Copy, PartialEq)]
pub enum Framing {
    /// SPNEGO offering Kerberos, as a browser does.
    Spnego,
    /// A bare Kerberos token, with no SPNEGO around it.
    RawKerberos,
}

pub fn import(name: &str, kind: &'static [u8]) -> gss::gss_name_t {
    let mut minor = 0;
    let spec = buffer(name.as_bytes());
    let mut kind = oid(kind);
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
pub struct Client(gss::gss_cred_id_t);

impl Client {
    /// `mech` is the mechanism the credential is for: SPNEGO, or Kerberos for a bare token.
    pub fn new(principal: &str, password: &str, mech: &'static [u8]) -> Self {
        Self::named(principal, &NT_PRINCIPAL, password, mech)
    }

    /// As `kinit -E`: the name is sent as an enterprise name.
    pub fn enterprise(name: &str, password: &str) -> Self {
        Self::named(name, &NT_ENTERPRISE, password, &SPNEGO)
    }

    fn named(principal: &str, kind: &'static [u8], password: &str, mech: &'static [u8]) -> Self {
        let mut minor = 0;
        let mut name = import(principal, kind);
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
    pub fn start(&self, target: &str, binding: Option<&[u8]>, framing: Framing) -> Exchange {
        Exchange {
            cred: self.0,
            name: import(target, &NT_PRINCIPAL),
            binding: binding.map(<[u8]>::to_vec),
            framing,
            context: ptr::null_mut(),
        }
    }

    /// The first token for `target`, with channel bindings when given.
    pub fn token(&self, target: &str, binding: Option<&[u8]>) -> Vec<u8> {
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
pub struct Exchange {
    cred: gss::gss_cred_id_t,
    name: gss::gss_name_t,
    binding: Option<Vec<u8>>,
    framing: Framing,
    context: gss::gss_ctx_id_t,
}

impl Exchange {
    /// The next token for the acceptor, given what it last sent; `None` when the client is done.
    pub fn step(&mut self, input: &[u8]) -> Option<Vec<u8>> {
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

pub fn encode(tag: u8, content: &[u8]) -> Vec<u8> {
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
pub fn elements(mut input: &[u8]) -> Option<Vec<(u8, &[u8])>> {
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

/// The new content of a ticket's field, given its tag and content, or `None` to leave it.
pub type Edit<'a> = &'a dyn Fn(u8, &[u8]) -> Option<Vec<u8>>;

/// Rewrites fields of the ticket inside a real token, re-encoding every length around them.
pub fn rewrite_ticket(token: &[u8], edit: Edit<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, content) in elements(token).expect("a DER token") {
        out.extend(match tag {
            // Ticket ::= [APPLICATION 1] SEQUENCE { tkt-vno, realm, sname, enc-part }
            0x61 => {
                let (_, sequence) = elements(content).unwrap()[0];
                let fields: Vec<u8> = elements(sequence)
                    .unwrap()
                    .into_iter()
                    .flat_map(|(field, value)| match edit(field, value) {
                        Some(edited) => encode(field, &edited),
                        None => encode(field, value),
                    })
                    .collect();
                encode(0x61, &encode(0x30, &fields))
            }
            // The mechanism token inside SPNEGO is an OCTET STRING holding another token.
            0x04 if content.first() == Some(&0x60) && elements(content).is_some() => {
                encode(0x04, &rewrite_ticket(content, edit))
            }
            _ if tag & 0x20 != 0 && elements(content).is_some() => {
                encode(tag, &rewrite_ticket(content, edit))
            }
            _ => encode(tag, content),
        });
    }
    out
}

pub fn leg(token: Vec<u8>, binding: Option<&[u8]>) -> Negotiation {
    Negotiation {
        token: token.into(),
        channel_binding: binding.map(|data| data.to_vec().into()),
        ..Negotiation::default()
    }
}

pub fn verdict(step: NegotiationStep) -> Verdict {
    match step {
        NegotiationStep::Done(done) => done.verdict,
        other => panic!("expected the end, got {other:?}"),
    }
}

pub fn valid_name(step: NegotiationStep) -> String {
    match verdict(step) {
        Verdict::Valid(lookup) => lookup.value,
        other => panic!("expected valid, got {other:?}"),
    }
}
