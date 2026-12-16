//! The GSSAPI acceptor against a throwaway MIT KDC in a container.
//!
//! Ignored by default. `COQUI_TEST_KRB5=podman` (or `docker`; `1` means `podman`) builds the
//! image from `tests/container/`, starts the KDC with its port published on loopback, and runs
//! every scenario against it; the container and the image are removed afterwards. The client is
//! the machine's own libgssapi, signing in as the container's account `alice`, whose password the
//! test makes up for the run. Nobody's real credential is used.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::ptr;
use std::time::{Duration, Instant};

use coqui_access::{Negotiation, NegotiationStep, Negotiator, Verdict};
use coqui_access_negotiate::{ChannelBinding, Negotiate, NegotiateConfig};
use libgssapi_sys as gss;

const BINDING: &[u8] = b"tls-server-end-point:0123456789abcdef";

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

/// Builds and starts the KDC; returns it with the password of `alice`.
fn start(runtime: &str) -> (Kdc, String, u16) {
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
    let alice = random_text();
    let mount = format!("{}:/out:z", kdc.path("out").display());
    let started = run(
        runtime,
        &[
            "run",
            "-d",
            "--name",
            &kdc.name,
            "-e",
            &format!("ALICE_PW={alice}"),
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
    (kdc, alice, port)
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

/// `alice`'s credential, acquired with the password: nothing on disk.
struct Alice(gss::gss_cred_id_t);

impl Alice {
    fn new(password: &str) -> Self {
        let mut minor = 0;
        let user = buffer(b"alice@COQUI.TEST");
        let mut principal = oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x01]);
        let mut name = ptr::null_mut();
        // SAFETY: valid buffers and an out-pointer for the call.
        let major = unsafe {
            gss::gss_import_name(
                &mut minor,
                ptr::from_ref(&user).cast_mut(),
                &mut principal,
                &mut name,
            )
        };
        assert_eq!(major, 0, "import alice: {minor}");
        let secret = buffer(password.as_bytes());
        let mut spnego = oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]);
        let mechs = gss::gss_OID_set_desc {
            count: 1,
            elements: &mut spnego,
        };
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
            "alice's credential from the KDC: major {major:#x} minor {minor}"
        );
        Self(cred)
    }

    /// The first SPNEGO token for `target`, with channel bindings when given.
    fn token(&self, target: &str, binding: Option<&[u8]>) -> Vec<u8> {
        let mut minor = 0;
        let spec = buffer(target.as_bytes());
        let mut principal = oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x01]);
        let mut name = ptr::null_mut();
        // SAFETY: valid buffers and an out-pointer for the call.
        let major = unsafe {
            gss::gss_import_name(
                &mut minor,
                ptr::from_ref(&spec).cast_mut(),
                &mut principal,
                &mut name,
            )
        };
        assert_eq!(major, 0);
        let mut bindings = binding.map(|data| gss::gss_channel_bindings_struct {
            initiator_addrtype: 0,
            initiator_address: buffer(&[]),
            acceptor_addrtype: 0,
            acceptor_address: buffer(&[]),
            application_data: buffer(data),
        });
        let mut spnego = oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]);
        let mut context = ptr::null_mut();
        let mut output = buffer(&[]);
        // SAFETY: every pointer is valid for the call; the context is deleted below.
        let major = unsafe {
            gss::gss_init_sec_context(
                &mut minor,
                self.0,
                &mut context,
                name,
                &mut spnego,
                2,
                0,
                bindings.as_mut().map_or(ptr::null_mut(), ptr::from_mut),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut output,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        assert!(
            major == 0 || major == gss::_GSS_S_CONTINUE_NEEDED,
            "init for {target}: {major:#x} {minor}"
        );
        // SAFETY: GSSAPI filled the buffer; copied, then released with the name and context.
        let token = unsafe {
            std::slice::from_raw_parts(output.value.cast::<u8>(), output.length).to_vec()
        };
        unsafe {
            gss::gss_release_buffer(&mut minor, &mut output);
            gss::gss_release_name(&mut minor, &mut name);
            gss::gss_delete_sec_context(&mut minor, &mut context, ptr::null_mut());
        }
        token
    }
}

impl Drop for Alice {
    fn drop(&mut self) {
        let mut minor = 0;
        // SAFETY: released once.
        unsafe {
            gss::gss_release_cred(&mut minor, &mut self.0);
        }
    }
}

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

#[test]
#[ignore = "needs a container runtime: COQUI_TEST_KRB5=podman"]
fn alice_signs_in_through_every_rule_against_a_real_kdc() {
    let runtime = match std::env::var("COQUI_TEST_KRB5") {
        Ok(value) if value == "1" => "podman".to_owned(),
        Ok(value) if !value.is_empty() => value,
        _ => panic!("set COQUI_TEST_KRB5=podman (or docker) to run this test"),
    };
    let (kdc, password, _port) = start(&runtime);
    // SAFETY: the only test of this process, and the variable is set before GSSAPI is used.
    unsafe {
        std::env::set_var("KRB5_CONFIG", kdc.path("client/krb5.conf"));
    }
    let keytab = kdc.path("out/svc.keytab").to_str().unwrap().to_owned();
    let alice = Alice::new(&password);
    let http = "HTTP/localhost@COQUI.TEST";

    // The service names a keytab holds are what an empty configuration derives.
    let mut derive = NegotiateConfig::default();
    derive.keytab = Some(keytab.clone());
    let derived = Negotiate::new(derive).unwrap();
    assert_eq!(derived.service_names(), [http]);

    // Valid: alice, with the binding both sides hold.
    let provider_ = provider(&keytab, &["HTTP/localhost"], ChannelBinding::Required);
    let step = provider_
        .negotiate(leg(alice.token(http, Some(BINDING)), Some(BINDING)))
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
    let mismatched = provider(&keytab, &["HTTP/localhost"], ChannelBinding::Required);
    let step = mismatched
        .negotiate(leg(
            alice.token(http, Some(b"tls-server-end-point:other")),
            Some(BINDING),
        ))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);

    // No binding from the client: refused when required, taken when sent.
    let step = provider(&keytab, &["HTTP/localhost"], ChannelBinding::Required)
        .negotiate(leg(alice.token(http, None), Some(BINDING)))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);
    let step = provider(&keytab, &["HTTP/localhost"], ChannelBinding::WhenSent)
        .negotiate(leg(alice.token(http, None), Some(BINDING)))
        .unwrap();
    assert_eq!(valid_name(step), "alice");
    // With the check off, no binding is asked of the mechanism.
    let step = provider(&keytab, &["HTTP/localhost"], ChannelBinding::Off)
        .negotiate(leg(alice.token(http, Some(BINDING)), Some(BINDING)))
        .unwrap();
    assert_eq!(valid_name(step), "alice");

    // A ticket for a service the keytab holds a key for, but this provider does not serve.
    let step = provider(&keytab, &["HTTP/localhost"], ChannelBinding::Required)
        .negotiate(leg(
            alice.token("HOST/localhost@COQUI.TEST", Some(BINDING)),
            Some(BINDING),
        ))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);

    // A replay of a token that was taken.
    let replayed = provider(&keytab, &["HTTP/localhost"], ChannelBinding::Required);
    let token = alice.token(http, Some(BINDING));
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
    let step = provider(&keytab, &["HTTP/localhost"], ChannelBinding::Required)
        .negotiate(leg(alice.token(alias, Some(BINDING)), Some(BINDING)))
        .unwrap();
    assert_eq!(verdict(step), Verdict::Invalid);
    let both = provider(
        &keytab,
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
    missing.keytab = Some(kdc.path("out/nope.keytab").to_str().unwrap().to_owned());
    assert!(Negotiate::new(missing).is_err());
}
