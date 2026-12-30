//! The built library, mapped by a registry, offers both kinds, and a token crosses the C ABI as
//! the new kind's models and comes back as a verdict.

use std::path::{Path, PathBuf};
use std::process::Command;

use coqui_access::guatiao::library::{Kind, Registry};
use coqui_access::guatiao::{Alloc, FromValue, ToValue, Value};
use coqui_access::{
    Attempt, Authenticator, Negotiation, NegotiationStep, Negotiator, Verdict, takes,
};
use guatiao_serde::Presentation;
use guatiao_serde::text::json;

/// The cdylib this package builds: built here, and found through cargo's own report of where it
/// put it.
fn library() -> PathBuf {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("the target directory holds tmp")
        .to_path_buf();
    let mut build = Command::new(env!("CARGO"));
    build
        .args(["build", "--message-format=json", "--manifest-path"])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .arg("--target-dir")
        .arg(&target);
    if !cfg!(debug_assertions) {
        build.arg("--release");
    }
    let output = build.output().expect("cargo runs");
    assert!(output.status.success(), "the plugin builds");
    String::from_utf8(output.stdout)
        .expect("cargo writes JSON")
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|message| message["reason"] == "compiler-artifact")
        .filter(|message| message["target"]["name"] == "coqui_access_negotiate_plugin")
        .flat_map(|message| message["filenames"].as_array().cloned().unwrap_or_default())
        .filter_map(|file| file.as_str().map(PathBuf::from))
        .find(|file| {
            file.extension()
                .is_some_and(|extension| extension == std::env::consts::DLL_EXTENSION)
        })
        .expect("cargo built the library")
}

/// A keytab with one `HTTP/` entry and a key that opens nothing: enough for the provider to
/// hold acceptor credentials.
fn keytab(directory: &Path) -> String {
    let mut body = Vec::new();
    let mut name = |text: &str| {
        body.extend_from_slice(&(text.len() as u16).to_be_bytes());
        body.extend_from_slice(text.as_bytes());
    };
    let components = 2u16.to_be_bytes();
    name("PLUGIN.TEST");
    name("HTTP");
    name("plugin.test.invalid");
    let mut entry = components.to_vec();
    entry.extend(body);
    entry.extend_from_slice(&1u32.to_be_bytes());
    entry.extend_from_slice(&0u32.to_be_bytes());
    entry.push(1);
    entry.extend_from_slice(&18u16.to_be_bytes());
    entry.extend_from_slice(&4u16.to_be_bytes());
    entry.extend_from_slice(&[9; 4]);
    let mut file = vec![5, 2];
    file.extend((entry.len() as i32).to_be_bytes());
    file.extend(entry);
    let path = directory.join("svc.keytab");
    std::fs::write(&path, file).unwrap();
    path.to_str().unwrap().to_owned()
}

fn config(keytab: Option<&str>) -> Value {
    let key = keytab.map_or(String::new(), |path| format!(r#", "keytab": {path:?}"#));
    json::from_str(
        &format!(
            r#"{{ "service_names": ["HTTP/plugin.test.invalid"], "channel_binding": "off"{key} }}"#
        ),
        Alloc::rust(),
        Presentation::new(),
    )
    .unwrap()
}

#[test]
fn the_library_offers_both_kinds_and_a_token_crosses_the_abi() {
    let mut registry = Registry::new("coqui-access-negotiate-test", "0.0.0");
    registry.load_file(&library()).unwrap();
    let provider = registry
        .provider("coqui_access_negotiate")
        .expect("the library offers coqui_access_negotiate");
    for kind in [
        <dyn Authenticator as Kind>::NAME,
        <dyn Negotiator as Kind>::NAME,
    ] {
        assert!(provider.supports(kind), "{kind}");
    }
    assert!(!provider.supports("coqui_directory"));

    let directory = tempfile::tempdir().unwrap();
    let keytab = cfg!(target_os = "linux").then(|| keytab(directory.path()));
    let config = config(keytab.as_deref());
    if !cfg!(any(windows, target_os = "linux")) {
        assert!(provider.instantiate::<dyn Negotiator>(&config).is_err());
        return;
    }
    let authenticator = provider.instantiate::<dyn Authenticator>(&config).unwrap();
    assert_eq!(
        authenticator.describe().unwrap().takes.as_deref(),
        Some(takes::NEGOTIATE)
    );
    assert_eq!(
        authenticator.authenticate(Attempt::default()).unwrap(),
        Verdict::Unknown
    );

    // A pair of settings that has no answer is refused by name.
    let mut pair = coqui_access::guatiao::Map::new();
    pair.set("lookup", "sid");
    pair.set("account_from", "principal");
    let refusal = provider
        .instantiate::<dyn Negotiator>(&Value::from(pair))
        .expect_err("principal has no identifier to look up by");
    assert!(refusal.to_string().contains("account_from"), "{refusal}");

    let negotiator = provider.instantiate::<dyn Negotiator>(&config).unwrap();
    let step = negotiator
        .negotiate(Negotiation {
            token: vec![0x60, 0x03, 0x06, 0x01, 0x01].into(),
            secure: Some(true),
            ..Negotiation::default()
        })
        .unwrap();
    let NegotiationStep::Done(done) = step else {
        panic!("expected the end");
    };
    assert_eq!(done.verdict, Verdict::Invalid);
    // The models survive the value tree the ABI carries.
    let value = NegotiationStep::Done(done.clone()).to_value().unwrap();
    assert_eq!(
        NegotiationStep::from_value(&value).unwrap(),
        NegotiationStep::Done(done)
    );
}
