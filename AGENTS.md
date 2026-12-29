# coqui-access — repository orientation

Contributor guidance for this checkout. Each crate has an `AGENTS.md` API header beside its
README; those headers describe the public API and ship with the crate.

| Header | Covers |
| --- | --- |
| `crates/coqui-access/AGENTS.md` | Kinds, models, error helpers, the pinned contract. |
| `crates/coqui-access-kit/AGENTS.md` | Secrets, private files, reloading tables. |
| `crates/coqui-roles/AGENTS.md` | Role authorizer. |
| `crates/coqui-access-claims/AGENTS.md` | The claims a client certificate carries, shared by the mtls and proxy providers; `forwarded`, who a proxied request comes from (trusted proxies, the address, the certificate chain). |
| `crates/coqui-access-signin/AGENTS.md` | Sign-in rules: which methods a sign-in may use, and what it still needs. |
| `crates/coqui-access-acl/AGENTS.md` | Access control lists on items: rights, entries, evaluation modes, inheritance, `AclAuthorizer`. |
| `providers/access/<name>/AGENTS.md` | One provider each: password, key, ldap, proxy, mtls, system, totp, passkey, negotiate. |

## Layout

| Path | What |
| --- | --- |
| `crates/` | Library crates: kinds, kit, roles, sign-in rules, item ACLs. The TLS peer crate and the network address list crate (`coqui-net-acl`) live in their own repositories and come from crates.io. |
| `providers/access/<name>/` | A provider as an ordinary library. |
| `bindings/dart/coqui_access/` | Plain Dart: a client's side of signing in and of pairing, no native code. Its `AGENTS.md` is the API header. A kit test (`pairing_cases`) writes its `test/pairing_cases.json` (`COQUI_WRITE_PAIRING_CASES=1` regenerates it), and a signin test (`sign_in_cases`) its `test/sign_in_cases.json` (`COQUI_WRITE_SIGN_IN_CASES=1`). |
| `providers/access/<name>/plugin/`, `crates/coqui-roles/plugin/`, `crates/coqui-access-signin/plugin/` | The same provider as a `cdylib`: its Guatiao config, the `providers!` line, and (password, key, mtls, totp, passkey) the storage formats it offers (`toml`, `json`) as a kit `Codec`. The passkey plugin offers four kinds, and a host builds one instance per kind, so what a sign-in carries between them (the registrations waiting, the challenges) is in files beside `source`. |
| `docs/`, `mkdocs.yml` | Narrative site; Rust API docs are published under `/rust/`. |

## Commands

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
```

The Dart package, from `bindings/dart/coqui_access`; its end-to-end suites run the example servers, built first:

```bash
cargo build -p coqui-access-kit --example pairing_server
cargo build -p coqui-access-signin --example sign_in_server
dart analyze --fatal-infos && dart format --output=none --set-exit-if-changed .
dart test
dart test -p chrome -c dart2js -c dart2wasm   # headless and muted (dart_test.yaml)
```

Regenerate the kind description after a deliberate contract change:
`GUATIAO_WRITE_HEADER=1 cargo test -p coqui-access --test contract`.

## Rules

- Kind names and kind floor hashes are an ABI. A kind grows by a method after its last one, marked
  `#[guatiao(since = N)]` with a default body: its floor hash stays, and a provider built before still loads
  and answers that body. Any other change to a method changes the hash, and providers built before are refused.
  A model grows by an `Option` field.
- Providers depend on `coqui-access`, `coqui-access-kit`, `coqui-builder` and `guatiao-builder` (a settings
  type and its configuration) and at most `coqui-peer-tls`, `coqui-peer` and `coqui-net-acl`; never on a
  host or on each other. Code two providers share belongs in a crate under `crates/`.
- `coqui-peer-tls` is pinned to an exact version (`=0.0.0-alpha.1`) in
  `[workspace.dependencies]`, and `coqui-peer` and `coqui-net-acl` at what it depends on, so a
  build has one of each. A version not published yet resolves through a local
  `[patch.crates-io]` that is never committed; a published change it needs pins a commit of
  that repository's `main` by git revision, never a branch.
- The shared libraries are code first: builders over `coqui_access_kit::Table`, records with
  guatiao derives, settings types deriving `coqui_builder::Describe` (a plugin reads its
  configuration through `guatiao_builder::Described`), no `from_toml`/`from_json`, no format crate in a normal
  dependency under any feature (a dev-dependency for tests is fine), nothing read from a file
  or the environment unless the caller asks. A storage format is chosen only in a `-plugin`
  crate, which implements the kit's `Codec` over the format crate it depends on.
- `coqui-access-passkey` departs from two of those, because WebAuthn is its own format and its verifier is
  not ours: `serde_json` is a normal dependency (the options and the browser's answers are WebAuthn's JSON, passed
  between browser and provider as text, and the verifier's state is kept as its JSON text), and `webauthn-rs-core` and
  `webauthn-attestation-ca` are pinned `=0.6.2` (the core's API may change in a minor version). It has no format
  crate for tables: the plugin's codec still chooses `toml` or `json`.
- A secret never reaches a log, a `Debug` output or an error message.
- Limits are defaults the caller can change; do not add a refusal a caller cannot lift.

## CI and release

- `.github/workflows/test.yml` runs fmt, clippy, tests and strict rustdoc on Linux, macOS and
  Windows, on stable and Rust 1.89, on demand and on `ci-*` tags.
- `.github/workflows/docs.yml` builds the narrative site and Rust API reference and deploys
  Pages. `release.yml` gates a source release on tests, a strict docs build and
  `tools/release_check.py`; a `v*` tag
  requires the owner's authorization for that release.
- `.github/workflows/cla.yaml` asks outside contributors to sign `CLA.md`.
- `python tools/release_check.py`, which a release runs and a test run does without its fetch, checks that the workspace manifests name each shared crate from one source,
  that `Cargo.lock` holds each git crate at one revision, and that the lock resolves with `cargo fetch --locked` from an empty
  cargo home (`--no-fetch` skips that network step). It tags and publishes nothing.
