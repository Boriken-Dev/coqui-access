# `coqui-access-negotiate` — API header

Header-file-style reference for the `coqui-access-negotiate` crate: every public item with its
signature, contract and gotchas, so the crate can be used without reading its source. It ships
inside the package and is self-contained. Development documentation lives with the source at
<https://github.com/Boriken-Dev/coqui-access>.

MSRV Rust 1.89. No Cargo features. Depends on `coqui-access`, `coqui-access-kit`,
`coqui-builder` and `guatiao-builder`; on Windows on `windows-sys` (SSPI), on Linux on
`libgssapi-sys` (MIT GSSAPI: it needs the Kerberos development files and libclang to build).
Everything is at the root. `unsafe` lives in `src/os/windows.rs` and `src/os/unix.rs` alone,
checked by `tests/unsafe_stays_in_os.rs`; the root is `#![deny(unsafe_code)]`. The loadable
library is the separate crate `coqui-access-negotiate-plugin`, provider id
`coqui_access_negotiate`.

```rust
pub const SUPPORTED: bool;               // Windows (SSPI) and Linux (MIT GSSAPI)

pub const DEFAULT_MAX_TOKEN_BYTES: Limit;        // 65 536 (decoded)
pub const DEFAULT_MAX_LEGS: Limit;               // 3
pub const DEFAULT_PENDING_CONTEXTS: Limit;       // 1 024
pub const DEFAULT_CONTEXT_SECONDS: u32;          // 30
pub const DEFAULT_CLOCK_SKEW_SECONDS: u32;       // 300
pub const DEFAULT_REPLAY_CACHE_ENTRIES: Limit;   // 65 536

#[non_exhaustive]                        // coqui_builder::Describe; deny_unknown_fields
pub struct NegotiateConfig {
    pub service_names: Vec<String>,      // default empty = derived (see below)
    pub realms: Vec<String>,             // default empty = the service's own realm
    pub lookup: LookupBy,                // default Name
    pub machine_accounts: bool,          // default false
    pub ntlm: bool,                      // default false
    pub channel_binding: ChannelBinding, // default Required
    pub keytab: Option<String>,          // default None = the GSSAPI default (Linux)
    pub max_token_bytes: Limit,          // DEFAULT_MAX_TOKEN_BYTES
    pub max_legs: Limit,                 // DEFAULT_MAX_LEGS
    pub pending_contexts: Limit,         // DEFAULT_PENDING_CONTEXTS
    pub context_seconds: u32,            // DEFAULT_CONTEXT_SECONDS
    pub clock_skew_seconds: u32,         // DEFAULT_CLOCK_SKEW_SECONDS
    pub replay_cache_entries: Limit,     // DEFAULT_REPLAY_CACHE_ENTRIES; 0 keeps none
}
impl Default for NegotiateConfig;        // every default above

pub enum LookupBy { Name, Principal, Downlevel, Sid }          // Leaf, kebab-case: "name", "principal", ...
pub enum ChannelBinding { Required, WhenSent, Off }            // Leaf, kebab-case: "required", "when-sent", "off"

#[derive(Provider)]                      // Authenticator, Negotiator; id "coqui_access_negotiate"
pub struct Negotiate;                    // Debug
impl Negotiate {
    pub fn new(config: NegotiateConfig) -> Result<Self, ProviderError>;
    pub fn config(&self) -> &NegotiateConfig;
    pub fn service_names(&self) -> &[String];                  // configured, or derived
}
impl TryFrom<NegotiateConfig> for Negotiate;
impl TryFrom<Described<NegotiateConfig>> for Negotiate;
impl Authenticator for Negotiate;        // authenticate: Unknown; describe: takes = "negotiate"
impl Negotiator for Negotiate;           // negotiate(Negotiation) -> Result<NegotiationStep, ProviderError>
```

## Settings

The provider refuses no value of these settings. They are described field by field
(`coqui_builder::Describe`), so a host compares them against the profile a person chose.

- `service_names`: the service names a ticket may be for, `HTTP/host` with or without `@REALM`,
  compared case-insensitively. Empty derives them: Windows `HTTP/<DNS name of the machine>`;
  Linux every `HTTP/` principal of the keytab (`keytab`, else `KRB5_KTNAME`, else
  `/etc/krb5.keytab`). Empty after deriving: `new` fails with `GUATIAO_ERR_BAD_VALUE`. Several
  names that share one key (an Active Directory account with several service names) are all
  listed here.
- `realms`: empty is the service's own realm (the realm of the ticket's service name; on Windows
  the machine's DNS domain). A client of another realm is `Unknown`.
- `lookup`: `name` is the user part (`alice`), `principal` is `alice@REALM`, both answered as
  `by: "name"`; `downlevel` is `DOMAIN\alice` (`by: "name"`) and `sid` the security identifier
  (`by: "id"`), Windows only (`unsupported` at build elsewhere). The `Lookup` also carries
  `claims`: `principal`, `realm`, and on Windows `downlevel` and `sid`.
- `machine_accounts`: false makes a client name ending in `$` `Unknown`.
- `ntlm`: false makes a raw NTLM token `Unknown` (the client has no Kerberos; the host falls
  back) and a context that completes on any package but Kerberos `Invalid`. On Linux it also
  limits the negotiable mechanisms of the credentials to Kerberos.
- `channel_binding`: `required` needs the consumer to give `Negotiation::channel_binding` and the
  client's ticket to carry the same (`Invalid` otherwise); `when-sent` hands over a binding the
  consumer gave and takes a client that sent none (a mismatch is still refused by the
  mechanism); `off` checks nothing. Linux decides by `GSS_C_CHANNEL_BOUND_FLAG` (MIT 1.19+),
  Windows by the `SEC_CHANNEL_BINDINGS_RESULT` buffer.
- `keytab`: a path, or `FILE:path` (Linux). Windows has none and answers `unsupported` when set.
- Limits: `max_token_bytes` (a longer or empty token is `Invalid`), `max_legs`,
  `pending_contexts` (past it `negotiate` errors with `coqui_access::error::busy()`),
  `context_seconds`, `clock_skew_seconds` (the replay cache keeps a digest for twice it; the
  mechanism's own skew is the domain's policy on Windows and `clockskew` in `krb5.conf` on
  Linux), `replay_cache_entries` (the oldest digest is forgotten past it; `0` keeps none).

## Behaviour

- `negotiate` is one leg. A partial context is kept inside the provider under
  `coqui_access_kit::secret::identifier()` and returned as `Continue`; every kind instance of one
  provider shares them. A returned `context` is used once.
- `Done(Invalid)`: an empty or oversize token, an unknown or expired `context`, more than
  `max_legs` legs, a replayed token, a token the mechanism refuses (a bad ticket, a binding that
  does not match, a ticket for a service the keytab holds no key for), a service name not in
  `service_names`, a missing required binding, a context that did not complete on Kerberos with
  `ntlm` off.
- `Done(Unknown)`: a raw `NTLMSSP\0` token with `ntlm` off, a realm not allowed, a machine
  account.
- `Done(Valid(lookup))` carries the reply token (mutual authentication) and the context's expiry.
  No delegation is requested; a credential delivered anyway is released unused.
- `Err`: the platform could not find out (credentials gone, no memory), or `busy`.
- The service name checked is the ticket's own, read from the plaintext head of the first token,
  because GSSAPI names the key that opened it, which is one name for every name that shares the
  key. It is a label the client sets: it narrows which names of one key are taken and proves
  nothing the key does not. Windows reports the client-specified target.
- `Debug` shows no token, name or context. A secret never reaches an error message.
- The tests use no real credential: the Linux test runs a throwaway KDC in a container
  (`COQUI_TEST_KRB5=podman cargo test -p coqui-access-negotiate --test mit_kdc -- --ignored`),
  the Windows tests send tokens that name nobody.
