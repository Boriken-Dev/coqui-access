# `coqui-access-negotiate` — API header

Header-file-style reference for the `coqui-access-negotiate` crate: every public item with its
signature, contract and gotchas, so the crate can be used without reading its source. It ships
inside the package and is self-contained. Development documentation lives with the source at
<https://github.com/Boriken-Dev/coqui-access>.

MSRV Rust 1.89. No Cargo features. Depends on `coqui-access`, `coqui-access-kit`,
`coqui-builder` and `guatiao-builder`; on Windows on `windows-sys` (SSPI), on Linux on
`libgssapi-sys` (MIT GSSAPI: it needs the Kerberos development files and libclang to build) and on
libkrb5, which comes with it.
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
    pub account_from: AccountFrom,       // default Directory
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
pub enum AccountFrom { Directory, Principal }                  // Leaf, kebab-case: "directory", "principal"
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

The provider refuses no value of these settings, and one pair (`lookup` by `downlevel` or `sid` with
`account_from` set to `principal`: `GUATIAO_ERR_BAD_VALUE` from `new`). They are described field by field
(`coqui_builder::Describe`), so a host compares them against the profile a person chose.

- `service_names`: the service names a ticket may be for, `HTTP/host` with or without `@REALM`,
  compared case-insensitively. Empty derives them: Windows `HTTP/<DNS name of the machine>`;
  Linux every `HTTP/` principal of the keytab (`keytab`, else `KRB5_KTNAME`, else
  `/etc/krb5.keytab`). Empty after deriving: `new` fails with `GUATIAO_ERR_BAD_VALUE`. Several
  names that share one key (an Active Directory account with several service names) are all
  listed here.
- `realms`: empty is the service's own realm (the realm of the ticket's service name; on Windows
  the machine's DNS domain). A client of another realm is `Unknown`.
- `account_from`: what says which account a Kerberos ticket belongs to. `directory` is the
  directory's record in the ticket: on Linux the PAC's logon information (MS-PAC section 2.5), taken
  when its signature is by the service's key and it is this ticket's; on Windows the account of the
  token the system made from it, whose domain and name are looked up by the token's security
  identifier (`LookupAccountSidW`; **this may ask a domain controller**). `principal` is the ticket's
  client name, for a realm of MIT Kerberos or Heimdal alone, where the administrator gives the names
  and tickets carry no record; a record that is there all the same is used instead.
- A record that is there and cannot be taken is `Invalid` under either `account_from`:
  - its signature does not match, it cannot be read, or it gives the account no identifier of its own
    (a `UserId` of 0);
  - the account's name or its domain is empty or holds `@`, `\` or a control character, since a
    directory reads `name@domain` as an account of another domain;
  - on Windows, the token cannot be had or read, Windows knows no account of its identifier, or the
    account is not a user's (nor a computer's, with `machine_accounts`).

  Windows does not say that a ticket had no record, so there every Kerberos ticket is answered by its
  token or is `Invalid`, and the two "No record" columns below are Linux's.
- `lookup`: which of the account's names is answered.

  | `lookup` | `by` | The ticket has a record | No record, `directory` | No record, `principal` |
  | --- | --- | --- | --- | --- |
  | `name` | `name` | the account's name, `alice` | `Invalid` | the client name's user part |
  | `principal` | `name` | the account's name `@` the ticket's realm, `alice@REALM` | `Invalid` | the client name, whole |
  | `downlevel` | `name` | `DOMAIN\alice`, `DOMAIN` being the record's NetBIOS name | `Invalid` | refused at build |
  | `sid` | `id` | the account's security identifier | `Invalid` | refused at build |

  `name` drops the realm, so `alice` of two realms is one account unless `realms` allows one.
- The `Lookup` carries `claims`: `principal`, `realm`, and from a record `account`, `downlevel` and
  `sid`. **`principal` is the ticket's own text, not to be used to find an account**: a directory
  issues tickets under any name an account signs in with, a userPrincipalName among them, and its
  user part may be another account's name.
- `realms` is held against the ticket's realm, not the record's domain. A client of a trusted realm
  is `Unknown` until the realm is listed. **With several realms listed, look up by `principal` or
  `sid`**: `name` does not tell its `alice` from the service's own, and `downlevel` does not for
  certain, because that realm's KDC writes the NetBIOS name in the record.
- `machine_accounts`: false makes an account whose name, or whose client name, ends in `$` `Unknown`.
- `ntlm`: false makes a raw NTLM token `Unknown` (the client has no Kerberos; the host falls
  back), and a context that completes on any package but Kerberos too. On Linux it also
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
  `coqui_access_kit::secret::identifier()` and returned as `Continue`. It lives in memory, in the
  instance that started it, with the replay cache: every leg of an exchange must reach that
  instance, so behind several gateways a client's legs need sticky routing. A returned `context`
  is used once.
- `Done(Invalid)`: an empty or oversize token, an unknown or expired `context`, more than
  `max_legs` legs, a replayed token, a token the mechanism refuses (a bad ticket, a binding that
  does not match, a ticket for a service the keytab holds no key for), a service name not in
  `service_names`, a missing required binding, a Kerberos ticket without the directory's record
  (`account_from` set to `directory`), a record that cannot be taken.
- `Done(Unknown)`: a raw `NTLMSSP\0` token with `ntlm` off, a realm not allowed, a machine
  account.
- `Done(Valid(lookup))` carries the reply token (mutual authentication) and the context's expiry.
  No delegation is requested; a credential delivered anyway is released unused.
- `Err`: the platform could not find out (credentials gone, no memory; on Windows, the lookup of the
  account's identifier could not be done), or `busy`. Windows reports some network time-outs of that
  lookup as an identifier nobody has, which is `Invalid`.
- Linux names a ticket twice, and both must be a name in `service_names` (and, with the keytab,
  `opened` is the boundary): the **key that opened it** (GSSAPI's own word, `HTTP/host@REALM`,
  which is one name for every name that shares the key), and the **label** the ticket carries in
  the clear, read from the head of whichever leg holds it, which the client sets and which narrows
  which names of one key are taken. The label must name the realm of the key, a Kerberos context
  whose label cannot be read is `Invalid`, and the service's realm for the realm check is the
  key's, never the label's. The keytab is the boundary: it should hold only this service's keys
  (every key in it opens tickets), and a ticket for another service's key is refused only by the
  names. Windows reports the client-specified target.
- Where a platform does not report whether the client's channel binding matched (Windows, if
  SSPI leaves its result buffer unfilled), `required` answers `GUATIAO_ERR_UNSUPPORTED` instead
  of refusing every client. `when-sent` and `off` do not need the report.
- A client that offers no Kerberos (a SPNEGO token listing only NTLM, or a context that completes
  on another package) with `ntlm` off is `Unknown`, as a raw NTLM token is. A bare Kerberos token
  with no SPNEGO around it is `Invalid`.
- The replay cache keeps digests of the bytes of tokens that were **taken**, nothing else (a
  refused or fallen-back token is not recorded, so junk cannot push one out). It is a byte-level
  extra: a token wrapped again passes it, and the mechanism's own authenticator cache is the real
  defence.
- `Debug` shows no token, name or context. A secret never reaches an error message.
- The tests use no real credential: the Linux test runs a throwaway KDC in a container
  (`COQUI_TEST_KRB5=podman cargo test -p coqui-access-negotiate --test mit_kdc -- --ignored`) and a
  throwaway Active Directory domain controller, which is Samba's
  (`COQUI_TEST_SAMBA_DC=podman cargo test -p coqui-access-negotiate --test samba_dc -- --ignored`),
  the Windows tests send tokens that name nobody.
