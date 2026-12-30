# coqui-access-negotiate

[![Version](https://img.shields.io/badge/version-0.1.0--dev-blue.svg)](https://github.com/Boriken-Dev/coqui-access/blob/main/CHANGELOG.md#unreleased)
[![Rust version](https://img.shields.io/badge/rust-1.89%2B-blue.svg)](https://github.com/Boriken-Dev/coqui-access/blob/main/Cargo.toml)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](https://github.com/Boriken-Dev/coqui-access/blob/main/LICENSE)

**Kerberos and SPNEGO sign-in** for the HTTP `Negotiate` scheme. A browser or tool on a
domain-joined machine sends a token its operating system made for this service; the provider
accepts it through the operating system and answers who the client is. Nothing is typed: the
client's ticket is the credential.

## Features

- **Two kinds** — `coqui_negotiator` takes the token, over one or more legs, and answers the next
  token or the end; `coqui_authenticator` is offered only to say what it takes (`negotiate`), and
  its `authenticate` answers `Unknown`.
- **SSPI on Windows, MIT GSSAPI on Linux** — `AcceptSecurityContext` with the `Negotiate`
  package; `gss_accept_sec_context` with the keytab as a credential store of this provider's own
  (never `KRB5_KTNAME`). Other platforms answer `unsupported` at build.
- **The account from the directory's own record** — an Active Directory domain names the account in
  every ticket (the PAC: its name, domain and security identifier), and that is what is answered,
  on Linux as on Windows. The client name of a ticket is only a name the account may sign in with.
- **Checked after the mechanism** — the client's realm, the service name the ticket was issued
  for, machine accounts, the package the context completed on (Kerberos, unless `ntlm`) and the
  TLS channel binding (RFC 5929 `tls-server-end-point`).
- **A replay cache of its own** over token digests, and bounded legs, token sizes and pending
  exchanges.
- **Settings are described, not judged** — `NegotiateConfig` derives `coqui_builder::Describe`, so
  a host compares a value against the profile a person chose. The provider refuses no value, and one
  pair (below).

## Installation

```bash
cargo add coqui-access-negotiate --git https://github.com/Boriken-Dev/coqui-access
```

On Linux the build needs MIT Kerberos' development files (`krb5-devel`, `libkrb5-dev`) and
libclang (bindgen builds `libgssapi-sys`). Windows needs nothing.

## Use

```rust,no_run
use coqui_access::{Negotiation, NegotiationStep, Negotiator, Verdict};
use coqui_access_negotiate::{Negotiate, NegotiateConfig};

let mut config = NegotiateConfig::default();
config.keytab = Some("/run/credentials/unit/service.keytab".to_owned());
config.service_names = vec!["HTTP/service.example.org".to_owned()];
let provider = Negotiate::new(config).unwrap();

// The client's `Authorization: Negotiate <base64>`, decoded, and the TLS connection's binding.
let token: Vec<u8> = Vec::new();
let binding = b"tls-server-end-point:...".to_vec();
let step = provider.negotiate(Negotiation {
    token: token.into(),
    channel_binding: Some(binding.into()),
    ..Negotiation::default()
}).unwrap();
match step {
    NegotiationStep::Done(done) => match done.verdict {
        Verdict::Valid(lookup) => { /* look `lookup` up in a directory; send done.token back */ }
        Verdict::Invalid => { /* 401 */ }
        Verdict::Unknown => { /* not this provider's: fall back to another method */ }
    },
    NegotiationStep::Continue(next) => { /* send next.token; return next.context with the answer */ }
}
```

## Which account

`account_from` says where the account comes from, and `lookup` which of its names is answered:

| `lookup` | The ticket has the directory's record | No record, `account_from = directory` (the default) | No record, `account_from = principal` |
| --- | --- | --- | --- |
| `name` (the default) | `alice`, the account's name | `Invalid` | the user part of the client name |
| `principal` | `alice@REALM`, the account's name and the ticket's realm | `Invalid` | the client name |
| `downlevel` | `DOMAIN\alice` | `Invalid` | refused at build |
| `sid` | `S-1-5-21-...` | `Invalid` | refused at build |

With more than one realm in `realms`, look up by `principal` or `sid`. On Windows the record is read
through the token the system makes of it, and the account's name is looked up by its identifier,
which may ask a domain controller.

A realm of MIT Kerberos or Heimdal alone puts no such record in its tickets: **set
`account_from = principal` there**. The claim `principal` is the ticket's own text; do not find an
account by it.

`docs/negotiate.md` in the repository describes the exchange, each setting, and what is checked
where.
