# Kerberos sign-in (Negotiate)

`coqui-access-negotiate` takes the token a browser or tool on a domain-joined machine sends in
`Authorization: Negotiate <base64>`, checks it through the operating system, and answers who the
client is. The person types nothing: their ticket is the credential. It is an authenticator in
spirit and a kind of its own in fact, because an exchange is several calls and a kind that exists
is never appended to (a provider built before would be refused).

| Kind | Name | What it does here |
| --- | --- | --- |
| `Negotiator` | `coqui_negotiator` | `negotiate(Negotiation) -> NegotiationStep`: one leg of the exchange. |
| `Authenticator` | `coqui_authenticator` | Only `describe` (`takes = negotiate`); `authenticate` answers `Unknown`. |

## The exchange

```text
client                      consumer                          provider
  | Authorization: Negotiate T1 |                                  |
  |---------------------------->| negotiate(token T1, binding)     |
  |                             |--------------------------------->|
  |                             |<--- Done(Valid(lookup), T2) -----|   one leg: Kerberos
  |<-- 200, WWW-Authenticate: Negotiate T2                         |
```

Kerberos through SPNEGO usually completes in one leg; NTLM always needs three, and a mechanism
the client did not send first can add one. When the provider answers `Continue { token, context }`
the consumer sends `token` to the client as `WWW-Authenticate: Negotiate <base64>` with a 401,
and passes the client's next token with `context` back in `Negotiation::context`. The consumer
keeps nothing: the pending exchange is inside the provider, found by `context`, used once, and
dropped after `context_seconds`.

A `Negotiation` carries the decoded token, the pending `context`, the peer address, whether the
request arrived over TLS, and `channel_binding`: for TLS the bytes `tls-server-end-point:`
followed by the hash of the server certificate the connection used (RFC 5929 section 4.1; the
hash is SHA-256 when the certificate's signature uses MD5 or SHA-1, else the signature's own
hash). The consumer computes it; a consumer behind a proxy that ends TLS cannot, and says none.

## What is checked

After the mechanism accepts a token the provider checks, in order: the package the context
completed on (Kerberos, unless `ntlm`), the channel binding (`channel_binding`), the service name
the ticket was issued for (`service_names`), the client's name (a machine account ends in `$`,
`machine_accounts`) and its realm (`realms`). A token the mechanism refuses, and a token seen
before within twice the clock skew, are `Invalid`. A raw NTLM token with `ntlm` off, a realm not
allowed and a machine account are `Unknown`: not this provider's, so the consumer falls back.

The answer is `Valid(Lookup)`, by `name` (the user part, or the principal, or `DOMAIN\user`) or by
`id` (the SID), with the claims `principal` and `realm` (and, on Windows, `downlevel` and `sid`)
for a matcher to tie to a directory account. Who the person is, and their groups, are the
directory's to say.

## Settings

Every setting is described field by field, so a host compares it against the profile a person
chose, and none is refused by the provider. The defaults:

| Setting | Default | Meaning |
| --- | --- | --- |
| `service_names` | derived | Names a ticket may be for. Windows: `HTTP/<DNS name>`; Linux: every `HTTP/` principal of the keytab. List every name an account holds when they share one key. |
| `realms` | the service's own | Realms a client may be of. |
| `lookup` | `name` | `name`, `principal`, `downlevel` (Windows), `sid` (Windows). |
| `machine_accounts` | `false` | Whether a name ending in `$` may sign in. |
| `ntlm` | `false` | Whether an exchange that ends on NTLM is taken. |
| `channel_binding` | `required` | `required`, `when-sent` or `off`. |
| `keytab` | the GSSAPI default | Linux: a path or `FILE:path`, a credential store of this provider's own. |
| `max_token_bytes` | 65 536 | `none` for no bound. |
| `max_legs` | 3 | `none` for no bound. |
| `pending_contexts` | 1 024 | Past it `negotiate` errors with `busy`. |
| `context_seconds` | 30 | How long an exchange waits for its next leg. |
| `clock_skew_seconds` | 300 | The replay cache keeps a digest for twice this. |
| `replay_cache_entries` | 65 536 | `0` keeps none. |

## Linux

The service's key comes from a keytab (`ktpass` for an Active Directory service account, or
`ktutil`). The provider acquires credentials from it once, at build, with the default acceptor name
(MIT then tries every key of the keytab), for SPNEGO with Kerberos the only negotiable mechanism
unless `ntlm`. It builds on MIT Kerberos with the development files (`krb5-devel`,
`libkrb5-dev`) and libclang; other GSSAPI implementations are not supported.

GSSAPI names the key that opened a ticket, which is one name for every service name that shares
the key, so the provider reads the ticket's own service name from the head of the first token
(plaintext in the ticket) and checks that against `service_names`. It is a label the client sets:
it narrows which names of one key are taken, and proves nothing the key does not.

The mechanism's own replay cache and clock skew (`clockskew` in `krb5.conf`) apply as well.

## Windows

The provider acquires inbound credentials for the `Negotiate` package once. The process must run
as an identity that can accept tickets for the service names: for a name on the machine, the
machine's own (SYSTEM, NetworkService or a virtual account), never a person's account, whose key
is the person's.

## What is tested

- The exchange logic runs against a scripted acceptor on every platform: legs, pending contexts,
  expiry and limits, the replay cache, realm, machine accounts, service names, package, binding
  rules and the lookup choices.
- Linux: a throwaway MIT KDC in a container (`COQUI_TEST_KRB5=podman`) with the machine's own
  libgssapi as the client, signing in as an account the test makes up: a valid sign-in, a
  mismatched binding, none sent, the wrong service, a replay, and two names of one key.
- Windows: the SSPI calls against tokens that name nobody (malformed tokens, an NTLM negotiate
  message). A sign-in by a real account, and the channel binding result SSPI reports for one, need
  a domain and are not covered by an automated test.
