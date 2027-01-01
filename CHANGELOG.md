# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **`coqui_access_system`: `timeout_seconds`** (15 by default), the longest a sign-in or a lookup waits for the operating
  system; past it the answer is an error.
- **`Waiting::label`** holds a human-readable ID when needed. The mTLS provider gives a grouped base32 fingerprint.
- **`coqui_access_kit::throttle::Refused::own_tries` and `Refused::tell_in`: whose tries a refusal counted.** A visitor of
  unknown address, or one whose address found no room among the records, shares a record with others and can be refused
  by `Limit::Account`, so the limit alone does not say whether `clears_in` tells of their tries. `own_tries` does, and
  `tell_in` answers `clears_in` only then, for a `Retry-After`.
- **One answer for a sign-in** (`coqui_access_signin::SignInReply`): a host answers the first question and every step
  with `done`, `more` or `refused`, tagged by `kind`, and a passkey's first call with `PasskeyChallenge`.
  `crates/coqui-access-signin/examples/sign_in_server.rs` is a host on 127.0.0.1 that asks for a password and a code.
- **`coqui_access_kit::matcher`: a rule takes the last part of a claim, and names the issuers it believes.** The filter
  `last:<c>` (`{subject.cn|last:.}`) renders what follows the last `<c>`, one character; a value without it, or ending in
  it, makes no candidate. `MatchRule::issuer`, a list of `issuer.dn` texts compared exactly, limits any rule to
  certificates of those issuers; a rule using `last` names it or requires `pins`, and an empty list is refused. A rule
  that would have asked the directory but for its list is reported in `Matched::notes` with the issuer seen, so a note is
  no longer only a pin source's reason: it may hold that name, cut to `MAX_NOTED_ISSUER_CHARS` (256) characters with
  control characters escaped.
- **`coqui_access_mtls`: what a full waiting list does is the host's choice.** `MtlsAccountsBuilder::waiting_when_full`
  and `waiting_when_total_full`, and the plugin's settings of the same names (`refuse`, the default, `replace-oldest`;
  `refuse`, the default, `replace-largest-source`). `replace-largest-source` writes a newcomer in place of the oldest
  entry of the source with the most, in one write, so strangers from many networks cannot shut the list for everyone;
  they can push out those who wait instead.
- **`coqui_access`, a Dart package for the device's side of pairing** (`bindings/dart/coqui_access`): a television shows a
  code and waits to be approved, a telephone takes a scanned offer, over requests the application sends. Plain Dart, no
  native library, VM and web. `crates/coqui-access-kit/examples/pairing_server.rs` is a host for it on 127.0.0.1.
- **The Dart package signs in** (`package:coqui_access/sign_in.dart`): a client for a host that answers as
  `SignInReply`, keeping the waiting sign-in's token between steps.
- **The Dart package also has the approving person's side of pairing** (`PairingApprover`): a page looks up a
  typed or scanned code, or shows an offer, asks the person about the device, approves or denies, and says when the
  device signed in.
- **`db::AccessTables::change`: records of several kinds in one transaction.** A closure reads, puts and removes through
  an `AccessChange`, naming the `DbTable` of each record; all of it is written or none, with the checks and limits of a
  single `DbTable` write, and each kind that changed moves its revision once. `session::Sessions::import_record` answers
  the record `import` would add, so sessions carried over join such a change.
- **`session::Sessions::gone(ids)`: of these session ids, the ones that no longer stand**, from one read of the table,
  for a host that closes the streams of ended sessions. `StandingSession` gains `name()` and `issued()`, and `Session`
  its order of issue, `order`.
- **`pins::TablePins::set_aside`: the lines of a pin table that are not pins**, with why.
- **`Reloading::checked` and `RecordChecks`: a table's records judged one by one.** `RecordChecks::new(max, own)` says what
  each record must be by itself, `unshared(reason, values)` what no two may have in common. A record that fails is set aside:
  its key joins `Records::unreadable`, the record and a fixed text saying why are in `Records::set_aside` (`SetAside`), and
  the other records are read and written as ever. `Records::unreadable_accounts` lists them for a provider's `accounts()`.
  `Reloading::new` still checks the whole table at once.
- **`AccountInfo::unreadable_reason`: why an account cannot be used** ("the password hash is damaged", "another record has the
  same id"), beside `unreadable`, for a host's log. Never a secret, a hash or a part of one; absent for a record the table
  itself could not read. A caller that builds `AccountInfo` without `..AccountInfo::default()` must name it.
- **`coqui_access_kit::pairing`: a device signed in from another one.** The device asks and shows a code that a
  signed-in person approves, or a signed-in person shows an offer that the device takes and then approves, comparing the
  code `take` gave the device (`Asked::compare`, `Request::compare`). `left_s`, in `Asked`, `Polled::Waiting`,
  `Offered` and `Request`, says how many seconds the request still lasts, for a page on a machine whose clock is wrong.
  `link` makes the address a code's QR code holds and `offer_link` an offer's, which is a secret until the offer ends.
  The approval
  is fetched once, as a `SignedIn` for `Sessions::issue` with one `approved` step, and only while whoever approved still
  stands. The table holds digests of tokens, offers and codes; wrong codes are counted by person (`wrong_codes`, 5) and
  by address (`wrong_codes_address`, 50), and a flood of requests pushes out the oldest of the address holding the most
  (an IPv6 /48 counted as one there). One person holds at most `per_address` offers, and
  what is finished counts against the bounds until it ends, going first.
  A person's own app may approve too; a program's session made by a key, a certificate, a ticket or a proxy alone may not.
- **`coqui_access::methods::APPROVED`**, the method of that step. `session::Which::Password`, `Certificate`, `Passkey`
  and `Code` also end the sessions that hold it, since which credential their approver had used is not recorded.
- **`coqui-access-ldap`'s settings mark what decides who receives `bind_password`** (`url`, `start_tls`, `ca_file`,
  `allow_cleartext_password`), so a host using guatiao's `unredact` asks for the password again when one of them changed.
- **`coqui_access_claims::forwarded` reads the RFC 7239 `Forwarded` header, ports, the scheme and the host.**
  `address_header = "forwarded"` is walked from the right over each element's `for` (quoted strings and escapes, several
  headers as one list). A hop in either kind of header may carry a port (`192.0.2.1:4711`, `[2001:db8::1]:4711`). A hop
  that is no address ends the walk with no address and is never skipped. `Caller` gains `scheme` (`Scheme::Http` or
  `Https`) and `host`: from `Forwarded`, the `proto` and `host` of the element the address came from; otherwise from the
  headers named by the new `ProxyTrust::scheme_header` and `host_header` (none by default, refused beside `forwarded`),
  each taken only as one value.
- **`coqui_access_kit::cookie::SessionCookie::over_plain_http`: a session cookie for a server with no TLS**, written
  without `Secure` (still `HttpOnly` and `SameSite=Strict`), under a name with neither `__Host-` nor `__Secure-`;
  `is_plain_http` says so, for a host to report. It takes a path, so a host under a prefix, reached both ways, holds one
  cookie of each kind and picks by how the request arrived. It gives up the transport: anybody on the network can read
  the token and replay it. `SessionCookie::partitioned` now answers a `Result`, refusing such a cookie.
- **`coqui_access_kit::session::Sessions::import`: a session whose token was made elsewhere.** A host that holds only the
  SHA-256 of the tokens it gave out carries them over, and `check` and `end` then take those tokens. For tokens of at least
  128 random bits. The end may only be shortened, and the session takes when its token was last used (`seen`), from
  which the idle timeout runs. Its id is derived from the digest and is not the digest, importing the same token again
  answers the session held, and nothing of the person is evicted.
- **`coqui_access_kit::ticket`: signed tickets for an address.** `Tickets::issue` makes a short-lived text for a holder and a
  scope, `Tickets::open` checks it by its signature alone. The scope is signed and not in the text, a key can be changed while
  older tickets still open, and each ticket has a name to revoke it by. The clock, the keys and the revocations are the host's.
- **`Marks::certificate_pinned`: how the certificate step was accepted.** `Some(true)` when the host found the certificate
  step's fingerprint pinned at sign-in, `Some(false)` when it was accepted by a pin of its key or by a certificate authority,
  `None` when not said. A host that checks a session again after a restart by the fingerprint alone does so only for
  `Some(true)`. `flow`'s merge keeps it with the certificate it was said of: whoever's certificate stays, its mark stays, and
  a certificate step that replaces the certificate replaces both. Records written before it read back with it `None`;
  records are guatiao values in one column, so no table or schema version changes.
- **`coqui-access-kit` feature `db-sqlite`.** `AccessTables` and `DbTable` over SQLite alone: coqui-db with `records` and
  `sqlite`, without the PostgreSQL client and its TLS crates. `db` is `db-sqlite` with PostgreSQL and works as before.

- **Account ownership (`owner`, `only`, `claim`, `owned_only`) across kinds, kit, and providers.**
  `coqui_access` adds `owner` (`Option<String>`) to `Lookup`, `Person`, `AccountInfo`, and
  `AccountPut`, plus `only` and `claim` flags on `AccountPut`, and distinguishable refusals
  (`others`, `full`, `disabled`, `unowned`, `unreadable` with `is_*` predicates) in `error`.
  - `coqui_access_kit` adds `SourceError::{Others, Full, Disabled, Unowned}`, `TableChange`,
    `Mutate`, `Table::mutate` (`MemoryTable`, `<path>.lock` in `FileTable`, single-transaction in
    `DbTable`), `Reloading::change_with`, and shared ownership helpers (`PutKind`, `EnrolTarget`,
    `refuse_owner`, `check_put`, `claim_record`, `change_record`, `plan_enrol`).
  - `coqui_access_mtls`, `coqui_access_passkey`, and `coqui_access_totp` (plus their plugins)
    persist `owner` (used by `Keyed::account`), enforce ownership/rename/`only`/`claim`/`owned_only`
    rules atomically, check duplicate credentials across accounts under table locks (`others`), and
    carry `owner` through 2-step pending enrolments and `Lookup` verdicts. `coqui_access_mtls` also
    adds `waits`, `owner_of`, `max_pins(0)`, last-pin removal semantics, and dual-pin conflict
    detection; `coqui_access_password` and `coqui_access_key` refuse `owner`, `only`, and `claim` as
    unsupported.
  - `coqui_access_ldap` adds `owner_attributes` (default `["objectGUID", "entryUUID"]`),
    formatting `Person::owner` and `Lookup::owner` in lowercase as `uuid:<text>` (`objectGUID`
    mixed-endian 16-byte GUID, `entryUUID` requested as an operational attribute), and extends
    `test_support::LdapStandIn` `Entry` with `binary` and `operational`. `coqui_access_system`
    fills `Person::owner` and `Lookup::owner` with the SID on Windows and `<uid>:<name>` on Unix.

- **`coqui_access_kit::flow`: waiting sign-ins between their steps.** `Flow` keeps a sign-in between steps by token digest
  (domain `"flow"`) in a `Table<WaitingRecord>`, enforces `FlowLimits` (`lasts_s` 300 s, `tries` 5, `per_person` 8), reads without
  writing (`find`), counts tries atomically before checking a provider (`begin_try`, with `not_judged` giving a try back),
  verifies every step names the same person (`first`, `Trying::pass`), merges concurrent steps (`Next::Again`, even when a stale
  decision refused), keeps certificate marks from being replaced by non-certificate steps, preserves notes until replaced, supports
  `keep`, `copy` and single-winner `hand_over`, trims oldest records per person after storing, sweeps expired records (`sweep`, and
  at most once an hour on `settle` and `keep`), and hands the completed `SignedIn` to `Sessions::issue`.

- **`coqui_access_kit::session`: standing sessions a sign-in leaves behind.** `Sessions` issues `<id>.<secret>` tokens once
  (keeping only a domain-separated SHA-256 digest in `SessionRecord`, compared in constant time), checks tokens (`check`)
  and verified session ids (`standing`) by reading one record without writing, updates `seen` off the request (`touch`
  when `StandingSession::is_due` asks one caller per interval), sweeps expired records and stale in-process entries
  (`sweep`, and at most once an hour during `issue`), enforces `SessionLimits` (`lasts_s` 43,200 s, `idle_s` none, at least
  one required, and `per_person` 20 with programs counted apart), supports `resume` policy re-evaluation and
  `password_within`, and ends sessions by token (`end`), id (`end_id`) or sign-in step (`end_all` with `Which`).
- **`coqui_access_kit::cookie`: session cookies and own-page origin checks.** `SessionCookie` builds `Set-Cookie` values for
  `__Host-` (`Path=/`) and `__Secure-` cookies (`HttpOnly`, `Secure`, `SameSite=Strict` or `SameSite=None; Partitioned`) and
  reads a cookie from request headers while returning `None` if sent more than once; `own_page` checks that `Origin`
  appears once and matches the host's own origins and that `Sec-Fetch-Site`, when sent, is `same-origin`.
- **`Table::of_account` and `Table::remove_account`** (with `MemoryTable` and indexed `DbTable` implementations, including
  unreadable rows on `remove_account`).
- A `DbTable` refuses a key or an account holding a NUL (`Invalid`), and finds nothing for one, on every database. PostgreSQL
  answered such a name with `Unavailable`.

- **`coqui_access_ldap::test_support::LdapStandIn`, a directory stand-in for tests, behind the Cargo feature `test-support`.** It listens on
  a loopback port the system picks, speaks no TLS, and answers a simple bind and a search: `with_people` checks a bind against the entry's
  password (an unknown name answers as a wrong password does) and answers equality and presence filters joined by and, or and not, under
  the base and scope asked, with only the attributes asked for (any other filter is a protocol error, never everybody). `start` accepts any
  bind and finds nobody. `Behaviour` (`Answers { delay }`, `Silent`, `BindThenSilent`), `set_people`, `drop_connections`, and the counts
  `binds`, `binds_as`, `searches`, `accepted`, `live` and `peak`. Malformed input ends that connection and never panics a thread; dropped, it
  closes every connection, frees its port and joins its threads. It checks nothing a directory would: name it in `dev-dependencies` only.
- **`coqui_access_claims::forwarded` reads who a proxied request comes from.** `ProxyTrust` (a `Describe` settings type, trusting nobody by
  default) and `Proxies::new` check which proxies are believed: `trusted` addresses and networks (`any` and a /0 refused, an IPv4-mapped address or network read as the IPv4 one it maps), the address, certificate and subject headers, and
  `certificate_verified` (false by default, carried as `Presented::verified`: unverified, a certificate is good for a pinned fingerprint only), `Proxies::forwards_certificates`, `TrustError` (`key`, `entry`, `reason`; never a secret), and optionally a `secret_header` whose value must be one of the secrets given, compared in constant time against each. `Proxies::read` takes
  a `PeerTrust` and the headers as bytes and answers a `Caller`: the client's address (the first hop from the right of the address header
  that is no trusted proxy, `None` when that hop does not read or every hop is trusted), the certificate chain as `Forwarded::Absent`,
  `Unreadable` (sent twice, not text, too long, too many, or one certificate that does not parse) or a `Presented` with its fingerprint,
  the subject, and whether the peer was believed. `CertificateEncoding::Auto` tells base64 DER from PEM (plain, percent-encoded or folded
  by tabs or spaces) by content and never reads Envoy's header. The front proxy must verify the certificate and strip these headers from
  what a client sends.
- **`coqui_access_signin::enrolment`: whether a person has a factor, asked in one place.** It answers `Enrolled`, `Reset`,
  `NotEnrolled` or `CannotTell` for the account stored under a key, so an account its provider cannot read is never taken for
  none, which would let a password alone be enough. `unreadable` lists such accounts for an administrator, and
  `AccountInfo::unreadable_at` gives the account's key as its `id` too.
- **`Refused::clears_in` and `Throttle::clear_account(name)`.** A refusal says how long until its limit lets a try through again,
  for a `Retry-After`. `clear_account` is an administrator's unlock of an account: its failures from everywhere, at any one address
  and on its known devices are forgotten, while what an address failed in all stays counted. `clear_person` now answers a `Result`
  too, so an unlock a shared table did not take is not mistaken for one.
- **`Throttle::keyed(key)`: names kept as keyed digests.** HMAC-SHA256 through `secret::mac` under a key of at least 32 bytes
  (`SealError::WeakKey` under it). Without it a name is kept as its plain SHA-256, and whoever steals a shared table can guess a
  password typed as a name from it; every process sharing a table needs the same key. `Devices` compares the account a mark is
  for by a digest of its own, so a known device still matches a keyed throttle.

- **A record that cannot be read is never "no such account".** A table that reads record by record lists what it cannot read or
  open in `Snapshot::unreadable`; replace a sealing key without the old one and every sealed record is such. The key, password,
  mtls, totp and passkey providers now fail closed on it: `accounts()` lists it under its key with the new
  `AccountInfo::unreadable: Some(true)` (left out when absent; `AccountInfo::unreadable_at`, `is_unreadable`), which a host treats
  as enrolled and refused; every answer about that account (sign-in, lookup by name, a TOTP code, enrolment, confirmation, a passkey
  challenge, an edit, removing one passkey or pin) is `GUATIAO_ERR_INTERNAL`, never `Unknown`, `Invalid`, not found or `None`; a
  lookup by id, email, certificate or passkey handle that finds nobody while some record cannot be read is too, and so is a
  certificate or a usernameless passkey that matches nobody read. An API key that matches nothing stays `Unknown`. `remove`, and a
  TOTP or passkey `reset`, still work on it. `TablePins` answers "could not find out" for a person one of whose pins cannot be
  read. `TotpRecord`, `PendingTotp`, `PasskeyAccount`, `PendingRegistration` and `Ceremony` implement `Sealable`. In the kit:
  `SourceError::Unreadable` (internal through `reading` and `writing`; `DbTable` answers it where it answered `Invalid`), and
  `Records`, the view `Reloading::read` and `put_with` now hand over, whose `key` and `find` answer `Unreadable` where an unreadable
  record may be the one asked for.

- **`coqui_access_kit::throttle`: how often a sign-in may be tried.** `Throttle::begin(origin, subject)` is asked before any account
  or directory and counts the try as a failure in the step that checks the limits, so tries made at once never pass together;
  `succeeded` and `not_judged` take it back. `ThrottleLimits` (all defaults a caller changes): `per_account` 5 and `per_address` 10 a
  15-minute window per address and method, `per_network` 50 per IPv6 /48 (an address is its /64), `per_account_all` 100 with tries
  slowed past `slow_after` 4, `per_unknown` 100 for visitors of unknown address, `per_person` 5 a window and `per_person_day` 20 for
  later steps (`begin_step`), `held_most` 64 tries waiting at once, `records_most` 10,000 records, never dropping one that refuses
  somebody. `Devices` marks a device after a sign-in with an HMAC tag over the account's generation; a known device has its own
  `per_device` budget, so a guesser locks nobody out. Counts are the process's own or on a shared `Table<Tries>`; a table that fails
  counts in the process. Records keep addresses, digests of names and times, never a name.

- **`coqui_access_kit::db` (feature `db`): every kind's records in one database.** `AccessTables::declare` adds two tables to a
  host's coqui-db records schema, `(kind, key) -> record` with whose account it is, and `kind -> revision`; `DbTable` is the `Table`
  of one kind. Every change is one write transaction that holds both tables first, so writers in several processes on SQLite or
  PostgreSQL lose no change and never deadlock; `changes_since` reads the revision alone, and a put that changes nothing leaves it.
  `apart_from(kinds)` makes one name one account across kinds; `sealed(sealer)` keeps secrets sealed; a record that cannot be read
  or opened is listed in `Snapshot::unreadable` and never written over. `Keyed::account` says whose a record is (the key by default),
  and `AccessTables::remove_account(&[name, id])` takes every row of every kind of that account in one transaction and answers how
  many of each kind went. `step_account` brings tables made before the `account` column. No SQL in this repository.

- **`coqui_access_kit::seal`: a record's secrets sealed for their place.** `Sealer::new(keys)` seals with the first key and opens with
  any (a key is changed without rewriting at once); a key under 32 bytes is `SealError::WeakKey`, and no key seals and opens nothing
  (`NoKey`). AES-256-GCM (RustCrypto `aes-gcm`) under HKDF-SHA256 with the kit's own salt, which `derived_as(domain)` separates per
  host, a fresh 12-byte nonce, and `kind NUL key NUL part` as associated data, so a secret moved to another record, kind or field does
  not open; a NUL in any of them is refused. The text is `aes256gcm1:` and base64url. `Sealable` names a record's secret fields; keys
  and plain text are zeroed on drop (`zeroize`).

- **A put says whether it makes an account or changes one: `AccountPut::intent`.** `PutIntent::Create` of a name the provider
  holds is `coqui_access::error::taken()` (a `bad_value` with a fixed message, told apart by `is_taken`) and re-keys nothing;
  `PutIntent::Change` of a name it does not hold is `GUATIAO_ERR_NOT_FOUND` and makes nothing; absent is either, as before. The
  key, password, mtls, totp and passkey providers check it where they read the account under the table's lock, so two creates of
  one name make one account. In the kit: `SourceError::{Taken, Missing}` (mapped so by `writing`; `reading` stays internal),
  `Table::put_new` (`Taken` when the key is held; by default through `update_one`), `check_intent`, and
  `Snapshot::unreadable`, the keys of records a table holds and cannot read: such a record fails a `get` of its own key only, is
  left out of a whole read and is never written over.
- **A release checks where its dependencies come from.** The release workflow runs `tools/release_check.py` and stops when two
  manifests name a shared crate from different sources, when the lock holds one git crate at two revisions, or when the lock
  does not resolve from an empty cargo home. Test runs make the first two checks.

- **`coqui_access_kit::secret::mac` and `verify_mac` keyed tags.** HMAC-SHA256 (RustCrypto `hmac`) under a key of any length over a
  domain, a zero byte and each part framed by its `u64` big-endian length; `verify_mac` compares in constant time and refuses a tag of
  another length. `MAC_BYTES` is 32.

- **`coqui-access-negotiate` accepts Kerberos and SPNEGO tokens, the HTTP `Negotiate` scheme's credential, and `coqui_negotiator` is a
  new kind.** `Negotiator::negotiate(Negotiation) -> NegotiationStep` takes one leg of an exchange and answers `Continue` (the token
  for the client and the pending `context`) or `Done` (a verdict, the last token and the context's expiry). It is a kind of its own and
  not a method of `Authenticator`, because appending to a kind that exists changes its floor hash and refuses every provider built
  before; the six pinned hashes are unchanged and the new one is pinned. `takes::NEGOTIATE` and `methods::NEGOTIATE` name it. The
  provider accepts through SSPI on Windows and MIT GSSAPI on Linux (the keytab is a credential store of its own, never
  `KRB5_KTNAME`), and checks the client's realm, machine accounts, the service name the ticket was issued for (read from the ticket,
  since GSSAPI names the key and not the name), the package the context completed on, a TLS channel binding (`required`, `when-sent`
  or `off`) and a replay cache of token digests, with bounded legs, tokens and pending exchanges. Its settings derive
  `coqui_builder::Describe` and no value of them is refused. A throwaway MIT KDC in a container tests the Linux path; the Windows
  tests send tokens that name nobody.

- **`coqui-access-ldap` bounds every step of a login and pools the search account's connections.** Logins through the provider hung
  past ten seconds and returned nothing while the gateway held dozens of open LDAPS connections: ldap3's `with_timeout` covers the
  next operation only, so the limit was spent on the bind and every search had none, and each login opened a connection of its own.
  Now connect (resolving the host and the TCP connection), TLS (the handshake and StartTLS), bind (every leg of a SASL bind) and
  search each have a limit: `timeout_seconds` (10) is the default of all four, and `connect_timeout_seconds`, `tls_timeout_seconds`,
  `bind_timeout_seconds` and `search_timeout_seconds` set one. A step that runs out fails the call with `directory <host>: <step> timed
  out after <n> s` (other failures `directory <host>: <step> failed: <reason>`), never an empty success. The search account's
  connections are a pool: `pool_size` (4) at most at once, each read-checked before it is reused and replaced if dead, closed after
  `pool_idle_seconds` (60; 0 keeps none), and a call that finds all in use waits `pool_wait_seconds` (default `timeout_seconds`) and
  fails with `directory <host>: pool timed out after <n> s`. A person's simple bind uses a leased connection, which is bound as the
  search account again before it returns to the pool (closed instead when that cannot be done). Tests run the provider against a
  loopback stand-in that accepts TCP and stops answering.

- **`coqui-roles` is evaluated by `coqui-access-acl`, and its policy has a `mode`.** The role table compiles to one rights schema
  (actions as rights, roles as aliases) and one allow entry per rule, and runs in `coqui-access-acl`'s new `first_match` mode, so
  the hand-written evaluator is gone and every decision is the one the first-match rule list gave. `RolePolicy::mode` (policy key
  `mode`, `RoleAuthorizerBuilder::mode`) defaults to `first_match`; the other modes of the ACL crate are selectable, and a policy
  the mode cannot hold is refused at build. `coqui_roles::Mode` is re-exported. A test compares the compiled table with the rule
  list read directly over generated policies and requests.
- **`coqui-access-acl` has a `first_match` mode.** `Mode::FirstMatch`: the first applicable entry decides every right (an allow
  grants the rights it names and refuses the rest, a deny refuses all), so a role table reads as it is written. It is additive:
  the default stays `deny_overrides`, and `ordered` decides as before, right by right.
- **`coqui-access-ldap` binds with Kerberos, NTLM or a client certificate, and the clear-text refusal is a setting.** `bind_method`
  is `simple` (default, as before), `gssapi` (SASL GSSAPI as the process's own credentials: SSPI on Windows, libgssapi on Unix;
  sealed over plain `ldap://`, channel-bound over TLS; `server_fqdn` names the service), `ntlm` (`bind` as `DOMAIN\user` or
  `user@domain`; a malformed name is a configuration error, not a panic in ldap3) or `external` (`client_cert` and `client_key`,
  or an `ldapi://` URL). `user_bind` checks a person by `simple` (default) or `ntlm`. `gssapi` and `ntlm` are Cargo features, off
  by default, on the provider and its plugin; `ntlm` holds `picky` and `picky-krb` at the versions `sspi` 0.16.1 compiles with.
  `allow_cleartext_password` (off) lifts the refusal of a password over plain `ldap://`; a `gssapi` search account needs no
  opt-out, since the person's password rides its sealed layer. `LdapAccounts::bind_method`, `user_bind` and `non_defaults` report
  the method in use and what is turned down (`NonDefault::CleartextPassword`, `UnprotectedNtlm`, beside the TLS items as `Tls`). The refusal's message now names
  the setting. Tests bind each method against a Kerberos and OpenLDAP container and, read-only, a domain controller.
- **`coqui-access-passkey` signs a person in with a passkey (WebAuthn).** A provider (`coqui_access_passkey`, library and plugin) that
  registers passkeys through `Accounts::put` (begin answers the creation options, confirm takes the browser's answer; `remove:<id>`
  and `label:<id>` manage one), answers the sign-in options through the new `Challenger` kind and takes the signed answer through
  `Authenticator::authenticate` with `Attempt::challenge`. Verification is `webauthn-rs-core =0.6.2`. Strict defaults, each a setting: user
  verification required (a passkey alone is two factors), a discoverable credential asked for, attestation none, ES256/ES384/RS256,
  one challenge per sign-in expiring after 300 s and bounded per source (8) and in all (1 024), a counter that does not rise disables
  the passkey. Synced passkeys are accepted (`reject_synced` refuses them). The sign-in vectors gain the rule that offers `passkey` beside
  `certificate` outside the office.
- **The contract has a passkey method and a challenger kind.** `methods::PASSKEY` and `takes::PASSKEY` (a passkey names its own
  account, so it is not in `NEEDS_ACCOUNT`); a new kind `coqui_challenger` (`Challenger::challenge`, floor hash `0x8aa14a59`) that
  issues what a method needs before it can be answered, with `ChallengeRequest`, `Challenge` and `CredentialInfo`; `Attempt::challenge`
  and `AccountInfo::credentials`, both `Option`s; `error::busy` and `error::is_busy`. The five kinds' hashes are unchanged, and a
  struct literal of `Attempt` or `AccountInfo` now names the new field or ends `..Default::default()`.
- **`coqui_access::Subject` knows `any:signed-in`.** `Subject::AnySignedIn` is parsed from and shown as `any:signed-in`, and
  `matches` is true for every person with a non-empty `Person::id`, as `coqui-roles` already ruled; any other `any:` text
  is a `SubjectError`. `coqui-roles` now reads its rule subjects through `Subject` alone, and ACL principals and sign-in
  rule subjects accept the new name too. `Subject` is `#[non_exhaustive]`, so this is an addition.
- **`coqui-access-ldap` adds an Active Directory account's primary group to its groups.** `memberOf` leaves it out, so
  `group:Domain Users` never matched. The group is found by the account's domain SID plus its `primaryGroupID`, searched by
  binary `objectSid` under `group_base`, kept per domain as the lookup cache keeps lookups, and followed through nested groups
  when `nested_groups` is on. A missing or unresolvable one adds nothing.

- **`coqui_access_signin::Offered`, `Setup` and `Refusal`: what a sign-in page may show, and why a step was refused.**
  `Offered::first(decision, usable)` and `Offered::next(offers, ends, now, usable)` give the methods once each in the
  decision's order, leaving out what the host cannot do now, with `next`, `ends_in_s` (never negative), `setup` and
  `certificate`; `Offered::setup(enrolment, may_enrol_first)` says whether a missing one-time code may be set up now or
  by an administrator. `Refusal` is `failed`, `ended`, `not_offered`, `too_many_attempts`, `unavailable`,
  `no_certificate`, `certificate_expired`, `certificate_not_enrolled` or `disabled` (`as_str`, `parse`, and the same text
  as a guatiao value). The crate still depends on no format crate.
- **`AccountPut` gains `reset` and `unlock`, and `AccountInfo` `reset` and `unlocked_unix`.** An administrator's reset and
  unlock now go through the accounts kind, so a host keeps no side files for them. The one-time code provider persists both
  under the table's lock: `unlock` clears the failure count and any delay and notes the time; `reset` takes the secret and
  recovery codes and any enrolment waiting away and keeps a mark, which the next confirmed secret clears, and the account
  takes no code meanwhile. The key, password and certificate providers refuse either as unsupported.
- **`Table::remove_where` removes every matching record at once.** A default method (load, then `remove` each match), which
  `MemoryTable` and `FileTable` override to take them all in one write under their lock, and none when nothing matches. The
  passkey provider sweeps expired challenges with it, so the first challenge after a flood has expired is one write, not one
  per challenge the flood left.

### Changed

- **LDAP and reverse proxy descriptions** advertise `password` and `request`, respectively.
- **A lookup of `coqui_access_system` on Unix asks PAM whether the account may sign in now, by default** (breaking). It
  runs the `account` part of `pam_service`, with no password: an account PAM refuses (expired, outside its hours, with a
  password that must be changed) is not found, and where PAM could not say the lookup is an error. The new setting
  `account_check` (`AccountCheck`, `SystemAccountsBuilder::account_check`) is `pam`, or `off` to ask nothing and find every
  account the system knows; `NonDefault::AdmitsDisabledAccounts` reports `off`. It has no effect on Windows. Before
  taking this version a host on Unix has in place:
  - a file for its service, `/etc/pam.d/coqui-access` unless `pam_service` names another, with an `account` line beside
    the `auth` line. Without a file, or with no line in it that PAM reads as an account rule, the provider is not
    built, also on a system whose `other` service lets people in;
  - a process that runs as root, if it looks up accounts other than its own and the service uses Linux's `pam_unix`. One that is
    not root still signs its own account in and looks it up;
  - with accounts from SSSD, an `access_provider` that looks at disabled ones (`permit`, the default, does not), and with
    `ad` the service named in `ad_gpo_map_permit = +coqui-access`, or nobody of the domain is found;
  - with `pam_faillock` before Linux-PAM 1.7.2, a service file whose `account` lines leave it out: there it clears the
    failure count at every lookup (the crate's `AGENTS.md` has one);
  - or `account_check = "off"`.

  PAM calls that overlap leave the host's SIGCHLD handler as it was.
- **`coqui-access-negotiate` answers the account the directory's record in the ticket names.** The new setting `account_from`
  is `directory` by default: the account's name, its domain and its security identifier are read from the PAC on Linux and,
  on Windows, from the token the system makes of it, whose identifier is looked up for the domain and the name (this may ask a
  domain controller). A record that cannot be taken, or whose name or domain is empty or holds `@`, `\` or a control
  character, is `Invalid` whatever `account_from` says. `lookup` by `downlevel` and `sid` works on Linux too, `principal` is the account's name and the
  ticket's realm, and a claim `account` holds the name. A Kerberos ticket without the record is `Invalid`. **A realm of MIT
  Kerberos or Heimdal alone, whose tickets carry none, sets `account_from = "principal"`**, which reads the ticket's client name
  and is refused at build with `lookup` by `downlevel` or `sid`. The claim `principal` is the ticket's own text and not for
  finding an account. `machine_accounts` looks at the account's name and at the client name.
- **`session::Sessions::issue` answers an `Issued`, not `(token, session)`** (breaking): `token`, `session`, `ended` (the
  sessions `per_person` ended to make room) and `trim_error`. A failure to remove older sessions was dropped; it is now
  told there, beside a sign-in that stands all the same.
- **`session::Session` has a new field, `order`** (breaking for a caller that builds or takes one apart whole).
- **A shorter `lasts_s` reaches sessions already issued** (breaking): a session ends at the earlier of its recorded end and
  its issue plus the lifetime now set, wherever its end is read, listed or swept. A longer one still lengthens none past
  the end it was recorded with.
- **A line of a `TablePins` table that is not a pin closes its own account**, where it refused the whole table
  (`TablePins::new` no longer fails for one). Its account hears an error, never "absent", for a pin its other lines do
  not hold.
- **`coqui_access_mtls::PeerRecord::certificate` is text (`Option<String>`), not `Option<PeerId>`** (breaking): parse it to
  compare. A certificate that is no SHA-256 fingerprint sets its record aside, as a bad pin does, where it made the whole
  file unreadable. A hand-written spelling is kept when the record is written again.
- **One bad record closes its own account, not everybody's**, in the password, key, one-time code, passkey and certificate
  providers. A record that reads and fails the provider's check (a damaged hash, a name too long) refused the whole table, at
  start-up and while running, and nobody signed in. It is now held and unreadable, as one that does not decode is: listed by
  `accounts()` with its reason, "could not find out" to whoever asks for it, never written over, taken away by `remove`.
  Accounts that share a name, an id, a key or a pin are all closed. Too many records, and a file that does not parse, are
  still errors for the whole table, and what is written is checked as before.
- **Passkey accounts that share an id are closed**; the id is the user handle a sign-in with no name goes by, and two of them
  were not looked for.
- **`Records::find` answers `Unreadable` when what is asked for holds for a record set aside**, whoever else it holds for. The
  default `Table::get` and `Table::update_one` answer `Unreadable`, and `put_new` `Taken`, for a key several records have,
  where they took the first. `FileTable::replace` is one write and takes every record of that key.
- **A reset of a one-time code account that cannot be used keeps it disabled when it was, and its owner; a passkey reset of
  one that is disabled is refused** (`error::disabled()`), since it removes the account whole.

- **`coqui-access-proxy` is built on `coqui_access_claims::forwarded`.** Its settings, defaults (`certificate_encoding` stays `pem-url`)
  and verdicts stand, except that every certificate of a forwarded chain must parse (a chain with one that does not is `Invalid`), a
  chain holds at most 8 certificates, `certificate_encoding` accepts `auto`, `CertificateEncoding` is the shared one, a `trusted` entry of
  prefix 0 is refused as `any` is, a header name that is no header's name is refused, and `ProxyWord::new` returns why, naming the key
  and the entry. It reads the certificate as verified by the proxy, as its docs require.
- **`Devices::new(key, lasts)` returns `Result<Devices, SealError>`:** a key under `seal::LEAST_KEY_BYTES` (32) is `WeakKey`. With
  a weak key anybody forges marks, each a fresh budget outside the other limits.

- **`Reloading::read` and `put_with` take a closure over `Records`, not `&[T]`, and `read`'s closure returns a `Result`.** Ask
  by key with `records.key(k)?`, by anything else with `records.find(..)?`, or walk `records.readable()` having decided what
  `records.unreadable()` means. The default `Table::get` answers `SourceError::Unreadable` for a key the snapshot lists so.

- **Wording and pins.** The documentation and doc comments describe a setting that differs from its default as a fact (what it changes), not as a judgement; no setting, default or refusal changed (`allow_cleartext_password` is still off by default, and a password over plain `ldap://` to another machine is still refused unless it is on). Built against guatiao b45fd713, coqui-builder fe34266e, coqui-peer b3129d74, coqui-peer-tls f0a039db and coqui-net-acl 5dde160a.
- **The one-time code builder keeps only the digits range.** `skew`, `period` and `recovery_codes` have defaults and no
  upper bound (a skew over 10, a period over 3 600 or more than 64 recovery codes built an error before); only digits
  outside 6 to 8, a period of 0 and no time to enrol are refused, as they mean nothing. Files written before still read.
- **A sign-in rule's `clients` condition can only add steps unless the consumer verified the client kind.** A kind taken
  from a request's headers is whatever the caller says, so a rule that let one kind in with fewer steps (or by another
  method) than the rest was no barrier. `coqui_signin_rules` now decides a request whose `client` is not marked
  `attributes.client_verified` twice, as claimed and with no client, and holds it to both; a rule that asks for more for
  a kind works as written, and one that asks for less, or opens a method, no longer has any effect. A consumer that fixes
  the kind by the endpoint it serves says so with the new `SignInContext::with_verified_client` (`attributes::CLIENT_VERIFIED`,
  read by `client_is_verified`) and its `clients` rules decide alone, as before. A policy with no `clients` rule is unchanged.
- **A subject value may hold inner spaces, so `group:Domain Users` is accepted everywhere.** `coqui-roles` refused any
  whitespace in a rule's subject value, though Active Directory group names routinely hold spaces; it now takes what
  `coqui_access::Subject` takes, plus its `name_bytes` limit. `Subject::from_str` (and so ACL principals, sign-in rule
  subjects and `coqui-roles` rules alike) now also refuses a value that starts or ends with whitespace, which could never
  match a directory name and was most likely a typo; before, it was accepted. A policy is data, so no quoting is needed.
  Role, action and scope names in `coqui-roles` still hold no whitespace.
- **A group subject matches a person's groups without regard to case.** `Subject::matches` compares `group:<name>` by
  Unicode lowercase, so `group:Domain Users` reaches a person whose groups hold `domain users`, which is how SSSD reports
  Active Directory groups; Active Directory itself treats the names alike. It applies wherever a subject is read: ACL
  principals and the owning group, sign-in rule subjects and `coqui-roles` rules. Two POSIX groups that differ only in case
  are now one. `account:` and `person:` still compare exactly, and `==` on a `Subject` still compares its text.
- **A rotation of a one-time code secret needs the caller's word that it proved the current one.** `AccountPut` gains
  `proved_current: bool` (default false, read when absent, not written when false). `coqui-access-totp` refuses
  beginning an enrolment for an account that already has a secret unless it is true (`GUATIAO_ERR_BAD_VALUE`, nothing
  written, an enrolment already waiting kept); before, anyone who could call `put` could replace a person's factor.
  Enrolment of an account with no secret, confirming and disabling are unchanged; the other providers ignore the field.
  A caller that builds `AccountPut` without `..AccountPut::default()` must name it.

### Fixed

- **A passkey signs in only while its account is enabled when the sign-in is written down**, not only when the account
  was read.
- **Starting a sign-in again ends the session the request brings.** The example host revokes the bearer session
  on `start_again`. The sign-in contract covers cookie cleanup and preserves the existing session when a person
  was asked to authenticate again.
- **`per_person` in one second ends the first issued.** `Sessions::issue` and `Flow`'s trim decided between sessions last
  used (or waiting sign-ins begun) in the same second by their random id or digest, so a new one could push out the one
  issued just before it instead of the first. Each new record carries an order stamp (`order`, the clock in nanoseconds,
  increasing in the process) that decides it; a record written before has none and goes first.

### Added

- **`coqui-roles`: the subject `any:signed-in`.** A rule may bind a role to every subject a sign-in or key resolved (a
  directory person or a key-provider account); a caller with no identity (an empty `Person::id`) never matches. It grants
  nothing by itself and rules stay first-match. Any other `any:` subject is refused when the policy builds.
- **`coqui_access_ldap` answers `by: "id"` lookups and fills `display_name` and `email`.** An id is the DN a lookup
  returned: the entry is read directly, only when it lies strictly below `base` and meets `object_filter`, so a
  gateway that resolves a bearer token by `Person.id` finds the person. `display_name` is `displayName`, else
  `givenName`, `initials` and `sn` joined; `email` is `mail`. `search` gains `below` and `display_name`.
- **A sign-in reads only its own account's record.** `Table::get(key)` and `Table::update_one(key, make)` (defaults over
  `load` and `update`, so no table breaks; `MemoryTable` reads one record) and `Reloading::get` and
  `Reloading::update_one`, which check only the record they read. `coqui-access-totp` signs in through them: a check
  no longer reads every account, and a record that cannot be read or is not valid is an error for its own account's
  sign-in (its message names the table's reason, never the account) and for no one else's. A table that keeps every
  record in one file (`FileTable`) still reads the file whole; a table that reads by key (a database, an API) gains the
  full benefit by overriding the two methods.
- **File tables lock their file.** `FileTable` holds an exclusive operating-system lock on `<path>.lock` from the read
  to the write of every `put`, `remove` and `update`, so processes sharing a file lose no update. `Table::update(&mut
  Update<T>)` (default: load, decide, put) lets a change be computed from the records a table read for it, and
  `Reloading::put_with` uses it: the providers that keep a file table (password, key, mtls, totp) now have atomic
  read-modify-write across processes. `FileSource::max_bytes` (and `Source::max_bytes`, `max_bytes_unless_set`) bounds
  a file; absent, the bound is the provider's default.
- **`coqui-access-totp` delays an account under wrong codes.** `Lockout` (default: after five wrong codes in a row, 30 s,
  doubling to an hour; `Lockout::OFF` lifts it) with `TotpRecord::failures` and `locked_until_unix` (old files read).
  The plugin takes `lockout_after`, `lockout_seconds` and `lockout_longest_seconds`, and sizes its file bound from
  `max_records`, the recovery code count and the name and label limits (each record as large as they allow, at least 1 MiB; an unbounded name or label limit is refused unless the source names its `max_bytes`); it used to stop at about 1 200 accounts.
- **`Factor::person`.** The `Person::id` a step named; the rules provider refuses a sign-in whose steps name different
  people. The contract requires counting second-factor failures per person, the person to be looked up again at resume,
  and per-address-and-account throttling before anyone is named. The shared flows gain the cases for each.
- **`coqui-access-totp`**, the `coqui_access_totp` provider: one-time codes (RFC 6238, checked against its Appendix B
  values for SHA-1, SHA-256 and SHA-512) as a second factor, with replay protection, skew, ten recovery codes made at
  enrolment and presented as the method `recovery_code`, and enrolment, rotation and reset through the `Accounts` kind.
  It does not throttle: the consumer's throttle bounds guessing.
- **`coqui-access-signin`**, the `coqui_signin_rules` provider of the sign-in policy kind: ordered rules over purpose,
  client network, kind of client, service and subject, whose chains of methods say what a sign-in may use and when it
  asks for a further step. `SignInRules::single_factor` is the policy of a deployment with none. Its `test-support`
  feature carries the shared vectors (`policy.json`, `flows.json`); `docs/sign-in.md` is the contract a consumer follows.
- **Claims and a matcher.** `Lookup` carries optional `Claims` (what an authenticator obtained, in full) and
  `by: "claims"` means the authenticator names no account itself. `coqui-access-mtls` answers a certificate with its
  subject and issuer names, serial, UPN, email, DNS, URI and IP SANs, fingerprint, public key hash and the DER.
  `coqui_access_kit::matcher` ties claims to a directory account by ordered templates (`{san.upn|local}`) and LDAP
  filters whose substituted values are escaped per RFC 4515; the first rule that finds exactly one account wins, more
  than one is refused, a directory error is an error. `coqui_access::error::ambiguous` is how a directory says one
  lookup found several. `coqui_access_ldap` answers `by: "filter"` lookups, ANDed with a new `object_filter`.
- **Pin sources.** `coqui_access_kit::pins::PinSource` is where a rule's account is checked for a pinned certificate
  (fingerprint or public key), asked only about the one account the rule named. `AuthorizedFile` reads a per-user file
  (`{home}/.myapp/authorized_certificates` style, one `sha256:<hex>` or `spki-sha256:<hex>` per line, comments allowed)
  through a `PinFileReader` the consumer may supply; the default reader checks the owner, group/other-writable files
  and parents up to the home, symlinks and escapes from the home as sshd does, and a file that fails counts as no pins
  with a reason. `TablePins` keeps pins in any table; `MtlsAccounts` is a source over its own records;
  `coqui_access_system` puts `uid` and `home` among a Unix person's attributes.
- **`coqui-access-mtls` pins by public key as well as by fingerprint, and an account holds several pins.** `Pin`
  (`kind` `fingerprint` or `key`, SHA-256 of the whole certificate or of its SubjectPublicKeyInfo) names what a record
  pins; `PeerRecord::pins` lists them beside the existing `certificate`, `PeerRecord::keyed` makes a record from one,
  `MtlsAccountsBuilder::max_pins` (and the plugin's `max_pins`, default 4) bounds them. A certificate renewed on the
  same key signs in under a key pin. `Accounts::put` takes `key:sha256:<hex>` as well as a fingerprint, adds the pin
  to an existing account, and `remove:<pin>` takes one away alone.
- **`coqui_sign_in_policy`**, a kind (`SignInPolicy::decide`) that decides which methods a sign-in may use and what
  it still needs, with the models `SignInContext`, `SignInDecision`, `Factor` and `Offer`, and the word modules
  `methods`, `purposes` and `clients`. `takes::OTP` names an authenticator that takes a one-time code.
- `Attempt::method`, `PutOutcome::codes` and `AccountPut::display_name`, all optional: a provider serving two methods
  tells them apart, an enrolment answers with recovery codes once, and an enrolment carries a label.

### Changed

- `MtlsAccounts` decides whether a certificate waits inside the waiting table's own `update`, from the entries it holds
  then, so providers and processes sharing a waiting table share its places and total; it used to decide from an
  unlocked read and a queue private to the provider. `MemoryTable` implements `Table::update` under its own lock.
- A stuck pin file read holds a place per account (one) and eight in all, released by a drop guard; the plugin of
  `coqui-access-totp` sizes its files from its recovery code and name and label limits; `docs/sign-in.md` lets the
  consumer's count of wrong second-factor codes decay.
- **Breaking: `coqui_access_proxy::default_account()` is empty.** A forwarded certificate is then answered
  `by: "claims"` for the consumer's matcher, as `coqui_access_mtls` does; it used to be `subject.cn` by `name`. A
  subject header, which has no certificate, still names its common name, by `name`. Set `account` picks to keep the old
  answer. The proxy documentation now warns that the front proxy must verify the client certificate (nginx
  `optional_no_ca` and HAProxy `ca-ignore-err` forward certificates anyone can mint) unless the consumer pins.
- `coqui-access-claims` takes `x509-parser` from the workspace dependency.
- **Breaking: the per-user pin file reader walks the path without following links and cannot be hung.**
  `DirectReader` is no longer a unit struct (`DirectReader::new()`, `timeout`, `max_waiting`; it is `Clone`, not `Copy`):
  it walks from the home one component at a time and refuses a symlink anywhere on the path (one staying inside the
  home too), a component on another device, and a file that is not the regular file it saw; opens with
  `O_NOFOLLOW | O_NONBLOCK`; and bounds the walk and read to 2 seconds, refusing a read while one for the same account is stuck, and any when 8 are.
  `coqui-access-kit` depends on `libc` on Unix for the open flags.
- **Breaking: the matcher and the directory take no raw filter.** `Matcher::resolve` answers `NotFound` to a lookup
  `by: "filter"` handed to it, `Pick::check` (and the `account` of `coqui_access_mtls` and `coqui_access_proxy`,
  which refuse it when built) rejects `filter` and `claims` as a pick's `by`, and `coqui_access_ldap` answers
  `by: "filter"` only with the new setting `allow_filter_lookups` (default false; a lookup otherwise is
  `GUATIAO_ERR_UNSUPPORTED`).
- **Breaking: `object_filter` of `coqui_access_ldap` defaults to `(&(objectCategory=person)(objectClass=user))`**, people and
  not Active Directory's computer accounts, and must carry every restriction an account needs to sign in.
- **Breaking: a matcher rule using `local` names its realm or requires pins.** `MatchRule` gains `domain`; a rule with
  `local` and neither is refused when the matcher is built. The default rules are the UPN and the email address, not
  the common name.
- `coqui-access-claims` holds the certificate claims `coqui_access_mtls` built alone (`of_certificate`,
  `public_key_hash`). `coqui_access_proxy` answers a forwarded certificate with them: attached to the lookup an
  `account` pick makes, and, when `account` is empty, as `Lookup { by: "claims", .. }`.
- **Behaviour: `coqui_access_password` answers `Unknown` for a name it does not hold.** It used to answer `Invalid`,
  which ends an ordered authenticator list, so a password provider listed before another (the operating system's, say)
  locked every other name out. A name it holds with a wrong password, and a disabled account, are still `Invalid`; the
  dummy hash still runs for an unknown name.
- **Breaking for struct literals:** `Lookup` has a new field `claims`; code that builds one without
  `..Default::default()` stops compiling. Reading is unchanged.
- **Breaking: `coqui_access_mtls::default_account()` is empty.** A CA-trusted certificate with no `account` picks is
  answered `Valid(Lookup { by: "claims", .. })` instead of by its fingerprint under `certificate`; a consumer sends
  it to a `Matcher`. Picks that are given answer as before and carry the claims too.
- `coqui_access_ldap::search::escaped` also escapes control characters and every byte of a non-ASCII character
  (`\xx`), as the matcher does; `LdapAccountsConfig` gains `object_filter` (default `(objectClass=user)`).
- **Breaking: `PeerRecord::certificate` is `Option<PeerId>`, and `put` with a pin for an existing mtls account adds
  it.** A record pinned only by key has none. A pin given for a name that exists used to move the account to that
  certificate and now adds one more pin up to `max_pins`; `remove:<pin>` takes the old one away. Files written before
  pins existed still read.
- **Breaking for struct literals:** `Attempt`, `PutOutcome` and `AccountPut` have a new field each, so code that builds
  one without `..Default::default()` stops compiling. Reading and the kinds' hashes are unchanged.

- **Breaking: a weakening is a non-default setting.** `coqui-access-acl`'s `Weakening` enum is `NonDefault` (variants
  unchanged) and `Options::weakened` and `ItemAcl::weakened` are `non_defaults`; `coqui-access-system`'s `Weakening` is
  `NonDefault` and `SystemAccountsConfig::weakenings` is `non_defaults`; `LdapAccounts::weakened` is `non_defaults` and
  returns the crate's own `NonDefault`. The old names are gone; nothing keeps an alias before a release without a pre-release tag.
- **Breaking:** `SystemAccounts` refuses, with a bad value, a `min_uid` other than the default where accounts carry no
  uid (Windows): it used to be accepted and admit nothing.
- **Breaking: settings types derive `coqui_builder::Describe`.** `Limit`, `RecordLimits`, `RoleLimits`,
  `RolePolicy`, `Role`, `Rule`, `Pick`, `KeyHash`, `Argon2Params`, `CacheOptions`, `CacheSetting`, `Source`,
  `FileSource`, `SystemAccountsConfig`, the plugin configs (`LdapAccountsConfig`, `KeysConfig`,
  `PasswordAccountsConfig`, `MtlsAccountsConfig`, `ProxyWordConfig`) and `coqui-access-acl`'s `Acl`, `ItemAcl`, `Entry`,
  `Inherit` derive `Describe` (`Effect`, `Mode`, `TrustMode`, `CertificateEncoding` and the plugins' `Format` derive
  `Leaf`) in place of guatiao's `ToValue`, `FromValue` and `Schema`: they are filled through `coqui_builder::Partial`
  and nothing writes one out. A provider's configuration is `guatiao_builder::Described<Config>`, and each provider
  also builds from `Described<Config>` (`TryFrom`). Records and kind models keep guatiao's derives.
- **Breaking: the text of "no bound" is `none`.** `Limit` reads and writes a count or `none`; `null` in a document is
  a key that is not given, so it reads the default. A `Limit`'s schema is a string.
- **Breaking:** a duration setting (`CacheOptions::ttl`, `negative_ttl`) reads `5`, `1.5`, `5s` or `250ms`, not
  `[secs, nanos]`.
- **Breaking:** `Argon2Params` is not checked as it is read; `Argon2Params::new`, `PasswordHasher::new`,
  `KeyHash::hash` and building the key provider refuse a combination Argon2 refuses.
- `LdapAccountsConfig::bind_password` is `Option<coqui_builder::Secret<String>>` (coqui-builder's `zeroize` feature): wiped when
  dropped and never shown. A `Limit`'s schema is a string leaf (its default is `"4096"`); reads still accept a number.
- Pins: `coqui-peer-tls`, `coqui-peer` and `coqui-net-acl` at the revisions that moved onto coqui-builder, guatiao at
  the revision with `guatiao-builder`. LDAP builds its CA client with `ClientBuilder::new().server(..)`.

### Removed

- `FromValue`, `ToValue` and `Schema` of the settings types above, and `Limit`'s guatiao derives. A configuration
  is read, never written.

### Added

- `coqui-access`: `AuthorizationRequest::ancestors`, the resources a request's `resource`
  sits under in the host's hierarchy, nearest first; empty by default and not written then,
  so the pinned contract is unchanged. `coqui-access-kit`'s decision cache keys on it.
- `coqui-roles`: a rule also matches a request that names its scope among the request's
  `ancestors`, unless `Rule::propagate` is `false` (it defaults to `true`); first match
  still decides. `RoleLimits::ancestors` (64 by default) bounds the ancestors one request
  names; more is an error, never a denial.
- `coqui-access`: `Attempt::certificates`, the client's certificates as DER (leaf first, then
  the intermediates it sent) for a provider that decides trust or reads names from them.
- `coqui-access`: `Limit`, a count bound or none (`none` in configuration), for the resource
  bounds of the crates here.
- `coqui-access`: the kinds `coqui_authenticator`, `coqui_directory`, `coqui_authorizer` and
  the optional `coqui_accounts`, with their models. `Attempt::headers` is an ordered list of
  `(name, value)` pairs; `describe` has a default body. Floor hashes are pinned by a contract
  test and `kinds.json`: `0xc9379b44`, `0x8f7a4451`, `0xa08d4555`, `0x2468f527`.
- `coqui-access`: `Subject` (`account:<name>`, `person:<id>`, `group:<name>`, with `FromStr`,
  `Display` and `matches(&Person)`), the one subject type `coqui-roles` and
  `coqui-access-acl` use.
- `coqui-access-kit`: prefixed 256-bit secrets, SHA-256 of a secret with optional domain
  separation (`secret::hash`) and of raw bytes (`secret::hash_bytes`), constant-time
  comparison. `KeyHash` (`Sha256`, `Argon2id`; as configuration a map tagged by `algorithm`),
  `verify_key`, `is_key_hash`, `generate_key`,
  `PasswordHasher` (Argon2id with a dummy-hash path for unknown accounts), `verify_password`,
  `Argon2Params` and `is_password_hash`: hashing and constant-time verification to use with
  your own data. `Argon2Params` is also configuration (guatiao `FromValue`, `ToValue`,
  `Schema`): each cost defaults to the library's, and reading refuses a combination Argon2
  would.
- `coqui-access-kit`: `Table<T>`, a typed source trait (`load`, `changes_since`, `put`,
  `remove`; the last two default to `ReadOnly`) over `Keyed` records, whose key is borrowed
  or written from a value, with `MemoryTable`, `Reloading`, `Keyed`,
  `Snapshot`, `Revision`, `SourceError` and `check_keys`. `SourceError::reading` and
  `writing` turn a table error into the `ProviderError` a host acts on. `check_field` and
  `unix_now` are the record checks and clock the providers share.
- `coqui-access-kit` feature `file`: `FileTable<T, C>`, a table kept in one private file
  (atomic owner-only writes, bounded reads, change stamps; `max_bytes`, default 1 MiB), written
  in any serde format through a caller-supplied `Codec`, with records crossing through their
  guatiao derives and guatiao-serde's bridge. `Source<F>`/`FileSource<F>` are the
  `{ "file": { "path", "format" } }` configuration a plugin names its table with. The kit
  depends on no format crate under any feature.
- `coqui-access-password`, `-key`, `-ldap`, `-proxy`, `-mtls`: providers, each with a `-plugin`
  library crate. Password, key and mtls also implement `coqui_accounts` and are built with
  `PasswordAccounts::builder()`, `Keys::builder()` and `MtlsAccounts::builder()` over an
  `Arc<dyn Table<Record>>` (memory by default). The record types (`AccountRecord`,
  `KeyRecord`, `PeerRecord`, `Unaccepted`) are public and derive guatiao's `ToValue`,
  `FromValue` and `Schema`, so any table keeps them. The mtls waiting list is a table of its own.
- `coqui-access-password`: the Argon2id costs are an option. `coqui-access-key`: a stored hash is
  a self-describing string, `sha256:<hex>` or `$argon2id$...`; the builder's `KeyHash` (default
  SHA-256) picks the algorithm for new keys, and one table may hold both. The key prefix is
  configurable (default `ck_`).
- `coqui-access-mtls` (id `coqui_access_mtls`): client certificates through
  [`coqui-peer-tls`](https://crates.io/crates/coqui-peer-tls) `=0.0.0-alpha.1`, trusted as
  `pinned` (a record of its table, as a paired peer), `ca` (a `CaPolicy`: CA file, subject and
  SAN globs, the chain from `Attempt::certificates` checked with `verify_client_chain`) or
  `pinned-or-ca`. A CA-trusted certificate names its account through `account` picks over its
  fields (default its fingerprint, by `certificate`); two values are `Invalid`. An IP written as
  a DNS name counts as an IP, by default, in SAN globs and picks. `max_chain` (8) bounds what a
  client sends. Fingerprints in its records are `PeerId`s, written canonical and read in any
  spelling. Its waiting list is coqui-peer's `WaitingQueue` over a table, under
  `WaitingLimits` (default one place per source, an IPv6 source being its /64; 16 in all; a
  newcomer past them waits unrecorded; one rerecord a minute).
- `coqui-access-password-plugin`, `-key-plugin`, `-mtls-plugin`: configured with a `source` object
  (`{ "file": { "path", "format" } }`, `format` being `toml` or `json`, each plugin's own codec
  over the kit's `FileTable`); no `source` means memory. Key also takes
  `prefix`, `key_hash` (`{ "algorithm": "sha256" }`, or `argon2id` with its costs beside it)
  and `max_keys`; password takes `max_accounts`, `argon2` and `max_password_bytes`; mtls
  takes `waiting`, `max_records`, `waiting_per_source`, `waiting_total`,
  `waiting_rerecord_secs`, `trust`, `ca_file`, `subject`, `san`, `ip_in_dns`, `account` and
  `max_chain`, and its `waiting` defaults to a file beside a file source (`<path>.waiting`)
  and to memory otherwise. All three take `record_limits`. Every
  numeric option is a plain number whose default the schema declares, and an empty
  configuration reads as those defaults.
- `coqui-access-acl`: access control lists on items. `RightsSchema` names the rights of an
  item type as bits of a growable `Rights` set, with aliases and cancelling names; `Entry`
  (a `Principal`, allow or deny, rights, inheritance flags, a condition), `Acl` and
  `ItemAcl` are plain data with guatiao derives. `Acl::check` evaluates in one of five
  modes, `Ordered`, `DenyOverrides` (the default), `Additive`, `Posix` and `MostSpecific`,
  into a `Decision` naming what was granted, what was denied and the deciding entry. Bounds
  (`Limits`: 1 024 entries, 1 024 rights) are options; `OnMissing::AllowAll` and an
  `Everyone` allow are reported as `Weakening`s. Inheritance both ways: `Acl::inherited_by`
  copies entries into a new child by Windows' flag table (with CREATOR OWNER mapped to the
  creator), and `AclStore::check` walks the consumer's tree from the root down as Proxmox
  does (a deeper level replaces, a user's entries beat its groups', `propagate`, cancelling
  names), within `Limits::depth` (64) and refusing a cycle. `AclAuthorizer` answers the
  `coqui_authorizer` kind over any `AclStore` (a store error is an error, never a denial);
  entry conditions are decided by the consumer's `Conditions` (unknown: an allow is skipped,
  a deny applies); `Decision::intersect` and `union_where_unset` combine a token's or a
  pool's decision. Conformance suites write NetBox, Windows, TrueNAS and Proxmox examples in
  this model.
- `coqui-access-system`: the operating system's own accounts as an Authenticator and a
  Directory (id `coqui_access_system`, read only), with `coqui-access-system-plugin`. On Unix,
  NSS for accounts and groups and PAM (`pam_authenticate`, then `pam_acct_mgmt`) for
  passwords; on Windows, `LogonUserW` with a network logon, the NetUser API and SID strings as
  ids. Options `pam_service` (default `coqui-access`), `min_uid` (default the platform's first
  person uid: Linux 1000, FreeBSD 1001, macOS 501), `groups` (empty admits any) and `domain`
  (Windows, default `.`); `weakenings()` reports a `min_uid` that admits root or service
  accounts. Building on Unix links the system `libpam`.
- `coqui-access-kit`: `RecordLimits` (groups, field bytes, email bytes, display-name bytes;
  by default 256, 256, 320 and 1 024) bound the records of the password, key and peer
  providers, each a `Limit` set on the builder (`record_limits`) or in the plugin's
  configuration; `PasswordHasher::max_password_bytes` (default `DEFAULT_MAX_PASSWORD_BYTES`,
  4 096) is the password provider's `max_password_bytes`. Ids and names of keys and peers are
  256 bytes by default, as accounts' are.
- `coqui-access-kit`: `pick::pick` chooses the account a credential names from its fields (a
  certificate's SANs, subject attributes, fingerprint) by an ordered list of `Pick`s (`field`,
  `by`, an optional `domain`): `Found`, `Ambiguous` for two values, or `Absent`. An IP address
  written as a DNS name counts as an IP name unless a pick's `ip_in_dns` is off, compared in
  one spelling.
- `coqui-access-kit` feature `cache`: `Cached<T>` keeps a directory's lookups and an
  authorizer's decisions for a short while (`CacheOptions`: 5 s, 1 s for "not found" or a
  denial, 10 000 entries, each an option, `off()` for none), never a credential or an error;
  `Accounts` writes through it clear it. `CacheSetting` is the `true`/`false`/options
  configuration. `coqui-access-ldap` caches its lookups by default (`cache` in its
  configuration).
- `coqui-access-ldap`: a `ca_file` builds its client TLS configuration with `coqui-peer-tls`
  under its default policy (TLS 1.2 with extended master secret, and 1.3); `weakened()`
  reports anything past that default.
- `coqui-access-proxy`: trusted proxies are `coqui-net-acl` networks, so an IPv4-mapped
  network trusts the IPv4 addresses it maps; `any` is refused. A `certificate_header` carries the
  client certificate the proxy verified, as `pem-url` (nginx, AWS ALB), `der-base64`
  (Traefik) or `xfcc` (Envoy), within `max_certificate_bytes` (16 384); `account` picks over
  its fields, or over a `subject_header`'s attributes, name the account (default the subject's
  CN, by `name`). The order is the user header, the certificate, the subject.
- `coqui-roles`: a first-match role authorizer with configurable scope kinds, built with
  `RoleAuthorizer::builder()` or `RoleAuthorizer::new(RolePolicy)`. `RolePolicy`, `Role` and
  `Rule` are plain data with guatiao's value traits; its bounds (roles, actions per
  role, rules, scope kinds, name bytes) are `RoleLimits`, each a `coqui_access::Limit` a caller
  changes or lifts, in code or in the policy's `limits`. `RoleAuthorizer` is the `coqui_roles` provider, configured with
  a `RolePolicy` (`scope_kinds`, `roles`, `rules`); `coqui-roles-plugin` exports it.
