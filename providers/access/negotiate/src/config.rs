//! The provider's settings.

use coqui_access::Limit;
use coqui_builder::{Describe, Leaf, Partial};

/// The most bytes of a decoded token taken unless configured otherwise.
pub const DEFAULT_MAX_TOKEN_BYTES: Limit = Limit::at(65_536);
/// The most legs an exchange may take unless configured otherwise.
pub const DEFAULT_MAX_LEGS: Limit = Limit::at(3);
/// The most exchanges waiting for a next leg unless configured otherwise.
pub const DEFAULT_PENDING_CONTEXTS: Limit = Limit::at(1_024);
/// How long an exchange waits for its next leg, in seconds, unless configured otherwise.
pub const DEFAULT_CONTEXT_SECONDS: u32 = 30;
/// The clock skew the replay cache allows for, in seconds, unless configured otherwise.
pub const DEFAULT_CLOCK_SKEW_SECONDS: u32 = 300;
/// The most token digests the replay cache keeps unless configured otherwise; `0` keeps none.
pub const DEFAULT_REPLAY_CACHE_ENTRIES: Limit = Limit::at(65_536);

/// Which of the account's names it is looked up by.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Leaf)]
#[map(rename_all = "kebab-case")]
pub enum LookupBy {
    /// The account's name: `alice`. Answers `by: "name"`. The realm is dropped, so `alice` of the
    /// realm `A` and of `B` are one account: allow only the realms that are (`realms`), or look
    /// up by another of these.
    #[default]
    Name,
    /// The account's name and the ticket's realm: `alice@REALM`. Answers `by: "name"`.
    Principal,
    /// The down-level name, `DOMAIN\alice`, of the directory's record. Answers `by: "name"`. The
    /// KDC of a trusted realm writes `DOMAIN` for its own accounts: with more than one realm in
    /// `realms`, look up by `Principal` or `Sid`.
    Downlevel,
    /// The account's security identifier, of the directory's record. Answers `by: "id"`.
    Sid,
}

/// What says which account a Kerberos ticket belongs to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Leaf)]
#[map(rename_all = "kebab-case")]
pub enum AccountFrom {
    /// The directory's record in the ticket, which an Active Directory domain puts there: the PAC's
    /// logon information on Linux, the account of the token made from it on Windows. A ticket
    /// without one is `Invalid`.
    #[default]
    Directory,
    /// The client name of the ticket, for a realm of MIT Kerberos or Heimdal alone, whose
    /// administrator gives the names and whose tickets carry no record. A record that is there all
    /// the same is used instead. On Windows the token's account always is.
    Principal,
}

/// What an exchange must prove about the connection it came in on: that the client bound its
/// ticket to the TLS certificate it saw.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Leaf)]
#[map(rename_all = "kebab-case")]
pub enum ChannelBinding {
    /// The consumer gives the connection's binding and the client's ticket must carry the same.
    #[default]
    Required,
    /// A binding the client sent must match; a client that sent none is taken.
    WhenSent,
    /// No binding is checked.
    Off,
}

/// Options of [`Negotiate`](crate::Negotiate), as a host's configuration holds them. Every key
/// is optional.
///
/// The provider refuses no value of these settings, and one pair: `lookup` by `downlevel` or `sid`
/// with `account_from` set to `principal`, which has neither. A host compares them against the profile the
/// person chose, through the description each field carries.
#[derive(Debug, Clone, PartialEq, Eq, Describe)]
#[map(deny_unknown_fields)]
#[non_exhaustive]
pub struct NegotiateConfig {
    /// The service names a ticket may be for, as `HTTP/host.example` (with or without
    /// `@REALM`), compared case-insensitively. Empty derives them: on Windows the machine's own
    /// `HTTP/<dns name>`, on Unix every `HTTP/` principal of the keytab.
    #[map(default)]
    pub service_names: Vec<String>,
    /// The realms a client may be of, compared case-insensitively. Empty is the service's own
    /// realm; a client of another realm is not this provider's (`Unknown`).
    #[map(default)]
    pub realms: Vec<String>,
    /// Which of the account's names it is looked up by.
    #[map(default)]
    pub lookup: LookupBy,
    /// What says which account a Kerberos ticket belongs to: the directory's record in the ticket
    /// (`directory`), or the ticket's client name (`principal`), for a realm of MIT Kerberos or
    /// Heimdal without one.
    #[map(default)]
    pub account_from: AccountFrom,
    /// Whether a machine account (an account or client name ending in `$`) may sign in. Off: it is
    /// `Unknown`.
    #[map(default = false)]
    pub machine_accounts: bool,
    /// Whether an exchange that ends on NTLM is taken. Off: a raw NTLM token is `Unknown` (the
    /// client has no Kerberos, so a consumer falls back), and so is a context that completes on any
    /// package but Kerberos.
    #[map(default = false)]
    pub ntlm: bool,
    /// What the client must prove about the TLS connection.
    #[map(default)]
    pub channel_binding: ChannelBinding,
    /// The keytab the service's key is read from (Unix), a file path. Unset: the GSSAPI default
    /// (`KRB5_KTNAME`, else the system keytab). Windows has none.
    pub keytab: Option<String>,
    /// The most bytes of a decoded token taken; `none` for no bound.
    #[map(default = DEFAULT_MAX_TOKEN_BYTES)]
    pub max_token_bytes: Limit,
    /// The most legs an exchange may take, the first included; `none` for no bound.
    #[map(default = DEFAULT_MAX_LEGS)]
    pub max_legs: Limit,
    /// The most exchanges that may wait for a next leg at once; `none` for no bound.
    #[map(default = DEFAULT_PENDING_CONTEXTS)]
    pub pending_contexts: Limit,
    /// How long an exchange waits for its next leg, in seconds.
    #[map(default = DEFAULT_CONTEXT_SECONDS)]
    pub context_seconds: u32,
    /// The clock skew the replay cache allows for, in seconds: it keeps a token's digest for
    /// twice this. The acceptor's own skew is the domain's policy on Windows and `clockskew` in
    /// `krb5.conf` on Unix.
    #[map(default = DEFAULT_CLOCK_SKEW_SECONDS)]
    pub clock_skew_seconds: u32,
    /// The most token digests the replay cache keeps; `0` keeps none, which is no replay check
    /// of this provider's own (the mechanism's own remains).
    #[map(default = DEFAULT_REPLAY_CACHE_ENTRIES)]
    pub replay_cache_entries: Limit,
}

impl Default for NegotiateConfig {
    /// What an empty configuration reads as: every default.
    fn default() -> Self {
        Partial::new()
            .build()
            .expect("an empty configuration reads, every key having a default")
    }
}
