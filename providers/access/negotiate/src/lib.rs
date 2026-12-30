//! Kerberos and SPNEGO sign-in: the HTTP `Negotiate` scheme.
#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]
#![warn(missing_debug_implementations)]
#![warn(missing_docs)]

mod config;
mod engine;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod keytab;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod logon_info;
mod os;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod ticket;

use coqui_access::guatiao::Provider;
use coqui_access::guatiao::library::ProviderError;
use coqui_access::{
    Attempt, Authenticator, Description, Negotiation, NegotiationStep, Negotiator, Verdict, takes,
};
use guatiao_builder::Described;

pub use config::{
    AccountFrom, ChannelBinding, DEFAULT_CLOCK_SKEW_SECONDS, DEFAULT_CONTEXT_SECONDS,
    DEFAULT_MAX_LEGS, DEFAULT_MAX_TOKEN_BYTES, DEFAULT_PENDING_CONTEXTS,
    DEFAULT_REPLAY_CACHE_ENTRIES, LookupBy, NegotiateConfig,
};

/// Whether this build can accept Kerberos tokens: Windows (SSPI) and Linux with MIT Kerberos'
/// GSSAPI. Other platforms, and other GSSAPI implementations, are not supported.
pub const SUPPORTED: bool = os::SUPPORTED;

/// Kerberos and SPNEGO tokens, accepted through the operating system.
///
/// Offers [`Negotiator`], and [`Authenticator`] only to say what it takes: its `authenticate`
/// answers `Unknown`. Calls block on the operating system, so a host calls them from a blocking
/// thread. An exchange that waits for a leg, and the replay cache, are kept in memory by the
/// instance that started them: every leg of an exchange goes to the same instance, so behind
/// several gateways a client's legs must be routed to one.
#[derive(Debug, Provider)]
#[provider(
    Authenticator,
    Negotiator,
    id = "coqui_access_negotiate",
    name = "Kerberos (Negotiate)",
    config = Described<NegotiateConfig>,
    crate = ::coqui_access::guatiao
)]
pub struct Negotiate {
    config: NegotiateConfig,
    engine: engine::Engine,
}

impl Negotiate {
    /// The provider these options describe.
    ///
    /// # Errors
    ///
    /// Unsupported on a platform with no acceptor ([`SUPPORTED`] is false) and for a `keytab` on
    /// Windows; a bad value for a `lookup` that `account_from` has no name for, and when no service
    /// name is configured and none can be derived; an error when the platform's credentials cannot
    /// be acquired (an unreadable keytab, a service that holds no key).
    pub fn new(config: NegotiateConfig) -> Result<Self, ProviderError> {
        if !SUPPORTED {
            return Err(ProviderError::unsupported(
                "this platform cannot accept Kerberos tokens",
            ));
        }
        if config.account_from == AccountFrom::Principal
            && matches!(config.lookup, LookupBy::Downlevel | LookupBy::Sid)
        {
            return Err(ProviderError::bad_value(
                "lookup downlevel and sid are of the directory's record, which account_from = \
                 principal does without: set account_from to directory, or lookup to name or \
                 principal",
            ));
        }
        let opened = os::open(&config)?;
        let names = if config.service_names.is_empty() {
            opened.derived_service_names
        } else {
            config.service_names.clone()
        };
        if names.is_empty() {
            return Err(ProviderError::bad_value(
                "service_names is empty and no service name could be derived",
            ));
        }
        Ok(Self::with_acceptor(config, names, opened.acceptor))
    }

    fn with_acceptor(
        config: NegotiateConfig,
        service_names: Vec<String>,
        acceptor: Box<dyn engine::Acceptor>,
    ) -> Self {
        Self {
            engine: engine::Engine::new(config.clone(), service_names, acceptor),
            config,
        }
    }

    /// The options in force.
    pub fn config(&self) -> &NegotiateConfig {
        &self.config
    }

    /// The service names tickets are taken for: the configured ones, or those derived.
    pub fn service_names(&self) -> &[String] {
        self.engine.service_names()
    }
}

impl TryFrom<Described<NegotiateConfig>> for Negotiate {
    type Error = ProviderError;

    fn try_from(config: Described<NegotiateConfig>) -> Result<Self, Self::Error> {
        Self::new(config.0)
    }
}

impl TryFrom<NegotiateConfig> for Negotiate {
    type Error = ProviderError;

    fn try_from(config: NegotiateConfig) -> Result<Self, Self::Error> {
        Self::new(config)
    }
}

impl Authenticator for Negotiate {
    /// A password or a key is not what this provider takes: `Unknown`.
    fn authenticate(&self, _attempt: Attempt) -> Result<Verdict, ProviderError> {
        Ok(Verdict::Unknown)
    }

    fn describe(&self) -> Result<Description, ProviderError> {
        Ok(Description {
            name: Some("Kerberos (Negotiate)".to_owned()),
            takes: Some(takes::NEGOTIATE.to_owned()),
        })
    }
}

impl Negotiator for Negotiate {
    /// One leg. An empty or oversize token, an unknown or expired `context`, too many legs, a
    /// replayed token, a token the mechanism refuses and, with `account_from` set to `directory`, a
    /// ticket without the directory's record are `Done(Invalid)`; a raw NTLM token
    /// with `ntlm` off, a realm not allowed and a machine account are `Done(Unknown)`; a leg
    /// that is not the last is `Continue`. Too many exchanges waiting is an error (`busy`).
    fn negotiate(&self, negotiation: Negotiation) -> Result<NegotiationStep, ProviderError> {
        self.engine.negotiate(negotiation)
    }
}

#[cfg(test)]
mod tests;
