//! The exchange: legs, pending contexts, the replay cache and the rules a finished context is
//! held to. The operating system's acceptor sits behind [`Acceptor`], so all of it is tested with
//! no Kerberos.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use coqui_access::guatiao::library::ProviderError;
use coqui_access::{
    Claims, Continuation, Lookup, Negotiated, Negotiation, NegotiationStep, Verdict, error,
};
use coqui_access_kit::secret;

use crate::config::{ChannelBinding, LookupBy, NegotiateConfig};

/// A raw NTLM token starts with this signature.
const NTLM_SIGNATURE: &[u8] = b"NTLMSSP\0";

/// What an acceptor says of a context that completed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Established {
    /// The client as the mechanism names it: `alice@REALM`.
    pub principal: Option<String>,
    /// The client as `DOMAIN\alice`, where the platform has it.
    pub downlevel: Option<String>,
    /// The client's security identifier, where the platform has it.
    pub sid: Option<String>,
    /// The service name the client asked for: `HTTP/host` with or without `@REALM`.
    pub target: Option<String>,
    /// The realm of the service, when the platform says it.
    pub service_realm: Option<String>,
    /// Whether the context completed on Kerberos.
    pub kerberos: bool,
    /// Whether the client sent a channel binding and it matched the one given.
    pub bound: bool,
    /// When the context ends, in seconds since the Unix epoch.
    pub expires_unix: Option<i64>,
}

/// One leg's outcome.
#[derive(Debug)]
pub(crate) enum Progress {
    /// The client must answer with another token; the reply is for it.
    More(Vec<u8>),
    /// The context completed; the reply (possibly empty) is for the client.
    Done(Vec<u8>, Established),
}

/// Why a leg did not go on.
#[derive(Debug)]
pub(crate) enum Refused {
    /// The mechanism refused the token: a bad ticket, a binding that did not match, a ticket for
    /// a service this process holds no key for.
    Rejected,
    /// The acceptor could not find out.
    Failed(ProviderError),
}

/// One exchange with one client, held between legs.
pub(crate) trait Context: Send {
    /// Takes the client's token. `binding` is the channel binding to check it against, `None`
    /// when none is.
    fn step(&mut self, token: &[u8], binding: Option<&[u8]>) -> Result<Progress, Refused>;
}

/// The operating system's acceptor.
pub(crate) trait Acceptor: Send + Sync {
    /// A new context, for an exchange that begins.
    fn begin(&self) -> Result<Box<dyn Context>, ProviderError>;
}

struct Pending {
    context: Box<dyn Context>,
    legs: u32,
    deadline: Instant,
}

/// Token digests seen lately, oldest first.
#[derive(Default)]
struct Replays {
    order: VecDeque<(String, Instant)>,
    seen: HashSet<String>,
}

impl Replays {
    /// Records `digest`; false when it was seen and has not yet aged out.
    fn insert(&mut self, digest: String, now: Instant, keep: Duration, most: Option<u32>) -> bool {
        while let Some((old, at)) = self.order.front() {
            if now.duration_since(*at) < keep
                && most.is_none_or(|most| (self.order.len() as u64) < u64::from(most))
            {
                break;
            }
            let old = old.clone();
            self.order.pop_front();
            self.seen.remove(&old);
        }
        if most == Some(0) {
            return true;
        }
        if !self.seen.insert(digest.clone()) {
            return false;
        }
        self.order.push_back((digest, now));
        true
    }
}

#[derive(Default)]
struct State {
    pending: HashMap<String, Pending>,
    replays: Replays,
}

/// The exchange logic over an [`Acceptor`].
pub(crate) struct Engine {
    config: NegotiateConfig,
    service_names: Vec<String>,
    acceptor: Box<dyn Acceptor>,
    state: Mutex<State>,
}

impl fmt::Debug for Engine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Engine")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn done(verdict: Verdict) -> Result<NegotiationStep, ProviderError> {
    Ok(NegotiationStep::Done(Negotiated::of(verdict)))
}

/// `user` of `user@REALM` or `DOMAIN\user`.
fn user_of(established: &Established) -> Option<String> {
    let name = if let Some(principal) = &established.principal {
        principal
            .rsplit_once('@')
            .map_or(principal.as_str(), |(user, _)| user)
    } else {
        let down = established.downlevel.as_deref()?;
        down.rsplit_once('\\').map_or(down, |(_, user)| user)
    };
    (!name.is_empty()).then(|| name.to_owned())
}

/// The realm of the client: of its principal, else the domain of its down-level name.
fn realm_of(established: &Established) -> Option<String> {
    if let Some((_, realm)) = established
        .principal
        .as_deref()
        .and_then(|p| p.rsplit_once('@'))
    {
        return Some(realm.to_owned());
    }
    established
        .downlevel
        .as_deref()
        .and_then(|down| down.split_once('\\'))
        .map(|(domain, _)| domain.to_owned())
}

/// The realm a target name carries: `HTTP/host@REALM`.
fn target_realm(target: &str) -> Option<&str> {
    target.rsplit_once('@').map(|(_, realm)| realm)
}

/// Whether `target` is one of `names`: case-insensitive, an entry without a realm matching the
/// target with or without its own.
fn names_target(names: &[String], target: &str) -> bool {
    let target = target.to_lowercase();
    let bare = target
        .rsplit_once('@')
        .map_or(target.as_str(), |(bare, _)| bare);
    names.iter().any(|name| {
        let name = name.to_lowercase();
        name == target || (!name.contains('@') && name == bare)
    })
}

impl Engine {
    /// An engine over `acceptor`, taking only tickets for `service_names`.
    pub(crate) fn new(
        config: NegotiateConfig,
        service_names: Vec<String>,
        acceptor: Box<dyn Acceptor>,
    ) -> Self {
        Self {
            config,
            service_names,
            acceptor,
            state: Mutex::new(State::default()),
        }
    }

    /// The service names a ticket may be for.
    pub(crate) fn service_names(&self) -> &[String] {
        &self.service_names
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Takes one token.
    pub(crate) fn negotiate(
        &self,
        negotiation: Negotiation,
    ) -> Result<NegotiationStep, ProviderError> {
        let config = &self.config;
        let token = negotiation.token.0;
        if token.is_empty() || !config.max_token_bytes.allows(token.len()) {
            return done(Verdict::Invalid);
        }
        let now = Instant::now();
        let mut state = self.lock();
        state.pending.retain(|_, pending| pending.deadline > now);
        let keep = Duration::from_secs(u64::from(config.clock_skew_seconds) * 2);
        if !state.replays.insert(
            secret::hash_bytes(&token),
            now,
            keep,
            config.replay_cache_entries.get(),
        ) {
            return done(Verdict::Invalid);
        }
        let binding = match (config.channel_binding, negotiation.channel_binding.as_ref()) {
            (ChannelBinding::Off, _) | (_, None) => None,
            (_, Some(binding)) => Some(binding.0.as_slice()),
        };
        if config.channel_binding == ChannelBinding::Required && binding.is_none() {
            return done(Verdict::Invalid);
        }
        let (mut context, legs) = match negotiation.context {
            Some(key) => {
                let Some(pending) = state.pending.remove(&key) else {
                    return done(Verdict::Invalid);
                };
                (pending.context, pending.legs + 1)
            }
            None => {
                if !config.ntlm && token.starts_with(NTLM_SIGNATURE) {
                    return done(Verdict::Unknown);
                }
                (self.acceptor.begin()?, 1)
            }
        };
        if !config.max_legs.allows(legs as usize) {
            return done(Verdict::Invalid);
        }
        // Everything an acceptor does with a token happens outside the lock.
        drop(state);
        match context.step(&token, binding) {
            Err(Refused::Rejected) => done(Verdict::Invalid),
            Err(Refused::Failed(failure)) => Err(failure),
            Ok(Progress::More(reply)) => {
                let key = secret::identifier().map_err(|message| error::internal(&message))?;
                let mut state = self.lock();
                if !config.pending_contexts.allows(state.pending.len() + 1) {
                    return Err(error::busy());
                }
                state.pending.insert(
                    key.clone(),
                    Pending {
                        context,
                        legs,
                        deadline: now + Duration::from_secs(u64::from(config.context_seconds)),
                    },
                );
                Ok(NegotiationStep::Continue(Continuation {
                    token: reply.into(),
                    context: key,
                }))
            }
            Ok(Progress::Done(reply, established)) => {
                Ok(NegotiationStep::Done(self.finish(reply, &established)))
            }
        }
    }

    /// What a completed context is held to.
    fn finish(&self, reply: Vec<u8>, established: &Established) -> Negotiated {
        let config = &self.config;
        let refused = |verdict| Negotiated::of(verdict);
        if !established.kerberos && !config.ntlm {
            return refused(Verdict::Invalid);
        }
        if config.channel_binding == ChannelBinding::Required && !established.bound {
            return refused(Verdict::Invalid);
        }
        if let Some(target) = &established.target {
            if !names_target(&self.service_names, target) {
                return refused(Verdict::Invalid);
            }
        } else if established.kerberos {
            return refused(Verdict::Invalid);
        }
        let Some(user) = user_of(established) else {
            return refused(Verdict::Invalid);
        };
        if user.ends_with('$') && !config.machine_accounts {
            return refused(Verdict::Unknown);
        }
        let realm = realm_of(established);
        let allowed = if config.realms.is_empty() {
            let own = established
                .service_realm
                .as_deref()
                .or_else(|| established.target.as_deref().and_then(target_realm));
            match (own, realm.as_deref()) {
                (Some(own), Some(realm)) => own.eq_ignore_ascii_case(realm),
                (Some(_), None) => false,
                (None, _) => true,
            }
        } else {
            realm.as_deref().is_some_and(|realm| {
                config
                    .realms
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(realm))
            })
        };
        if !allowed {
            return refused(Verdict::Unknown);
        }
        let lookup = match config.lookup {
            LookupBy::Name => Some(("name", user)),
            LookupBy::Principal => established.principal.clone().map(|p| ("name", p)),
            LookupBy::Downlevel => established.downlevel.clone().map(|d| ("name", d)),
            LookupBy::Sid => established.sid.clone().map(|s| ("id", s)),
        };
        let Some((by, value)) = lookup else {
            return refused(Verdict::Invalid);
        };
        let mut claims = Claims::default();
        for (name, value) in [
            ("principal", established.principal.as_ref()),
            ("realm", realm.as_ref()),
            ("downlevel", established.downlevel.as_ref()),
            ("sid", established.sid.as_ref()),
        ] {
            if let Some(value) = value {
                claims.values.insert(name.to_owned(), vec![value.clone()]);
            }
        }
        Negotiated {
            verdict: Verdict::Valid(Lookup {
                by: by.to_owned(),
                value,
                claims: Some(claims),
            }),
            token: (!reply.is_empty()).then(|| reply.into()),
            expires_unix: established.expires_unix,
        }
    }
}
