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

use crate::config::{AccountFrom, ChannelBinding, LookupBy, NegotiateConfig};

/// A raw NTLM token starts with this signature.
const NTLM_SIGNATURE: &[u8] = b"NTLMSSP\0";

/// What an acceptor says of a context that completed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Established {
    /// The client as the ticket names it: `alice@REALM`. A directory may issue a ticket under any
    /// name it lets the account sign in with, so the user part need not be an account's name.
    pub principal: Option<String>,
    /// The account's own name, of the directory's record in a Kerberos ticket.
    pub account: Option<String>,
    /// The account as `DOMAIN\alice`, of the same record, or the platform's word for a context of
    /// another package.
    pub downlevel: Option<String>,
    /// The account's security identifier, from where `downlevel` is.
    pub sid: Option<String>,
    /// Whether the ticket holds a record that could not be taken: not signed for this ticket, not
    /// readable, or without a name an account can be found by.
    pub record_refused: bool,
    /// The service name the client says the ticket is for: `HTTP/host` with or without
    /// `@REALM`. On Linux this is read from the plaintext of the ticket, which the client sets.
    pub target: Option<String>,
    /// The service name of the key that opened the ticket, where the platform says it
    /// (`HTTP/host@REALM`). Unlike `target` it is the service's own word, not the client's.
    pub opened: Option<String>,
    /// The realm of the service, when the platform says it, from the key that opened the ticket
    /// where there is one.
    pub service_realm: Option<String>,
    /// Whether the context completed on Kerberos.
    pub kerberos: bool,
    /// Whether the client sent a channel binding and it matched the one given.
    pub bound: bool,
    /// Whether the platform reported a result for the binding at all. A platform that did not
    /// cannot tell a client that sent none from one that sent a wrong one.
    pub binding_reported: bool,
    /// When the context ends, in seconds since the Unix epoch.
    pub expires_unix: Option<i64>,
}

/// The account a directory's record names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Account {
    /// The account's own name (its sAMAccountName).
    pub name: String,
    /// The NetBIOS name of the account's domain.
    pub domain: String,
    /// The account's security identifier, as `S-1-5-21-...`.
    pub sid: String,
}

/// Whether a name can stand for an account or a domain wherever it is looked up: a directory reads
/// `name@domain` and `DOMAIN\name` as an account of that domain, so a name holds neither sign.
fn plain(name: &str) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|c| matches!(c, '@' | '\\') || c.is_control())
}

impl Established {
    /// Takes the record of a Kerberos ticket. `None` is a record that could not be taken, and so
    /// is one whose names are not plain names.
    #[cfg_attr(not(any(windows, target_os = "linux", test)), allow(dead_code))]
    pub(crate) fn take_record(&mut self, record: Option<Account>) {
        let record = record.filter(|record| plain(&record.name) && plain(&record.domain));
        self.record_refused = record.is_none();
        self.downlevel = record
            .as_ref()
            .map(|record| format!("{}\\{}", record.domain, record.name));
        self.sid = record.as_ref().map(|record| record.sid.clone());
        self.account = record.map(|record| record.name);
    }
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
    /// The token is not one this provider takes at all, and a consumer should try another method:
    /// a client that offers no Kerberos.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    NotMine,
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
    /// Digests of the tokens of this exchange, kept once it is taken.
    digests: Vec<String>,
}

/// Token digests seen lately, oldest first.
#[derive(Default)]
struct Replays {
    order: VecDeque<(String, Instant)>,
    seen: HashSet<String>,
}

impl Replays {
    /// Forgets what is too old, oldest first.
    fn age(&mut self, now: Instant, keep: Duration) {
        while let Some((old, at)) = self.order.front() {
            if now.duration_since(*at) < keep {
                break;
            }
            let old = old.clone();
            self.order.pop_front();
            self.seen.remove(&old);
        }
    }

    /// Whether `digest` was taken and has not yet aged out.
    fn contains(&mut self, digest: &str, now: Instant, keep: Duration) -> bool {
        self.age(now, keep);
        self.seen.contains(digest)
    }

    /// Records the digests of a token that was taken; false when one was already.
    fn record(
        &mut self,
        digests: &[String],
        now: Instant,
        keep: Duration,
        most: Option<u32>,
    ) -> bool {
        self.age(now, keep);
        if digests.iter().any(|digest| self.seen.contains(digest)) {
            return false;
        }
        if most == Some(0) {
            return true;
        }
        for digest in digests {
            self.seen.insert(digest.clone());
            self.order.push_back((digest.clone(), now));
        }
        // Past the most it keeps, the oldest is forgotten.
        while most.is_some_and(|most| self.order.len() as u64 > u64::from(most)) {
            if let Some((old, _)) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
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

/// `user` of the client name `user@REALM`.
fn client_of(established: &Established) -> Option<&str> {
    let principal = established.principal.as_deref()?;
    Some(
        principal
            .rsplit_once('@')
            .map_or(principal, |(user, _)| user),
    )
}

/// The name of the account a completed context belongs to, or `None` when nothing `from` allows
/// says it.
fn account_of(established: &Established, from: AccountFrom) -> Option<&str> {
    let name = if !established.kerberos {
        // The platform's names, which are all such a context has.
        client_of(established).or_else(|| {
            let down = established.downlevel.as_deref()?;
            Some(down.rsplit_once('\\').map_or(down, |(_, user)| user))
        })
    } else if established.record_refused {
        None
    } else {
        match (&established.account, from) {
            (Some(account), _) => Some(account.as_str()),
            (None, AccountFrom::Principal) => client_of(established),
            (None, AccountFrom::Directory) => None,
        }
    };
    name.filter(|name| !name.is_empty())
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
        let keep = Duration::from_secs(u64::from(config.clock_skew_seconds) * 2);
        let most = config.replay_cache_entries.get();
        let digest = secret::hash_bytes(&token);
        let mut state = self.lock();
        state.pending.retain(|_, pending| pending.deadline > now);
        if state.replays.contains(&digest, now, keep) {
            return done(Verdict::Invalid);
        }
        let binding = match (config.channel_binding, negotiation.channel_binding.as_ref()) {
            (ChannelBinding::Off, _) | (_, None) => None,
            (_, Some(binding)) => Some(binding.0.as_slice()),
        };
        if config.channel_binding == ChannelBinding::Required && binding.is_none() {
            return done(Verdict::Invalid);
        }
        let (mut context, legs, mut digests) = match negotiation.context {
            Some(key) => {
                let Some(pending) = state.pending.remove(&key) else {
                    return done(Verdict::Invalid);
                };
                (pending.context, pending.legs + 1, pending.digests)
            }
            None => {
                if !config.ntlm && token.starts_with(NTLM_SIGNATURE) {
                    return done(Verdict::Unknown);
                }
                (self.acceptor.begin()?, 1, Vec::new())
            }
        };
        digests.push(digest);
        if !config.max_legs.allows(legs as usize) {
            return done(Verdict::Invalid);
        }
        // Everything an acceptor does with a token happens outside the lock.
        drop(state);
        match context.step(&token, binding) {
            Err(Refused::Rejected) => done(Verdict::Invalid),
            Err(Refused::NotMine) => done(Verdict::Unknown),
            Err(Refused::Failed(failure)) => Err(failure),
            Ok(Progress::More(reply)) => {
                let key =
                    secret::identifier().map_err(|message| ProviderError::internal(&message))?;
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
                        digests,
                    },
                );
                Ok(NegotiationStep::Continue(Continuation {
                    token: reply.into(),
                    context: key,
                }))
            }
            Ok(Progress::Done(reply, established)) => {
                let finished = self.finish(reply, &established)?;
                if matches!(finished.verdict, Verdict::Valid(_))
                    && !self.lock().replays.record(&digests, now, keep, most)
                {
                    // Another exchange with the same token was taken first.
                    return done(Verdict::Invalid);
                }
                Ok(NegotiationStep::Done(finished))
            }
        }
    }

    /// What a completed context is held to.
    fn finish(
        &self,
        reply: Vec<u8>,
        established: &Established,
    ) -> Result<Negotiated, ProviderError> {
        let config = &self.config;
        let refused = |verdict| Ok(Negotiated::of(verdict));
        if !established.kerberos && !config.ntlm {
            // The client has no Kerberos, like one that sent a raw NTLM token: not ours.
            return refused(Verdict::Unknown);
        }
        if config.channel_binding == ChannelBinding::Required && !established.bound {
            if !established.binding_reported {
                return Err(ProviderError::unsupported(
                    "this platform does not report whether the client's channel binding matched",
                ));
            }
            return refused(Verdict::Invalid);
        }
        // The key that opened the ticket is the service's own word for what the ticket is for:
        // it must be a name served here. The name the client's ticket carries in the clear is a
        // label the client sets: it must be served too, and say the realm of that key.
        if let Some(opened) = &established.opened
            && !names_target(&self.service_names, opened)
        {
            return refused(Verdict::Invalid);
        }
        if let Some(target) = &established.target {
            if !names_target(&self.service_names, target) {
                return refused(Verdict::Invalid);
            }
            if let (Some(label), Some(own)) = (
                target_realm(target),
                established.opened.as_deref().and_then(target_realm),
            ) && !label.eq_ignore_ascii_case(own)
            {
                return refused(Verdict::Invalid);
            }
        } else if established.kerberos {
            return refused(Verdict::Invalid);
        }
        let Some(user) = account_of(established, config.account_from) else {
            return refused(Verdict::Invalid);
        };
        let machine = user.ends_with('$')
            || client_of(established).is_some_and(|client| client.ends_with('$'));
        if machine && !config.machine_accounts {
            return refused(Verdict::Unknown);
        }
        let realm = realm_of(established);
        let allowed = if config.realms.is_empty() {
            // The service's own realm is the platform's word, never the ticket's. Without
            // one, nothing matches.
            match (established.service_realm.as_deref(), realm.as_deref()) {
                (Some(own), Some(realm)) => own.eq_ignore_ascii_case(realm),
                _ => false,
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
            LookupBy::Name => Some(("name", user.to_owned())),
            LookupBy::Principal => match (&established.account, realm.as_deref()) {
                (Some(account), Some(realm)) if established.principal.is_some() => {
                    Some(("name", format!("{account}@{realm}")))
                }
                _ => established.principal.clone().map(|p| ("name", p)),
            },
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
            ("account", established.account.as_ref()),
            ("downlevel", established.downlevel.as_ref()),
            ("sid", established.sid.as_ref()),
        ] {
            if let Some(value) = value {
                claims.values.insert(name.to_owned(), vec![value.clone()]);
            }
        }
        Ok(Negotiated {
            verdict: Verdict::Valid(Lookup {
                by: by.to_owned(),
                value,
                claims: Some(claims),
                ..Lookup::default()
            }),
            token: (!reply.is_empty()).then(|| reply.into()),
            expires_unix: established.expires_unix,
        })
    }
}
