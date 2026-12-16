//! The platform's acceptor, behind one small surface.

use crate::engine::Acceptor;

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::open;

#[cfg(not(windows))]
mod unsupported;
#[cfg(not(windows))]
pub(crate) use unsupported::open;

/// Whether this build can accept Kerberos tokens.
pub(crate) const SUPPORTED: bool = cfg!(windows);
/// Whether the platform names accounts as `DOMAIN\user` and by SID.
pub(crate) const HAS_WINDOWS_NAMES: bool = cfg!(windows);

/// An acceptor, and the service names the platform derives when the configuration names none.
pub(crate) struct Opened {
    pub(crate) acceptor: Box<dyn Acceptor>,
    pub(crate) derived_service_names: Vec<String>,
}
