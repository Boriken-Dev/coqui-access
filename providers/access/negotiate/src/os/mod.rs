//! The platform's acceptor, behind one small surface.

use crate::engine::Acceptor;

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::open;

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod unix;
#[cfg(target_os = "linux")]
pub(crate) use unix::open;

#[cfg(not(any(windows, target_os = "linux")))]
mod unsupported;
#[cfg(not(any(windows, target_os = "linux")))]
pub(crate) use unsupported::open;

/// Whether this build can accept Kerberos tokens: SSPI on Windows, MIT GSSAPI on Linux.
pub(crate) const SUPPORTED: bool = cfg!(any(windows, target_os = "linux"));
/// Whether the platform names accounts as `DOMAIN\user` and by SID.
pub(crate) const HAS_WINDOWS_NAMES: bool = cfg!(windows);

/// An acceptor, and the service names the platform derives when the configuration names none.
pub(crate) struct Opened {
    pub(crate) acceptor: Box<dyn Acceptor>,
    pub(crate) derived_service_names: Vec<String>,
}
