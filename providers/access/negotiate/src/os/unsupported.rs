//! A platform with no acceptor.

use coqui_access::error;
use coqui_access::guatiao::library::ProviderError;

use super::Opened;
use crate::config::NegotiateConfig;

pub(crate) fn open(_config: &NegotiateConfig) -> Result<Opened, ProviderError> {
    Err(error::unsupported(
        "this platform cannot accept Kerberos tokens",
    ))
}
