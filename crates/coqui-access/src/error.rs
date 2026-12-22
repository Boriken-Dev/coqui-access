//! The refusals providers and hosts agree on, as [`ProviderError`]s.
//!
//! The status is what the host acts on; the message is for a person and never contains a
//! credential.

use guatiao::Status;
use guatiao::library::ProviderError;

/// What a directory answers when one lookup finds more than one account (a filter that
/// matches two): a matcher refuses the sign-in rather than choose. A `bad_value` carrying
/// [`AMBIGUOUS`], so no kind has to change for it.
pub fn ambiguous() -> ProviderError {
    ProviderError::new(Status::GUATIAO_ERR_BAD_VALUE, AMBIGUOUS)
}

/// What a provider answers when it will not take another pending ceremony from a source: a
/// `bad_value` carrying [`BUSY`], so no kind has to change for it. The caller may try again
/// later.
pub fn busy() -> ProviderError {
    ProviderError::new(Status::GUATIAO_ERR_BAD_VALUE, BUSY)
}

/// The message of [`busy`].
pub const BUSY: &str = "BUSY";

/// Whether `error` is [`busy`].
pub fn is_busy(error: &ProviderError) -> bool {
    error.status == Status::GUATIAO_ERR_BAD_VALUE && error.message() == BUSY
}

/// The message of [`ambiguous`].
pub const AMBIGUOUS: &str = "the lookup finds more than one account";

/// Whether `error` is [`ambiguous`].
pub fn is_ambiguous(error: &ProviderError) -> bool {
    error.status == Status::GUATIAO_ERR_BAD_VALUE && error.message() == AMBIGUOUS
}

/// What a provider answers when a put meant to make an account ([`PutIntent::Create`]) names
/// one that is already there: a `bad_value` carrying [`TAKEN`], so no kind has to change for
/// it. Nothing of the account that holds the name is changed.
///
/// [`PutIntent::Create`]: crate::PutIntent::Create
pub fn taken() -> ProviderError {
    ProviderError::new(Status::GUATIAO_ERR_BAD_VALUE, TAKEN)
}

/// The message of [`taken`].
pub const TAKEN: &str = "the name is taken";

/// Whether `error` is [`taken`].
pub fn is_taken(error: &ProviderError) -> bool {
    error.status == Status::GUATIAO_ERR_BAD_VALUE && error.message() == TAKEN
}
