//! A call of the operating system that is waited for no longer than a limit.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::mpsc;
use std::thread;

use coqui_access::guatiao::library::ProviderError;

/// The most calls under way at once, those nobody waits for any more among them: each holds a
/// thread until the system answers.
const MOST_UNDER_WAY: usize = 256;

/// The calls of one provider, each on a thread of its own.
#[derive(Debug, Default)]
pub(crate) struct Calls {
    under_way: Arc<AtomicUsize>,
}

/// One call's place, given back when the call ends, by returning or by unwinding.
struct Place(Arc<AtomicUsize>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Calls {
    /// What `work` answers, or an error once `seconds` (at least 1) have passed. The system's
    /// calls cannot be interrupted: one that is given up on runs on, and its answer is dropped.
    pub(crate) fn run<T: Send + 'static>(
        &self,
        seconds: u32,
        work: impl FnOnce() -> Result<T, ProviderError> + Send + 'static,
    ) -> Result<T, ProviderError> {
        let seconds = seconds.max(1);
        let place = self.place().ok_or_else(|| {
            ProviderError::internal("too many calls wait for the system's accounts to answer")
        })?;
        let (sender, receiver) = mpsc::channel();
        thread::Builder::new()
            .name("system-accounts".to_owned())
            .spawn(move || {
                // Given back before the answer is sent: a caller that has its answer may call
                // again at once.
                let answer = {
                    let _place = place;
                    work()
                };
                // The caller may have given up: nobody is left to tell.
                let _ = sender.send(answer);
            })
            .map_err(|_| {
                ProviderError::internal("no thread could be started to ask for an account")
            })?;
        match receiver.recv_timeout(Duration::from_secs(seconds.into())) {
            Ok(answer) => answer,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(ProviderError::internal(&format!(
                "the system's accounts did not answer within {seconds} s (timeout_seconds)"
            ))),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(ProviderError::internal(
                "asking for an account ended without an answer",
            )),
        }
    }

    fn place(&self) -> Option<Place> {
        let before = self.under_way.fetch_add(1, Ordering::AcqRel);
        // Made before the check, so a place that is refused is given back as any other.
        let place = Place(Arc::clone(&self.under_way));
        (before < MOST_UNDER_WAY).then_some(place)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn an_answer_in_time_is_the_answer_and_its_place_is_free_again() {
        let calls = Calls::default();
        assert_eq!(calls.run(5, || Ok(7)).unwrap(), 7);
        assert!(
            calls
                .run(5, || Err::<(), _>(ProviderError::internal("no")))
                .is_err()
        );
        assert_eq!(calls.under_way.load(Ordering::Acquire), 0);
    }

    #[test]
    fn a_call_the_system_does_not_answer_is_given_up_on_and_keeps_its_place_until_it_ends() {
        let calls = Calls::default();
        let (release, held) = mpsc::channel::<()>();
        let begun = Instant::now();
        // 0 is read as 1.
        let refused = calls
            .run(0, move || {
                let _ = held.recv();
                Ok(())
            })
            .unwrap_err();
        assert!(begun.elapsed() >= Duration::from_secs(1));
        assert!(format!("{refused:?}").contains("within 1 s"), "{refused:?}");
        assert_eq!(calls.under_way.load(Ordering::Acquire), 1);
        // Another call is answered meanwhile.
        assert_eq!(calls.run(5, || Ok(7)).unwrap(), 7);

        drop(release);
        let limit = Instant::now() + Duration::from_secs(10);
        while calls.under_way.load(Ordering::Acquire) != 0 {
            assert!(Instant::now() < limit, "the place was never given back");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn with_every_place_taken_a_call_is_refused_without_being_made() {
        let calls = Calls::default();
        let mut places: Vec<_> = (0..MOST_UNDER_WAY)
            .map(|_| calls.place().unwrap())
            .collect();
        let refused = calls
            .run(5, || -> Result<(), ProviderError> {
                panic!("the call was made")
            })
            .unwrap_err();
        assert!(format!("{refused:?}").contains("too many"), "{refused:?}");
        places.pop();
        assert!(calls.run(5, || Ok(())).is_ok());
    }
}
