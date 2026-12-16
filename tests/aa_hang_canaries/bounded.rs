//! A bounded wait for a call that a mutant would turn into an endless loop.

use core::{error::Error, time::Duration};
use std::{sync::mpsc, thread};

/// The error type of a canary that calls no `.context(..)` and builds on every target and in every
/// feature closure.
pub(super) type TestError = Box<dyn Error>;

/// The longest a canary waits for a call that returns at once.
const BOUND: Duration = Duration::from_secs(10);

/// Run `work` on its own thread and return its result.
///
/// The test fails when `work` has not returned within [`BOUND`]; the thread is
/// left behind and ends with the test process.
pub(super) fn bounded<T, F>(what: &str, work: F) -> Result<T, TestError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (sender, receiver) = mpsc::channel();
    let _worker = thread::spawn(move || {
        let _sent = sender.send(work());
    });
    receiver
        .recv_timeout(BOUND)
        .map_err(|_timeout| format!("{what} did not return within {BOUND:?}").into())
}
