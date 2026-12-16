//! Fail-fast canaries for mutants that make a test run endless instead of red.
//!
//! A mutant that turns a loop endless, or leaves a socket peer waiting for
//! bytes that never come, ends no test of its binary: cargo-mutants then
//! reports `timeout` although a test asserts the exact value the mutant
//! changes. Cargo runs the unit tests of the library first and the test
//! binaries after it in the order of their names, and it stops at the first
//! binary that fails. This binary sorts before every other integration test, so
//! these assertions fail the mutant at once, in seconds, before a sibling test
//! that waits for ever can hold the run. Each test names what it pins; the
//! `referrals` module re-runs the referral tests of `tests/routing.rs` for the
//! same reason.

#[cfg(all(feature = "tokio", feature = "http"))]
extern crate alloc;

/// The `Context` trait, compiled where a canary calls it.
///
/// The `unix` canaries call it, and so does every canary that needs `messages` (each feature of
/// the others implies it). Elsewhere it would be dead code, which a Windows build of a closure
/// without `messages` denies; the canaries that run there take their `TestError` from `bounded`.
#[cfg(any(unix, feature = "messages"))]
#[path = "support/context.rs"]
mod context;

#[cfg(feature = "messages")]
use core::error::Error;

/// Error type of the fake KDC's helpers.
#[cfg(feature = "messages")]
type TestError = Box<dyn Error + Send + Sync>;

/// The fake KDC of the routing tests.
#[cfg(test)]
#[cfg(feature = "messages")]
#[expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
#[path = "routing/kdc.rs"]
mod kdc;

/// The referral tests, run here too: a KDC error that gets a new request fails them.
#[cfg(test)]
#[cfg(feature = "messages")]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "routing/referrals.rs"]
mod referrals;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod aa_hang_canaries {
    mod bounded;
    mod camellia;
    mod file_cache;
    #[cfg(all(feature = "tokio", feature = "http"))]
    mod http_agent;
    #[cfg(all(feature = "spnego", feature = "tokio"))]
    mod kadm5_record;
    #[cfg(unix)]
    mod kcm;
    #[cfg(unix)]
    mod kcm_socket;
    mod keyring;
    mod memory;
    #[cfg(feature = "messages")]
    mod replay;
    #[cfg(feature = "spnego")]
    mod rpcsec_record;
    mod rustls_proxy;
}
