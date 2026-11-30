//! Fail-fast canaries for mutants that make a test run endless instead of red.
//!
//! A mutant that turns a loop endless, or leaves a socket peer waiting for
//! bytes that never come, ends no test of its binary: cargo-mutants then
//! reports `timeout` although a test asserts the exact value the mutant
//! changes. Cargo runs the unit tests of the library first and the test
//! binaries after it in the order of their names, and it stops at the first
//! binary that fails. This binary sorts before every other integration test, so
//! these assertions fail the mutant at once, in seconds, before a sibling test
//! that waits for ever can hold the run. Each test names the function it pins.

#[cfg(all(feature = "tokio", feature = "http"))]
extern crate alloc;

#[path = "support/context.rs"]
mod context;

#[cfg(feature = "messages")]
use core::error::Error;

/// Error type of the fake KDC's helpers.
#[cfg(feature = "messages")]
type TestError = Box<dyn Error + Send + Sync>;

/// The in-process kadm5 fixtures: this binary uses part of them.
#[cfg(all(test, feature = "spnego", feature = "tokio"))]
#[expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(dead_code, reason = "the canary uses only some of the kadm5 fixtures")]
#[path = "kadm5/support.rs"]
mod kadm5_support;

/// The fake KDC of the routing tests: this binary uses part of its helpers.
#[cfg(all(test, feature = "messages"))]
#[expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(
    dead_code,
    reason = "the canaries use only some of the routing helpers"
)]
#[path = "routing/kdc.rs"]
mod kdc;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod aa_hang_canaries {
    mod bounded;
    #[cfg(feature = "camellia")]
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
    #[cfg(all(feature = "ccache-keyring", target_os = "linux"))]
    mod keyring;
    mod memory;
    #[cfg(feature = "messages")]
    mod replay;
    #[cfg(feature = "messages")]
    mod routing;
    #[cfg(feature = "spnego")]
    mod rpcsec_record;
    #[cfg(all(feature = "kkdcp-rustls", feature = "http", feature = "tokio"))]
    mod rustls_proxy;
}
