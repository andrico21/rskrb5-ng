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

#[path = "support/context.rs"]
mod context;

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
    #[cfg(unix)]
    mod kcm;
    mod memory;
    #[cfg(feature = "messages")]
    mod replay;
    #[cfg(feature = "spnego")]
    mod rpcsec_record;
}
