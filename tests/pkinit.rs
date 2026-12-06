//! PKINIT and anonymous PKINIT (RFC 4556, RFC 6112, RFC 8070, RFC 8636; plan 2
//! todo 8, the `pkinit` leaf).
//!
//! With the leaf, the scenarios drive the public stepwise AS exchange against a
//! fake KDC that implements the KDC half independently (its own ASN.1, CMS
//! assembly with `cms`, ECDH and signatures with `p256`, and its own RFC 8636
//! KDF), signing with the OpenSSL-generated fixtures of
//! `tests/pkinit/fixtures/generate.sh`. The profile tests run with and without
//! the leaf.
#![cfg(feature = "messages")]

#[cfg(feature = "pkinit")]
extern crate alloc;

/// The fake KDC.
#[cfg(test)]
#[cfg(feature = "pkinit")]
#[expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
#[path = "pkinit/kdc.rs"]
mod kdc;

/// The exchange scenarios.
#[cfg(test)]
#[cfg(feature = "pkinit")]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "pkinit/scenarios.rs"]
mod scenarios;

/// An armor that sets `canonicalize` in the body it sends.
#[cfg(test)]
#[cfg(feature = "pkinit")]
#[path = "support/body_armor.rs"]
mod body_armor;

/// The request body that the PKINIT checksums bind to under an armor.
#[cfg(test)]
#[cfg(feature = "pkinit")]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "pkinit/body_binding.rs"]
mod body_binding;

/// `pkinit_cert_match` selection.
#[cfg(test)]
#[cfg(feature = "pkinit")]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "pkinit/matching.rs"]
mod matching;

/// KDC certificate path validation.
#[cfg(test)]
#[cfg(feature = "pkinit")]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "pkinit/chain.rs"]
mod chain;

/// Runs one test in a child test process with a changed environment.
#[cfg(test)]
#[cfg(feature = "pkinit")]
#[path = "support/env.rs"]
mod child_env;

/// The `pkinit_*` file locations at their bounds.
#[cfg(test)]
#[cfg(feature = "pkinit")]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "pkinit/locations.rs"]
mod locations;

/// MODP key agreement.
#[cfg(test)]
#[cfg(feature = "pkinit")]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "pkinit/modp.rs"]
mod modp;

/// `pkinit_cert_match` at its bounds.
#[cfg(test)]
#[cfg(feature = "pkinit")]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "pkinit/matching_bounds.rs"]
mod matching_bounds;

/// `pkinit_cert_match` rejections.
#[cfg(test)]
#[cfg(feature = "pkinit")]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "pkinit/matching_errors.rs"]
mod matching_errors;

/// Configuration, with and without the leaf.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "pkinit/profile.rs"]
mod profile;
