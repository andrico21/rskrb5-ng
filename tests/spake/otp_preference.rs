//! `preferred_preauth_types` and OTP, the `spake` leaf's case.
//!
//! A preferred `PA-SPAKE` that the KDC offers is answered ahead of `PA-OTP-CHALLENGE`. The
//! binary `tests/otp.rs` mounts this file; without the leaf the engine never answers
//! `PA-SPAKE` and puts OTP to the caller, so the file compiles to nothing.
#![cfg(feature = "spake")]

use super::{
    kdc::TestError,
    preference::{OTP, asks_about_otp},
};

/// `PA-SPAKE`.
const SPAKE: i32 = 151;

/// A preferred `PA-SPAKE` that is offered is answered instead of OTP.
#[test]
fn a_preferred_spake_precedes_otp() -> Result<(), TestError> {
    assert!(!asks_about_otp(&[SPAKE, OTP], &[SPAKE], "")?, "SPAKE first");
    Ok(())
}
