//! The injected-decision test of the `ENV:` PKINIT location reader.
//!
//! The test re-executes this test binary, filtered to itself, with the
//! variable set on the child process (`secure_env::decision_tests`); the
//! decision is injected per thread, so the reader runs its real code on its
//! real input.

use core::error::Error;
use std::ffi::OsStr;

use crate::secure_env::{
    Decision,
    decision_tests::tests::{in_child, run_child, with_decision},
};

/// The variable an `ENV:` PKINIT location names is not read when restricted.
#[test]
fn pkinit_env_location_is_ignored_when_restricted() -> Result<(), Box<dyn Error>> {
    use crate::{config::Config, error::Pkinit as PkinitError, preauth::pkinit::KdcTrust};
    const VARIABLE: &str = "RSKRB5_SECURE_ENV_PKINIT_ANCHORS";
    let test = "preauth::pkinit::ambient_tests::pkinit_env_location_is_ignored_when_restricted";
    if in_child(test) {
        let config = Config::parse(&format!(
            "[realms]\n R.TEST = {{\n pkinit_anchors = ENV:{VARIABLE}\n }}\n"
        ))?;
        // The refusal names what the read found: nothing, or a value that is no location.
        let found =
            |decision| match with_decision(decision, || KdcTrust::from_config(&config, "R.TEST"))
                .err()
            {
                Some(PkinitError::UnsupportedLocation {
                    relation: "pkinit_anchors",
                    location,
                }) => Ok(location),
                other => Err(format!("unexpected result: {other:?}")),
            };
        assert_eq!(found(Decision::Restricted)?, "ENV (unset or unreadable)");
        assert_eq!(
            found(Decision::Unrestricted)?,
            "ENV (not a FILE or DIR location)"
        );
        return Ok(());
    }
    run_child(test, &[(VARIABLE, OsStr::new("FILE:"))])
}
