//! The derived SPAKE key binds to the request body the KDC receives.
//!
//! An armor with `canonicalize` sets that KDC option in the body it sends (RFC 6806 section 11);
//! `K'[n]` (RFC 9588 section 7) covers the body, and the KDC derives it from the body it received.

use rskrb5_ng::client::{KDC_OPTION_CANONICALIZE, stepwise::InitCredsOptions};

use crate::{
    body_armor::BodyArmor,
    kdc::{Kdc, Script, TestError},
    scenarios::{Outcome, exchange, request, run},
};

/// The KDC opens the client's SPAKE response with the key it derives from the received body, with
/// and without `canonicalize`.
#[test]
fn the_derived_key_binds_to_the_body_the_kdc_receives() -> Result<(), TestError> {
    for canonicalize in [false, true] {
        // Given an armored SPAKE exchange that asks (or not) for canonicalization.
        let mut kdc = Kdc::new(Script::default())?;
        let asked = if canonicalize {
            request()?.with_kdc_option_bits(KDC_OPTION_CANONICALIZE)
        } else {
            request()?
        };
        let mut login = exchange(InitCredsOptions::new(asked)).with_armor(BodyArmor::new());
        // When the exchange runs, then the KDC accepted the response.
        assert!(
            matches!(run(&mut login, &mut kdc)?, Outcome::Complete),
            "the SPAKE exchange completes, canonicalize={canonicalize}"
        );
    }
    Ok(())
}
