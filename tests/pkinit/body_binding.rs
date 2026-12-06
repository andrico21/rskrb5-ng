//! The PKINIT checksums bind to the request body the KDC receives.
//!
//! An armor with `canonicalize` sets that KDC option in the body it sends (RFC 6806 section 11);
//! `paChecksum` and `paChecksum2` are computed by the client before it hands the request to the
//! armor, and the KDC verifies them over the body it received (MIT `pkinit_srv.c:552-555`).

use rskrb5_ng::{
    client::{
        KDC_OPTION_CANONICALIZE,
        stepwise::{InitCreds, InitCredsOptions},
    },
    preauth::pkinit::CertificatePolicy,
};

use crate::{
    body_armor::BodyArmor,
    kdc::{Behaviour, Kdc, TestError},
    scenarios::{client, exchange, request, run},
};

/// The KDC verifies `paChecksum` and `paChecksum2` over the body it received, with and without
/// `canonicalize`.
#[test]
fn the_checksums_bind_to_the_body_the_kdc_receives() -> Result<(), TestError> {
    for canonicalize in [false, true] {
        // Given an armored PKINIT exchange that asks (or not) for canonicalization.
        let mut kdc = Kdc::new(Behaviour::Honest, true);
        let asked = if canonicalize {
            request().with_kdc_option_bits(KDC_OPTION_CANONICALIZE)
        } else {
            request()
        };
        let mut engine = InitCreds::with_pkinit(
            client(),
            exchange(CertificatePolicy::default())?,
            InitCredsOptions::new(asked),
        )
        .with_armor(BodyArmor::new());
        // When the exchange runs.
        let outcome = run(&mut engine, &mut kdc)?;
        // Then it completes and the KDC found both checksums over the body it received.
        assert_eq!(
            outcome.map_err(|error| error.to_string())?,
            client(),
            "client, canonicalize={canonicalize}"
        );
        assert!(
            kdc.checksums_match(),
            "paChecksum and paChecksum2 bind the received body, canonicalize={canonicalize}"
        );
    }
    Ok(())
}
