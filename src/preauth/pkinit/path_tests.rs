//! The path search tries every issuer candidate before it gives up.
//!
//! An issuer that is not valid is not a path (RFC 5280 section 6.1); a later one with the same
//! subject and key can be.

use super::{TestError, certificate, chain, loaded, now};
use crate::error::Pkinit as Error;

/// A KDC certificate signed by the key of `rr-root`.
const KDC: &[u8] = fixture!("chain/rr-kdc.pem");
/// A KDC certificate signed by the key of the intermediate `rr-inter`.
const KDC_INTER: &[u8] = fixture!("chain/rr-kdc-inter.pem");
/// The root `rr-root`, valid now, and its expired twin (the same subject and key).
const ROOT_NEW: &[u8] = fixture!("chain/rr-root-new.pem");
/// The expired twin of [`ROOT_NEW`].
const ROOT_OLD: &[u8] = fixture!("chain/rr-root-old.pem");
/// The intermediate `rr-inter` under `rr-root`, valid now.
const INTER_NEW: &[u8] = fixture!("chain/rr-inter-new.pem");
/// The expired twin of [`INTER_NEW`].
const INTER_OLD: &[u8] = fixture!("chain/rr-inter-old.pem");

/// The outcome of validating the certificate `leaf` against `anchors` through `candidates`.
fn validate(
    leaf: &[u8],
    candidates: &[&[u8]],
    anchors: &[&[u8]],
) -> Result<Result<(), Error>, TestError> {
    Ok(chain::validate(
        &certificate(leaf)?,
        (&loaded(candidates)?, &loaded(anchors)?, &[]),
        false,
        now(),
    ))
}

/// The `reason` of a refused certificate.
fn reason(outcome: Result<Result<(), Error>, TestError>) -> Result<&'static str, TestError> {
    match outcome? {
        Err(Error::Certificate { reason }) => Ok(reason),
        other => Err(format!("expected a refused certificate, got {other:?}").into()),
    }
}

/// An expired root before its renewal (one subject, one key) does not block the path, in either
/// order of the anchors.
#[test]
fn an_expired_root_before_its_renewal_does_not_block_the_path() -> Result<(), TestError> {
    for anchors in [[ROOT_OLD, ROOT_NEW], [ROOT_NEW, ROOT_OLD]] {
        assert!(matches!(validate(KDC, &[], &anchors)?, Ok(())));
    }
    Ok(())
}

/// An expired intermediate before its renewal does not block the path either.
#[test]
fn an_expired_intermediate_before_its_renewal_does_not_block_the_path() -> Result<(), TestError> {
    for pool in [[INTER_OLD, INTER_NEW], [INTER_NEW, INTER_OLD]] {
        assert!(matches!(validate(KDC_INTER, &pool, &[ROOT_NEW])?, Ok(())));
    }
    Ok(())
}

/// With no valid issuer the refusal is the validity failure that was met, not "no path".
#[test]
fn without_a_valid_issuer_the_validity_failure_is_the_refusal() -> Result<(), TestError> {
    let expired = reason(validate(KDC, &[], &[ROOT_OLD]))?;
    let unrelated = reason(validate(KDC, &[], &[fixture!("ca-ec.pem")]))?;
    assert_ne!(expired, unrelated);
    let expired_pool = reason(validate(KDC_INTER, &[INTER_OLD], &[ROOT_NEW]))?;
    assert_eq!(expired_pool, expired);
    Ok(())
}
