//! Which CRLs may stand for an issuer.
//!
//! One that is signed under `cRLSign`, has no critical extension this client cannot process and
//! is not limited in scope counts as the issuer's current CRL (RFC 5280 sections 5.2 and 6.3.3).

use der::{Decode as _, pem};
use x509_cert::crl::CertificateList;

use super::{TestError, certificate, chain, loaded, now};
use crate::error::Pkinit as Error;

/// A KDC certificate under `rr-root`.
const KDC: &[u8] = fixture!("chain/rr-kdc.pem");
/// The root `rr-root`.
const ROOT: &[u8] = fixture!("chain/rr-root-new.pem");
/// A full CRL of `rr-root`.
const FULL: &[u8] = fixture!("chain/rr-crl-full.pem");
/// CRLs of `rr-root` whose `issuingDistributionPoint` limits their scope: to CA certificates,
/// to user certificates, to attribute certificates, to indirect CRLs, to some reasons and to a
/// distribution point.
const SCOPED: [&[u8]; 6] = [
    fixture!("chain/rr-crl-scoped.pem"),
    fixture!("chain/rr-crl-onlyuser.pem"),
    fixture!("chain/rr-crl-onlyattr.pem"),
    fixture!("chain/rr-crl-indirect.pem"),
    fixture!("chain/rr-crl-reasons.pem"),
    fixture!("chain/rr-crl-dp.pem"),
];
/// A delta CRL of `rr-root`.
const DELTA: &[u8] = fixture!("chain/rr-crl-delta.pem");
/// A CRL of `rr-root` with a critical extension nothing here processes.
const UNKNOWN: &[u8] = fixture!("chain/rr-crl-unknown.pem");
/// A full CRL signed by the key of `rr-root` under another issuer name.
const OTHER_ISSUER: &[u8] = fixture!("chain/rr-crl-alias.pem");
/// A CRL of `rr-root` with an extension nothing here processes, which is not critical.
const NON_CRITICAL: &[u8] = fixture!("chain/rr-crl-noncrit.pem");

/// The outcome of validating the certificate `leaf` under the root `anchor` and the CRL `crl`,
/// which `required` makes mandatory.
fn validate(
    (leaf, anchor, list): (&[u8], &[u8], &[u8]),
    required: bool,
) -> Result<Result<(), Error>, TestError> {
    let crl = CertificateList::from_der(&pem::decode_vec(list)?.1)?;
    Ok(chain::validate(
        &certificate(leaf)?,
        (&[], &loaded(&[anchor])?, &[crl]),
        required,
        now(),
    ))
}

/// A full CRL of the issuer is its current CRL, also with an unknown extension that is not
/// critical (RFC 5280 section 5.2: only a critical one makes the CRL unusable).
#[test]
fn a_full_crl_counts_as_coverage() -> Result<(), TestError> {
    for crl in [FULL, NON_CRITICAL] {
        assert!(matches!(validate((KDC, ROOT, crl), true)?, Ok(())));
    }
    Ok(())
}

/// Every CRL that is limited in scope, a delta CRL and a CRL with an unknown critical extension.
fn unusable() -> Vec<&'static [u8]> {
    let mut crls = SCOPED.to_vec();
    crls.extend([DELTA, UNKNOWN]);
    crls
}

/// A CRL that is limited in scope, a delta CRL and a CRL with an unknown critical extension are
/// no coverage: with CRL checking required the status stays unknown.
#[test]
fn a_scoped_delta_or_unprocessable_crl_is_no_coverage() -> Result<(), TestError> {
    for (index, crl) in unusable().into_iter().enumerate() {
        let outcome = validate((KDC, ROOT, crl), true)?;
        assert!(
            matches!(outcome, Err(Error::RevocationUnknown)),
            "CRL {index}: {outcome:?}"
        );
    }
    Ok(())
}

/// Without CRL checking such CRLs are ignored, as if they were absent.
#[test]
fn an_unusable_crl_is_ignored_when_checking_is_not_required() -> Result<(), TestError> {
    for crl in unusable() {
        assert!(matches!(validate((KDC, ROOT, crl), false)?, Ok(())));
    }
    Ok(())
}

/// A CRL signed by a root whose key usage lacks `cRLSign` is no coverage.
#[test]
fn a_crl_of_an_issuer_without_crl_sign_is_no_coverage() -> Result<(), TestError> {
    let outcome = validate(
        (
            fixture!("chain/rr-nosign-kdc.pem"),
            fixture!("chain/rr-nosign-root.pem"),
            fixture!("chain/rr-nosign-crl.pem"),
        ),
        true,
    )?;
    assert!(
        matches!(outcome, Err(Error::RevocationUnknown)),
        "{outcome:?}"
    );
    Ok(())
}

/// A CRL that names another issuer is no coverage, although the issuer's key signed it.
#[test]
fn a_crl_naming_another_issuer_is_no_coverage() -> Result<(), TestError> {
    let outcome = validate((KDC, ROOT, OTHER_ISSUER), true)?;
    assert!(
        matches!(outcome, Err(Error::RevocationUnknown)),
        "{outcome:?}"
    );
    Ok(())
}
