//! The revocation checks of the path validator (RFC 5280 sections 5.2 and 6.3.3).
//!
//! A CRL stands for its issuer when it
//! - is signed by the issuer certificate, which allows `cRLSign` when it carries a key usage;
//! - has no critical extension this client cannot process (only the
//!   `issuingDistributionPoint` is processed, so a delta CRL, whose
//!   `deltaCRLIndicator` is critical, is not used);
//! - is current at the time of the check.
//!
//! A CRL whose `issuingDistributionPoint` limits its scope still lists
//! revocations, but it is no proof of the status of the other certificates of
//! the issuer, so it never counts as the issuer's current CRL.

use std::time::SystemTime;

use der::{
    Decode as _, Encode as _,
    oid::{AssociatedOid as _, ObjectIdentifier},
};
use x509_cert::{
    Certificate,
    crl::CertificateList,
    ext::pkix::{
        AuthorityKeyIdentifier, KeyUsage,
        crl::{CrlNumber, dp::IssuingDistributionPoint},
    },
};

use super::{chain::since_epoch, keys};
use crate::error::Pkinit as Error;

/// `id-ce-issuingDistributionPoint` (RFC 5280 section 5.2.5; `x509-cert` 0.3.1 gives its type
/// another OID).
const ISSUING_DISTRIBUTION_POINT: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.28");

/// What a CRL says about the certificates of its issuer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Extent {
    /// Not used: a critical extension that is not processed, or an issuer that may not sign CRLs.
    Unusable,
    /// Only the certificates it lists.
    Listed,
    /// Every certificate of the issuer.
    Complete,
}

/// The extent of `crl`'s statements, from its critical extensions and its scope.
fn extent(crl: &CertificateList) -> Extent {
    let processed = [AuthorityKeyIdentifier::OID, CrlNumber::OID];
    let mut extent = Extent::Complete;
    for extension in crl
        .tbs_cert_list
        .crl_extensions
        .as_deref()
        .unwrap_or_default()
    {
        if extension.extn_id == ISSUING_DISTRIBUTION_POINT {
            let Ok(scope) = IssuingDistributionPoint::from_der(extension.extn_value.as_bytes())
            else {
                return Extent::Unusable;
            };
            let unlimited = scope.distribution_point.is_none()
                && !scope.only_contains_user_certs
                && !scope.only_contains_ca_certs
                && !scope.only_contains_attribute_certs
                && scope.only_some_reasons.is_none()
                && !scope.indirect_crl;
            if !unlimited {
                extent = Extent::Listed;
            }
        } else if extension.critical && !processed.contains(&extension.extn_id) {
            return Extent::Unusable;
        }
    }
    extent
}

/// The revocation status of `subject` from the CRLs of `issuer`.
///
/// # Errors
/// Returns [`Error::Revoked`] when listed and [`Error::RevocationUnknown`]
/// when CRL checking is required and no current CRL of `issuer` exists, or
/// when the only CRLs of `issuer` are stale (OpenSSL fails then too).
pub(super) fn revocation(
    subject: &Certificate,
    issuer: &Certificate,
    crls: &[CertificateList],
    (required, now): (bool, SystemTime),
) -> Result<(), Error> {
    let mut stale = false;
    let mut current = false;
    for crl in crls {
        let list = &crl.tbs_cert_list;
        let extent = extent(crl);
        if list.issuer != *issuer.tbs_certificate().subject()
            || extent == Extent::Unusable
            || !crl_signed_by(crl, issuer)
        {
            continue;
        }
        let at = since_epoch(now);
        let fresh = list.this_update.to_unix_duration() <= at
            && list
                .next_update
                .is_none_or(|next| at <= next.to_unix_duration());
        if !fresh {
            stale = true;
            continue;
        }
        current |= extent == Extent::Complete;
        let serial = subject.tbs_certificate().serial_number();
        if list
            .revoked_certificates
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|entry| entry.serial_number == *serial)
        {
            return Err(Error::Revoked);
        }
    }
    if !current && (required || stale) {
        return Err(Error::RevocationUnknown);
    }
    Ok(())
}

/// Whether `issuer` may sign CRLs and signed `crl`.
fn crl_signed_by(crl: &CertificateList, issuer: &Certificate) -> bool {
    let allowed = issuer
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .ok()
        .flatten()
        .is_none_or(|(_, usage)| usage.crl_sign());
    let Ok(algorithm) = keys::signature_algorithm(&crl.signature_algorithm.oid) else {
        return false;
    };
    let (Ok(tbs), Some(signature)) = (crl.tbs_cert_list.to_der(), crl.signature.as_bytes()) else {
        return false;
    };
    allowed
        && keys::verify(
            issuer.tbs_certificate().subject_public_key_info(),
            algorithm,
            &tbs,
            signature,
            "CRL",
        )
        .is_ok()
}
