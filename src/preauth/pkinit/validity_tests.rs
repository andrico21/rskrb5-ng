//! The validity period of a certificate is closed: both of its ends are inside it.

use core::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use super::{TestError, certificate, chain, loaded};
use crate::error::Pkinit as Error;

/// The instant `since_epoch` after the Unix epoch.
fn instant(since_epoch: Duration) -> Result<SystemTime, TestError> {
    UNIX_EPOCH
        .checked_add(since_epoch)
        .ok_or_else(|| "an instant past the largest SystemTime".into())
}

/// A trusted certificate is valid from its `notBefore` to its `notAfter` inclusive
/// (RFC 5280 section 4.1.2.5), and refused one second outside them.
#[test]
fn a_certificate_is_valid_from_not_before_to_not_after_inclusive() -> Result<(), TestError> {
    let pem: &[u8] = fixture!("ca-ec.pem");
    let anchor = certificate(pem)?;
    let anchors = loaded(&[pem])?;
    let validity = anchor.tbs_certificate().validity();
    let (first, last) = (
        validity.not_before.to_unix_duration(),
        validity.not_after.to_unix_duration(),
    );
    let second = Duration::from_secs(1);
    let outcome = |at: Duration| -> Result<Result<(), Error>, TestError> {
        Ok(chain::validate(
            &anchor,
            (&[], &anchors, &[]),
            false,
            instant(at)?,
        ))
    };
    assert!(outcome(first)?.is_ok(), "at notBefore");
    assert!(outcome(last)?.is_ok(), "at notAfter");
    assert!(
        matches!(
            outcome(first.saturating_sub(second))?,
            Err(Error::Certificate { reason: _ })
        ),
        "a second before notBefore"
    );
    assert!(
        matches!(
            outcome(last.saturating_add(second))?,
            Err(Error::Certificate { reason: _ })
        ),
        "a second after notAfter"
    );
    Ok(())
}
