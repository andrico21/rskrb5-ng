//! Nested AD-KDC-ISSUED and AD-CAMMAC elements are bounded in depth.

use rasn::der;
use rasn_kerberos::AuthorizationData;
use rskrb5_ng::{
    authdata::build_kdc_issued, error::Service as Error, keytab::EncryptionKey,
    service::Validator,
};

use super::{
    TestError, VALID_SESSION_KEY, authdata_ap_req, authorization_element, decode_hex, http_keytab,
    timestamp,
};
use crate::cammac_fixture::{AD_CAMMAC, AD_IF_RELEVANT, cammac, element, indicators, wrapped};

/// AD-KDC-ISSUED.
const AD_KDC_ISSUED: i32 = 4;
/// One more level than the acceptor follows.
const LEVELS: u8 = 9;

/// The error the acceptor gives a ticket carrying `data`.
fn refusal(data: AuthorizationData) -> Result<Error, TestError> {
    let keytab = http_keytab()?;
    let request = authdata_ap_req(Some(data), None)?;
    let mut validator = Validator::new(&keytab).with_now(timestamp(1_893_553_447)?);
    validator
        .validate_ap_req(&request)
        .err()
        .ok_or_else(|| "the ticket was accepted".into())
}

/// Nine AD-KDC-ISSUED elements inside one another, each with a valid checksum, exceed the
/// nesting bound.
#[test]
fn nested_kdc_issued_elements_stop_at_the_depth_bound() -> Result<(), TestError> {
    let key = EncryptionKey::new(18, decode_hex(VALID_SESSION_KEY)?);
    let mut nested = vec![element(-233, Vec::new())];
    for _ in 0..LEVELS {
        let issued = build_kdc_issued(nested, &key)?;
        nested = authorization_element(AD_KDC_ISSUED, der::encode(&issued)?);
    }
    let data = authorization_element(AD_IF_RELEVANT, der::encode(&nested)?);
    assert!(matches!(
        refusal(data)?,
        Error::AuthorizationDataLimit
    ));
    Ok(())
}

/// Nine AD-CAMMAC elements inside one another, each with a valid service verifier, exceed the
/// nesting bound.
#[test]
fn nested_cammac_elements_stop_at_the_depth_bound() -> Result<(), TestError> {
    let keytab = http_keytab()?;
    let (key, _) = keytab.find_key(&["HTTP", "host.test.gokrb5"], "TEST.GOKRB5", 1, 18)?;
    let mut container = cammac(vec![indicators(&["otp"])?], key)?;
    for _ in 1..LEVELS {
        container = cammac(vec![element(AD_CAMMAC, der::encode(&container)?)], key)?;
    }
    assert!(matches!(
        refusal(wrapped(&container)?)?,
        Error::AuthorizationDataLimit
    ));
    Ok(())
}
