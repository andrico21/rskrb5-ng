// This module sits outside `scenarios::` on purpose: `scripts/interop/run.sh`
// requires every listed `scenarios::` test to print `interop: ran`, and a test
// that needs no fixture never does (FU-IOP-P31, todo 30 round 2).

use core::{error::Error, time::Duration};
use std::time::UNIX_EPOCH;

use rasn::{der, types::Integer};
use rasn_kerberos::{KerberosString, KerberosTime, KrbError, PrincipalName};
use rskrb5_ng::{
    client::process_kdc_error,
    error::{Client as ClientError, Pkinit},
    iana::error_code::KDC_ERR_CANT_VERIFY_CERTIFICATE,
};

/// Whether `error` is a login that reached the KDC and was refused there: the
/// typed `KRB-ERROR` the client engine returns, and nothing else.
pub(crate) fn refused_by_kdc(error: &(dyn Error + 'static)) -> bool {
    matches!(
        error.downcast_ref::<ClientError>(),
        Some(ClientError::Kdc(refusal)) if refusal.error_code() == KDC_ERR_CANT_VERIFY_CERTIFICATE
    )
}

/// An error of the selection (`from_config`, the identity choice) is not the
/// KDC's refusal, however it is wrapped; only the typed KRB-ERROR is.
#[test]
fn only_the_typed_kdc_error_is_a_refusal_by_the_kdc() -> Result<(), Box<dyn Error>> {
    // Given the typed rule error of `from_config`, bare and as the engine wraps it.
    let rule = || Pkinit::CertificateRule {
        rule: "<SUBJECT>[".to_owned(),
        reason: "unbalanced",
    };
    let bare: Box<dyn Error> = Box::new(rule());
    let wrapped: Box<dyn Error> = Box::new(ClientError::Pkinit(rule()));
    let other: Box<dyn Error> = "the identity file is gone".into();
    // And the KRB-ERROR the KDC answers for a certificate it cannot verify.
    let krb_error = KrbError {
        pvno: Integer::from(5_i32),
        msg_type: Integer::from(30_i32),
        ctime: None,
        cusec: None,
        stime: KerberosTime(
            chrono::DateTime::<chrono::Utc>::from(UNIX_EPOCH + Duration::from_secs(1)).into(),
        ),
        susec: Integer::from(0_i32),
        error_code: KDC_ERR_CANT_VERIFY_CERTIFICATE,
        crealm: None,
        cname: None,
        realm: KerberosString::try_from("TEST.RSKRB5".to_owned())?,
        sname: PrincipalName {
            r#type: 2,
            string: vec![KerberosString::try_from("krbtgt".to_owned())?],
        },
        e_text: None,
        e_data: None,
    };
    let refusal: Box<dyn Error> = Box::new(ClientError::Kdc(Box::new(process_kdc_error(
        &der::encode(&krb_error)?,
    )?)));
    // When each is classified.
    let classified = (
        refused_by_kdc(bare.as_ref()),
        refused_by_kdc(wrapped.as_ref()),
        refused_by_kdc(other.as_ref()),
        refused_by_kdc(refusal.as_ref()),
    );
    // Then only the KDC's own error is a refusal.
    assert_eq!(classified, (false, false, false, true));
    Ok(())
}
