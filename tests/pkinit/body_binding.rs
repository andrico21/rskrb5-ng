//! The PKINIT checksums bind to the request body the KDC receives.
//!
//! An armor with `canonicalize` sets that KDC option in the body it sends (RFC 6806 section 11);
//! `paChecksum` and `paChecksum2` are computed by the client before it hands the request to the
//! armor, and the KDC verifies them over the body it received (MIT `pkinit_srv.c:552-555`).

use core::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use rasn::{der, types::Integer};
use rasn_kerberos::{KerberosString, KerberosTime, KrbError, PrincipalName};
use rskrb5_ng::{
    client::{
        KDC_OPTION_CANONICALIZE,
        stepwise::{ExchangeStep, InitCreds, InitCredsOptions, StepInput},
    },
    error::Client as ClientError,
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

/// A `KDC_ERR_WRONG_REALM` for `realm` that refers the client to `referred`.
fn referral(realm: &str, referred: &str) -> Result<Vec<u8>, TestError> {
    let name = |parts: &[&str]| -> Result<PrincipalName, TestError> {
        Ok(PrincipalName {
            r#type: 1,
            string: parts
                .iter()
                .map(|part| KerberosString::try_from((*part).to_owned()))
                .collect::<Result<_, _>>()?,
        })
    };
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let whole = UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .ok_or("time")?;
    Ok(der::encode(&KrbError {
        pvno: Integer::from(5_i32),
        msg_type: Integer::from(30_i32),
        ctime: None,
        cusec: None,
        stime: KerberosTime(chrono::DateTime::<chrono::Utc>::from(whole).into()),
        susec: Integer::from(0_i32),
        error_code: 68,
        crealm: Some(KerberosString::try_from(referred.to_owned())?),
        cname: Some(name(&["pkinituser"])?),
        realm: KerberosString::try_from(realm.to_owned())?,
        sname: name(&["krbtgt", realm])?,
        e_text: None,
        e_data: None,
    })?)
}

/// A PKINIT exchange never follows a client referral.
///
/// The trust anchors and the certificate policy it carries are those of the realm it was built
/// for, so the KDC's error ends it and the caller builds the exchange of the realm the error
/// names (MIT reads `pkinit_anchors`, `pkinit_eku_checking` and the rest from the profile of the
/// request's realm, `pkinit_clnt.c:766-768`). The first request of the exchange is sent in the
/// state where a referral is considered.
#[test]
fn a_pkinit_exchange_does_not_follow_a_client_referral() -> Result<(), TestError> {
    let mut engine = InitCreds::with_pkinit(
        client(),
        exchange(CertificatePolicy::default())?,
        InitCredsOptions::new(request().with_kdc_option_bits(KDC_OPTION_CANONICALIZE)),
    )
    .with_armor(BodyArmor::new());
    let ExchangeStep::Outbound(first) = engine.step(StepInput::Start)? else {
        return Err("the exchange starts with a request".into());
    };
    let error = referral(first.realm(), "OTHER.TEST")?;
    let outcome = engine.step(StepInput::Reply(&error));
    assert!(
        matches!(&outcome, Err(ClientError::Kdc(kdc)) if kdc.error_code() == 68_i32),
        "{:?}",
        outcome
            .as_ref()
            .map(|_step| "a step")
            .map_err(ToString::to_string)
    );
    Ok(())
}
