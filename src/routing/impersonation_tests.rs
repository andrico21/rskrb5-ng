//! The `S4U2Proxy` request and the realm of a TGT ([`super::proxy_request`], [`super::tgt_realm`]).

use core::{error::Error as StdError, time::Duration};
use std::time::SystemTime;

use zeroize::Zeroizing;

use super::{
    AsRepSession, Error, KDC_OPTION_CANONICALIZE, KDC_OPTION_CNAME_IN_ADDL_TKT, Principal, TgsReq,
    proxy_request, tgt_realm, ticket,
};
use crate::{ap_req, config::LibDefaults, keytab::EncryptionKey};

/// A ticket session for the service, issued for `service`.
fn session_for(service: Principal) -> Result<AsRepSession, &'static str> {
    let now = SystemTime::now();
    let end = now
        .checked_add(Duration::from_secs(3_600))
        .ok_or("end time")?;
    Ok(AsRepSession::new(
        Principal::new("EXAMPLE.COM", 1, ["svc"]),
        service,
        EncryptionKey::new(18, vec![1; 32]),
        Zeroizing::new(Vec::new()),
        [0; 4],
        now,
        end,
    ))
}

/// The request sets CNAME-IN-ADDL-TKT and CANONICALIZE whatever the template already carries.
#[test]
fn the_proxy_request_sets_its_options_whatever_the_template_has() -> Result<(), Box<dyn StdError>> {
    let evidence = ap_req::decode(include_bytes!("../../tests/fixtures/valid_ap_req.der"))?;
    let der = ticket::encode(&evidence.ticket)?;
    let user = Principal::new("EXAMPLE.COM", 1, ["alice"]);
    let tgt = session_for(Principal::new("EXAMPLE.COM", 2, ["krbtgt", "EXAMPLE.COM"]))?;
    let wanted = KDC_OPTION_CNAME_IN_ADDL_TKT | KDC_OPTION_CANONICALIZE;
    for carried in [
        0,
        KDC_OPTION_CNAME_IN_ADDL_TKT,
        KDC_OPTION_CANONICALIZE,
        wanted,
    ] {
        let template = TgsReq::from_libdefaults(SystemTime::now(), 1, &LibDefaults::new())?
            .with_kdc_option_bits(carried);
        let request = proxy_request(
            &tgt,
            (&der, &user),
            (
                Principal::new("EXAMPLE.COM", 2, ["host", "h.example.com"]),
                "EXAMPLE.COM".to_owned(),
            ),
            (&template, false),
        )?;
        assert_eq!(
            request.options.kdc_option_bits() & wanted,
            wanted,
            "template bits {carried:#x}"
        );
    }
    Ok(())
}

/// Only a `krbtgt/<realm>` principal has a TGT realm.
#[test]
fn only_a_krbtgt_principal_has_a_tgt_realm() -> Result<(), &'static str> {
    let tgt = session_for(Principal::new("EXAMPLE.COM", 2, ["krbtgt", "OTHER.COM"]))?;
    assert_eq!(tgt_realm(&tgt).ok(), Some("OTHER.COM".to_owned()));
    let service = session_for(Principal::new("EXAMPLE.COM", 2, ["host", "OTHER.COM"]))?;
    assert!(
        matches!(
            tgt_realm(&service),
            Err(Error::InvalidReferralTicket { service: _ })
        ),
        "a service principal was taken for a TGT"
    );
    Ok(())
}
