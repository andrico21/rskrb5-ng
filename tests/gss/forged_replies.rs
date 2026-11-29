//! Initiator checks of AP-REPs built here.
//!
//! The AP-REP must echo the authenticator's `ctime` and `cusec` (RFC 4120
//! section 3.2.5; MIT `krb5_rd_rep`): an AP-REP that echoes only one of them
//! is refused, one that echoes both completes the context.

use core::time::Duration;
use std::time::SystemTime;

use rasn::der;
use rskrb5_ng::{
    ap_rep, ap_req,
    error::Gss,
    gss::{Credential, InitStep, Initiator, InitiatorOptions},
    spnego::Krb5MechToken,
};

use super::{
    context::{Context as _, TestError},
    support::{HOST, cache, cached, session_key, target, ticket_for, time},
};

/// An initiator waiting for its AP-REP and the authenticator it sent.
fn waiting(
    credential: &Credential,
) -> Result<(Initiator, rasn_kerberos::Authenticator), TestError> {
    let mut initiator = Initiator::new(target(HOST)?, InitiatorOptions::new());
    let InitStep::Continue(first) = initiator.init_sec_context(credential, None)? else {
        return Err("mutual authentication waits for the AP-REP".into());
    };
    let framed = Krb5MechToken::decode(&first)?;
    let request: rasn_kerberos::ApReq = der::decode(framed.ap_req_bytes().context("an AP-REQ")?)?;
    let authenticator = ap_req::decrypt_ap_req_authenticator(&request, &session_key(), 11)?;
    Ok((initiator, authenticator))
}

/// The framed AP-REP of `ctime` and `cusec` under the session key.
fn reply(
    ctime: rasn_kerberos::KerberosTime,
    cusec: rasn_kerberos::Microseconds,
) -> Result<Vec<u8>, TestError> {
    let part = rasn_kerberos::EncApRepPart {
        ctime,
        cusec,
        subkey: None,
        seq_number: Some(5),
    };
    let der = ap_rep::encode_build_ap_rep_with_confounder(&part, &session_key(), None, &[3; 16])?;
    Ok(Krb5MechToken::ap_rep(der).encode()?)
}

/// An AP-REP echoing only the `ctime` or only the `cusec` is refused; one
/// echoing both completes the initiator.
#[test]
fn ap_reps_echo_both_time_fields() -> Result<(), TestError> {
    let credential = Credential::from_ccache(cache(vec![cached(&ticket_for(HOST, &[])?)?]))?;
    let earlier = time(
        SystemTime::now()
            .checked_sub(Duration::from_secs(3600))
            .context("an hour ago")?,
    )?;
    for keep_ctime in [true, false] {
        let (mut initiator, sent) = waiting(&credential)?;
        let (ctime, cusec) = if keep_ctime {
            let other = sent
                .cusec
                .to_string()
                .parse::<u32>()?
                .wrapping_add(1)
                .rem_euclid(1_000_000);
            (sent.ctime, other.into())
        } else {
            (earlier.clone(), sent.cusec)
        };
        assert!(
            matches!(
                initiator.init_sec_context(&credential, Some(&reply(ctime, cusec)?)),
                Err(Gss::DefectiveToken(_))
            ),
            "keep ctime {keep_ctime}"
        );
    }
    let (mut honest, echoed) = waiting(&credential)?;
    assert!(matches!(
        honest.init_sec_context(&credential, Some(&reply(echoed.ctime, echoed.cusec)?))?,
        InitStep::Complete(None)
    ));
    Ok(())
}
