//! `preferred_preauth_types` and OTP: which offered mechanism the engine answers first.
//!
//! The caller's choice comes first: a preferred mechanism that is offered and usable
//! ahead of `PA-OTP-CHALLENGE` is answered instead, and OTP is put to the caller
//! only when none is. A preferred `PA-SPAKE` is answered only with the `spake` leaf, so
//! its case lives in `tests/spake/otp_preference.rs`, which that leaf declares.

use std::time::SystemTime;

use rasn::types::BitString;
use rasn_kerberos::otp::{OtpFlags, OtpTokenInfo, PaOtpChallenge};
use rskrb5_ng::{
    Config,
    client::{
        principal::Principal,
        stepwise::{ExchangeStep, InitCreds, InitCredsOptions, Prompt, StepInput},
    },
    preauth::{
        fast::{ArmorSource, Exchange, Policy as FastPolicy},
        otp::Policy,
    },
};

use super::kdc::{CLIENT, Kdc, Offer, REALM, TestError};

/// `PA-OTP-CHALLENGE`.
pub(crate) const OTP: i32 = 141;
/// `PA-ENC-TIMESTAMP`.
const TIMESTAMP: i32 = 2;
/// `PA-ENCRYPTED-CHALLENGE`.
const ENCRYPTED_CHALLENGE: i32 = 138;

/// Whether the engine puts the OTP challenge to the caller when the KDC offers OTP and
/// also `offered`, the caller prefers `preferred` and the profile is `profile`.
pub(crate) fn asks_about_otp(
    preferred: &[i32],
    offered: &[i32],
    profile: &str,
) -> Result<bool, TestError> {
    let mut kdc = Kdc::new(
        Offer::Of(PaOtpChallenge::new(
            Vec::new().into(),
            vec![OtpTokenInfo::new(OtpFlags(BitString::repeat(false, 32)))],
        )),
        b"123456",
    )
    .offering_also(offered);
    let mut fast = Exchange::new(
        FastPolicy::Required,
        ArmorSource::Ticket(Box::new(kdc.armor_ticket()?)),
    );
    let options = InitCredsOptions::from_config(&Config::parse(profile)?, SystemTime::now(), 7)?
        .with_preferred_preauth_types(preferred.to_vec());
    let mut exchange = InitCreds::with_password(Principal::user(REALM, CLIENT), None, options)
        .with_armor(&mut fast)
        .with_otp(Policy::default());
    let ExchangeStep::Outbound(probe) = exchange.step(StepInput::Start)? else {
        return Err("the exchange starts with a request".into());
    };
    let reply = kdc.handle(probe.message())?;
    Ok(matches!(
        exchange.step(StepInput::Reply(&reply)),
        Ok(ExchangeStep::Prompt(Prompt::Otp {
            client: _,
            challenge: _
        }))
    ))
}

/// A preferred mechanism that is offered and usable ahead of OTP is answered instead;
/// OTP named first, or no usable offered mechanism, leaves OTP to the caller.
#[test]
fn a_preferred_offered_mechanism_precedes_otp() -> Result<(), TestError> {
    let none = "";
    for (preferred, offered, expected, what) in [
        (vec![], vec![], true, "no preference"),
        (
            vec![TIMESTAMP, OTP],
            vec![TIMESTAMP],
            false,
            "timestamp first",
        ),
        (vec![OTP, TIMESTAMP], vec![TIMESTAMP], true, "OTP first"),
        (
            vec![TIMESTAMP, OTP],
            vec![],
            true,
            "timestamp preferred but not offered",
        ),
        (
            vec![ENCRYPTED_CHALLENGE, OTP],
            vec![ENCRYPTED_CHALLENGE],
            false,
            "challenge first",
        ),
    ] {
        assert_eq!(
            asks_about_otp(&preferred, &offered, none)?,
            expected,
            "{what}"
        );
    }
    Ok(())
}

/// A mechanism the profile has switched off is not answered ahead of OTP.
#[test]
fn a_disabled_preferred_mechanism_does_not_precede_otp() -> Result<(), TestError> {
    let disabled = "[plugins]\n clpreauth = {\n  disable = encrypted_challenge\n }\n";
    assert!(asks_about_otp(
        &[ENCRYPTED_CHALLENGE, OTP],
        &[ENCRYPTED_CHALLENGE],
        disabled
    )?);
    Ok(())
}
