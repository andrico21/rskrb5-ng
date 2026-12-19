//! `preferred_preauth_types` and OTP: which offered mechanism the engine answers first.
//!
//! The caller's choice comes first: a preferred mechanism that is offered and usable
//! ahead of `PA-OTP-CHALLENGE` is answered instead, and OTP is put to the caller
//! only when none is. A preferred `PA-SPAKE` is answered only with the `spake` leaf, so
//! its case lives in `tests/spake/otp_preference.rs`, which that leaf declares. A mechanism
//! the caller registered answers ahead of OTP the same way.

use alloc::sync::Arc;
use std::time::SystemTime;

use rasn::types::BitString;
use rasn_kerberos::{
    PaData,
    otp::{OtpFlags, OtpTokenInfo, PaOtpChallenge},
};
use rskrb5_ng::{
    Config,
    client::{
        Password,
        principal::Principal,
        stepwise::{ExchangeStep, InitCreds, InitCredsOptions, Prompt, StepInput},
    },
    crypto::CryptoPolicy,
    extensions::{ClientPreauth, Extension, PreauthInput, PreauthState, ProviderError, Registry},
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
        Offer::Of(Box::new(PaOtpChallenge::new(
            Vec::new().into(),
            vec![OtpTokenInfo::new(OtpFlags(BitString::repeat(false, 32)))],
        ))),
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

/// The PA type the registered mechanism answers (no built-in meaning).
const REGISTERED: i32 = 1000;

/// A PA type the KDC may offer that no mechanism registered.
const UNREGISTERED: i32 = 1001;

/// A registered mechanism that answers [`REGISTERED`] with a fixed value.
struct Marker;

impl PreauthState for Marker {
    fn process(&mut self, input: &PreauthInput<'_>) -> Result<Vec<PaData>, ProviderError> {
        Ok(vec![PaData {
            r#type: input.pa_type,
            value: b"marker".to_vec().into(),
        }])
    }
}

impl ClientPreauth for Marker {
    fn id(&self) -> &'static str {
        "marker"
    }

    fn pa_types(&self) -> &[i32] {
        &[REGISTERED]
    }

    fn start(&self) -> Box<dyn PreauthState> {
        Box::new(Self)
    }
}

/// Whether the engine, with OTP installed and [`Marker`] registered, answers the KDC's
/// offer of OTP and `offered` with a request (`false`) or puts OTP to the caller.
fn asks_about_otp_with_a_registered_mechanism(
    preferred: &[i32],
    offered: &[i32],
) -> Result<bool, TestError> {
    let mut kdc = Kdc::new(
        Offer::Of(Box::new(PaOtpChallenge::new(
            Vec::new().into(),
            vec![OtpTokenInfo::new(OtpFlags(BitString::repeat(false, 32)))],
        ))),
        b"123456",
    )
    .offering_also(offered);
    let mut fast = Exchange::new(
        FastPolicy::Required,
        ArmorSource::Ticket(Box::new(kdc.armor_ticket()?)),
    );
    let config = Config::new();
    let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
    let mut registry = Registry::new();
    registry.register(Extension::ClientPreauth(Arc::new(Marker)))?;
    let options = InitCredsOptions::from_config(&config, SystemTime::now(), 7)?
        .with_preferred_preauth_types(preferred.to_vec());
    let mut exchange = InitCreds::with_password(
        Principal::user(REALM, CLIENT),
        Some(Password::from_vec(b"secret".to_vec())),
        options,
    )
    .with_armor(&mut fast)
    .with_preauth(registry.preauth_session(&config, &policy))
    .with_otp(Policy::default());
    let ExchangeStep::Outbound(probe) = exchange.step(StepInput::Start)? else {
        return Err("the exchange starts with a request".into());
    };
    let reply = kdc.handle(probe.message())?;
    Ok(matches!(
        exchange.step(StepInput::Reply(&reply))?,
        ExchangeStep::Prompt(Prompt::Otp {
            client: _,
            challenge: _
        })
    ))
}

/// A registered mechanism the caller names ahead of OTP is answered instead; OTP named
/// first, or a PA type no mechanism registered, leaves OTP to the caller.
#[test]
fn a_registered_mechanism_named_first_precedes_otp() -> Result<(), TestError> {
    for (preferred, offered, expected, what) in [
        (
            vec![REGISTERED, OTP],
            vec![REGISTERED],
            false,
            "the registered mechanism first",
        ),
        (vec![OTP, REGISTERED], vec![REGISTERED], true, "OTP first"),
        (
            vec![UNREGISTERED, OTP],
            vec![UNREGISTERED],
            true,
            "an offered type nobody registered",
        ),
    ] {
        assert_eq!(
            asks_about_otp_with_a_registered_mechanism(&preferred, &offered)?,
            expected,
            "{what}"
        );
    }
    Ok(())
}
