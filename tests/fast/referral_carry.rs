//! What a followed client referral carries into the first request to the referred realm.
//!
//! The referral starts a new exchange in the referred realm (RFC 6806 section 7). The
//! optimistic encrypted timestamp and the encrypted challenge are probed here in both
//! directions: the realm that sets `disable_encrypted_timestamp` is the first one or the
//! referred one.

extern crate alloc;

use alloc::sync::Arc;
use core::slice;
use std::time::{SystemTime, UNIX_EPOCH};

use rasn::der;
use rskrb5_ng::{
    Config,
    client::{
        AsRepSession, KDC_OPTION_CANONICALIZE, Password,
        options::AsReq,
        principal::Principal,
        stepwise::{Exchange as _, InitCreds, InitCredsOptions},
    },
    crypto::CryptoPolicy,
    error::Client as ClientError,
    extensions::{Extension, Registry},
};

use super::{
    body_binding::{Bound, MECHANISM_TYPE, Recorder},
    exchange::{OTHER, armored_in_both_realms, drive, keytab, request_realms},
    kdc::{CLIENT, Kdc, REALM, TestError},
};

/// PA-ENC-TIMESTAMP.
const PA_ENC_TIMESTAMP: i32 = 2;

/// Run a canonicalizing keytab exchange with an optimistic timestamp, armored in either realm.
///
/// The profile sets `disable_encrypted_timestamp` for `disabling` when given.
fn optimistic_login(kdc: &mut Kdc, disabling: Option<&str>) -> Result<AsRepSession, ClientError> {
    let mut fast =
        armored_in_both_realms(kdc).map_err(|error| ClientError::Transport(error.to_string()))?;
    let request = AsReq::new(SystemTime::now(), 0x2a2a_2a2a)
        .with_etypes(vec![18_i32])
        .with_kdc_option_bits(KDC_OPTION_CANONICALIZE)
        .with_assume_preauthentication(true);
    let mut exchange = InitCreds::with_keytab(
        Principal::user(REALM, CLIENT),
        keytab(kdc),
        InitCredsOptions::new(request),
    )
    .with_armor(&mut fast);
    if let Some(realm) = disabling {
        let profile = Config::parse(&format!(
            "[realms]\n {realm} = {{\n  disable_encrypted_timestamp = true\n }}\n"
        ))
        .map_err(|error| ClientError::Transport(error.to_string()))?;
        exchange.configure(&profile);
    }
    drive(kdc, &mut exchange)
}

/// The realm of every request that carried PA-ENC-TIMESTAMP, in order.
fn stamped_realms(kdc: &Kdc) -> Result<Vec<String>, TestError> {
    let realms = request_realms(kdc)?;
    assert_eq!(
        realms.len(),
        kdc.inner_padata().len(),
        "one inner request per request"
    );
    Ok(realms
        .into_iter()
        .zip(kdc.inner_padata())
        .filter(|(_, types)| types.contains(&PA_ENC_TIMESTAMP))
        .map(|(realm, _)| realm)
        .collect())
}

/// The optimistic encrypted timestamp follows the realm that each request goes to: the first
/// request keeps it unless its realm disables it, and a referral never lifts a disabling.
///
/// MIT sets `encts_disabled` for the realm it asks and never sets it back
/// (`get_in_tkt.c:758-772,815-818`); the optimistic timestamp is part of the first request
/// (`get_in_tkt.c:1283-1285`).
#[test]
fn an_optimistic_timestamp_is_not_sent_to_a_disabling_referred_realm() -> Result<(), TestError> {
    for (disabling, expected) in [
        (None, vec![REALM, OTHER]),
        (Some(OTHER), vec![REALM]),
        (Some(REALM), vec![]),
    ] {
        let mut kdc = Kdc::referring(OTHER);
        let outcome = optimistic_login(&mut kdc, disabling);
        assert!(
            outcome.is_ok(),
            "{disabling:?}: {:?}",
            outcome.as_ref().err().map(ToString::to_string)
        );
        assert_eq!(
            stamped_realms(&kdc)?,
            expected,
            "{disabling:?}: the realms of the requests that carried a timestamp"
        );
        assert!(
            kdc.challenge_verified(),
            "{disabling:?}: the encrypted challenge answered"
        );
    }
    Ok(())
}

/// A password exchange keeps its password across a referral: the referred realm's reply decrypts
/// with the key derived from it, without a second prompt.
#[test]
fn a_password_exchange_keeps_its_password_across_a_referral() -> Result<(), TestError> {
    let password = b"correct horse battery staple";
    let mut kdc = Kdc::referring_without_preauthentication(OTHER, password, "OTHER.TESTalice")?;
    let mut fast = armored_in_both_realms(&kdc)?;
    let request = AsReq::new(SystemTime::now(), 0x2a2a_2a2a)
        .with_etypes(vec![18_i32])
        .with_kdc_option_bits(KDC_OPTION_CANONICALIZE);
    let mut exchange = InitCreds::with_password(
        Principal::user(REALM, CLIENT),
        Some(Password::from_vec(password.to_vec())),
        InitCredsOptions::new(request),
    )
    .with_armor(&mut fast);
    let session = drive(&mut kdc, &mut exchange)?;
    assert_eq!(session.client(), &Principal::user(OTHER, CLIENT));
    assert_eq!(request_realms(&kdc)?, [REALM, OTHER]);
    Ok(())
}

/// The adopted KDC clock of the referred realm dates the encrypted challenge.
///
/// A referral error does not set it (MIT calls `note_req_timestamp` only for the errors that ask
/// for preauthentication, `get_in_tkt.c:1727-1733`).
#[test]
fn kdc_timesync_dates_the_challenge_of_the_referred_realm() -> Result<(), TestError> {
    let ahead = 3600_u64;
    let mut kdc = Kdc::referring(OTHER).running_ahead(ahead);
    let mut fast = armored_in_both_realms(&kdc)?;
    let profile = Config::parse(
        "[libdefaults]\n kdc_timesync = 1\n noaddresses = true\n canonicalize = true\n",
    )?;
    let mut exchange = InitCreds::with_keytab(
        Principal::user(REALM, CLIENT),
        keytab(&kdc),
        InitCredsOptions::from_config(&profile, SystemTime::now(), 0x2a2a_2a2a)?,
    )
    .with_armor(&mut fast);
    exchange.configure(&profile);
    drop(drive(&mut kdc, &mut exchange)?);
    let sent = kdc.challenge_time().ok_or("no encrypted challenge")?;
    let local = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    let skew = sent.abs_diff(local.saturating_add(i64::try_from(ahead)?));
    assert!(
        skew <= 30,
        "the challenge is dated {skew} s from the KDC clock"
    );
    Ok(())
}

/// The request template of the profile reaches the referred realm unchanged.
///
/// The requested enctypes, the KDC options, the addresses, the ticket and renewable lifetimes and
/// the negotiation padata of the first request to each realm are the same, even when the
/// armored referral error carried a cookie: the state of the first realm's KDC is not echoed to
/// the referred realm's KDC.
#[test]
fn a_referral_carries_the_request_template_to_the_referred_realm() -> Result<(), TestError> {
    let profile = Config::parse(
        "[libdefaults]\n ticket_lifetime = 7200\n renew_lifetime = 86400\n forwardable = true\n \
         noaddresses = false\n extra_addresses = 10.1.2.3\n canonicalize = true\n \
         default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96\n",
    )?;
    let mut kdc = Kdc::referring_with_cookie(OTHER, b"referral-state".to_vec());
    let mut fast = armored_in_both_realms(&kdc)?;
    let mut exchange = InitCreds::with_keytab(
        Principal::user(REALM, CLIENT),
        keytab(&kdc),
        InitCredsOptions::from_config(&profile, SystemTime::now(), 0x2a2a_2a2a)?,
    )
    .with_armor(&mut fast);
    exchange.configure(&profile);
    drop(drive(&mut kdc, &mut exchange)?);
    let [sent_first, sent_referred, ..] = kdc.requests() else {
        return Err("fewer than two requests".into());
    };
    let (rasn_kerberos::AsReq(first_request), rasn_kerberos::AsReq(referred_request)) =
        (der::decode(sent_first)?, der::decode(sent_referred)?);
    let (first, referred) = (first_request.req_body, referred_request.req_body);
    assert_eq!(first.realm.as_bytes(), REALM.as_bytes());
    assert_eq!(referred.realm.as_bytes(), OTHER.as_bytes());
    assert_eq!(referred.etype, first.etype, "etype");
    assert_eq!(referred.kdc_options, first.kdc_options, "kdc options");
    assert_eq!(referred.addresses, first.addresses, "addresses");
    assert!(
        first.addresses.is_some(),
        "the template asked for an address"
    );
    let lifetimes = |body: &rasn_kerberos::KdcReqBody| {
        body.rtime
            .as_ref()
            .map(|renew| renew.0.timestamp() - body.till.0.timestamp())
    };
    assert_eq!(
        lifetimes(&first),
        Some(86_400 - 7_200),
        "renewable lifetime"
    );
    assert_eq!(
        lifetimes(&referred),
        lifetimes(&first),
        "renewable lifetime"
    );
    assert!(
        referred
            .till
            .0
            .timestamp()
            .abs_diff(first.till.0.timestamp())
            <= 2,
        "ticket lifetime"
    );
    let padata = kdc.inner_padata();
    assert_eq!(padata.first(), padata.get(1), "negotiation padata");
    let nonces = kdc.inner_nonces();
    assert_ne!(
        nonces.first(),
        nonces.get(1),
        "a new nonce for the referred request"
    );
    Ok(())
}

/// A registered mechanism answers the referred realm's challenge, in the preferred order, with
/// the body that realm's KDC receives.
#[test]
fn a_registered_mechanism_answers_the_referred_realm() -> Result<(), TestError> {
    let mut kdc = Kdc::referring(OTHER).also_offering(MECHANISM_TYPE);
    let mut fast = armored_in_both_realms(&kdc)?;
    let recorded = Bound::default();
    let config = Config::new();
    let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
    let mut registry = Registry::new();
    registry.register(Extension::ClientPreauth(Arc::new(Recorder::new(
        Arc::clone(&recorded),
    ))))?;
    let options = InitCredsOptions::new(
        AsReq::new(SystemTime::now(), 0x2a2a_2a2a)
            .with_etypes(vec![18_i32])
            .with_kdc_option_bits(KDC_OPTION_CANONICALIZE),
    )
    .with_preferred_preauth_types(vec![MECHANISM_TYPE]);
    let mut exchange =
        InitCreds::with_keytab(Principal::user(REALM, CLIENT), keytab(&kdc), options)
            .with_armor(&mut fast)
            .with_preauth(registry.preauth_session(&config, &policy));
    drop(drive(&mut kdc, &mut exchange)?);
    assert_eq!(request_realms(&kdc)?, [REALM, OTHER, OTHER]);
    let received = kdc.inner_bodies().get(2).ok_or("the answering request")?;
    let bound = recorded
        .lock()
        .map_err(|_poisoned| "the recorder is poisoned")?
        .clone();
    assert_eq!(bound.as_slice(), slice::from_ref(received));
    assert_eq!(
        kdc.inner_padata()
            .get(2)
            .map(|types| types.contains(&MECHANISM_TYPE)),
        Some(true),
        "the answer went out in the referred realm"
    );
    Ok(())
}
