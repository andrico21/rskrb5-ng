//! A followed client referral and `KDC_ERR_PREAUTH_EXPIRED` through the stepwise AS engine.
//!
//! A `KDC_ERR_PREAUTH_EXPIRED` restarts the exchange once. MIT sets `restarted` to false when it
//! follows a referral (`get_in_tkt.c:1756`), so the referred realm may restart once again.

use rskrb5_ng::{
    client::{
        AsRepSession,
        principal::Principal,
        stepwise::InitCreds,
    },
    error::Client as ClientError,
    preauth::fast::{ArmorSource, Exchange, Policy},
};

use super::{
    exchange::{OTHER, PerRealm, drive, keytab, options, request_realms},
    kdc::{CLIENT, Kdc, REALM, TestError},
};

/// `KDC_ERR_PREAUTH_EXPIRED`.
const PREAUTH_EXPIRED: i32 = 90;

/// Run a canonicalizing keytab exchange armored in either realm against `kdc`.
fn login(kdc: &mut Kdc) -> Result<AsRepSession, ClientError> {
    let armors = [REALM, OTHER].map(|realm| kdc.armor_ticket_in(realm));
    let [Ok(first), Ok(second)] = armors else {
        return Err(ClientError::Transport("no armor ticket".to_owned()));
    };
    let mut fast = Exchange::new(
        Policy::Required,
        ArmorSource::Anonymous(Box::new(PerRealm(vec![first, second]))),
    );
    let mut exchange = InitCreds::with_keytab(
        Principal::user(REALM, CLIENT),
        keytab(kdc),
        options(true),
    )
    .with_armor(&mut fast);
    drive(kdc, &mut exchange)
}

/// A referral starts a new exchange in the referred realm, which restarts once again when its
/// KDC says the preauthentication expired.
#[test]
fn a_referred_realm_restarts_again_after_a_restart() -> Result<(), TestError> {
    let mut kdc = Kdc::referring(OTHER).expiring(vec![0, 2]);
    let session = login(&mut kdc).map_err(|error| format!("the exchange ended: {error}"))?;
    assert_eq!(session.client(), &Principal::user(OTHER, CLIENT));
    assert_eq!(
        request_realms(&kdc)?,
        [REALM, REALM, OTHER, OTHER, OTHER],
        "expired and restarted, referred, expired and restarted"
    );
    Ok(())
}

/// A second `KDC_ERR_PREAUTH_EXPIRED` in one realm still ends the exchange, with or without a
/// referral before it.
#[test]
fn a_second_expiry_in_one_realm_ends_the_exchange() -> Result<(), TestError> {
    for (mut kdc, realms) in [
        (Kdc::new().expiring(vec![0, 1]), vec![REALM, REALM]),
        (
            Kdc::referring(OTHER).expiring(vec![0, 2, 3]),
            vec![REALM, REALM, OTHER, OTHER],
        ),
    ] {
        let outcome = login(&mut kdc);
        assert!(
            matches!(&outcome, Err(ClientError::Kdc(error)) if error.error_code() == PREAUTH_EXPIRED),
            "{:?}",
            outcome.as_ref().err().map(ToString::to_string)
        );
        assert_eq!(request_realms(&kdc)?, realms, "requests sent");
    }
    Ok(())
}

/// Referrals that each follow an expiry are bounded by the exchange's round limit.
#[test]
fn referrals_and_restarts_stay_within_the_round_bound() -> Result<(), TestError> {
    let mut kdc = Kdc::bouncing(OTHER).expiring((0..40).step_by(2).collect());
    let outcome = login(&mut kdc);
    assert!(
        matches!(&outcome, Err(ClientError::ExchangeLoop { limit: 16 })),
        "{:?}",
        outcome.as_ref().err().map(ToString::to_string)
    );
    assert_eq!(request_realms(&kdc)?.len(), 16, "rounds");
    Ok(())
}
