//! An armored AS-REP that needed no preauthentication (MIT `fast.c:569-592`).

use rskrb5_ng::{
    client::{Password, principal::Principal, stepwise::InitCreds},
    preauth::fast::Policy,
};

use super::{
    exchange::{armored, drive, options},
    kdc::{CLIENT, Kdc, REALM, TestError},
};

/// The reply key of a reply that needed no preauthentication is salted as its ETYPE-INFO2 says.
///
/// The password key is derived with the salt that the ETYPE-INFO2 of the armored reply announces
/// for the reply's enctype, not with the default salt of the principal: with it the KDC's reply
/// decrypts and the exchange completes in one round.
#[test]
fn the_reply_key_is_salted_as_the_etype_info_announces() -> Result<(), TestError> {
    let password = b"correct horse battery staple";
    let mut kdc = Kdc::without_preauthentication(password, "FAST.TESTnot-the-default-salt")?;
    let mut fast = armored(&kdc, Policy::Required)?;
    let mut exchange = InitCreds::with_password(
        Principal::user(REALM, CLIENT),
        Some(Password::from_vec(password.to_vec())),
        options(false),
    )
    .with_armor(&mut fast);
    let session = drive(&mut kdc, &mut exchange)?;
    assert_eq!(
        session.client(),
        &Principal::user(REALM, CLIENT),
        "the client"
    );
    assert_eq!(kdc.requests().len(), 1, "one round: no preauthentication");
    Ok(())
}
