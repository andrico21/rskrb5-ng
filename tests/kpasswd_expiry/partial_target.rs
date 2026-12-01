//! A change that names only half of a target is a set-password (RFC 3244), not a change of the
//! client's own password (MIT `changepw.c:173-182`).

use rskrb5_ng::{
    client::{
        kpasswd::{RequestOptions, build_kpasswd_request_with_confounders},
        principal::Principal,
    },
    kadmin::{ChangePasswdData, Request},
    keytab::EncryptionKey,
    krb_priv::ipv4_host_address,
};

use super::{
    TestError,
    support::{self, REALM, epoch_plus},
};

/// The protocol version of the request built for a change data of `der`.
fn version_of(der: &[u8]) -> Result<u16, TestError> {
    let built = build_kpasswd_request_with_confounders(
        &support::changepw_ticket(&Principal::user(REALM, "testuser1"))?,
        &ChangePasswdData::decode_der(der)?,
        EncryptionKey::new(18, vec![0x22; 32]),
        &RequestOptions::new(
            epoch_plus(1_893_553_452)?,
            456_789,
            42,
            ipv4_host_address([127, 0, 0, 1]),
        ),
        &[0x33; 16],
        &[0x44; 16],
    )?;
    Ok(Request::parse(built.der())?.version())
}

/// A target name alone, or a target realm alone, makes the RFC 3244 set-password (version
/// `0xff80`); no target is the version 1 change of the client's own password.
#[test]
fn a_partial_target_is_a_set_password() -> Result<(), TestError> {
    // `SEQUENCE { [0] "pw", [1] PrincipalName { 1, ["a"] } }`.
    let name_only = [
        0x30, 0x16, 0xa0, 0x04, 0x04, 0x02, 0x70, 0x77, 0xa1, 0x0e, 0x30, 0x0c, 0xa0, 0x03, 0x02,
        0x01, 0x01, 0xa1, 0x05, 0x30, 0x03, 0x1b, 0x01, 0x61,
    ];
    // `SEQUENCE { [0] "pw", [2] "R" }`.
    let realm_only = [
        0x30, 0x0b, 0xa0, 0x04, 0x04, 0x02, 0x70, 0x77, 0xa2, 0x03, 0x1b, 0x01, 0x52,
    ];
    // `SEQUENCE { [0] "pw" }`.
    let own = [0x30, 0x06, 0xa0, 0x04, 0x04, 0x02, 0x70, 0x77];
    assert_eq!(version_of(&name_only)?, 0xff80);
    assert_eq!(version_of(&realm_only)?, 0xff80);
    assert_eq!(version_of(&own)?, 1);
    Ok(())
}
