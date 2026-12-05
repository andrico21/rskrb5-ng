//! The `KERB-S4U-OPTIONS` of an MS-SFU `S4UUserID`.

use rasn::types::BitString;
use rskrb5_ng::{
    keytab::EncryptionKey,
    routing::s4u::{PaS4uX509User, REQUEST_USAGE, UserId},
};

use crate::TestError;

/// A reply is checksummed with the reply key usage only when the options say so (MS-SFU 2.2.2).
#[test]
fn the_reply_usage_option_is_read_from_the_first_octet() -> Result<(), TestError> {
    // Given an identity built the way MIT builds it, then with other options.
    let realm = rasn_kerberos::KerberosString::from_bytes(b"USER.TEST")
        .map_err(|cause| format!("realm: {cause:?}"))?;
    let mut user_id = UserId::new(7, None, realm, None);
    assert!(user_id.uses_reply_usage());
    // When the options are absent, empty or without the bit.
    for options in [
        None,
        Some(BitString::from_slice(&[])),
        Some(BitString::from_slice(&[0x00, 0x00, 0x00, 0x00])),
        Some(BitString::from_slice(&[0x40, 0x80, 0x00, 0x00])),
    ] {
        user_id.options = options.clone();
        // Then the reply usage is not used.
        assert!(!user_id.uses_reply_usage(), "{options:?}");
    }
    // And with the bit, it is.
    user_id.options = Some(BitString::from_slice(&[0x20, 0x00, 0x00, 0x00]));
    assert!(user_id.uses_reply_usage());
    Ok(())
}

/// A `PA-S4U-X509-USER` is one complete DER value (X.690 8.1.1.1): a suffix after it is a decode error.
#[test]
fn pa_s4u_x509_user_rejects_a_trailing_suffix() -> Result<(), TestError> {
    // Given an element signed with an AES key and its DER encoding.
    let realm = rasn_kerberos::KerberosString::from_bytes(b"USER.TEST")
        .map_err(|cause| format!("realm: {cause:?}"))?;
    let key = EncryptionKey::new(18, vec![7; 32]);
    let element = PaS4uX509User::sign(UserId::new(7, None, realm, None), &key, REQUEST_USAGE)?;
    let mut bytes = element.encode_der()?;
    // When it is decoded exactly, then it round-trips.
    assert_eq!(PaS4uX509User::decode_der(&bytes)?, element);
    // When a DER NULL follows it, then the decoder refuses the whole input.
    bytes.extend_from_slice(&[0x05, 0x00]);
    let rejected = PaS4uX509User::decode_der(&bytes).is_err();
    assert!(rejected);
    Ok(())
}
