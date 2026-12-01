//! The `KERB-S4U-OPTIONS` of an MS-SFU `S4UUserID`.

use rasn::types::BitString;
use rskrb5_ng::routing::s4u::UserId;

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
