//! The secret staging blocks of the key derivations and ciphers are sized once.
//!
//! Each function reports the capacity of its block after each write
//! ([`crate::capacity_observer_tests`]): a block that a write outgrows would be freed with a prefix
//! of the secret in it, unerased, and the final capacity alone cannot show that.

use core::error::Error;

use super::{Des3CbcSha1KdEtype, KerberosEtype};
use crate::capacity_observer_tests::{assert_never_reallocated, forget};

/// A DES3 message is staged as the confounder, the message and the zero padding in one block
/// sized for all three.
#[test]
fn des3_message_staging_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    let family = KerberosEtype::from_etype_id(16).ok_or("des3")?;
    let key = vec![0x42; family.key_len()];
    let confounder = vec![0x24; Des3CbcSha1KdEtype::confounder_len()];
    for length in 0..=17_usize {
        let message = vec![0x5A; length];
        forget();
        let sealed =
            Des3CbcSha1KdEtype::encrypt_message_with_confounder(&key, &message, 2, &confounder)?;
        assert_eq!(
            sealed.len(),
            (confounder.len() + length).next_multiple_of(8) + 20
        );
        assert_never_reallocated(
            "des3 message plain",
            &format!("length {length}"),
            confounder.len() + length + 7,
        );
    }
    Ok(())
}
