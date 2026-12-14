//! The secret staging blocks of the Camellia-CTS-CMAC enctypes are sized once.
//!
//! Each function reports the capacity of its block after each write
//! ([`crate::capacity_observer_tests`]): a block that a write outgrows would be freed with a prefix
//! of the secret in it, unerased, and the final capacity alone cannot show that.

use core::error::Error;

use super::CtsCmacEtype;
use crate::capacity_observer_tests::{assert_never_reallocated, forget};

/// The Camellia enctypes and their key lengths.
const CAMELLIA_KEYS: [(i32, usize); 2] = [(25, 16), (26, 32)];

/// The padded plaintext of a Camellia-CTS encryption is staged in one block of the plaintext
/// length and the longest padding.
#[test]
fn camellia_cts_padding_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    for (etype, key_len) in CAMELLIA_KEYS {
        let family = CtsCmacEtype::from_etype_id(etype).ok_or("camellia")?;
        let key = vec![0x42; key_len];
        for length in 1..=33_usize {
            forget();
            let (_, sealed) = family.encrypt_data(&key, &vec![0x5A; length])?;
            assert_eq!(sealed.len(), length.max(16));
            assert_never_reallocated(
                "camellia cts padded",
                &format!("etype {etype} length {length}"),
                length + 15,
            );
        }
    }
    Ok(())
}

/// A derived Camellia key is staged in a block of the key length: two CMAC blocks feed a
/// Camellia-256 key.
#[test]
fn camellia_key_derivation_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    for (etype, key_len) in CAMELLIA_KEYS {
        let family = CtsCmacEtype::from_etype_id(etype).ok_or("camellia")?;
        let key = vec![0x42; key_len];
        forget();
        let derived = family.derive_key(&key, b"usage")?;
        assert_eq!(derived.len(), key_len);
        assert_never_reallocated("camellia derive", &format!("etype {etype}"), key_len);
    }
    Ok(())
}
