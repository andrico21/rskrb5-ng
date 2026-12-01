//! `kdf::cmac` and `kdf::tag` of Camellia-CTS-CMAC (RFC 6803).
#![cfg(feature = "camellia")]

use rskrb5_ng::crypto::camellia::CtsCmacEtype;

use super::bounded::bounded;
use crate::context::TestError;

/// The key derivation of RFC 6803 section 10 returns the checksum key `Kc`.
///
/// A CMAC that returned no bytes would leave the derivation loop without a
/// block to add, for ever.
#[test]
fn key_derivation_yields_the_rfc_6803_checksum_key() -> Result<(), TestError> {
    let base = hex::decode("57d0297298ffd9d35de5a47fb4bde24b")?;
    let derived = bounded("derive_key", move || {
        CtsCmacEtype::Camellia128.derive_key(&base, &[0, 0, 0, 2, 0x99])
    })??;
    assert_eq!(hex::encode(derived), "d155775a209d05f02b38d42a389e5a56");
    Ok(())
}
