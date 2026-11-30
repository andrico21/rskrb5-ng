//! `Des3CbcSha1KdEtype::derive_random` (RFC 3961 section 5.1, `DR`).

use rskrb5_ng::crypto::Des3CbcSha1KdEtype;

use super::bounded::bounded;
use crate::context::TestError;

/// The random bits of a gokrb5 vector come back, and the derivation returns.
///
/// The derivation encrypts block after block until it holds the 21 bytes of
/// seed; a loop condition that stays true once it does would run for ever.
#[test]
fn derive_random_matches_a_gokrb5_vector() -> Result<(), TestError> {
    let key = hex::decode("dce06b1f64c857a11c3db57c51899b2cc1791008ce973b92")?;
    let usage = hex::decode("0000000155")?;
    let random = bounded("derive_random", move || {
        Des3CbcSha1KdEtype::derive_random(&key, &usage)
    })??;
    assert_eq!(
        hex::encode(random),
        "935079d14490a75c3093c4a6e8c3b049c71e6ee705"
    );
    Ok(())
}
