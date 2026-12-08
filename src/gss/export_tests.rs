//! The payload writer's staging ([`super::Writer`]): keys are written into zeroizing
//! staging that never frees an unerased copy.

use super::Writer;
use crate::{gss::staging::tests::outgrown, keytab::EncryptionKey};

/// A key is copied only after its room exists: no block the writer replaced ever
/// held a key byte, whatever the key's length, and every replaced block was wiped.
#[test]
fn a_key_is_never_copied_into_a_block_that_is_outgrown() -> Result<(), super::Error> {
    for length in 0..=64_usize {
        drop(outgrown());
        let mut writer = Writer::default();
        writer.flag(false);
        writer.word(0);
        writer.key(Some(&EncryptionKey::new(17, vec![0xA5; length])))?;

        let replaced = outgrown();
        assert!(
            !replaced.is_empty(),
            "length {length}: the writer never grew"
        );
        for (before, wiped) in &replaced {
            assert!(wiped, "length {length}: a replaced block was not wiped");
            assert!(
                !before.contains(&0xA5),
                "length {length}: a key byte was in a replaced block"
            );
        }
        let secret = vec![0xA5_u8; length];
        assert!(
            writer
                .out
                .windows(length.max(1))
                .any(|window| length == 0 || window == secret.as_slice()),
            "length {length}: the key is in the payload"
        );
    }
    Ok(())
}
