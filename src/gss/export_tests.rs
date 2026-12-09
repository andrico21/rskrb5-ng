//! The payload writer's staging ([`super::Writer`]): keys are written into zeroizing
//! staging that never frees an unerased copy.

use super::Writer;
use crate::{keytab::EncryptionKey, staging::tests::outgrown};

/// A key is copied only after its room exists: no block the writer replaced ever
/// held a key byte, whatever the key's length, and every replaced block was wiped.
///
/// Each write that follows the key (`long`, `flag`, `byte`, as the payload of a
/// context has them) asks for its own room: one that finds the block full
/// replaces it, wipes it and keeps the live bytes, one that finds room replaces nothing.
#[test]
fn a_key_is_never_copied_into_a_block_that_is_outgrown() -> Result<(), super::Error> {
    for length in 0..=64_usize {
        drop(outgrown());
        let writer = keyed(length)?;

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
        trailing(&mut keyed(length)?, (8, length), |target| target.long(7));
        trailing(&mut keyed(length)?, (1, length), |target| target.flag(true));
        trailing(&mut keyed(length)?, (1, length), |target| target.byte(9));
    }
    Ok(())
}

/// A writer that has written a flag, a word and a key of `length` bytes.
fn keyed(length: usize) -> Result<Writer, super::Error> {
    let mut writer = Writer::default();
    writer.flag(false);
    writer.word(0);
    writer.key(Some(&EncryptionKey::new(17, vec![0xA5; length])))?;
    Ok(writer)
}

/// One write of `needed` bytes after the key of `length` bytes: a block with less
/// spare room is replaced once, by a wipe of exactly the live bytes, otherwise it is kept.
fn trailing(
    writer: &mut Writer,
    (needed, length): (usize, usize),
    write: impl FnOnce(&mut Writer),
) {
    let live = writer.out.to_vec();
    let full = writer.out.capacity().saturating_sub(live.len()) < needed;
    drop(outgrown());
    write(writer);
    let replaced = outgrown();
    if full {
        assert_eq!(
            replaced,
            [(live, true)],
            "length {length}: a write of {needed} bytes found the block full"
        );
    } else {
        assert!(
            replaced.is_empty(),
            "length {length}: a write of {needed} bytes replaced a block with room"
        );
    }
}
