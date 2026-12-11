//! The payload writer's staging ([`super::Writer`]): keys are written into zeroizing
//! staging that never frees an unerased copy.

use super::Writer;
use crate::{
    keytab::EncryptionKey,
    staging::{self, tests::outgrown},
};

/// A key is copied only after its room exists: no block the writer replaced ever
/// held a key byte, whatever the key's length, and every replaced block was wiped.
///
/// Each write that follows the key (`long`, `word`, `flag`, `byte`, and `bytes`, which
/// `put_context` calls for the initiator subkey after the session key) asks for
/// its own room: one that finds the block full replaces it, wipes it and keeps
/// the live bytes, one that finds room replaces nothing.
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
        trailing(length, 8, |target| target.long(7))?;
        trailing(length, 4, |target| target.word(7))?;
        trailing(length, 1, |target| target.flag(true))?;
        trailing(length, 1, |target| target.byte(9))?;
        trailing(length, 20, |target| drop(target.bytes(&[0x5A; 16])))?;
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

/// The room a writer's block has left.
fn spare(writer: &Writer) -> usize {
    writer.out.capacity().saturating_sub(writer.out.len())
}

/// One write of `needed` bytes after the key of `length` bytes, three times.
///
/// The three states are the block as the key left it, and a block made roomy and
/// then filled until exactly `needed` and `needed - 1` bytes of spare room are
/// left (a fixed count of fillers, so a writer that over-asks fails the test
/// instead of looping). A block with less spare room than the write needs is
/// replaced once, by a wipe of exactly the live bytes, otherwise it is kept, so
/// a write that asks for one byte too many or too few is told apart from one
/// that asks for exactly its size.
fn trailing(length: usize, needed: usize, write: impl Fn(&mut Writer)) -> Result<(), super::Error> {
    for slack in [None, Some(needed.saturating_sub(1)), Some(needed)] {
        let mut writer = keyed(length)?;
        if let Some(left) = slack {
            staging::room(&mut writer.out, needed.saturating_add(1));
            for _ in 0..spare(&writer).saturating_sub(left) {
                writer.byte(0);
            }
        }
        let live = writer.out.to_vec();
        let full = spare(&writer) < needed;
        drop(outgrown());
        write(&mut writer);
        let replaced = outgrown();
        if full {
            assert_eq!(
                replaced,
                [(live, true)],
                "length {length}, slack {slack:?}: a write of {needed} bytes found the block full"
            );
        } else {
            assert!(
                replaced.is_empty(),
                "length {length}, slack {slack:?}: a write of {needed} bytes replaced a block with room"
            );
        }
    }
    Ok(())
}
