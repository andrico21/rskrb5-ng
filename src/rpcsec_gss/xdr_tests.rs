//! Erasure of the blocks an [`super::Encoder`] outgrows.

use core::error::Error;

use super::Encoder;
use crate::gss::staging::tests::outgrown;

/// A block that is too small is replaced and the owner it replaces is wiped,
/// so the bytes of the old block are never freed unerased.
#[test]
fn an_encoder_erases_every_block_it_outgrows() {
    drop(outgrown());
    let encoded = Encoder::new().raw(&[0x5A; 40]).raw(&[0x6B; 100]).finish();

    assert_eq!(outgrown(), [(vec![0x5A; 40], true)]);
    assert_eq!(encoded.len(), 140);
    assert!(encoded.iter().take(40).all(|byte| *byte == 0x5A));
    assert!(encoded.iter().skip(40).all(|byte| *byte == 0x6B));
}

/// An opaque value is copied only after its whole room (length, bytes and
/// padding) exists: no replaced block ever held a secret byte, whatever the
/// secret's length and padding.
#[test]
fn an_opaque_secret_is_never_copied_into_a_block_that_is_outgrown() -> Result<(), Box<dyn Error>> {
    for length in 0..=64_usize {
        let secret = vec![0xA5_u8; length];
        drop(outgrown());
        let encoded = Encoder::new()
            .u32(0)
            .opaque("secret", &secret, 64)?
            .finish();

        assert_eq!(
            outgrown(),
            [(vec![0; 4], true)],
            "a secret of {length} bytes straddled a growth"
        );
        let mut expected = vec![0_u8; 4];
        expected.extend_from_slice(&u32::try_from(length)?.to_be_bytes());
        expected.extend_from_slice(&secret);
        expected.resize(expected.len().next_multiple_of(4), 0);
        assert_eq!(encoded.as_slice(), expected.as_slice(), "length {length}");
    }
    Ok(())
}

/// Growth at least doubles, so a long run of small writes replaces the block
/// a logarithmic number of times, not once per write.
#[test]
fn many_small_writes_replace_the_block_logarithmically() {
    drop(outgrown());
    let encoded = (0..10_000_u32).fold(Encoder::new(), Encoder::u32);

    let replaced = outgrown().len();
    assert!(
        (1..=20).contains(&replaced),
        "{replaced} blocks replaced for 10,000 writes"
    );
    assert_eq!(encoded.finish().len(), 40_000);
}
