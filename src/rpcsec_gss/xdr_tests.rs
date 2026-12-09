//! Erasure of the blocks an [`super::Encoder`] outgrows.

use core::error::Error;

use super::Encoder;
use crate::staging::tests::outgrown;

/// A block that is too small is replaced and the owner it replaces is wiped,
/// so the bytes of the old block are never freed unerased.
#[test]
fn an_encoder_erases_every_block_it_outgrows() -> Result<(), Box<dyn Error>> {
    drop(outgrown());
    let (first, second) = ([0x5A_u8; 36], [0x6B_u8; 96]);
    let encoded = Encoder::new()
        .opaque("first", &first, 64)?
        .opaque("second", &second, 128)?
        .finish();

    let mut head = 36_u32.to_be_bytes().to_vec();
    head.extend_from_slice(&first);
    assert_eq!(outgrown(), [(head.clone(), true)]);
    let mut tail = 96_u32.to_be_bytes().to_vec();
    tail.extend_from_slice(&second);
    head.extend_from_slice(&tail);
    assert_eq!(encoded.as_slice(), head.as_slice());
    Ok(())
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
fn many_small_writes_replace_the_block_logarithmically() -> Result<(), Box<dyn Error>> {
    drop(outgrown());
    let encoded = (0..10_000_u32)
        .fold(Encoder::new(), Encoder::u32)
        .opaque("end", b"", 0)?;

    let replaced = outgrown().len();
    assert!(
        (1..=20).contains(&replaced),
        "{replaced} blocks replaced for 10,000 writes"
    );
    assert_eq!(encoded.finish().len(), 40_004);
    Ok(())
}

/// The room `opaque` asks for holds the length word, the bytes and the padding,
/// so no write of the value grows the block again.
#[test]
fn opaque_asks_for_its_length_bytes_and_padding_at_once() -> Result<(), Box<dyn Error>> {
    for length in 0..=16_usize {
        let secret = vec![0xA5_u8; length];
        let encoder = Encoder::new().opaque("secret", &secret, 16)?;
        let framed = 4 + length.next_multiple_of(4);
        assert_eq!(encoder.bytes.len(), framed, "length {length}");
        assert_eq!(encoder.bytes.capacity(), framed, "length {length}");
    }
    Ok(())
}

/// `i32` and `raw` replace a full block, as `u32` does.
#[cfg(feature = "tokio")]
#[test]
fn i32_and_raw_replace_a_full_block() -> Result<(), Box<dyn Error>> {
    drop(outgrown());
    let _pair = Encoder::new().i32(-1).i32(2);
    let [(first, first_wiped)] = outgrown().try_into().map_err(|_events| "one block")?;
    assert_eq!((first, first_wiped), (vec![0xFF; 4], true));
    let _joined = Encoder::new().u32(7).raw(&[1, 2, 3]);
    let [(second, second_wiped)] = outgrown().try_into().map_err(|_events| "one block")?;
    assert_eq!((second, second_wiped), (7_u32.to_be_bytes().to_vec(), true));
    Ok(())
}
