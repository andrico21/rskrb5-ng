//! Erasure of the blocks an [`super::Encoder`] outgrows, and the bound of the count of a
//! [`super::Decoder`].

use core::error::Error;

#[cfg(feature = "tokio")]
use super::Decoder;
use super::Encoder;
#[cfg(feature = "tokio")]
use crate::error::Rpc;
#[cfg(feature = "tokio")]
use crate::staging::tests::joins;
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

/// The room a block has left.
fn spare(encoder: &Encoder) -> usize {
    encoder.bytes.capacity().saturating_sub(encoder.bytes.len())
}

/// One write of `needed` bytes, tried after 16 amounts of live bytes, three times each.
///
/// The three states are the block as the earlier writes left it, and the block
/// filled with filler bytes until exactly `needed` and `needed - 1` bytes of
/// spare room are left (a fixed count of fillers, so an encoder that over-asks
/// fails the test instead of looping). A block with less spare room than the
/// write needs is replaced once, by a wipe of exactly the live bytes, otherwise
/// it is kept, so a write that asks for one byte too many, too few, none or no
/// room at all is told apart from one that asks for exactly its size.
fn the_write_asks_for_exactly_its_size(
    needed: usize,
    write: impl Fn(Encoder) -> Result<Encoder, Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    for live in 1..=16_usize {
        for slack in [None, Some(needed.saturating_sub(1)), Some(needed)] {
            let mut encoder = Encoder::new().raw(&vec![0xA5; live]).raw(&[0xA5]);
            let filler = slack.map_or(0, |left| spare(&encoder).saturating_sub(left));
            for _ in 0..filler {
                encoder = encoder.raw(&[0xA5]);
            }
            let held = encoder.bytes.to_vec();
            let full = spare(&encoder) < needed;
            drop(outgrown());
            let _written = write(encoder)?;
            let replaced = outgrown();
            if full {
                assert_eq!(
                    replaced,
                    [(held, true)],
                    "{live} live, slack {slack:?}: a write of {needed} bytes found the block full"
                );
            } else {
                assert!(
                    replaced.is_empty(),
                    "{live} live, slack {slack:?}: a write of {needed} bytes replaced a block with room"
                );
            }
        }
    }
    Ok(())
}

/// `u32` asks for its four bytes, no more and no less.
#[test]
fn u32_asks_for_exactly_four_bytes() -> Result<(), Box<dyn Error>> {
    the_write_asks_for_exactly_its_size(4, |encoder| Ok(encoder.u32(7)))
}

/// `i32` and `bool` ask for their four bytes, no more and no less.
#[cfg(feature = "tokio")]
#[test]
fn i32_and_bool_ask_for_exactly_four_bytes() -> Result<(), Box<dyn Error>> {
    the_write_asks_for_exactly_its_size(4, |encoder| Ok(encoder.i32(-7)))?;
    the_write_asks_for_exactly_its_size(4, |encoder| Ok(encoder.bool(true)))
}

/// `raw` asks for the length of the bytes it copies, no more and no less.
#[test]
fn raw_asks_for_exactly_its_length() -> Result<(), Box<dyn Error>> {
    for length in 1..=6_usize {
        let value = vec![0x3C_u8; length];
        the_write_asks_for_exactly_its_size(length, |encoder| Ok(encoder.raw(&value)))?;
    }
    Ok(())
}

/// `opaque` asks for its length word, its bytes and its padding, no more and
/// no less, for every padding.
#[test]
fn opaque_asks_for_exactly_its_framed_size() -> Result<(), Box<dyn Error>> {
    for length in 0..=8_usize {
        let value = vec![0x3C_u8; length];
        let framed = 4 + length.next_multiple_of(4);
        the_write_asks_for_exactly_its_size(framed, |encoder| {
            Ok(encoder.opaque("value", &value, 8)?)
        })?;
    }
    Ok(())
}

/// `nullstring` frames its text and its NUL like `opaque` and asks for exactly
/// that, and an absent string is one word.
#[cfg(feature = "tokio")]
#[test]
fn nullstring_asks_for_exactly_its_framed_size() -> Result<(), Box<dyn Error>> {
    for length in 0..=7_usize {
        let text = vec![0x3C_u8; length];
        let framed = 4 + (length + 1).next_multiple_of(4);
        the_write_asks_for_exactly_its_size(framed, |encoder| {
            Ok(encoder.nullstring("text", Some(&text), 8)?)
        })?;
    }
    the_write_asks_for_exactly_its_size(4, |encoder| Ok(encoder.nullstring("text", None, 8)?))
}

/// A string's text and its NUL are joined once, in one block of exactly their
/// length, so the staging copy of a password is never reallocated and freed
/// unerased.
#[cfg(feature = "tokio")]
#[test]
fn nullstring_joins_its_text_and_nul_in_one_exact_block() -> Result<(), Box<dyn Error>> {
    for length in 0..=7_usize {
        let text = vec![0xA5_u8; length];
        drop(joins());
        let encoded = Encoder::new().nullstring("text", Some(&text), 8)?.finish();

        assert_eq!(joins(), [length + 1], "text of {length} bytes");
        let mut expected = u32::try_from(length + 1)?.to_be_bytes().to_vec();
        expected.extend_from_slice(&text);
        expected.push(0);
        expected.resize(expected.len().next_multiple_of(4), 0);
        assert_eq!(encoded.as_slice(), expected.as_slice(), "length {length}");
    }
    drop(joins());
    drop(Encoder::new().nullstring("text", None, 8)?);
    assert!(joins().is_empty(), "an absent string joins nothing");
    Ok(())
}

/// A count is refused when the bytes that remain cannot hold its elements, and when it is above the
/// caller's bound, before anything is reserved for it.
///
/// Each row is a count, the bytes that follow it, and the result for elements of at least eight
/// bytes and a bound of ten: the last byte that makes the elements fit is the boundary.
#[cfg(feature = "tokio")]
#[test]
fn a_count_is_bounded_by_the_bytes_its_elements_need() -> Result<(), Box<dyn Error>> {
    for (count, remaining, accepted) in [
        (3_u32, 24_usize, true),
        (3, 23, false),
        (3, 25, true),
        (10, 80, true),
        (10, 79, false),
        (0, 0, true),
    ] {
        let mut bytes = count.to_be_bytes().to_vec();
        bytes.resize(4 + remaining, 0);
        let result = Decoder::new(&bytes).count("elements", 10, 8);
        match (accepted, result) {
            (true, Ok(found)) => assert_eq!(found, usize::try_from(count)?),
            (false, Err(Rpc::Malformed(_))) => {}
            (_, other) => {
                return Err(format!("count {count} remaining {remaining}: {other:?}").into());
            }
        }
    }
    let mut bytes = 11_u32.to_be_bytes().to_vec();
    bytes.resize(4 + 88, 0);
    assert!(matches!(
        Decoder::new(&bytes).count("elements", 10, 8),
        Err(Rpc::TooLarge {
            field: "elements",
            maximum: 10,
            actual: 11
        })
    ));
    Ok(())
}
