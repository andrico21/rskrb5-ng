//! The wire form a PAC builder assembles.

use core::error::Error as StdError;

use super::Builder;

/// The buffers of each case: a type and the length of its data.
const CASES: [&[(u32, usize)]; 5] = [
    &[],
    &[(1, 5)],
    &[(1, 1), (2, 9)],
    &[(1, 5), (2, 13), (3, 21)],
    &[(0x11, 8), (0x0A, 640), (0x06, 16), (0x07, 20)],
];

/// A builder holding the buffers of a case, each filled with its own marker byte.
fn builder(case: &[(u32, usize)]) -> Result<Builder, Box<dyn StdError>> {
    let mut builder = Builder::new();
    for ((ul_type, len), fill) in case.iter().zip(0xA0_u8..) {
        builder.add_buffer(*ul_type, &vec![fill; *len])?;
    }
    Ok(builder)
}

/// The PAC is assembled in one block of exactly its length: no write grows it, so
/// no earlier block holding a prefix of the PAC is freed unerased.
#[test]
fn the_pac_is_assembled_in_a_block_of_exactly_its_length() -> Result<(), Box<dyn StdError>> {
    for case in CASES {
        let bytes = builder(case)?.encode()?;
        let padded: usize = case.iter().map(|(_, len)| len.next_multiple_of(8)).sum();
        let expected = 8 + 16 * case.len() + padded;
        assert_eq!(bytes.len(), expected, "the length of {case:?}");
        assert_eq!(
            bytes.capacity(),
            Vec::<u8>::with_capacity(expected).capacity(),
            "the block of {case:?} was grown"
        );
    }
    Ok(())
}

/// The header, the table and the padded buffers are laid out as the wire form says.
#[test]
fn the_pac_has_its_header_table_and_padded_buffers() -> Result<(), Box<dyn StdError>> {
    let bytes = builder(&[(1, 1), (2, 9)])?.encode()?;
    let mut expected = Vec::new();
    expected.extend_from_slice(&2_u32.to_le_bytes());
    expected.extend_from_slice(&0_u32.to_le_bytes());
    for (ul_type, len, offset) in [(1_u32, 1_u32, 40_u64), (2, 9, 48)] {
        expected.extend_from_slice(&ul_type.to_le_bytes());
        expected.extend_from_slice(&len.to_le_bytes());
        expected.extend_from_slice(&offset.to_le_bytes());
    }
    expected.push(0xA0);
    expected.extend_from_slice(&[0; 7]);
    expected.extend_from_slice(&[0xA1; 9]);
    expected.extend_from_slice(&[0; 7]);
    assert_eq!(bytes.as_slice(), expected.as_slice());
    Ok(())
}
