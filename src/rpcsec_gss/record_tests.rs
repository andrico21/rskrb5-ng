//! Erasure of the blocks a record reassembly ([`super::decode`], [`super::read`])
//! outgrows: a record is peer-assembled `RPCSEC_GSS` data.

use core::error::Error;

use super::{LAST, decode};
use crate::staging::tests::outgrown;

/// A record of fragments of the given sizes, the lengths of the blocks that held
/// message bytes when the reassembly replaced them, and the capacity of the
/// message it returns.
///
/// `staging::room` replaces a block that has less room than a fragment needs, with
/// a block of the bytes held plus the larger of the fragment and the bytes held.
/// Each record is steered so that every fragment after the first finds the block
/// short by one byte, or holding exactly the room it asks for, so that a room
/// that is missing, 0, one byte more or one byte less at any position changes the
/// blocks replaced or the capacity at the end: `[1, 1, 1, 2, 6]` and `[2, 1, 1, 4]`
/// cover every fragment position up to the fifth, and `[4, 10, 3]` is a fragment
/// longer than the bytes held followed by one that finds the block full.
const RECORDS: [(&[usize], &[usize], usize); 3] = [
    (&[1, 1, 1, 2, 6], &[1, 2, 3, 5], 11),
    (&[2, 1, 1, 4], &[2, 4], 8),
    (&[4, 10, 3], &[4, 14], 28),
];

/// The wire form of fragments filled with 1, 2 and 3 and so on, and their message.
fn record(sizes: &[usize]) -> Result<(Vec<u8>, Vec<u8>), Box<dyn Error>> {
    let (mut wire, mut message) = (Vec::new(), Vec::new());
    let last = sizes.len().saturating_sub(1);
    for ((index, size), fill) in sizes.iter().enumerate().zip(1_u8..) {
        let header = u32::try_from(*size)? | if index == last { LAST } else { 0 };
        wire.extend_from_slice(&header.to_be_bytes());
        wire.extend_from_slice(&vec![fill; *size]);
        message.extend_from_slice(&vec![fill; *size]);
    }
    Ok((wire, message))
}

/// Exactly the blocks of `replaced` lengths were replaced, each wiped and holding
/// a prefix of the message.
fn assert_erased(message: &[u8], replaced: &[usize]) -> Result<(), Box<dyn Error>> {
    let expected = replaced
        .iter()
        .map(|len| {
            message
                .get(..*len)
                .map(|prefix| (prefix.to_vec(), true))
                .ok_or("a block longer than the message")
        })
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(outgrown(), expected, "the blocks replaced and wiped");
    Ok(())
}

/// The capacity the reassembled message has: `capacity` bytes, as one allocation.
fn capacity(bytes: usize) -> usize {
    Vec::<u8>::with_capacity(bytes).capacity()
}

/// A record reassembled from several fragments replaces and wipes the block at
/// every fragment that finds it short, and the message it returns is intact.
#[test]
fn a_decoded_record_erases_every_block_it_outgrows() -> Result<(), Box<dyn Error>> {
    for (sizes, replaced, _capacity) in RECORDS {
        let (wire, message) = record(sizes)?;
        drop(outgrown());
        let (decoded, consumed) = decode(&wire)?.ok_or("an incomplete record")?;
        assert_eq!(decoded.as_slice(), message.as_slice(), "{sizes:?}");
        assert_eq!(consumed, wire.len(), "{sizes:?}");
        assert_erased(&message, replaced)?;
    }
    Ok(())
}

/// The room asked for each fragment is its length: the block that holds the
/// message is the one the last replacement made, with no byte to spare or short.
#[test]
fn a_decoded_record_is_staged_with_the_room_of_its_fragments() -> Result<(), Box<dyn Error>> {
    for (sizes, _replaced, expected) in RECORDS {
        let (wire, message) = record(sizes)?;
        let (decoded, _consumed) = decode(&wire)?.ok_or("an incomplete record")?;
        assert_eq!(decoded.as_slice(), message.as_slice(), "{sizes:?}");
        assert_eq!(decoded.capacity(), capacity(expected), "{sizes:?}");
    }
    Ok(())
}

/// The same for the stream reader.
#[cfg(feature = "tokio")]
mod stream {
    use core::error::Error;

    use super::{RECORDS, assert_erased, capacity, record};
    use crate::{rpcsec_gss::record::read, staging::tests::outgrown};

    /// A record read from a stream replaces and wipes the block at every fragment
    /// that finds it short.
    ///
    /// # Cancel safety
    ///
    /// Cancellation drops the read of an in-memory slice; nothing is left behind.
    #[tokio::test]
    async fn a_streamed_record_erases_every_block_it_outgrows() -> Result<(), Box<dyn Error>> {
        for (sizes, replaced, _capacity) in RECORDS {
            let (wire, message) = record(sizes)?;
            drop(outgrown());
            let read = read(&mut wire.as_slice()).await?;
            assert_eq!(read.as_slice(), message.as_slice(), "{sizes:?}");
            assert_erased(&message, replaced)?;
        }
        Ok(())
    }

    /// The room asked for each fragment is its length.
    ///
    /// # Cancel safety
    ///
    /// Cancellation drops the read of an in-memory slice; nothing is left behind.
    #[tokio::test]
    async fn a_streamed_record_is_staged_with_the_room_of_its_fragments()
    -> Result<(), Box<dyn Error>> {
        for (sizes, _replaced, expected) in RECORDS {
            let (wire, message) = record(sizes)?;
            let read = read(&mut wire.as_slice()).await?;
            assert_eq!(read.as_slice(), message.as_slice(), "{sizes:?}");
            assert_eq!(read.capacity(), capacity(expected), "{sizes:?}");
        }
        Ok(())
    }
}
