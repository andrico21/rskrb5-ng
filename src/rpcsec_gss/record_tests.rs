//! Erasure of the blocks a record reassembly ([`super::decode`], [`super::read`])
//! outgrows: a record is peer-assembled `RPCSEC_GSS` data.

use core::error::Error;

use super::{LAST, decode};
use crate::staging::tests::outgrown;

/// Fragments of 4, 10 and 3 bytes: the second is longer than the bytes held, the
/// third finds the block full.
const SIZES: [usize; 3] = [4, 10, 3];

/// The wire form of fragments filled with 1, 2 and 3, and their message.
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

/// Every block that held bytes of the message is wiped, and holds a prefix of it.
fn assert_erased(message: &[u8]) {
    let replaced = outgrown();
    assert!(
        !replaced.is_empty(),
        "the record grew without replacing a block"
    );
    for (before, wiped) in &replaced {
        assert!(wiped, "a replaced block was not wiped");
        assert_eq!(Some(before.as_slice()), message.get(..before.len()));
    }
}

/// A record reassembled from several fragments replaces and wipes every block
/// it outgrows, and the message it returns is intact.
#[test]
fn a_decoded_record_erases_every_block_it_outgrows() -> Result<(), Box<dyn Error>> {
    let (wire, message) = record(&SIZES)?;
    drop(outgrown());
    let (decoded, consumed) = decode(&wire)?.ok_or("an incomplete record")?;
    assert_eq!(decoded.as_slice(), message.as_slice());
    assert_eq!(consumed, wire.len());
    assert_erased(&message);
    Ok(())
}

/// The room asked for each fragment is its length: a fragment longer than the
/// bytes held leaves a block of exactly the bytes held and the fragment.
#[test]
fn a_decoded_record_is_staged_with_the_room_of_its_fragments() -> Result<(), Box<dyn Error>> {
    let (wire, message) = record(&[4, 10])?;
    let (decoded, _consumed) = decode(&wire)?.ok_or("an incomplete record")?;
    assert_eq!(decoded.as_slice(), message.as_slice());
    assert_eq!(
        decoded.capacity(),
        Vec::<u8>::with_capacity(message.len()).capacity()
    );
    Ok(())
}

/// The same for the stream reader.
#[cfg(feature = "tokio")]
mod stream {
    use core::error::Error;

    use super::{SIZES, assert_erased, record};
    use crate::{rpcsec_gss::record::read, staging::tests::outgrown};

    /// A record read from a stream replaces and wipes every block it outgrows.
    ///
    /// # Cancel safety
    ///
    /// Cancellation drops the read of an in-memory slice; nothing is left behind.
    #[tokio::test]
    async fn a_streamed_record_erases_every_block_it_outgrows() -> Result<(), Box<dyn Error>> {
        let (wire, message) = record(&SIZES)?;
        drop(outgrown());
        let read = read(&mut wire.as_slice()).await?;
        assert_eq!(read.as_slice(), message.as_slice());
        assert_erased(&message);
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
        let (wire, message) = record(&[4, 10])?;
        let read = read(&mut wire.as_slice()).await?;
        assert_eq!(read.as_slice(), message.as_slice());
        assert_eq!(
            read.capacity(),
            Vec::<u8>::with_capacity(message.len()).capacity()
        );
        Ok(())
    }
}
