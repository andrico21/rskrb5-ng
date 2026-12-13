//! Zeroizing byte staging that is replaced, never reallocated, when it fills.
//!
//! A `Vec` that outgrows its block copies the live bytes into a new block and
//! frees the old one without erasing it, and a [`Zeroizing`] owner wipes only
//! the block that is live when it drops. Staging that receives keys,
//! passwords or plaintext in several writes therefore asks [`room`] for each
//! value before its first byte is copied.

use core::mem;
use std::{
    fs::File,
    io::{self, Read as _},
};

use zeroize::{Zeroize as _, Zeroizing};

/// Make room for `extra` more bytes in `bytes` before any of them is written.
///
/// A block with too little spare capacity is replaced by a larger zeroizing
/// owner and the owner it replaces is wiped, so no earlier byte is freed
/// unerased. The new block at least doubles the live length, so a run of small
/// writes copies the staging a logarithmic number of times. A writer calls
/// this once per value, before copying the value, so a secret is never copied
/// into a block that a later write of the same value outgrows.
pub(crate) fn room(bytes: &mut Zeroizing<Vec<u8>>, extra: usize) {
    let live = bytes.len();
    if bytes.capacity().saturating_sub(live) >= extra {
        return;
    }
    let mut grown = Zeroizing::new(Vec::with_capacity(live.saturating_add(extra.max(live))));
    grown.extend_from_slice(bytes);
    let mut outgrown = mem::replace(bytes, grown);
    #[cfg(test)]
    let before = outgrown.to_vec();
    outgrown.as_mut_slice().zeroize();
    #[cfg(test)]
    tests::observe(before, &outgrown);
}

/// The size of one read: the zeroizing block the bytes of a source pass through.
const CHUNK: usize = 4096;

/// The capacity to reserve before a read: the size the source reports, never more than `bound`
/// (a lying size must not choose the allocation), and `fallback` when it does not fit `usize`.
fn presize(size: u64, bound: u64, fallback: usize) -> usize {
    usize::try_from(size.min(bound)).unwrap_or(fallback)
}

/// Every byte of `source` up to `bound`, in a zeroizing owner reserved for the `size` it reports.
///
/// A source that reports no size or a stale one (a pipe, a `/dev/fd` path, a `/proc` file, a file
/// that grows while it is read) grows the owner through [`room`] before each read is copied, so
/// the secret is in no block that a later read outgrows and frees unerased. The reads pass
/// through a zeroizing chunk, and the source is never read past `bound` bytes. A size too large
/// to reserve is an error, as with [`std::fs::read`], not an abort.
///
/// # Errors
/// Returns the error of a read that fails, other than an interrupted one, and the failure of
/// the reservation.
pub(crate) fn read(
    source: impl io::Read,
    (size, bound): (u64, u64),
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut limited = source.take(bound);
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(presize(size, bound, 0))
        .map_err(io::Error::other)?;
    let mut chunk = Zeroizing::new([0_u8; CHUNK]);
    loop {
        let count = match limited.read(&mut *chunk) {
            Ok(0) => return Ok(bytes),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        room(&mut bytes, count);
        bytes.extend(chunk.iter().take(count));
    }
}

/// The whole of an open credential file, sized from its metadata and grown through [`room`].
///
/// A keytab, a credential cache or a locked file is read whole: a read that is bounded here
/// would refuse a file that another reader accepts.
///
/// # Errors
/// Returns the metadata and read errors.
pub(crate) fn read_file(file: &File) -> io::Result<Zeroizing<Vec<u8>>> {
    read(file, (file.metadata()?.len(), u64::MAX))
}

/// The parts joined into one zeroizing block of exactly their total length.
///
/// The block is sized before the first part is copied, so it is never
/// reallocated and its owner wipes the only copy. A plain `[a, b].concat()` of
/// secret parts builds a `Vec` that is freed at the end of the statement
/// without erasure.
#[cfg(feature = "spnego")]
pub(crate) fn concat(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut joined = Zeroizing::new(Vec::with_capacity(
        parts.iter().map(|part| part.len()).sum(),
    ));
    for part in parts {
        joined.extend_from_slice(part);
    }
    #[cfg(test)]
    tests::observe_join(joined.len());
    joined
}

/// The blocks [`room`] replaced and the joins `concat` made, as the tests observe them.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "staging_tests.rs"]
pub(crate) mod tests;
