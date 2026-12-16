//! Zeroizing byte staging that is replaced, never reallocated, when it fills.
//!
//! A `Vec` that outgrows its block copies the live bytes into a new block and
//! frees the old one without erasing it, and a [`Zeroizing`] owner wipes only
//! the block that is live when it drops. Staging that receives keys,
//! passwords or plaintext in several writes therefore asks [`room`] for each
//! value before its first byte is copied.

use alloc::collections::TryReserveError;
use core::mem;
use std::{
    fs::File,
    io::{self, Read as _},
};

use zeroize::{Zeroize as _, Zeroizing};

#[cfg(all(test, feature = "spnego"))]
use crate::capacity_observer_tests;

/// Make room for `extra` more bytes in `bytes` before any of them is written, or report that the
/// allocator cannot give it.
///
/// A block with too little spare capacity is replaced by a larger zeroizing
/// owner and the owner it replaces is wiped, so no earlier byte is freed
/// unerased. The new block at least doubles the live length, so a run of small
/// writes copies the staging a logarithmic number of times. A writer calls
/// [`room`], which calls this, once per value, before copying the value, so a
/// secret is never copied into a block that a later write of the same value
/// outgrows.
///
/// # Errors
/// Returns the error of the reservation when the room overflows the capacity of a `Vec` or the
/// allocator refuses it; `bytes` is then as it was.
pub(crate) fn try_room(
    bytes: &mut Zeroizing<Vec<u8>>,
    extra: usize,
) -> Result<(), TryReserveError> {
    let live = bytes.len();
    if bytes.capacity().saturating_sub(live) >= extra {
        return Ok(());
    }
    let mut grown = Zeroizing::new(Vec::new());
    grown.try_reserve_exact(grown_capacity(live, extra))?;
    grown.extend_from_slice(bytes);
    let mut outgrown = mem::replace(bytes, grown);
    // The recorder copies fallibly, so that a test under an address-space limit gets the refusal
    // of the code under test and never an abort of its own. An empty copy (the empty first block,
    // or a copy the allocator refused) is recorded as empty, and `outgrown()` drops it.
    #[cfg(test)]
    let before = {
        let mut copy = Vec::new();
        if copy.try_reserve_exact(outgrown.len()).is_ok() {
            copy.extend_from_slice(&outgrown);
        }
        copy
    };
    outgrown.as_mut_slice().zeroize();
    #[cfg(test)]
    tests::observe(before, &outgrown);
    Ok(())
}

/// The capacity of the block that replaces `live` bytes when `extra` more are needed.
fn grown_capacity(live: usize, extra: usize) -> usize {
    live.saturating_add(extra.max(live))
}

/// Make room for `extra` more bytes in `bytes` as [`try_room`] does, and abort the process when
/// the allocator refuses it, as `Vec::with_capacity` does.
///
/// [`read`] grows through [`try_room`] instead, so that a source of unknown length fails with an
/// error.
#[cfg(any(feature = "serde", feature = "spnego"))]
pub(crate) fn room(bytes: &mut Zeroizing<Vec<u8>>, extra: usize) {
    use alloc::alloc::handle_alloc_error;
    use core::alloc::Layout;

    if try_room(bytes, extra).is_err() {
        let wanted = grown_capacity(bytes.len(), extra);
        handle_alloc_error(Layout::array::<u8>(wanted).unwrap_or(Layout::new::<u8>()));
    }
}

/// The size of one read: the zeroizing block the bytes of a source pass through.
const CHUNK: usize = 4096;

/// The capacity to reserve before a read: the size the source reports, never more than `bound`.
///
/// A lying size must not choose the allocation. A size that does not fit `usize` (a 32-bit target)
/// reserves 0: the reservation is then an optimisation lost, never a failure.
fn presize(size: u64, bound: u64) -> usize {
    usize::try_from(size.min(bound)).unwrap_or(0)
}

/// Every byte of `source` up to `bound`, in a zeroizing owner reserved for the `size` it reports.
///
/// A source that reports no size or a stale one (a pipe, a `/dev/fd` path, a `/proc` file, a file
/// that grows while it is read) grows the owner through [`try_room`] before each read is copied, so
/// the secret is in no block that a later read outgrows and frees unerased. The reads pass
/// through a zeroizing chunk, and the source is never read past `bound` bytes. A reservation or a
/// growth that the allocator refuses is an error of kind [`io::ErrorKind::OutOfMemory`], as with
/// [`std::fs::read`], not an abort.
///
/// # Errors
/// Returns the error of a read that fails, other than an interrupted one, and an error of kind
/// [`io::ErrorKind::OutOfMemory`] when the reservation for the reported size or the growth for
/// a read is refused.
pub(crate) fn read(
    source: impl io::Read,
    (size, bound): (u64, u64),
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut limited = source.take(bound);
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(presize(size, bound))
        .map_err(io::Error::from)?;
    let mut chunk = Zeroizing::new([0_u8; CHUNK]);
    loop {
        let count = match limited.read(&mut *chunk) {
            Ok(0) => return Ok(bytes),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        try_room(&mut bytes, count).map_err(io::Error::from)?;
        bytes.extend(chunk.iter().take(count));
    }
}

/// The whole of an open credential file, sized from its metadata and grown through [`try_room`].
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
    #[cfg(test)]
    capacity_observer_tests::observe("staging concat", &joined);
    for part in parts {
        joined.extend_from_slice(part);
        #[cfg(test)]
        capacity_observer_tests::observe("staging concat", &joined);
    }
    #[cfg(test)]
    tests::observe_join(joined.len());
    joined
}

/// The blocks [`try_room`] replaced and the joins `concat` made, as the tests observe them.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "staging_tests.rs"]
pub(crate) mod tests;

/// The tests that re-run this test binary in child processes: a growth refused under an
/// address-space limit, and the abort of [`room`] (Linux only).
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "staging_refusal_tests.rs"]
mod refusal;
