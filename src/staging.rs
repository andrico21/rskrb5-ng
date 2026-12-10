//! Zeroizing byte staging that is replaced, never reallocated, when it fills.
//!
//! A `Vec` that outgrows its block copies the live bytes into a new block and
//! frees the old one without erasing it, and a [`Zeroizing`] owner wipes only
//! the block that is live when it drops. Staging that receives keys,
//! passwords or plaintext in several writes therefore asks [`room`] for each
//! value before its first byte is copied.

use core::mem;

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
