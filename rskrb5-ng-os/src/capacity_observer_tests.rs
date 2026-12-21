//! The capacity of a secret staging block after each of its writes.
//!
//! This is the twin of the crate-private module of the same name in `rskrb5-ng`, which a
//! dependent crate cannot import.
//!
//! The final capacity of a block cannot tell a block sized once from one of half the size that a
//! write outgrows: both end at the same capacity, and the block the growth freed held a prefix of
//! the secret, unerased. The function that stages a secret calls [`observe`] after each write
//! (under `cfg(test)`), and its test calls [`assert_never_reallocated`]. A block has a label, so
//! that a function that calls another staging function is observed block by block.

use core::{cell::RefCell, mem};

std::thread_local! {
    /// The label and capacity of each block observed on this thread, after each write.
    static CAPACITIES: RefCell<Vec<(&'static str, usize)>> = const { RefCell::new(Vec::new()) };
}

/// Record the capacity of the block `label` after a write.
pub(crate) fn observe(label: &'static str, block: &Vec<u8>) {
    CAPACITIES.with_borrow_mut(|seen| seen.push((label, block.capacity())));
}

/// Forget what was recorded so far: call it before the function under test.
///
/// An earlier call on this thread in the same test then leaves nothing behind (`libtest` gives
/// every test its own thread, so another test cannot).
pub(crate) fn forget() {
    drop(CAPACITIES.with_borrow_mut(mem::take));
}

/// The capacities of the block `label` recorded since [`forget`].
pub(crate) fn capacities(label: &str) -> Vec<usize> {
    CAPACITIES.with_borrow(|seen| {
        seen.iter()
            .filter(|(seen_label, _)| *seen_label == label)
            .map(|(_, capacity)| *capacity)
            .collect()
    })
}

/// Assert that every write to the block `label` since [`forget`] left it at the capacity of a
/// block created with `length` bytes, and that at least one write was observed.
///
/// # Panics
///
/// Panics, naming `case`, when no write was observed or a write left another capacity.
pub(crate) fn assert_never_reallocated(label: &str, case: &str, length: usize) {
    let expected = Vec::<u8>::with_capacity(length).capacity();
    let seen = capacities(label);
    assert!(
        !seen.is_empty(),
        "no write of {label} ({case}) was observed"
    );
    assert!(
        seen.iter().all(|capacity| *capacity == expected),
        "the block {label} ({case}) was reallocated: capacities {seen:?}, expected {expected}"
    );
}
