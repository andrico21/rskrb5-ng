//! The hook the Mach client consults in test builds, and its tests.
//!
//! The client asks a test build for the count of the messages it destroyed.

use core::cell::Cell;

std::thread_local! {
    /// How many received messages this thread destroyed.
    static DESTROYED: Cell<usize> = const { Cell::new(0) };
}

/// Note that this thread destroyed a received message.
pub(super) fn count_destroyed() {
    DESTROYED.with(|count| count.set(count.get().saturating_add(1)));
}
