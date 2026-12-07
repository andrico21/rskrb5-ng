//! The aligned, erasing buffer of the Mach and LSA message calls.
//!
//! The OS reads a request from it (LSA) or reads it and writes the reply
//! over it (Mach), and an LSA request embeds pointers into its own bytes. So
//! its address must be aligned and must not change: the storage is allocated
//! once at its exact size, never grown, and a window of it that starts at an
//! aligned address is the message.

use core::mem;

use crate::Secret;

/// A zeroed message buffer at an aligned address, erased on drop.
pub(crate) struct MessageBuffer {
    /// The allocation: the message window and the bytes in front of it that
    /// align it. It never grows, so the window's address stays put.
    storage: Vec<u8>,
    /// Where the window starts in `storage`.
    start: usize,
    /// The window's length in bytes.
    length: usize,
}

impl MessageBuffer {
    /// `length` zeroed bytes at an address that is a multiple of `align`, or
    /// `None` when `align` is not a power of two or the size overflows.
    pub(crate) fn new(length: usize, align: usize) -> Option<Self> {
        if !align.is_power_of_two() {
            return None;
        }
        let storage = vec![0_u8; length.checked_add(align.saturating_sub(1))?];
        let start = storage.as_ptr().align_offset(align);
        (start.checked_add(length)? <= storage.len()).then_some(Self {
            storage,
            start,
            length,
        })
    }

    /// Copy `bytes` to the start of the window, or `None` when they do not
    /// fit (nothing is copied).
    pub(crate) fn write(&mut self, bytes: &[u8]) -> Option<()> {
        self.as_mut_slice()
            .get_mut(..bytes.len())
            .map(|target| target.copy_from_slice(bytes))
    }

    /// The window.
    pub(crate) fn as_slice(&self) -> &[u8] {
        self.storage
            .get(self.start..self.start.saturating_add(self.length))
            .unwrap_or_default()
    }

    /// The window, writable.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        self.storage
            .get_mut(self.start..self.start.saturating_add(self.length))
            .unwrap_or_default()
    }

    /// The address of the window, for a request that points into itself.
    #[cfg(any(windows, test))]
    pub(crate) fn address(&self) -> u64 {
        u64::try_from(self.as_slice().as_ptr().expose_provenance()).unwrap_or_default()
    }
}

/// Erase `storage` and release it.
///
/// The erasing owner of `rskrb5-ng` takes the allocation itself, so every
/// byte of it, whatever the OS wrote there, is overwritten before it is freed.
fn erase(storage: Vec<u8>) {
    #[cfg(test)]
    tests::observe(&storage);
    drop(Secret::from(storage));
}

// Drop audit: one pass over the allocation; it never blocks.
impl Drop for MessageBuffer {
    fn drop(&mut self) {
        erase(mem::take(&mut self.storage));
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::{
        alloc::{GlobalAlloc, Layout},
        cell::{Cell, RefCell},
        slice,
    };
    use std::alloc::System;

    use super::MessageBuffer;

    std::thread_local! {
        /// The allocations handed to the erasing owner: address and length.
        static ERASED: RefCell<Vec<(usize, usize)>> = const { RefCell::new(Vec::new()) };
    }

    /// Record an allocation about to be erased.
    pub(super) fn observe(storage: &[u8]) {
        ERASED.with_borrow_mut(|events| {
            events.push((storage.as_ptr().expose_provenance(), storage.len()));
        });
    }

    /// The window is aligned as asked and keeps its address while it is
    /// written.
    #[test]
    fn the_window_is_aligned_and_stays_put() -> Result<(), &'static str> {
        for align in [1_usize, 4, 8, 16, 64, 1024, 4096] {
            // Given a buffer of an odd length.
            let mut buffer = MessageBuffer::new(37, align).ok_or("a power of two")?;
            let before = buffer.address();
            // When it is written.
            assert_eq!(buffer.write(&[0xab; 37]), Some(()), "fits");
            // Then the window is 37 bytes at a multiple of `align`, and has
            // not moved.
            assert_eq!(buffer.as_slice().len(), 37, "length");
            let multiple = u64::try_from(align).map_err(|_align| "fits")?;
            assert!(
                buffer.address().is_multiple_of(multiple),
                "alignment {align}"
            );
            assert_eq!(buffer.address(), before, "address");
            assert_eq!(
                buffer.address(),
                u64::try_from(buffer.as_slice().as_ptr().expose_provenance())
                    .map_err(|_address| "fits")?,
                "the address is the window's"
            );
            assert_eq!(buffer.as_slice(), [0xab; 37], "content");
        }
        Ok(())
    }

    /// A write that does not fit copies nothing, and an alignment that is
    /// not a power of two is refused.
    #[test]
    fn bad_requests_are_refused() -> Result<(), &'static str> {
        let mut buffer = MessageBuffer::new(4, 4).ok_or("a power of two")?;
        assert_eq!(buffer.write(&[1; 5]), None, "too long");
        assert_eq!(buffer.as_slice(), [0; 4], "nothing copied");
        assert_eq!(buffer.write(&[1, 2]), Some(()), "a prefix");
        assert_eq!(buffer.as_slice(), [1, 2, 0, 0], "prefix");
        assert!(MessageBuffer::new(4, 3).is_none(), "alignment 3");
        Ok(())
    }

    /// Dropping a buffer hands its whole allocation, the one the OS wrote
    /// into, to the erasing owner.
    #[test]
    fn dropping_erases_the_whole_allocation() -> Result<(), &'static str> {
        // Given a buffer holding a secret.
        let mut buffer = MessageBuffer::new(40, 8).ok_or("a power of two")?;
        assert_eq!(buffer.write(&[0x5a; 40]), Some(()), "fits");
        let allocation = (buffer.storage.as_ptr().expose_provenance(), 40 + 7);
        ERASED.with_borrow_mut(Vec::clear);
        // When it is dropped.
        drop(buffer);
        // Then exactly that allocation, aligning bytes included, was erased.
        ERASED.with_borrow(|events| assert_eq!(events.as_slice(), [allocation]));
        Ok(())
    }

    std::thread_local! {
        /// The block to watch: address and size; `(0, 0)` watches nothing.
        static WATCH: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
        /// Whether the watched block was all zero when it was freed.
        static FREED_ZEROED: Cell<Option<bool>> = const { Cell::new(None) };
    }

    /// The system allocator, which looks at a watched block as it is freed.
    struct Probe;

    // SAFETY: every method forwards to `System` with the arguments it got; the
    // only addition reads, before the free, the block `dealloc` is freeing.
    #[expect(unsafe_code, reason = "a test allocator that observes a freed block")]
    unsafe impl GlobalAlloc for Probe {
        #[expect(unsafe_code, reason = "the allocator interface is unsafe")]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller's contract is `System`'s.
            #[expect(unsafe_code, reason = "forwarding to the system allocator")]
            unsafe {
                System.alloc(layout)
            }
        }

        #[expect(unsafe_code, reason = "the allocator interface is unsafe")]
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller's contract is `System`'s.
            #[expect(unsafe_code, reason = "forwarding to the system allocator")]
            unsafe {
                System.alloc_zeroed(layout)
            }
        }

        #[expect(unsafe_code, reason = "the allocator interface is unsafe")]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // SAFETY: the caller's contract is `System`'s.
            #[expect(unsafe_code, reason = "forwarding to the system allocator")]
            unsafe {
                System.realloc(ptr, layout, new_size)
            }
        }

        #[expect(unsafe_code, reason = "the allocator interface is unsafe")]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let (address, size) = WATCH.get();
            if address == ptr.expose_provenance() && size == layout.size() {
                // SAFETY: the block is live until the `System.dealloc` below.
                #[expect(unsafe_code, reason = "reading the block that is being freed")]
                let block = unsafe { slice::from_raw_parts(ptr, size) };
                FREED_ZEROED.set(Some(block.iter().all(|byte| *byte == 0)));
            }
            // SAFETY: the caller's contract is `System`'s.
            #[expect(unsafe_code, reason = "forwarding to the system allocator")]
            unsafe {
                System.dealloc(ptr, layout);
            }
        }
    }

    #[global_allocator]
    static PROBE: Probe = Probe;

    /// The allocation a dropped buffer hands back holds only zeros.
    #[test]
    fn dropping_leaves_the_whole_allocation_zero() -> Result<(), &'static str> {
        let mut buffer = MessageBuffer::new(40, 8).ok_or("a power of two")?;
        assert_eq!(buffer.write(&[0x5a; 40]), Some(()), "fits");
        WATCH.set((buffer.storage.as_ptr().expose_provenance(), 40 + 7));
        drop(buffer);
        assert_eq!(FREED_ZEROED.get(), Some(true), "zeroed when freed");
        Ok(())
    }
}
