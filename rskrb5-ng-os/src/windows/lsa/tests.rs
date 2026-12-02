//! The owners of LSA handles and buffers against fake release calls, and the
//! failure test of an LSA result.

use core::{
    ffi::c_void,
    ptr::NonNull,
    sync::atomic::{AtomicUsize, Ordering},
};

use super::{Connection, Returned, Status, check};
use crate::error::Platform;

/// How often [`deregister`] ran.
static DEREGISTERED: AtomicUsize = AtomicUsize::new(0);
/// How often [`free`] ran.
static FREED: AtomicUsize = AtomicUsize::new(0);

/// The `LsaDeregisterLogonProcess` of the fake connections: counts its calls.
extern "system" fn deregister(_handle: *mut c_void) -> Status {
    let _previous: usize = DEREGISTERED.fetch_add(1, Ordering::SeqCst);
    0
}

/// The `LsaFreeReturnBuffer` of the fake buffers: counts its calls.
extern "system" fn free(_buffer: *mut c_void) -> Status {
    let _previous: usize = FREED.fetch_add(1, Ordering::SeqCst);
    0
}

/// How often a fake connection was deregistered while it was held, and how
/// often by the moment after it was dropped.
fn deregistrations_around_a_drop() -> (usize, usize) {
    let before = DEREGISTERED.load(Ordering::SeqCst);
    let mut handle = 0_u8;
    let held = Connection {
        handle: NonNull::from(&mut handle).cast::<c_void>(),
        package: 0,
        release: deregister,
    };
    let while_held = DEREGISTERED.load(Ordering::SeqCst).saturating_sub(before);
    drop(held);
    let after = DEREGISTERED.load(Ordering::SeqCst).saturating_sub(before);
    (while_held, after)
}

/// How often a fake buffer was freed while it was held, and how often by the
/// moment after it was dropped.
fn frees_around_a_drop() -> (usize, usize) {
    let before = FREED.load(Ordering::SeqCst);
    let mut memory = 0_u8;
    let held = Returned {
        buffer: NonNull::from(&mut memory).cast::<c_void>(),
        length: 1,
        release: free,
    };
    let while_held = FREED.load(Ordering::SeqCst).saturating_sub(before);
    drop(held);
    let after = FREED.load(Ordering::SeqCst).saturating_sub(before);
    (while_held, after)
}

/// A connection is deregistered once, when it is dropped, not before.
#[test]
fn a_connection_is_deregistered_once_when_dropped() {
    assert_eq!(
        deregistrations_around_a_drop(),
        (0, 1),
        "deregistrations while held, then"
    );
}

/// A returned buffer is freed once, when it is dropped, not before.
#[test]
fn a_returned_buffer_is_freed_once_when_dropped() {
    assert_eq!(frees_around_a_drop(), (0, 1), "frees while held, then");
}

/// A negative `NTSTATUS`, of the call or of the package, is a failure; zero
/// and the positive informational statuses are not.
#[test]
fn only_a_negative_status_is_a_failure() {
    assert_eq!(check(0, 0), Ok(()), "success");
    assert_eq!(check(1, 0), Ok(()), "an informational call status");
    assert_eq!(check(0, 1), Ok(()), "an informational package status");
    assert_eq!(
        check(i32::MIN, 0),
        Err(Platform::Lsa {
            status: 0x8000_0000,
            sub_status: 0
        })
    );
    assert_eq!(
        check(0, -1),
        Err(Platform::Lsa {
            status: 0,
            sub_status: 0xffff_ffff
        })
    );
}
