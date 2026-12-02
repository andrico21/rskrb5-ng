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

/// A connection is deregistered once, when it is dropped.
#[test]
fn a_connection_is_deregistered_once_when_dropped() -> Result<(), Platform> {
    // Given a connection over a fake handle.
    let before = DEREGISTERED.load(Ordering::SeqCst);
    let mut handle = 0_u8;
    let held = Connection {
        handle: NonNull::from(&mut handle).cast::<c_void>(),
        package: 0,
        release: deregister,
    };
    // When it is dropped.
    let while_held = DEREGISTERED.load(Ordering::SeqCst);
    drop(held);
    // Then the deregistration ran once, and only at the drop.
    assert_eq!(while_held, before, "deregistered while held");
    assert_eq!(
        DEREGISTERED.load(Ordering::SeqCst).saturating_sub(before),
        1
    );
    Ok(())
}

/// A returned buffer is freed once, when it is dropped.
#[test]
fn a_returned_buffer_is_freed_once_when_dropped() -> Result<(), Platform> {
    // Given a returned buffer over fake memory.
    let before = FREED.load(Ordering::SeqCst);
    let mut memory = 0_u8;
    let held = Returned {
        buffer: NonNull::from(&mut memory).cast::<c_void>(),
        length: 1,
        release: free,
    };
    // When it is dropped.
    let while_held = FREED.load(Ordering::SeqCst);
    drop(held);
    // Then the free ran once, and only at the drop.
    assert_eq!(while_held, before, "freed while held");
    assert_eq!(FREED.load(Ordering::SeqCst).saturating_sub(before), 1);
    Ok(())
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
