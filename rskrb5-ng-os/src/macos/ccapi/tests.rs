//! The owners of CCAPI objects against fake objects: the release each makes.

use core::{
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
};

use super::{Code, Object, Release, owned};
use crate::error::Platform;

/// How often [`release`] ran.
static RELEASED: AtomicUsize = AtomicUsize::new(0);

/// A function table that holds only `release`.
#[repr(C)]
struct Table {
    /// `release`, the first slot of every table an [`Owned`](super::Owned) wraps.
    release: Release<Object<Self>>,
}

/// The `release` of the fake objects: counts its calls.
extern "C" fn release(_object: *mut Object<Table>) -> Code {
    let _previous: usize = RELEASED.fetch_add(1, Ordering::SeqCst);
    0
}

/// The function table of the fake objects.
static TABLE: Table = Table {
    release: Some(release),
};

/// An owned object is released once, when it is dropped, through the first
/// slot of its function table.
#[test]
fn an_owned_object_is_released_once_when_dropped() -> Result<(), Platform> {
    // Given a fake object with a counting release.
    let before = RELEASED.load(Ordering::SeqCst);
    let mut object = Object {
        functions: ptr::from_ref(&TABLE),
        vector_functions: ptr::null(),
    };
    // When it is owned, and then dropped.
    let held = owned(ptr::from_mut(&mut object))?;
    let while_held = RELEASED.load(Ordering::SeqCst);
    drop(held);
    // Then the release ran once, and only at the drop.
    assert_eq!(while_held, before, "released while held");
    assert_eq!(RELEASED.load(Ordering::SeqCst).saturating_sub(before), 1);
    Ok(())
}
