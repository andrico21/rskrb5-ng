//! The owners of CCAPI objects against fake objects: the release each makes.

use core::{
    ffi::c_char,
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
};

use super::{
    CacheObject, Code, Context, ContextFunctions, ContextObject, IteratorFunctions, Object, Owned,
    Release, next, owned,
};
use crate::error::Platform;

/// The CCAPI failure -1 that every refusal of this module is.
const REFUSED: Platform = Platform::Ccapi { code: -1_i32 };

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

/// A context table with no function slot filled.
static BARE_CONTEXT: ContextFunctions = ContextFunctions {
    release: None,
    get_change_time: None,
    get_default_ccache_name: None,
    open_ccache: None,
    open_default_ccache: None,
    create_ccache: None,
    create_default_ccache: None,
    create_new_ccache: None,
    new_ccache_iterator: None,
};

/// The `create_ccache` of the fake context: a distinctive code, so that a
/// call that reached it shows as a failure other than -1.
extern "C" fn create_ccache(
    _context: *mut ContextObject,
    _name: *const c_char,
    _version: u32,
    _principal: *const c_char,
    _cache: *mut *mut CacheObject,
) -> Code {
    7_i32
}

/// A context table that has only `create_ccache`.
static CREATING_CONTEXT: ContextFunctions = ContextFunctions {
    create_ccache: Some(create_ccache),
    ..BARE_CONTEXT
};

/// An iterator table with no function slot filled.
static BARE_ITERATOR: IteratorFunctions<CacheObject> = IteratorFunctions {
    release: None,
    next: None,
};

/// A null object pointer is the failure -1, not another code.
#[test]
fn a_null_object_is_refused() {
    assert_eq!(owned::<Table>(ptr::null_mut()).err(), Some(REFUSED));
}

/// An object whose function table pointer is null has no table: the failure -1.
#[test]
fn an_object_without_a_function_table_is_refused() -> Result<(), Platform> {
    // Given a fake object with a null table pointer.
    let mut object = Object::<Table> {
        functions: ptr::null(),
        vector_functions: ptr::null(),
    };
    // When it is owned and its table is asked for.
    let held = owned(ptr::from_mut(&mut object))?;
    // Then the table is refused.
    assert_eq!(held.table().err(), Some(REFUSED));
    Ok(())
}

/// A context calls through function slots; an empty slot is the failure -1
/// for each call that needs it.
#[test]
fn a_context_without_the_function_slots_is_refused() -> Result<(), Platform> {
    // Given a fake context whose table has no slot filled.
    let mut object = ContextObject {
        functions: ptr::from_ref(&BARE_CONTEXT),
        vector_functions: ptr::null(),
    };
    let context: Context = owned(ptr::from_mut(&mut object))?;
    // When each call that goes through a slot is made.
    let refusals = (
        context.default_name().err(),
        context.open("API:x").err(),
        context.create("API:x", "user@EXAMPLE").err(),
        context.create_new().err(),
        context.names().err(),
    );
    // Then each is the failure -1.
    assert_eq!(
        refusals,
        (
            Some(REFUSED),
            Some(REFUSED),
            Some(REFUSED),
            Some(REFUSED),
            Some(REFUSED)
        )
    );
    Ok(())
}

/// A principal with a NUL byte cannot be passed to CCAPI: the failure -1,
/// before `create_ccache` is called.
#[test]
fn a_principal_with_a_nul_byte_is_refused() -> Result<(), Platform> {
    // Given a fake context that has a `create_ccache`.
    let mut object = ContextObject {
        functions: ptr::from_ref(&CREATING_CONTEXT),
        vector_functions: ptr::null(),
    };
    let context: Context = owned(ptr::from_mut(&mut object))?;
    // When a cache is created with a principal that holds a NUL byte.
    let refused = context.create("API:x", "us\0er@EXAMPLE");
    // Then the failure is -1, not the code the fake would have answered.
    assert_eq!(refused.err(), Some(REFUSED));
    Ok(())
}

/// An iterator with no `next` slot is the failure -1.
#[test]
fn an_iterator_without_a_next_slot_is_refused() -> Result<(), Platform> {
    // Given a fake iterator whose table has no slot filled.
    let mut object = Object {
        functions: ptr::from_ref(&BARE_ITERATOR),
        vector_functions: ptr::null(),
    };
    let iterator: Owned<IteratorFunctions<CacheObject>> = owned(ptr::from_mut(&mut object))?;
    // When its next element is asked for.
    // Then the call is refused.
    assert_eq!(next(&iterator).err(), Some(REFUSED));
    Ok(())
}
