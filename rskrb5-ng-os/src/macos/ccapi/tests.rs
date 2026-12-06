//! The owners of CCAPI objects against fake objects: the release each makes.

use core::{
    ffi::{CStr, c_char},
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
};

use rskrb5_ng::error::Ccache;

use super::{
    CacheObject, Code, Context, ContextFunctions, ContextObject, IteratorFunctions, Object, Owned,
    Release, StringObject, next, owned,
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
    let default_name = context.default_name().err();
    let refusals = (
        context.open("API:x").err(),
        context.create("API:x", "user@EXAMPLE").err(),
        context.create_new().err(),
        context.names().err(),
    );
    // Then each is the failure -1.
    assert!(
        matches!(&default_name, Some(Ccache::Io(error))
            if error.get_ref().and_then(|inner| inner.downcast_ref::<Platform>()) == Some(&REFUSED)),
        "default_name: {default_name:?}"
    );
    assert_eq!(
        refusals,
        (Some(REFUSED), Some(REFUSED), Some(REFUSED), Some(REFUSED))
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

/// The function table of the fake `cc_string_d`: only `release`.
static STRING_TABLE: Release<StringObject> = Some(release_string);

/// The `release` of the fake strings: frees what [`hand_out`] allocated.
extern "C" fn release_string(object: *mut StringObject) -> Code {
    // SAFETY: `object` came from `Box::into_raw` in `hand_out` and is released once.
    #[expect(unsafe_code, reason = "freeing a fake CCAPI string")]
    drop(unsafe { Box::from_raw(object) });
    0
}

/// Answer a `get_default_ccache_name` call with the string `text`.
fn hand_out(text: &'static CStr, name: *mut *mut StringObject) -> Code {
    let object = Box::into_raw(Box::new(StringObject {
        data: text.as_ptr(),
        functions: ptr::from_ref(&STRING_TABLE),
    }));
    // SAFETY: `name` is the valid out pointer that `default_name` passes.
    #[expect(unsafe_code, reason = "writing the out parameter of a fake CCAPI call")]
    unsafe {
        name.write(object);
    }
    0
}

/// The default name CCAPI answers when the environment sets `KRB5CCNAME`.
extern "C" fn typed_default_name(
    _context: *mut ContextObject,
    name: *mut *mut StringObject,
) -> Code {
    hand_out(c"FILE:/tmp/krb5cc_501", name)
}

/// The default name CCAPI answers for its own primary cache.
extern "C" fn bare_default_name(
    _context: *mut ContextObject,
    name: *mut *mut StringObject,
) -> Code {
    hand_out(c"0A1B2C3D-E29E-4000-8000-000000000001", name)
}

/// A context table whose default name is `FILE:/tmp/krb5cc_501`.
static TYPED_NAME_CONTEXT: ContextFunctions = ContextFunctions {
    get_default_ccache_name: Some(typed_default_name),
    ..BARE_CONTEXT
};

/// A context table whose default name is a CCAPI cache name.
static BARE_NAME_CONTEXT: ContextFunctions = ContextFunctions {
    get_default_ccache_name: Some(bare_default_name),
    ..BARE_CONTEXT
};

/// A default name that carries a cache type is not a CCAPI cache name: the
/// context refuses it for every caller (`resolve("")`, `primary` and the
/// collection listing).
#[test]
fn a_typed_default_name_is_refused_by_the_context() -> Result<(), Platform> {
    // Given a fake context whose default name comes from the environment.
    let mut object = ContextObject {
        functions: ptr::from_ref(&TYPED_NAME_CONTEXT),
        vector_functions: ptr::null(),
    };
    let context: Context = owned(ptr::from_mut(&mut object))?;
    // When the default name is asked for.
    let refusal = context.default_name();
    // Then it is a missing cache that names it.
    assert!(
        matches!(&refusal, Err(Ccache::CacheNotFound { name }) if name == "FILE:/tmp/krb5cc_501"),
        "{refusal:?}"
    );
    Ok(())
}

/// A bare CCAPI cache name is the default name as it is.
#[test]
fn a_bare_default_name_is_passed_on() -> Result<(), Platform> {
    // Given a fake context whose default name is a CCAPI cache name.
    let mut object = ContextObject {
        functions: ptr::from_ref(&BARE_NAME_CONTEXT),
        vector_functions: ptr::null(),
    };
    let context: Context = owned(ptr::from_mut(&mut object))?;
    // When the default name is asked for.
    let name = context.default_name();
    // Then it is returned unchanged.
    assert!(
        matches!(&name, Ok(found) if found == "0A1B2C3D-E29E-4000-8000-000000000001"),
        "{name:?}"
    );
    Ok(())
}
