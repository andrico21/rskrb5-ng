//! The CCAPI helpers and the error mapping, checked without a framework call.

use core::{
    ffi::c_char,
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
};

use rskrb5_ng::{ccache::stores::CredentialStore as _, error::Ccache as Error};

use crate::{
    error::Platform,
    macos::{
        ApiStore, api_error,
        ccapi::{CACHE_NOT_FOUND, Release, StringObject, check, take_string},
    },
};

/// How often [`release`] ran.
static RELEASED: AtomicUsize = AtomicUsize::new(0);

/// The `release` of the fake strings: counts its calls.
extern "C" fn release(_string: *mut StringObject) -> i32 {
    let _previous: usize = RELEASED.fetch_add(1, Ordering::SeqCst);
    0
}

/// The function table of the fake strings.
static TABLE: Release<StringObject> = Some(release);

/// A `cc_string_d` with the layout of `CredentialsCache.h`.
#[repr(C)]
struct FakeString {
    /// The text.
    data: *const c_char,
    /// The function table.
    functions: *const Release<StringObject>,
}

/// Take the text of a fake string holding `data`.
fn take(data: *const c_char) -> Result<String, Platform> {
    let mut fake = FakeString {
        data,
        functions: ptr::from_ref(&TABLE),
    };
    take_string(ptr::from_mut(&mut fake).cast::<StringObject>())
}

/// A string's text is taken and the string released once; a null string,
/// a null text and text that is not UTF-8 are the CCAPI failure -1.
#[test]
fn strings_are_taken_and_released() -> Result<(), Platform> {
    // Given the release count.
    let before = RELEASED.load(Ordering::SeqCst);
    // When a text, a null text, a non-UTF-8 text and a null string are taken.
    let text = take(c"API:x".as_ptr())?;
    let null_text = take(ptr::null());
    let bad = take(c"\xff".as_ptr());
    let null_string = take_string(ptr::null_mut());
    // Then only the text is read, and each existing string was released.
    let failure = Err(Platform::Ccapi { code: -1_i32 });
    assert_eq!(text, "API:x");
    assert_eq!(
        (null_text, bad, null_string),
        (failure.clone(), failure.clone(), failure)
    );
    assert_eq!(RELEASED.load(Ordering::SeqCst).saturating_sub(before), 3);
    Ok(())
}

/// Only a nonzero CCAPI code is a failure, and only `ccErrCCacheNotFound`
/// is a missing cache.
#[test]
fn codes_and_missing_caches() -> Result<(), Error> {
    // Given success, a missing cache and another failure.
    // When they are checked and mapped.
    let missing = api_error(
        "API:gone",
        Platform::Ccapi {
            code: CACHE_NOT_FOUND,
        },
    );
    let other = api_error("API:gone", Platform::Ccapi { code: 5_i32 });
    // Then only the nonzero codes fail and only 224 is CacheNotFound.
    check(0_i32)?;
    assert_eq!(check(5_i32), Err(Platform::Ccapi { code: 5_i32 }));
    assert!(
        matches!(&missing, Error::CacheNotFound { name } if name == "API:gone"),
        "{missing}"
    );
    assert!(matches!(other, Error::Io(_)), "{other}");
    Ok(())
}

/// The collection of the `API` store is named `API:`.
#[test]
fn the_collection_is_api() -> Result<(), Error> {
    // Given the store's collection.
    // When it is named.
    // Then it is the type prefix alone.
    assert_eq!(ApiStore.collection("")?.name(), "API:");
    Ok(())
}
