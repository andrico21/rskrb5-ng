//! Credential conversion and release against fake CCAPI memory.

use core::{
    cell::Cell,
    num::TryFromIntError,
    ptr::{self, NonNull},
    sync::atomic::{AtomicUsize, Ordering},
};

use rskrb5_ng::ccache::{Credential, CredentialTimes, EncryptionKey, Principal};

use super::{Credentials, convert, data, data_bytes, principal};
use crate::{
    error::Platform,
    macos::ccapi::{
        CREDENTIALS_V5, Cache, CacheFunctions, CacheObject, Code, CredentialsObject,
        CredentialsUnion, CredentialsV5, Data, IteratorFunctions, IteratorObject, Release, owned,
    },
};

/// How often [`release`] ran.
static RELEASED: AtomicUsize = AtomicUsize::new(0);

/// The `release` of the fake credentials objects: counts its calls.
extern "C" fn release(_object: *mut CredentialsObject) -> Code {
    let _previous: usize = RELEASED.fetch_add(1, Ordering::SeqCst);
    0
}

/// The function table of the fake credentials objects.
static TABLE: Release<CredentialsObject> = Some(release);

/// A `cc_data` with no bytes.
const EMPTY: Data = Data {
    kind: 0,
    length: 0,
    bytes: ptr::null_mut(),
};

/// Credentials of which only the key type, and the address list, are set.
fn credentials(key_type: u32, addresses: *mut *mut Data) -> CredentialsV5 {
    CredentialsV5 {
        client: ptr::null_mut(),
        server: ptr::null_mut(),
        keyblock: Data {
            kind: key_type,
            ..EMPTY
        },
        authtime: 0,
        starttime: 0,
        endtime: 0,
        renew_till: 0,
        is_skey: 0,
        ticket_flags: 0,
        addresses,
        ticket: EMPTY,
        second_ticket: EMPTY,
        authdata: ptr::null_mut(),
    }
}

/// The CCAPI failure -1 that every refusal of this module is.
const REFUSED: Platform = Platform::Ccapi { code: -1_i32 };

/// How often the release ran while a fake credentials object was held, and
/// how often by the moment after it was dropped.
fn releases_around_a_drop() -> (usize, usize) {
    let before = RELEASED.load(Ordering::SeqCst);
    let mut object = CredentialsObject {
        data: ptr::null(),
        functions: ptr::from_ref(&TABLE),
    };
    let held = Credentials(NonNull::from(&mut object));
    let while_held = RELEASED.load(Ordering::SeqCst).saturating_sub(before);
    drop(held);
    let after = RELEASED.load(Ordering::SeqCst).saturating_sub(before);
    (while_held, after)
}

/// The failure of converting credentials whose address list holds one entry
/// of type `kind`.
fn refusal_of_address_type(kind: u32) -> Option<Platform> {
    let mut entry = Data { kind, ..EMPTY };
    let mut list = [ptr::from_mut(&mut entry), ptr::null_mut()];
    convert(credentials(0, list.as_mut_ptr())).err()
}

/// A credentials object is released once, when it is dropped, not before.
#[test]
fn a_credentials_object_is_released_once_when_dropped() {
    assert_eq!(
        releases_around_a_drop(),
        (0, 1),
        "releases while held, then"
    );
}

/// A key type that does not fit an `i32` is the failure -1, not another code.
#[test]
fn a_key_type_above_i32_max_is_refused() {
    assert_eq!(
        convert(credentials(0x8000_0000, ptr::null_mut())).err(),
        Some(REFUSED)
    );
}

/// An address type that does not fit an `i16` is the failure -1, not another code.
#[test]
fn an_address_type_above_i16_max_is_refused() {
    assert_eq!(refusal_of_address_type(0x8000), Some(REFUSED));
}

/// A field of 4 GiB or more cannot be described to CCAPI: the failure -1.
#[test]
fn a_field_of_four_gibibytes_is_refused() -> Result<(), TryFromIntError> {
    // Given a zero-filled buffer one byte past `u32::MAX` (the pages are
    // mapped on first use, and nothing reads them).
    let length = usize::try_from(u64::from(u32::MAX).saturating_add(1))?;
    let big = vec![0_u8; length];
    // When it is described as a `cc_data`.
    let refused = data(0, &big);
    // Then it is refused.
    assert_eq!(refused.err(), Some(REFUSED));
    Ok(())
}

/// The failure of converting credentials whose authorization-data list holds one entry of type
/// `kind`.
fn refusal_of_authorization_data_type(kind: u32) -> Option<Platform> {
    let mut entry = Data { kind, ..EMPTY };
    let mut list = [ptr::from_mut(&mut entry), ptr::null_mut()];
    let mut value = credentials(0, ptr::null_mut());
    value.authdata = list.as_mut_ptr();
    convert(value).err()
}

/// An authorization-data type that does not fit an `i32` is the failure -1, not another code.
#[test]
fn an_authorization_data_type_above_i32_max_is_refused() {
    assert_eq!(
        refusal_of_authorization_data_type(0x8000_0000),
        Some(REFUSED)
    );
}

/// A `cc_data` that promises bytes and points to none is the failure -1, not another code.
#[test]
fn a_data_with_a_length_and_no_bytes_is_refused() {
    let promised = Data { length: 1, ..EMPTY };
    assert_eq!(data_bytes(promised).err(), Some(REFUSED));
}

/// A null principal text is the failure -1, not another code.
#[test]
fn a_null_principal_text_is_refused() {
    assert_eq!(principal(ptr::null_mut()).err(), Some(REFUSED));
}

/// The function table of the fake credentials objects that release nothing.
static KEPT: Release<CredentialsObject> = None;

/// The failure of reading the credentials of a fake object whose `data` is `wrapped`.
fn refusal_of_credentials(wrapped: *const CredentialsUnion) -> Option<Platform> {
    let mut object = CredentialsObject {
        data: wrapped,
        functions: ptr::from_ref(&KEPT),
    };
    Credentials(NonNull::from(&mut object)).credential().err()
}

/// A credentials object with no data is the failure -1, not another code.
#[test]
fn a_credentials_object_without_data_is_refused() {
    assert_eq!(refusal_of_credentials(ptr::null()), Some(REFUSED));
}

/// The version after CCAPI version 5.
const NEXT_VERSION: u32 = CREDENTIALS_V5.saturating_add(1);

/// No version 5 credentials.
const NO_CREDENTIALS_V5: *mut CredentialsV5 = ptr::null_mut();

/// A credentials object that is not CCAPI version 5, or holds no v5 credentials, is the failure
/// -1, not another code.
#[test]
fn credentials_that_are_not_version_five_are_refused() {
    for version in [CREDENTIALS_V5, NEXT_VERSION] {
        let wrapped = CredentialsUnion {
            version,
            credentials_v5: NO_CREDENTIALS_V5,
        };
        assert_eq!(
            refusal_of_credentials(ptr::from_ref(&wrapped)),
            Some(REFUSED),
            "version {version}"
        );
    }
}

/// A cache function table with no function in any slot.
const NO_FUNCTIONS: CacheFunctions = CacheFunctions {
    release: None,
    destroy: None,
    set_default: None,
    get_credentials_version: None,
    get_name: None,
    get_principal: None,
    set_principal: None,
    store_credentials: None,
    remove_credentials: None,
    new_credentials_iterator: None,
};

/// A fake credentials iterator and its item, as the fake functions of this module hand them out.
#[derive(Clone, Copy, Debug)]
struct Fake {
    /// The iterator `new_iterator` returns.
    iterator: *mut IteratorObject<CredentialsObject>,
    /// The item `next_item` returns; null for an iterator that yields a null item.
    item: *mut CredentialsObject,
}

std::thread_local! {
    /// What the fake cache functions of this test hand out.
    static FAKE: Cell<Fake> = const {
        Cell::new(Fake { iterator: ptr::null_mut(), item: ptr::null_mut() })
    };
}

/// `new_credentials_iterator` of the fake caches: the fake iterator.
extern "C" fn new_iterator(
    _cache: *mut CacheObject,
    out: *mut *mut IteratorObject<CredentialsObject>,
) -> Code {
    let Fake { iterator, item: _ } = FAKE.get();
    // SAFETY: `out` is the valid out pointer that `Cache::credentials` passes.
    #[expect(unsafe_code, reason = "writing a CCAPI out parameter")]
    unsafe {
        *out = iterator;
    }
    0
}

/// `next` of the fake iterator: the fake item, then the end of the iteration.
extern "C" fn next_item(
    _iterator: *mut IteratorObject<CredentialsObject>,
    out: *mut *mut CredentialsObject,
) -> Code {
    let Fake { iterator: _, item } = FAKE.get();
    // SAFETY: `out` is the valid out pointer that `next` passes.
    #[expect(unsafe_code, reason = "writing a CCAPI out parameter")]
    unsafe {
        *out = item;
    }
    0
}

/// The function table of the fake iterator: nothing to release.
static ITERATOR_FUNCTIONS: IteratorFunctions<CredentialsObject> = IteratorFunctions {
    release: None,
    next: Some(next_item),
};

/// A cache whose only function is `new_credentials_iterator`.
const ITERATING: CacheFunctions = CacheFunctions {
    new_credentials_iterator: Some(new_iterator),
    ..NO_FUNCTIONS
};

/// What `ask` answers about a fake cache with the function table `table`.
fn ask_cache<T, F>(table: &CacheFunctions, ask: F) -> Result<T, Platform>
where
    F: FnOnce(Cache) -> T,
{
    let mut object = CacheObject {
        functions: ptr::from_ref(table),
        vector_functions: ptr::null(),
    };
    Ok(ask(owned(ptr::from_mut(&mut object))?))
}

/// A credential to store.
fn stored_credential() -> Credential {
    Credential::new(
        Principal::new("EXAMPLE.COM", 1, vec!["alice".to_owned()]),
        Principal::new(
            "EXAMPLE.COM",
            2,
            vec!["krbtgt".to_owned(), "EXAMPLE.COM".to_owned()],
        ),
        EncryptionKey::new(17, vec![0; 16]),
        CredentialTimes::default(),
        [0; 4],
        Vec::<u8>::new().into(),
    )
}

/// A cache without `get_name` refuses its name with the failure -1, not another code.
#[test]
fn a_cache_without_get_name_is_refused() -> Result<(), Platform> {
    let refused = ask_cache(&NO_FUNCTIONS, |cache| cache.name().err())?;
    assert_eq!(refused, Some(REFUSED));
    Ok(())
}

/// A cache without `get_principal` refuses its principal with the failure -1, not another code.
#[test]
fn a_cache_without_get_principal_is_refused() -> Result<(), Platform> {
    let refused = ask_cache(&NO_FUNCTIONS, |cache| cache.principal().err())?;
    assert_eq!(refused, Some(REFUSED));
    Ok(())
}

/// A cache without `set_default` refuses to become the default with the failure -1, not another
/// code.
#[test]
fn a_cache_without_set_default_is_refused() -> Result<(), Platform> {
    let refused = ask_cache(&NO_FUNCTIONS, |cache| cache.set_default().err())?;
    assert_eq!(refused, Some(REFUSED));
    Ok(())
}

/// A cache without `destroy` refuses to be destroyed with the failure -1, not another code.
#[test]
fn a_cache_without_destroy_is_refused() -> Result<(), Platform> {
    let refused = ask_cache(&NO_FUNCTIONS, |cache| cache.destroy().err())?;
    assert_eq!(refused, Some(REFUSED));
    Ok(())
}

/// A cache without `store_credentials` refuses a credential with the failure -1, not another
/// code.
#[test]
fn a_cache_without_store_credentials_is_refused() -> Result<(), Platform> {
    let refused = ask_cache(&NO_FUNCTIONS, |cache| {
        cache.store(&stored_credential()).err()
    })?;
    assert_eq!(refused, Some(REFUSED));
    Ok(())
}

/// A cache without `new_credentials_iterator` refuses to list its credentials with the failure
/// -1, not another code.
#[test]
fn a_cache_without_a_credentials_iterator_is_refused() -> Result<(), Platform> {
    let refused = ask_cache(&NO_FUNCTIONS, |cache| cache.credentials(|_| true).err())?;
    assert_eq!(refused, Some(REFUSED));
    Ok(())
}

/// An iterator that yields a null credentials object is the failure -1, not another code.
#[test]
fn an_iterator_that_yields_a_null_credentials_object_is_refused() -> Result<(), Platform> {
    let mut iterator = IteratorObject::<CredentialsObject> {
        functions: ptr::from_ref(&ITERATOR_FUNCTIONS),
        vector_functions: ptr::null(),
    };
    FAKE.set(Fake {
        iterator: ptr::from_mut(&mut iterator),
        item: ptr::null_mut(),
    });
    let refused = ask_cache(&ITERATING, |cache| cache.credentials(|_| true).err());
    FAKE.set(Fake {
        iterator: ptr::null_mut(),
        item: ptr::null_mut(),
    });
    assert_eq!(refused?, Some(REFUSED));
    Ok(())
}

/// A cache without `remove_credentials` cannot drop a credential the caller does not keep: the
/// failure -1, not another code.
#[test]
fn a_cache_without_remove_credentials_is_refused() -> Result<(), Platform> {
    let mut v5 = credentials(0, ptr::null_mut());
    v5.client = c"alice@EXAMPLE.COM".as_ptr().cast_mut();
    v5.server = c"krbtgt/EXAMPLE.COM@EXAMPLE.COM".as_ptr().cast_mut();
    let wrapped = CredentialsUnion {
        version: CREDENTIALS_V5,
        credentials_v5: &raw mut v5,
    };
    let mut item = CredentialsObject {
        data: ptr::from_ref(&wrapped),
        functions: ptr::from_ref(&KEPT),
    };
    let mut iterator = IteratorObject::<CredentialsObject> {
        functions: ptr::from_ref(&ITERATOR_FUNCTIONS),
        vector_functions: ptr::null(),
    };
    FAKE.set(Fake {
        iterator: ptr::from_mut(&mut iterator),
        item: ptr::from_mut(&mut item),
    });
    let refused = ask_cache(&ITERATING, |cache| cache.credentials(|_| false).err());
    FAKE.set(Fake {
        iterator: ptr::null_mut(),
        item: ptr::null_mut(),
    });
    assert_eq!(refused?, Some(REFUSED));
    Ok(())
}
