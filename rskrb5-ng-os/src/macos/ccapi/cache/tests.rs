//! Credential conversion and release against fake CCAPI memory.

use core::{
    num::TryFromIntError,
    ptr::{self, NonNull},
    sync::atomic::{AtomicUsize, Ordering},
};

use super::{Credentials, convert, data};
use crate::{
    error::Platform,
    macos::ccapi::{Code, CredentialsObject, CredentialsV5, Data, Release},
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
