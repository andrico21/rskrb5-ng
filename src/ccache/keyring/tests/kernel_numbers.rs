//! The numbers the kernel knows the keyring operands by.

use keyutils_raw::{
    KEY_SPEC_PROCESS_KEYRING, KEY_SPEC_SESSION_KEYRING, KEY_SPEC_THREAD_KEYRING,
    KEY_SPEC_USER_KEYRING, KEY_SPEC_USER_SESSION_KEYRING,
};

use crate::ccache::keyring::backend::{Ring, Serial};

/// Each special keyring is the negative `KEY_SPEC_*` number of `keyutils.h` that `keyctl(2)`
/// takes, as `keyutils-raw` carries them from the header, and a key is its own serial number.
///
/// No kernel test sees a wrong number for the user session keyring when the process's
/// session keyring is not the user's: both operands then name the session keyring.
#[test]
fn operands_are_the_numbers_of_keyutils_h() {
    for (ring, spec) in [
        (Ring::Thread, KEY_SPEC_THREAD_KEYRING),
        (Ring::Process, KEY_SPEC_PROCESS_KEYRING),
        (Ring::Session, KEY_SPEC_SESSION_KEYRING),
        (Ring::User, KEY_SPEC_USER_KEYRING),
        (Ring::UserSession, KEY_SPEC_USER_SESSION_KEYRING),
    ] {
        assert_eq!(ring.raw(), spec.get(), "{ring:?}");
    }
    for number in [1, 42, i32::MAX] {
        let serial = Serial::new(number);
        assert_eq!(
            serial.map(|serial| Ring::Key(serial).raw()),
            Some(number),
            "a key is its serial number"
        );
    }
}
