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
    assert_eq!(Ring::Thread.raw(), KEY_SPEC_THREAD_KEYRING.get(), "thread");
    assert_eq!(
        Ring::Process.raw(),
        KEY_SPEC_PROCESS_KEYRING.get(),
        "process"
    );
    assert_eq!(
        Ring::Session.raw(),
        KEY_SPEC_SESSION_KEYRING.get(),
        "session"
    );
    assert_eq!(Ring::User.raw(), KEY_SPEC_USER_KEYRING.get(), "user");
    assert_eq!(
        Ring::UserSession.raw(),
        KEY_SPEC_USER_SESSION_KEYRING.get(),
        "user session"
    );
    assert_eq!(
        Serial::new(42_i32).map(|serial| Ring::Key(serial).raw()),
        Some(42_i32),
        "a key is its serial number"
    );
}
