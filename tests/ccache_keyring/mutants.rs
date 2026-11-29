//! Survivor-driven keyring tests (todo 29): the store's type name.

use rskrb5_ng::ccache::{keyring::Keyring, stores::CredentialStore as _};

/// The built-in store reports the MIT type name.
#[test]
fn the_keyring_store_reports_its_type() {
    assert_eq!(Keyring::new().cache_type(), "KEYRING");
}
