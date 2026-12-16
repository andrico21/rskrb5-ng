//! The staging of the body of a keytab entry.
//!
//! A body holds the key: a block that a write outgrows would be freed with a prefix of it,
//! unerased, and the final capacity alone cannot show that.

use super::{EncryptionKey, Entry, Keytab, Principal};
use crate::{
    capacity_observer_tests::{assert_never_reallocated, forget},
    error::Keytab as Error,
};

/// The body of an entry is staged in a block of exactly its length, in a version 1 and a
/// version 2 keytab.
#[test]
fn an_entry_body_is_never_reallocated() -> Result<(), Error> {
    let header = 2 + 4;
    for version in [2_u8, 1] {
        for (realm, components, key) in [
            ("R", &["u"][..], 1_usize),
            ("EXAMPLE.COM", &["host", "server.example.com"], 16),
            ("EXAMPLE.COM", &["a", "b", "c"], 32),
        ] {
            let (mut keytab, name_type) = if version == 1 {
                // A version 1 keytab stores no name type: a nonzero one is refused.
                (Keytab::parse(&[5, 1])?, 0_i32)
            } else {
                (Keytab::new(), 1_i32)
            };
            keytab.entries_mut().push(Entry::new(
                Principal::new(realm, name_type, components.iter().copied()),
                1,
                1,
                EncryptionKey::new(18, vec![7; key]),
                1,
            ));
            forget();
            let bytes = keytab.to_bytes()?;
            assert_never_reallocated(
                "keytab entry body",
                &format!("v{} {realm} {components:?} key {key}", keytab.version()),
                bytes.len() - header,
            );
        }
    }
    Ok(())
}
