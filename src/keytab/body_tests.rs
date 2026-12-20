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

/// Assert that the block of `what`, `length` bytes long, has the capacity of one allocation of
/// that length, so that no term of the reservation that made it was too long.
///
/// # Panics
///
/// Panics, naming `what`, when the capacity is another one.
fn assert_exact_block(length: usize, capacity: usize, what: &str) {
    assert_eq!(
        capacity,
        Vec::<u8>::with_capacity(length).capacity(),
        "the block of {what} was not exact"
    );
}

/// The block `to_bytes` returns is exactly the bytes it writes.
///
/// It is so in a version 1 and a version 2 keytab, for none, one and three entries: a term of
/// its reservation that is one too long leaves a spare, never written capacity, and the pin of
/// the body above cannot see it. The entries of one keytab differ in shape, taken in rotation from
/// three, so that a reservation computed from the first, the widest or the last entry times the
/// count is not the sum of the bodies and leaves a block of another capacity.
#[test]
fn the_outer_block_is_exactly_the_bytes_it_writes() -> Result<(), Error> {
    let shapes = [
        ("R", &["u"][..], 1_usize),
        ("EXAMPLE.COM", &["host", "server.example.com"], 16),
        ("EXAMPLE.COM", &["a", "b", "c"], 32),
    ];
    for version in [2_u8, 1] {
        for count in [0_usize, 1, 3] {
            for rotation in 0..shapes.len() {
                let (mut keytab, name_type) = if version == 1 {
                    // A version 1 keytab stores no name type: a nonzero one is refused.
                    (Keytab::parse(&[5, 1])?, 0_i32)
                } else {
                    (Keytab::new(), 1_i32)
                };
                for &(realm, components, key) in shapes.iter().cycle().skip(rotation).take(count) {
                    keytab.entries_mut().push(Entry::new(
                        Principal::new(realm, name_type, components.iter().copied()),
                        1,
                        1,
                        EncryptionKey::new(18, vec![7; key]),
                        1,
                    ));
                }
                let bytes = keytab.to_bytes()?;
                assert_exact_block(
                    bytes.len(),
                    bytes.capacity(),
                    &format!("v{version} {count} entries rotated by {rotation}"),
                );
            }
        }
    }
    Ok(())
}
