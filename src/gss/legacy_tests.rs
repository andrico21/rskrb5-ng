//! The expiry boundary of [`super::expired`] and the staging of a legacy wrap and unwrap.

use core::{error::Error as StdError, time::Duration};
use std::time::UNIX_EPOCH;

use super::{Algorithm, CONFOUNDER_LEN, expired, staged, unwrap, wrap};
use crate::{
    capacity_observer_tests::{assert_never_reallocated, forget},
    gss::iov::tests::established,
    keytab::EncryptionKey,
    staging::tests::joins,
};

/// A context is expired only after its end instant: at the instant it is still usable.
/// The deltas are a millisecond because platform clocks are coarse: Windows `SystemTime` counts 100 ns.
#[test]
fn a_context_expires_after_its_end_instant_and_not_at_it() -> Result<(), &'static str> {
    let end = UNIX_EPOCH
        .checked_add(Duration::from_secs(1_700_000_000))
        .ok_or("an end instant beyond the system time range")?;
    let before = end
        .checked_sub(Duration::from_millis(1))
        .ok_or("an instant before the end")?;
    let after = end
        .checked_add(Duration::from_millis(1))
        .ok_or("an instant after the end")?;
    assert!(
        !expired(before, end),
        "expired a millisecond before its end"
    );
    assert!(!expired(end, end), "expired at its end instant");
    assert!(expired(after, end), "usable a millisecond after its end");
    Ok(())
}

/// The plaintext of a legacy wrap is staged in one block sized before the first byte.
///
/// A block that filled up after the message was copied would be freed unerased by
/// the growth the padding forces: no write outgrows the block it was created as.
#[test]
fn legacy_wrap_staging_is_sized_before_the_first_plaintext_byte() -> Result<(), super::Error> {
    for algorithm in [Algorithm::Des3, Algorithm::Rc4] {
        for length in 0..=17_usize {
            let message = vec![0x5A_u8; length];
            let pad = match algorithm {
                Algorithm::Des3 => 8 - (length & 7),
                Algorithm::Rc4 => 1,
            };
            forget();
            let plain = staged(algorithm, &message)?;

            let body = CONFOUNDER_LEN + length;
            assert_never_reallocated(
                "legacy staged",
                &format!("{algorithm:?} length {length}"),
                body + pad,
            );
            assert_eq!(plain.len(), body + pad, "{algorithm:?} length {length}");
            assert_eq!(
                plain.capacity(),
                Vec::<u8>::with_capacity(body + pad).capacity(),
                "{algorithm:?} length {length}"
            );
            assert_eq!(plain.get(CONFOUNDER_LEN..body), Some(message.as_slice()));
            assert!(
                plain
                    .iter()
                    .skip(body)
                    .all(|byte| usize::from(*byte) == pad),
                "{algorithm:?} length {length}"
            );
        }
    }
    Ok(())
}

/// Wrapping and unwrapping a legacy token each join the token header and the staged
/// plaintext in one zeroizing block of exactly their length.
///
/// The checksum is taken over that join. A plain `[..].concat()` there builds a `Vec`
/// that is freed unerased with the whole plaintext in it, and no other observer can see that.
#[test]
fn legacy_wrap_and_unwrap_join_their_plaintext_in_one_zeroizing_block()
-> Result<(), Box<dyn StdError>> {
    const HEAD_LEN: usize = 8;
    for (algorithm, key) in [
        (Algorithm::Des3, EncryptionKey::new(16, vec![0x33; 24])),
        (Algorithm::Rc4, EncryptionKey::new(23, vec![0x44; 16])),
    ] {
        for length in 0..=17_usize {
            let message = vec![0x5A_u8; length];
            let pad = match algorithm {
                Algorithm::Des3 => 8 - (length & 7),
                Algorithm::Rc4 => 1,
            };
            let joined = HEAD_LEN + CONFOUNDER_LEN + length + pad;
            let mut sender = established(true, key.clone())?;
            let mut receiver = established(false, key.clone())?;
            drop(joins());

            let token = wrap(&mut sender, (algorithm, key.clone()), &message, true)?;
            assert_eq!(
                joins(),
                [joined],
                "{algorithm:?} length {length}: wrap joined once"
            );

            let opened = unwrap(&mut receiver, (algorithm, key.clone()), &token)?;
            assert_eq!(opened.message(), message.as_slice());
            assert_eq!(
                joins(),
                [joined],
                "{algorithm:?} length {length}: unwrap joined once"
            );
        }
    }
    Ok(())
}
