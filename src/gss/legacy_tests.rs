//! The expiry boundary of [`super::expired`].

use core::time::Duration;
use std::time::UNIX_EPOCH;

use super::{Algorithm, CONFOUNDER_LEN, expired, staged};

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
/// the growth the padding forces.
#[test]
fn legacy_wrap_staging_is_sized_before_the_first_plaintext_byte() -> Result<(), super::Error> {
    for algorithm in [Algorithm::Des3, Algorithm::Rc4] {
        for length in 0..=17_usize {
            let message = vec![0x5A_u8; length];
            let pad = match algorithm {
                Algorithm::Des3 => 8 - (length & 7),
                Algorithm::Rc4 => 1,
            };
            let plain = staged(algorithm, &message)?;

            let body = CONFOUNDER_LEN + length;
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
