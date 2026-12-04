//! The expiry boundary of [`super::expired`].

use core::time::Duration;
use std::time::UNIX_EPOCH;

use super::expired;

/// A context is expired only after its end instant: at the instant it is still usable.
#[test]
fn a_context_expires_after_its_end_instant_and_not_at_it() -> Result<(), &'static str> {
    let end = UNIX_EPOCH
        .checked_add(Duration::from_secs(1_700_000_000))
        .ok_or("an end instant beyond the system time range")?;
    let before = end
        .checked_sub(Duration::from_nanos(1))
        .ok_or("an instant before the end")?;
    let after = end
        .checked_add(Duration::from_nanos(1))
        .ok_or("an instant after the end")?;
    assert!(!expired(before, end), "expired a nanosecond before its end");
    assert!(!expired(end, end), "expired at its end instant");
    assert!(expired(after, end), "usable a nanosecond after its end");
    Ok(())
}
