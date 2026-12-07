//! A peer-sized ASN.1 INTEGER for tests that bound the text of an error.
//!
//! A decoder error that quotes a rejected INTEGER must not grow with the INTEGER:
//! the value is attacker-chosen and base-10 conversion of it is not linear.

use core::error::Error;

use rasn::{der, types::Integer};

/// Octets of INTEGER content in a value the tests treat as hostile.
pub(crate) const WIDE_OCTETS: usize = 0x0001_0000;

/// Longest text a test accepts for a quoted INTEGER of any width.
pub(crate) const MAX_INTEGER_TEXT: usize = 64;

/// A positive INTEGER with `WIDE_OCTETS` content octets (a leading `1`, then zeros).
///
/// # Errors
///
/// Returns the decoder error if rasn refuses the DER INTEGER.
pub(crate) fn wide_integer() -> Result<Integer, Box<dyn Error>> {
    let mut wire = vec![0x02, 0x83, 0x01, 0x00, 0x00, 0x01];
    wire.resize(5 + WIDE_OCTETS, 0);
    Ok(der::decode::<Integer>(&wire)?)
}
