//! The plaintext staging of a sealed session ([`super::staged`]).

use super::{Fields, MAGIC, staged};
use crate::{error::HttpSession as Error, service::Principal};

/// The plaintext is staged in one block sized for the fields and every name part:
/// a block that filled up while the principal was being copied would be freed
/// unerased by the growth.
#[test]
fn session_staging_is_sized_before_the_first_plaintext_byte() -> Result<(), Error> {
    let fields = Fields {
        id: [7; 16],
        generation: 1,
        issued: 2,
        expires: 3,
    };
    let components = vec!["c".repeat(255); 8];
    let principal = Principal::new("R".repeat(255), 1, components);

    let plain = staged(&principal, &fields)?;

    let total = MAGIC.len() + 1 + 16 + 4 + 8 + 8 + 4 + (2 + 255) + 1 + 8 * (2 + 255);
    assert_eq!(plain.len(), total);
    assert_eq!(plain.capacity(), Vec::<u8>::with_capacity(total).capacity());
    Ok(())
}
