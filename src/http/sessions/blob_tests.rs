//! The plaintext staging of a sealed session ([`super::staged`]).

use super::{Fields, MAGIC, open, seal, staged};
use crate::{error::HttpSession as Error, gss::TransferKey, service::Principal};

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

/// A sealed session opens, under its own key only, to what was sealed.
#[test]
fn a_sealed_session_opens_to_what_was_sealed() -> Result<(), Error> {
    let key = TransferKey::new([9; 32]);
    let fields = Fields {
        id: [7; 16],
        generation: 4,
        issued: 5,
        expires: 6,
    };
    let principal = Principal::new("EXAMPLE.COM".to_owned(), 1, vec!["alice".to_owned()]);

    let value = seal(&key, &principal, &fields)?;
    let (opened, named) = open(&key, &value)?;

    assert_eq!(
        (opened.id, opened.generation, opened.issued, opened.expires),
        (fields.id, fields.generation, fields.issued, fields.expires)
    );
    assert_eq!(named, principal);
    assert!(matches!(
        open(&TransferKey::new([8; 32]), &value),
        Err(Error::Unauthentic)
    ));
    Ok(())
}
