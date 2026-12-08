//! The PIN and value staging of [`super::place_pin`].

use super::{PinMode, Policy, Response, Token, place_pin};

/// A collected PIN and the value are staged in one block sized for both: a PIN
/// copied first into a block that the value then outgrows would be freed unerased.
#[test]
fn a_collected_pin_is_staged_in_one_sized_block() -> Result<(), super::Error> {
    let token = Token {
        vendor: None,
        challenge: None,
        length: None,
        format: None,
        id: None,
        alg_id: None,
        pin: PinMode::Unspecified,
    };
    let response = Response::new(0, b"4321".to_vec()).with_pin("12345678".to_owned());

    let (combined, separate) = place_pin(&token, &response, &Policy::default())?;

    assert_eq!(separate, None);
    assert_eq!(combined.as_slice(), b"123456784321");
    assert_eq!(combined.capacity(), Vec::<u8>::with_capacity(12).capacity());
    Ok(())
}
