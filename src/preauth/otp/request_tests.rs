//! The PIN and value staging of [`super::place_pin`].

use super::{PinMode, Policy, Response, Token, place_pin};
use crate::capacity_observer_tests::{assert_never_reallocated, forget};

/// A collected PIN and the value are staged in one block sized for both: a PIN
/// copied first into a block that the value then outgrows would be freed unerased.
///
/// The capacity after each write is the one the block was created with: the final capacity
/// alone cannot show it, a block of half the size that grows once ends at the same capacity.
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
    for (pin, value) in [("12345678", &b"4321"[..]), ("1", b"87654321"), ("12", b"")] {
        let response = Response::new(0, value.to_vec()).with_pin(pin.to_owned());
        let length = pin.len() + value.len();

        forget();
        let (combined, separate) = place_pin(&token, &response, &Policy::default())?;

        assert_eq!(separate, None);
        assert_eq!(combined.len(), length);
        assert_eq!(combined.get(..pin.len()), Some(pin.as_bytes()));
        assert_eq!(combined.get(pin.len()..), Some(value));
        assert_eq!(
            combined.capacity(),
            Vec::<u8>::with_capacity(length).capacity()
        );
        assert_never_reallocated("otp pin", pin, length);
    }
    Ok(())
}
