//! The private exponent of a MODP key ([`super::modp`]).

/// What the draw of the exponent keeps of the random bytes.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;

    use crypto_bigint::U2048;

    use super::super::{MODP_2048, modp};

    /// The exponent is the random draw with its top bit cleared.
    ///
    /// Nothing else of the draw changes: a draw whose top byte is `0xab` gives an exponent whose
    /// top byte is `0x2b` and whose other bytes are the draw's. The sampler never turns the top
    /// byte into `0x7f`, which would leave 7 bits of a 2048-bit exponent constant.
    #[test]
    fn the_exponent_keeps_the_random_bytes_below_the_top_bit() -> Result<(), Box<dyn Error>> {
        let (secret, _public) = modp::<{ U2048::LIMBS }>(&MODP_2048, |draw| {
            draw.fill(0x01);
            if let Some(top) = draw.first_mut() {
                *top = 0xab;
            }
            Ok(())
        })?;
        let bytes = secret.to_be_bytes();
        let mut expected = vec![0x01_u8; bytes.as_ref().len()];
        if let Some(top) = expected.first_mut() {
            *top = 0x2b;
        }
        assert_eq!(bytes.as_ref(), expected.as_slice());
        Ok(())
    }
}
