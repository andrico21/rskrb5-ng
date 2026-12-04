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
    use core::{cell::Cell, error::Error};

    use crypto_bigint::{U64, U2048};

    use super::super::{MODP_2048, modp, modp_agree};
    use crate::error::Pkinit;

    std::thread_local! {
        /// The draws the staged generator has answered on this test thread.
        static DRAWS: Cell<usize> = const { Cell::new(0) };
    }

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

    /// A draw below 2, or above `q - 2`, is redrawn: the exponent is the first draw in `[2, q - 2]`.
    ///
    /// The generator answers 0, 1, an all-ones draw (top bit cleared, so `2^2047 - 1`, above
    /// `q - 2` of the 2048-bit prime) and only then a draw in range.
    #[test]
    fn a_draw_outside_two_to_q_minus_two_is_redrawn() -> Result<(), Box<dyn Error>> {
        DRAWS.with(|draws| draws.set(0));
        let (secret, _public) = modp::<{ U2048::LIMBS }>(&MODP_2048, |draw| {
            let stage = DRAWS.with(|draws| {
                let stage = draws.get();
                draws.set(stage.saturating_add(1));
                stage
            });
            match stage {
                0 => draw.fill(0x00),
                1 => {
                    draw.fill(0x00);
                    if let Some(last) = draw.last_mut() {
                        *last = 0x01;
                    }
                }
                2 => draw.fill(0xff),
                _ => draw.fill(0x01),
            }
            Ok(())
        })?;
        assert_eq!(
            DRAWS.with(Cell::get),
            4,
            "the out-of-range draws were not all redrawn"
        );
        let bytes = secret.to_be_bytes();
        assert_eq!(
            bytes.as_ref(),
            vec![0x01_u8; bytes.as_ref().len()].as_slice()
        );
        Ok(())
    }

    /// The peer value `p - 2` is admitted when it has order `q` (a prime `p = 1 mod 8`, where
    /// `(-2)^q = 1`): the range check refuses only `1` and `p - 1`.
    ///
    /// For `p = 17` and the secret 3, the agreement is `15^3 = 9 mod 17`.
    #[test]
    fn the_peer_value_p_minus_two_is_in_range() -> Result<(), Pkinit> {
        let prime = 17_u64.to_be_bytes();
        let shared = modp_agree::<{ U64::LIMBS }>(&prime, &[3], &[0x02, 0x01, 0x0f])?;
        assert_eq!(shared.as_slice(), 9_u64.to_be_bytes().as_slice());
        Ok(())
    }
}
