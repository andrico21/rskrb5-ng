//! The random part of a unique cache name ([`super::unique_name_from`]).

/// The draw of the eight letters and digits.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;

    use super::super::unique_name_from;
    use crate::ccache::keyring::residual::UNIQUE_PREFIX;

    /// The bytes 248 to 255 are drawn again.
    ///
    /// A byte picks a character as its remainder modulo 62, so only the bytes below 248, the
    /// largest multiple of 62 below 256, are used; the first accepted byte (1, the letter `B`)
    /// starts the name.
    #[test]
    fn bytes_of_the_biased_tail_are_drawn_again() -> Result<(), Box<dyn Error>> {
        let mut draws = [
            [
                248_u8, 249, 250, 251, 252, 253, 254, 255, 248, 249, 250, 251, 252, 253, 254, 255,
            ],
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        ]
        .into_iter();
        // A draw past the script fails: a mutant that never accepts a byte errors out at once
        // instead of drawing for ever.
        let name = unique_name_from(|bytes| {
            bytes.copy_from_slice(&draws.next().ok_or(getrandom::Error::UNSUPPORTED)?);
            Ok(())
        })?;
        assert_eq!(name, format!("{UNIQUE_PREFIX}BCDEFGHI"));
        Ok(())
    }
}
