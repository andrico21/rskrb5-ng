//! RFC HMAC boundary vectors.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
/// Private crypto contract tests.
mod tests {
    use core::error::Error;

    use hmac::{Hmac, KeyInit as _, Mac as _};
    use sha2::Sha256;

    /// Mutating scratch changes the owned buffer later borrowed and returned.
    #[test]
    fn scratch_mutation_updates_owned_buffer() -> Result<(), Box<dyn Error>> {
        let mut scratch = super::super::SecretScratch::new(hex::decode("42")?);
        scratch.push(0x24);
        assert_eq!(scratch.as_slice(), &[0x42, 0x24]);
        Ok(())
    }

    /// RFC3961 DR makes one block encryption, so one cipher setup, per block of the key it
    /// derives: a block beyond the key is not computed.
    #[test]
    fn derive_random_encrypts_only_the_blocks_it_needs() -> Result<(), Box<dyn Error>> {
        use super::super::{AesSha1Etype, Des3CbcSha1KdEtype, tests::CIPHER_SETUPS};

        // Given derivations of a 16-byte, a 32-byte and a 21-byte (8-byte blocks) key.
        let usage = [0, 0, 0, 1, 0x99];
        CIPHER_SETUPS.set(0);
        // When each is derived.
        let aes128 = AesSha1Etype::Aes128.derive_random(&[0x42; 16], &usage)?;
        let aes128_setups = CIPHER_SETUPS.replace(0);
        let aes256 = AesSha1Etype::Aes256.derive_random(&[0x42; 32], &usage)?;
        let aes256_setups = CIPHER_SETUPS.replace(0);
        let des3 = Des3CbcSha1KdEtype::derive_random(&[0x42; 24], &usage)?;
        let des3_setups = CIPHER_SETUPS.replace(0);
        // Then each made as many setups as blocks: 1, 2 and 3.
        assert_eq!((aes128.len(), aes256.len(), des3.len()), (16, 32, 21));
        assert_eq!((aes128_setups, aes256_setups, des3_setups), (1, 2, 3));
        Ok(())
    }

    /// RFC4231 case six hashes keys exceeding the SHA256 block size.
    #[test]
    fn hmac_hashes_oversized_key() {
        assert_eq!(
            hex::encode(super::super::hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    /// RFC2104 leaves a full-block key unhashed, unlike an oversized key.
    #[test]
    fn hmac_retains_full_block_key() -> Result<(), Box<dyn Error>> {
        let key = [0xaa; 64];
        let mut oracle = Hmac::<Sha256>::new_from_slice(&key)?;
        oracle.update(b"full block key");
        assert_eq!(
            super::super::hmac_sha256(&key, b"full block key"),
            oracle.finalize().into_bytes().as_slice()
        );
        Ok(())
    }
}
