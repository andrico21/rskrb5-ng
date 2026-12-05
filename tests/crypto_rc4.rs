//! RC4-HMAC tests: metadata, dispatch and the gokrb5 string-to-key, checksum and encryption vectors.

/// RC4-HMAC tests.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error;

    use hmac::{Hmac, KeyInit as _, Mac as _};
    use md5::Md5;
    use pretty_assertions::assert_eq;
    use rc4::{Rc4, StreamCipher as _};
    use rskrb5_ng::{
        crypto::{KerberosEtype, Rc4HmacEtype},
        error::Crypto as Error,
    };

    /// Error type of the `Result`-returning tests.
    type TestError = Box<dyn error::Error>;

    /// Pins the RC4-HMAC etype metadata and its dispatch through `KerberosEtype`.
    #[test]
    fn reports_rc4_hmac_metadata_and_dispatch() {
        assert_eq!(Rc4HmacEtype::from_etype_id(23), Some(Rc4HmacEtype::new()));
        assert_eq!(Rc4HmacEtype::from_etype_id(24), None);
        assert_eq!(
            Rc4HmacEtype::from_checksum_type_id(-138),
            Some(Rc4HmacEtype::new())
        );

        assert_eq!(Rc4HmacEtype::etype_id(), 23_i32);
        assert_eq!(Rc4HmacEtype::checksum_type_id(), -138_i32);
        assert_eq!(Rc4HmacEtype::key_len(), 16);
        assert_eq!(Rc4HmacEtype::confounder_len(), 8);
        assert_eq!(Rc4HmacEtype::hmac_len(), 16);
        assert_eq!(Rc4HmacEtype::default_s2kparams(), "");

        assert_eq!(
            KerberosEtype::from_etype_id(23),
            Some(KerberosEtype::Rc4Hmac(Rc4HmacEtype::new()))
        );
        assert_eq!(
            KerberosEtype::from_checksum_type_id(-138),
            Some(KerberosEtype::Rc4Hmac(Rc4HmacEtype::new()))
        );
    }

    /// Pins the RC4-HMAC string-to-key output against the gokrb5 vector.
    #[test]
    fn rc4_hmac_string_to_key_matches_gokrb5_vector() -> Result<(), TestError> {
        let key = Rc4HmacEtype::string_to_key(b"foo", b"ignored-salt", "ignored-params")?;

        assert_eq!(hex::encode(&key), "ac8e657f83df82beea5d43bdaf7800cc");
        Ok(())
    }

    /// Pins the RC4-HMAC checksum against the gokrb5 vector, and its verification.
    #[test]
    fn rc4_hmac_checksum_matches_gokrb5_vector() -> Result<(), TestError> {
        let _etype = Rc4HmacEtype::new();
        let key = hex::decode("ac8e657f83df82beea5d43bdaf7800cc")?;
        let checksum = Rc4HmacEtype::checksum(&key, b"kerberos rc4 checksum", 2)?;

        assert_eq!(hex::encode(&checksum), "97ab2d24a2a9746b2abb88e2df99578d");
        assert!(
            Rc4HmacEtype::verify_checksum(&key, b"kerberos rc4 checksum", &checksum, 2),
            "checksum verifies"
        );
        assert!(
            !Rc4HmacEtype::verify_checksum(&key, b"kerberos rc4 tampered", &checksum, 2),
            "checksum of tampered data does not verify"
        );
        Ok(())
    }

    /// Pins RC4-HMAC message encryption against the gokrb5 vector, and decryption directly and via dispatch.
    #[test]
    fn rc4_hmac_message_encryption_matches_gokrb5_vector() -> Result<(), TestError> {
        let _etype = Rc4HmacEtype::new();
        let key = hex::decode("ac8e657f83df82beea5d43bdaf7800cc")?;
        let confounder = hex::decode("0001020304050607")?;
        let expected = hex::decode(
            "52b24c30a78833dc78994646b37f14108e7af6ecc788485cb4c3d8d536669996e6f2a7d46047ce81a766bab4",
        )?;

        let encrypted = Rc4HmacEtype::encrypt_message_with_confounder(
            &key,
            b"kerberos rc4 message",
            2,
            &confounder,
        )?;
        assert_eq!(encrypted, expected);

        let decrypted = Rc4HmacEtype::decrypt_message(&key, &encrypted, 2)?;
        assert_eq!(decrypted, b"kerberos rc4 message");

        let dispatcher = KerberosEtype::Rc4Hmac(Rc4HmacEtype::new());
        assert_eq!(
            dispatcher.decrypt_message(&key, &encrypted, 2)?,
            b"kerberos rc4 message"
        );
        Ok(())
    }

    /// HMAC-MD5 of `data` under `key`.
    fn hmac_md5(key: &[u8], data: &[u8]) -> Result<Vec<u8>, TestError> {
        let mut mac = Hmac::<Md5>::new_from_slice(key)?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    }

    /// An RFC4757 message built from the spec with message type `message_type`.
    fn rc4_message(
        key: &[u8],
        confounder: &[u8],
        message: &[u8],
        message_type: u32,
    ) -> Result<Vec<u8>, TestError> {
        let usage_key = hmac_md5(key, &message_type.to_le_bytes())?;
        let plain = [confounder, message].concat();
        let checksum = hmac_md5(&usage_key, &plain)?;
        let mut cipher = Rc4::new_from_slice(&hmac_md5(&usage_key, &checksum)?)?;
        let mut encrypted = plain;
        cipher.apply_keystream(&mut encrypted);
        Ok([checksum, encrypted].concat())
    }

    /// Pins that usage 9 decrypts a message of RFC4757 type 8 and one of MIT's type 9.
    ///
    /// Usage 9 is a TGS-REP under the authenticator subkey (`enc_rc4.c`,
    /// `krb5int_arcfour_translate_usage`). Encryption stays at type 8 and no other usage widens.
    #[test]
    fn an_mit_style_usage_9_message_decrypts() -> Result<(), TestError> {
        let key = hex::decode("ac8e657f83df82beea5d43bdaf7800cc")?;
        let confounder = hex::decode("0001020304050607")?;
        let message = b"kerberos rc4 message";
        assert_eq!(
            rc4_message(&key, &confounder, message, 2)?,
            hex::decode(
                "52b24c30a78833dc78994646b37f14108e7af6ecc788485cb4c3d8d536669996e6f2a7d46047ce81a766bab4"
            )?,
            "the message builder reproduces the gokrb5 vector"
        );

        let rfc = rc4_message(&key, &confounder, message, 8)?;
        let mit = rc4_message(&key, &confounder, message, 9)?;
        assert_eq!(Rc4HmacEtype::decrypt_message(&key, &rfc, 9)?, message);
        assert_eq!(Rc4HmacEtype::decrypt_message(&key, &mit, 9)?, message);
        assert_eq!(
            Rc4HmacEtype::encrypt_message_with_confounder(&key, message, 9, &confounder)?,
            rfc
        );

        assert_eq!(
            Rc4HmacEtype::decrypt_message(&key, &mit, 8),
            Err(Error::IntegrityCheckFailed)
        );
        let own_number = rc4_message(&key, &confounder, message, 3)?;
        assert_eq!(
            Rc4HmacEtype::decrypt_message(&key, &own_number, 3),
            Err(Error::IntegrityCheckFailed)
        );
        let mut tampered = mit;
        *tampered.first_mut().ok_or("ciphertext is not empty")? ^= 1;
        assert_eq!(
            Rc4HmacEtype::decrypt_message(&key, &tampered, 9),
            Err(Error::IntegrityCheckFailed)
        );
        Ok(())
    }

    /// Pins that RC4-HMAC rejects bad key, confounder and ciphertext lengths, a bad secret and tampering.
    #[test]
    fn rc4_hmac_rejects_invalid_inputs_and_tampering() -> Result<(), TestError> {
        let _etype = Rc4HmacEtype::new();
        let key = hex::decode("ac8e657f83df82beea5d43bdaf7800cc")?;
        let confounder = hex::decode("0001020304050607")?;

        assert!(
            matches!(
                Rc4HmacEtype::encrypt_data(key.get(..15).ok_or("15-byte key prefix")?, b"data"),
                Err(Error::InvalidKeyLength {
                    expected: 16,
                    actual: 15
                })
            ),
            "short key is rejected"
        );
        assert!(
            matches!(
                Rc4HmacEtype::encrypt_message_with_confounder(
                    &key,
                    b"data",
                    2,
                    confounder.get(..7).ok_or("7-byte confounder prefix")?
                ),
                Err(Error::InvalidConfounderLength {
                    expected: 8,
                    actual: 7
                })
            ),
            "short confounder is rejected"
        );
        assert!(
            matches!(
                Rc4HmacEtype::decrypt_message(&key, &[0_u8; 23], 2),
                Err(Error::CiphertextTooShort {
                    minimum: 24,
                    actual: 23
                })
            ),
            "short ciphertext is rejected"
        );
        assert!(
            matches!(
                Rc4HmacEtype::string_to_key(&[0xff], b"", ""),
                Err(Error::InvalidStringToKeySecret)
            ),
            "non-UTF-8 secret is rejected"
        );

        let mut encrypted = Rc4HmacEtype::encrypt_message_with_confounder(
            &key,
            b"kerberos rc4 message",
            2,
            &confounder,
        )?;
        *encrypted.first_mut().ok_or("ciphertext is not empty")? ^= 1;
        assert_eq!(
            Rc4HmacEtype::decrypt_message(&key, &encrypted, 2),
            Err(Error::IntegrityCheckFailed)
        );
        Ok(())
    }
}
