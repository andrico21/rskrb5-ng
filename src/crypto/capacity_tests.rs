//! The secret staging blocks of the key derivations and ciphers are sized once.
//!
//! Each function reports the capacity of its block after each write
//! ([`crate::capacity_observer_tests`]): a block that a write outgrows would be freed with a prefix
//! of the secret in it, unerased, and the final capacity alone cannot show that.

use core::error::Error;

#[cfg(feature = "camellia")]
use super::camellia::CtsCmacEtype;
use super::{
    AesSha1Etype, Des3CbcSha1KdEtype, KerberosEtype, Rc4HmacEtype, aes_cts_encrypt, cbc_decrypt,
    des3_cbc_decrypt, des3_cbc_encrypt, des3_random_to_key, keyed_cipher, nfold,
    prf::{Key, fast_prf_plus, gss_prf_plus},
};
use crate::capacity_observer_tests::{assert_never_reallocated, forget};

/// The AES-SHA1 enctypes and their key lengths.
const AES_KEYS: [(i32, usize); 2] = [(17, 16), (18, 32)];
/// The Camellia enctypes and their key lengths.
#[cfg(feature = "camellia")]
const CAMELLIA_KEYS: [(i32, usize); 2] = [(25, 16), (26, 32)];
/// The enctypes and the size of one block of their PRF.
const PRF_BLOCKS: [(i32, usize); 6] = [(17, 16), (18, 16), (19, 32), (20, 48), (16, 16), (23, 20)];

/// A DES3 message is staged as the confounder, the message and the zero padding in one block
/// sized for all three.
#[test]
fn des3_message_staging_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    let family = KerberosEtype::from_etype_id(16).ok_or("des3")?;
    let key = vec![0x42; family.key_len()];
    let confounder = vec![0x24; Des3CbcSha1KdEtype::confounder_len()];
    for length in 0..=17_usize {
        let message = vec![0x5A; length];
        forget();
        let sealed =
            Des3CbcSha1KdEtype::encrypt_message_with_confounder(&key, &message, 2, &confounder)?;
        assert_eq!(
            sealed.len(),
            (confounder.len() + length).next_multiple_of(8) + 20
        );
        assert_never_reallocated(
            "des3 message plain",
            &format!("length {length}"),
            confounder.len() + length + 7,
        );
    }
    Ok(())
}

/// A derived AES key is staged in a block of the key length: two blocks of the PRF feed an AES-256
/// key, and the second write must not outgrow the block that holds the first.
#[test]
fn aes_key_derivation_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    for (etype, length) in AES_KEYS {
        let family = AesSha1Etype::from_etype_id(etype).ok_or("aes")?;
        let key = vec![0x42; length];
        forget();
        let derived = family.derive_random(&key, b"usage")?;
        assert_eq!(derived.len(), length);
        assert_never_reallocated("aes derive_random", &format!("etype {etype}"), length);
    }
    Ok(())
}

/// A derived DES3 seed is staged in a block of the seed length, which the three DES blocks of the
/// PRF fill without a growth.
#[test]
fn des3_key_derivation_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    let key = vec![0x42; 24];
    forget();
    let derived = Des3CbcSha1KdEtype::derive_random(&key, b"usage")?;
    assert_eq!(derived.len(), 21);
    assert_never_reallocated("des3 derive_random", "usage", 21);
    Ok(())
}

/// The UTF-16LE form of an RC4 password is staged in a block of twice the password length: one
/// write per code unit must not outgrow it.
#[test]
fn rc4_password_form_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    for password in [
        "x",
        "secret password",
        "p\u{e4}ssw\u{f6}rd \u{20ac}",
        "\u{1f511}key",
    ] {
        forget();
        let key = Rc4HmacEtype::string_to_key(password.as_bytes(), b"", "")?;
        assert_eq!(key.len(), 16);
        assert_never_reallocated(
            "rc4 utf16le password",
            password,
            password.len().saturating_mul(2),
        );
    }
    Ok(())
}

/// The replicated input of the n-fold is staged in a block of its final length: the password and
/// the salt of a DES3 string-to-key go through it.
///
/// The length is the input length times the number of replications, the output length divided by
/// its greatest common divisor with the input length.
#[test]
fn nfold_replication_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    for (input, bits, length) in [
        (&b"012345"[..], 64_usize, 24_usize),
        (b"password", 56, 56),
        (b"Rough Consensus, and Running Code", 64, 264),
        (b"kerberos", 128, 16),
        (b"kerberos", 168, 168),
        (b"kerberos", 256, 32),
        (b"secret passwordEXAMPLE.COMalice", 168, 651),
    ] {
        forget();
        let folded = nfold(input, bits)?;
        assert_eq!(folded.len(), bits.div_euclid(8));
        assert_never_reallocated(
            "nfold replication",
            &format!("{} bytes to {bits} bits", input.len()),
            length,
        );
    }
    Ok(())
}

/// The padded plaintext of a DES3-CBC encryption is staged in one block of the plaintext length
/// and the longest padding.
#[test]
fn des3_cbc_padding_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    let key = vec![0x42; 24];
    for length in 1..=17_usize {
        forget();
        let (_, sealed) = des3_cbc_encrypt(&key, &vec![0x5A; length])?;
        assert_eq!(sealed.len(), length.next_multiple_of(8));
        assert_never_reallocated("des3 cbc padded", &format!("length {length}"), length + 7);
    }
    Ok(())
}

/// The padded plaintext of an AES-CTS encryption is staged in one block of the plaintext length
/// and the longest padding.
#[test]
fn aes_cts_padding_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    for (_etype, key_len) in AES_KEYS {
        let key = vec![0x42; key_len];
        for length in 1..=33_usize {
            forget();
            let (_, sealed) = aes_cts_encrypt(&key, &vec![0x5A; length])?;
            assert_eq!(sealed.len(), length.max(16));
            assert_never_reallocated(
                "aes cts padded",
                &format!("key {key_len} length {length}"),
                length + 15,
            );
        }
    }
    Ok(())
}

/// The plaintext of a CBC decryption is staged in a block of the ciphertext length: it is handed
/// to the caller as it is, and a block that a write outgrows would be freed with a prefix of it.
#[test]
fn cbc_decryption_output_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    let aes = keyed_cipher::<aes::Aes128>(&[0x42; 16])?;
    for blocks in 1..=4_usize {
        let case = format!("{blocks} blocks");
        let ciphertext = vec![0x11; blocks * 16];
        forget();
        let plain = cbc_decrypt(&aes, &[0; 16], &ciphertext);
        assert_eq!(plain.len(), ciphertext.len());
        assert_never_reallocated("aes cbc plaintext", &case, ciphertext.len());

        let ciphertext = vec![0x11; blocks * 8];
        forget();
        let plain = des3_cbc_decrypt(&[0x42; 24], &ciphertext)?;
        assert_eq!(plain.len(), ciphertext.len());
        assert_never_reallocated("des3 cbc plaintext", &case, ciphertext.len());
    }
    Ok(())
}

/// A DES3 key is staged in a block of its length, written one DES key at a time.
#[test]
fn des3_random_to_key_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    forget();
    let key = des3_random_to_key(&[0x5A; 21])?;
    assert_eq!(key.len(), 24);
    assert_never_reallocated("des3 random_to_key", "21 bytes of seed", 24);
    Ok(())
}

/// The PRF+ output is staged in a block of whole PRF blocks: each counter writes one.
#[test]
fn prf_plus_output_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    for (etype, block) in PRF_BLOCKS {
        let family = KerberosEtype::from_etype_id(etype).ok_or("etype")?;
        let material = vec![0x42; family.key_len()];
        let key = Key::new(family, &material);
        for length in [5_usize, 40, 100] {
            let case = format!("etype {etype} length {length}");
            forget();
            let fast = fast_prf_plus(&key, b"input", length)?;
            assert_eq!(fast.len(), length);
            assert_never_reallocated("prf plus output", &case, length.div_ceil(block) * block);
            forget();
            let gss = gss_prf_plus(&key, b"input", length)?;
            assert_eq!(gss.len(), length);
            assert_never_reallocated("prf plus output", &case, length.div_ceil(block) * block);
        }
    }
    Ok(())
}

/// The padded plaintext of a Camellia-CTS encryption is staged in one block of the plaintext
/// length and the longest padding.
#[cfg(feature = "camellia")]
#[test]
fn camellia_cts_padding_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    for (etype, key_len) in CAMELLIA_KEYS {
        let family = CtsCmacEtype::from_etype_id(etype).ok_or("camellia")?;
        let key = vec![0x42; key_len];
        for length in 1..=33_usize {
            forget();
            let (_, sealed) = family.encrypt_data(&key, &vec![0x5A; length])?;
            assert_eq!(sealed.len(), length.max(16));
            assert_never_reallocated(
                "camellia cts padded",
                &format!("etype {etype} length {length}"),
                length + 15,
            );
        }
    }
    Ok(())
}

/// A derived Camellia key is staged in a block of the key length: two CMAC blocks feed a
/// Camellia-256 key.
#[cfg(feature = "camellia")]
#[test]
fn camellia_key_derivation_is_never_reallocated() -> Result<(), Box<dyn Error>> {
    for (etype, key_len) in CAMELLIA_KEYS {
        let family = CtsCmacEtype::from_etype_id(etype).ok_or("camellia")?;
        let key = vec![0x42; key_len];
        forget();
        let derived = family.derive_key(&key, b"usage")?;
        assert_eq!(derived.len(), key_len);
        assert_never_reallocated("camellia derive", &format!("etype {etype}"), key_len);
    }
    Ok(())
}
