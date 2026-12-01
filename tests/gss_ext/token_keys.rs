//! Per-message tokens checked against an independent computation.
//!
//! The RFC 4121 key usages (acceptor seal 22, acceptor sign 23, initiator
//! seal 24, initiator sign 25), the MIC checksum over the message and the
//! token header, and the tag of a sealed IOV token with `SIGN_ONLY` bytes:
//! HMAC-SHA1-96 over the plaintext for AES-SHA1 (RFC 3962, MAC then encrypt)
//! and the RFC 8009 HMAC over a zero IV and the ciphertext for AES-SHA2
//! (encrypt then MAC), each covering the confounder, the `SIGN_ONLY` and DATA
//! buffers in array order and the encrypted header copy.

use hmac::{Hmac, KeyInit as _, Mac as _};
use rskrb5_ng::{
    crypto::{CryptoPolicy, KerberosEtype},
    gss::{IovBuffer, IovKind},
    keytab::EncryptionKey,
};
use sha1::Sha1;
use sha2::Sha384;

use super::{
    context::{Context as _, TestError},
    support::{AES256_SHA1, AES256_SHA384, Pair, establish_with, sequenced},
};

/// RFC 4121 section 2: the initiator's seal usage.
const INITIATOR_SEAL: u32 = 24;

/// RFC 4121 section 2: the initiator's sign usage.
const INITIATOR_SIGN: u32 = 25;

/// RFC 4121 section 2: the acceptor's sign usage.
const ACCEPTOR_SIGN: u32 = 23;

/// The token header length.
const HEADER: usize = 16;

/// The etype of `key`.
fn etype(key: &EncryptionKey) -> Result<KerberosEtype, TestError> {
    KerberosEtype::from_etype_id(key.etype()).context("a known enctype")
}

/// The RFC 3961 derivation constant of `usage` with `suffix`.
fn constant(usage: u32, suffix: u8) -> Vec<u8> {
    [usage.to_be_bytes().as_slice(), &[suffix]].concat()
}

/// A MIC token of each end is the RFC 4121 checksum of the message and the
/// 16-byte token header under that end's sign usage.
#[test]
fn mic_tokens_use_the_rfc_4121_sign_usages() -> Result<(), TestError> {
    for etype_id in [AES256_SHA1, AES256_SHA384] {
        let mut ends = establish_with(etype_id, sequenced(), &CryptoPolicy::default())?;
        for (initiator, usage) in [(true, INITIATOR_SIGN), (false, ACCEPTOR_SIGN)] {
            let end = if initiator {
                &mut ends.initiator
            } else {
                &mut ends.acceptor
            };
            let token = end.get_mic(b"the signed message")?;
            let key = end.session_key().clone();
            let (header, checksum) = token.split_at_checked(HEADER).context("a MIC token")?;
            let expected = etype(&key)?.checksum(
                key.value(),
                &[b"the signed message".as_slice(), header].concat(),
                usage,
            )?;
            assert_eq!(
                checksum,
                expected.as_slice(),
                "etype {etype_id}, initiator {initiator}"
            );
        }
    }
    Ok(())
}

/// The pieces of a sealed `HEADER | SIGN_ONLY | DATA | TRAILER` token.
struct Sealed {
    /// The encrypted confounder.
    confounder: Vec<u8>,
    /// The encrypted data.
    data: Vec<u8>,
    /// The encrypted filler and header copy.
    trailer: Vec<u8>,
    /// The tag.
    tag: Vec<u8>,
}

/// Seal `data` with `associated` as `SIGN_ONLY` bytes at the initiator.
fn seal(ends: &mut Pair, associated: &[u8], data: &[u8]) -> Result<Sealed, TestError> {
    let mut buffers = vec![
        IovBuffer::empty(IovKind::Header),
        IovBuffer::new(IovKind::SignOnly, associated.to_vec()),
        IovBuffer::new(IovKind::Data, data.to_vec()),
        IovBuffer::empty(IovKind::Trailer),
    ];
    assert!(ends.initiator.wrap_iov(&mut buffers, true)?);
    let part = |index: usize| {
        buffers
            .get(index)
            .map(|item| item.value().to_vec())
            .context("a filled buffer")
    };
    let header = part(0)?;
    let trailer = part(3)?;
    let (_, confounder) = header.split_at_checked(HEADER).context("a header")?;
    let (copy, tag) = trailer
        .split_at_checked(HEADER)
        .context("a trailer with the header copy")?;
    Ok(Sealed {
        confounder: confounder.to_vec(),
        data: part(2)?,
        trailer: copy.to_vec(),
        tag: tag.to_vec(),
    })
}

/// An AES-SHA1 token's tag is HMAC-SHA1-96 under the initiator-seal integrity
/// key over the plaintext confounder, the `SIGN_ONLY` bytes, the plaintext
/// data and the plaintext header copy.
#[test]
fn aes_sha1_sign_only_tags_cover_the_plaintext() -> Result<(), TestError> {
    let mut ends = establish_with(AES256_SHA1, sequenced(), &CryptoPolicy::default())?;
    let sealed = seal(&mut ends, b"associated", b"sealed data")?;
    let key = ends.initiator.session_key().clone();
    let KerberosEtype::Sha1(family) = etype(&key)? else {
        return Err("an AES-SHA1 context key".into());
    };
    let encryption = family.derive_key(key.value(), &constant(INITIATOR_SEAL, 0xaa))?;
    let integrity = family.derive_key(key.value(), &constant(INITIATOR_SEAL, 0x55))?;
    let cipher = [sealed.confounder.as_slice(), &sealed.data, &sealed.trailer].concat();
    let plain = family.decrypt_data(&encryption, &cipher)?;
    let (confounder, rest) = plain
        .split_at_checked(sealed.confounder.len())
        .context("a confounder")?;
    let (data, copy) = rest
        .split_at_checked(sealed.data.len())
        .context("the data")?;
    assert_eq!(data, b"sealed data");
    let mut mac = <Hmac<Sha1>>::new_from_slice(&integrity)?;
    for part in [confounder, b"associated".as_slice(), data, copy] {
        mac.update(part);
    }
    let expected = mac.finalize().into_bytes();
    assert_eq!(Some(sealed.tag.as_slice()), expected.get(..12));
    Ok(())
}

/// An AES-SHA2 token's tag is the RFC 8009 HMAC-SHA384-192 under the
/// initiator-seal integrity key over a zero IV and the ciphertext pieces with
/// the `SIGN_ONLY` bytes in array order.
#[test]
fn aes_sha2_sign_only_tags_cover_the_ciphertext() -> Result<(), TestError> {
    let mut ends = establish_with(AES256_SHA384, sequenced(), &CryptoPolicy::default())?;
    let sealed = seal(&mut ends, b"associated", b"sealed data")?;
    let key = ends.initiator.session_key().clone();
    let KerberosEtype::Sha2(family) = etype(&key)? else {
        return Err("an AES-SHA2 context key".into());
    };
    let integrity = family.derive_key(key.value(), &constant(INITIATOR_SEAL, 0x55))?;
    let mut mac = <Hmac<Sha384>>::new_from_slice(&integrity)?;
    for part in [
        [0_u8; 16].as_slice(),
        &sealed.confounder,
        b"associated",
        &sealed.data,
        &sealed.trailer,
    ] {
        mac.update(part);
    }
    let expected = mac.finalize().into_bytes();
    assert_eq!(Some(sealed.tag.as_slice()), expected.get(..24));
    Ok(())
}
