//! The integrity tag of IOV tokens ([`super::keyed`]) and the staging of an opened token.

use core::{error::Error as StdError, time::Duration};
use std::time::UNIX_EPOCH;

use zeroize::Zeroizing;

use super::{Error, Hmac, IovBuffer, IovKind, Pieces, Sha1, checksum_input, keyed};
use crate::{
    capacity_observer_tests::{assert_never_reallocated, forget},
    client::principal::Principal,
    crypto::CryptoPolicy,
    gss::{ContextFlags, EstablishedContext, Name, context::Mechanism, seq},
    keytab::EncryptionKey,
    staging::tests::joins,
};

/// An established context that holds `key` as its session key, started by this end
/// when `initiated`; its window expects the peer's sequence numbers from zero.
pub(in crate::gss) fn established(
    initiated: bool,
    key: EncryptionKey,
) -> Result<EstablishedContext, &'static str> {
    let name = Name::from_principal(&Principal::user("EXAMPLE.TEST", "joiner"));
    Ok(EstablishedContext {
        initiated,
        source: name.clone(),
        target: name,
        flags: ContextFlags::default(),
        session_key: key,
        initiator_subkey: None,
        acceptor_subkey: None,
        send_sequence: 0,
        window: seq::Window::new(0, false, false),
        expires: UNIX_EPOCH
            .checked_add(Duration::from_secs(u64::from(u32::MAX)))
            .ok_or("an end instant beyond the system time range")?,
        crypto_policy: CryptoPolicy::default(),
        delegated: None,
        pac: None,
        auth_indicators: Vec::new(),
        open: true,
        mechanism: Mechanism::Krb5,
    })
}

/// A tag verifies only whole: the right tag does, and so does no shorter prefix of it.
#[test]
fn a_truncated_tag_is_refused() -> Result<(), Error> {
    let key = [7_u8; 20];
    let parts: [&[u8]; 1] = [b"message"];
    let tag = keyed::<Hmac<Sha1>>(&key, &parts, 12, None)?;
    assert_eq!(tag.len(), 12);
    let whole = keyed::<Hmac<Sha1>>(&key, &parts, 12, Some(&tag))?;
    assert!(whole.is_empty(), "a verification returns no tag");
    for cut in 1..tag.len() {
        let prefix = tag.get(..cut).ok_or(Error::BadSignature)?;
        let verified = keyed::<Hmac<Sha1>>(&key, &parts, 12, Some(prefix));
        assert!(
            matches!(verified, Err(Error::BadSignature)),
            "a prefix of {cut} bytes was accepted"
        );
    }
    Ok(())
}

/// The integrity staging is sized for the signed buffers and the header.
///
/// A block that filled up after the DATA bytes were in it would be freed
/// unerased by the growth the header forces.
#[test]
fn iov_checksum_staging_is_sized_before_the_first_plaintext_byte() -> Result<(), Error> {
    let buffers = [
        IovBuffer::new(IovKind::Header, vec![0x11; 16]),
        IovBuffer::new(IovKind::SignOnly, vec![0x22; 100]),
        IovBuffer::new(IovKind::Data, vec![0x33; 100]),
        IovBuffer::new(IovKind::Trailer, vec![0x44; 24]),
    ];
    forget();
    let staged = checksum_input(&buffers, &[0x55; 16]);
    assert_never_reallocated("iov checksum input", "a signed token", 216);

    let mut expected = vec![0x22_u8; 100];
    expected.extend_from_slice(&[0x33; 100]);
    expected.extend_from_slice(&[0x55; 16]);
    assert_eq!(staged.as_slice(), expected.as_slice());
    assert_eq!(staged.capacity(), Vec::<u8>::with_capacity(216).capacity());
    let tail = staged
        .get(200..)
        .ok_or(Error::DefectiveToken("a stage shorter than its input"))?;
    assert_eq!(tail, [0x55; 16]);
    Ok(())
}

/// The sealed stream is staged in one block sized before the first byte.
///
/// A block that filled up while the DATA was being copied would be freed
/// unerased by the growth.
#[test]
fn iov_stream_staging_is_sized_before_the_first_plaintext_byte() -> Result<(), Error> {
    let pieces = Pieces {
        confounder: Zeroizing::new(vec![0x11; 16]),
        data: vec![
            Zeroizing::new(vec![0x22; 100]),
            Zeroizing::new(vec![0x33; 100]),
        ],
        trailer: Zeroizing::new(vec![0x44; 28]),
    };

    forget();
    let joined = pieces.joined();
    assert_never_reallocated("iov stream", "a sealed stream", 244);

    let mut expected = vec![0x11_u8; 16];
    expected.extend_from_slice(&[0x22; 100]);
    expected.extend_from_slice(&[0x33; 100]);
    expected.extend_from_slice(&[0x44; 28]);
    assert_eq!(joined.as_slice(), expected.as_slice());
    assert_eq!(joined.capacity(), Vec::<u8>::with_capacity(244).capacity());
    let tail = joined
        .get(216..)
        .ok_or(Error::DefectiveToken("a stream shorter than its pieces"))?;
    assert_eq!(tail, [0x44; 28]);
    Ok(())
}

/// Opening a sealed token joins the confounder and the decrypted message in one
/// zeroizing block of exactly their length.
///
/// A plain `[..].concat()` there builds a `Vec` that is freed unerased with the
/// whole plaintext in it, and no other observer can see that.
#[test]
fn iov_unwrap_joins_its_plaintext_in_one_zeroizing_block() -> Result<(), Box<dyn StdError>> {
    // AES-128 SHA-1: a 16-byte confounder, and a sealed trailer of the 16-byte header copy.
    let (confounder, header_copy) = (16, 16);
    for length in [0_usize, 1, 37] {
        let key = EncryptionKey::new(17, vec![0x42; 16]);
        let mut sender = established(true, key.clone())?;
        let mut receiver = established(false, key)?;
        let mut buffers = [
            IovBuffer::empty(IovKind::Header),
            IovBuffer::new(IovKind::Data, vec![0x5A; length]),
        ];
        assert!(sender.wrap_iov(&mut buffers, true)?);
        drop(joins());

        assert!(receiver.unwrap_iov(&mut buffers)?);
        assert_eq!(
            joins(),
            [confounder + length + header_copy],
            "length {length}: one join of the confounder and the message"
        );
        assert_eq!(
            buffers.get(1).map(IovBuffer::value),
            Some(vec![0x5A_u8; length].as_slice())
        );
    }
    Ok(())
}
