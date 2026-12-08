//! The integrity tag of IOV tokens ([`super::keyed`]).

use zeroize::Zeroizing;

use super::{Error, Hmac, IovBuffer, IovKind, Pieces, Sha1, checksum_input, keyed};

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
    let staged = checksum_input(&buffers, &[0x55; 16]);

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

    let joined = pieces.joined();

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
