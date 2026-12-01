//! The limits and the framing checks of IOV tokens.
//!
//! An array holds at most 64 buffers and at most 16 MiB of bytes; an array
//! without a DATA buffer is only signed; `SIGN_ONLY` bytes in a sealed token
//! need an enctype with the RFC 3962 or RFC 8009 tag layout; a received header
//! is checked for its length, its sealed copy and its rotation count.

use rskrb5_ng::{
    config::Config,
    crypto::CryptoPolicy,
    error::Gss,
    gss::{IovBuffer, IovKind},
};

use super::{
    context::TestError,
    support::{establish, establish_with, sequenced},
};

/// The most buffers an IOV array may hold.
const MAX_BUFFERS: usize = 64;

/// The per-message byte bound of the mechanism.
const MAX_TOKEN_LEN: usize = 0x100_0000;

/// Half the bound.
const HALF_TOKEN_LEN: usize = 0x80_0000;

/// `camellia256-cts-cmac`, etype 26.
const CAMELLIA256: i32 = 26;

/// A buffer of `kind` holding `bytes`.
fn buffer(kind: IovKind, bytes: &[u8]) -> IovBuffer {
    IovBuffer::new(kind, bytes.to_vec())
}

/// The value of the buffer at `index`.
fn value(buffers: &[IovBuffer], index: usize) -> Vec<u8> {
    buffers
        .get(index)
        .map_or_else(Vec::new, |item| item.value().to_vec())
}

/// `buffers` with byte `offset` of the buffer at `index` flipped by `mask`.
fn patched(buffers: &[IovBuffer], index: usize, offset: usize, mask: u8) -> Vec<IovBuffer> {
    buffers
        .iter()
        .enumerate()
        .map(|(at, item)| {
            let mut bytes = item.value().to_vec();
            if at == index
                && let Some(slot) = bytes.get_mut(offset)
            {
                *slot ^= mask;
            }
            IovBuffer::new(item.kind(), bytes)
        })
        .collect()
}

/// An array of exactly 64 buffers wraps and unwraps, also as a STREAM unwrap;
/// a 65th buffer is refused by wrap, by unwrap and by a STREAM unwrap.
#[test]
fn arrays_hold_at_most_64_buffers() -> Result<(), TestError> {
    let mut ends = establish(sequenced())?;
    // Given HEADER, DATA and EMPTY buffers, 64 in all,
    let mut full = vec![
        IovBuffer::empty(IovKind::Header),
        buffer(IovKind::Data, b"sixty-four buffers"),
    ];
    full.resize(MAX_BUFFERS, IovBuffer::empty(IovKind::Empty));
    let mut over = full.clone();
    over.push(IovBuffer::empty(IovKind::Empty));
    // a 65th buffer is refused before anything is sealed,
    assert!(matches!(
        ends.initiator.wrap_iov(&mut over, true),
        Err(Gss::BadIov(_))
    ));
    // the 64 buffers seal and open,
    assert!(ends.initiator.wrap_iov(&mut full, true)?);
    let mut wrapped_over = full.clone();
    wrapped_over.push(IovBuffer::empty(IovKind::Empty));
    assert!(matches!(
        ends.acceptor.unwrap_iov(&mut wrapped_over),
        Err(Gss::BadIov(_))
    ));
    assert!(ends.acceptor.unwrap_iov(&mut full)?);
    assert_eq!(value(&full, 1), b"sixty-four buffers");
    // and a STREAM unwrap obeys the same bound.
    let token = ends.initiator.wrap(b"streamed", true)?;
    let mut stream = vec![
        buffer(IovKind::Stream, &token),
        IovBuffer::empty(IovKind::Data),
    ];
    stream.resize(
        MAX_BUFFERS.saturating_add(1),
        IovBuffer::empty(IovKind::Empty),
    );
    assert!(matches!(
        ends.acceptor.unwrap_iov(&mut stream),
        Err(Gss::BadIov(_))
    ));
    stream.truncate(MAX_BUFFERS);
    assert!(ends.acceptor.unwrap_iov(&mut stream)?);
    assert_eq!(value(&stream, 1), b"streamed");
    Ok(())
}

/// The bytes of all buffers together are bounded by 16 MiB.
///
/// Exactly the bound passes the check (the missing header is reported
/// instead), one byte more, spread over two buffers, is `TokenTooLarge` for
/// wrap and unwrap.
#[test]
fn arrays_carry_at_most_16_mib() -> Result<(), TestError> {
    let mut ends = establish(sequenced())?;
    let half = HALF_TOKEN_LEN;
    let mut at_bound = vec![
        IovBuffer::new(IovKind::Data, vec![0; half]),
        IovBuffer::new(
            IovKind::SignOnly,
            vec![0; MAX_TOKEN_LEN.saturating_sub(half)],
        ),
    ];
    assert!(matches!(
        ends.acceptor.unwrap_iov(&mut at_bound),
        Err(Gss::BadIov(_))
    ));
    let over = || {
        vec![
            IovBuffer::empty(IovKind::Header),
            IovBuffer::new(IovKind::Data, vec![0; half]),
            IovBuffer::new(
                IovKind::SignOnly,
                vec![0; MAX_TOKEN_LEN.saturating_sub(half).saturating_add(1)],
            ),
        ]
    };
    for result in [
        ends.acceptor.unwrap_iov(&mut over()),
        ends.initiator.wrap_iov(&mut over(), true),
    ] {
        assert!(matches!(
            result,
            Err(Gss::TokenTooLarge { maximum: MAX_TOKEN_LEN, actual })
                if actual == MAX_TOKEN_LEN.saturating_add(1)
        ));
    }
    Ok(())
}

/// An array without a DATA buffer is only signed, even when confidentiality
/// is asked for: wrap, its length query and unwrap all report "not sealed".
#[test]
fn arrays_without_data_are_only_signed() -> Result<(), TestError> {
    let mut ends = establish(sequenced())?;
    let layout = || {
        vec![
            IovBuffer::empty(IovKind::Header),
            buffer(IovKind::SignOnly, b"signed, never sealed"),
            IovBuffer::empty(IovKind::Trailer),
        ]
    };
    assert!(!ends.initiator.wrap_iov_length(&mut layout(), true)?);
    let mut buffers = layout();
    assert!(!ends.initiator.wrap_iov(&mut buffers, true)?);
    assert!(!ends.acceptor.unwrap_iov(&mut buffers)?);
    assert_eq!(value(&buffers, 1), b"signed, never sealed");
    Ok(())
}

/// `SIGN_ONLY` bytes in a sealed token need an AES tag layout.
///
/// A Camellia context seals IOV arrays whose `SIGN_ONLY` buffers are empty
/// with the ordinary RFC 3961 profile, and refuses `SIGN_ONLY` bytes, which
/// only the AES-SHA1 and AES-SHA2 tag layouts carry.
#[test]
fn sign_only_bytes_need_an_aes_tag_layout() -> Result<(), TestError> {
    let config = Config::parse(
        "[libdefaults]\n permitted_enctypes = aes256-cts-hmac-sha1-96 camellia256-cts-cmac\n",
    )?;
    let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
    let mut ends = establish_with(CAMELLIA256, sequenced(), &policy)?;
    let layout = |associated: &[u8]| {
        vec![
            IovBuffer::empty(IovKind::Header),
            buffer(IovKind::SignOnly, associated),
            buffer(IovKind::Data, b"camellia payload"),
            IovBuffer::empty(IovKind::Trailer),
        ]
    };
    let mut plain = layout(b"");
    assert!(ends.initiator.wrap_iov(&mut plain, true)?);
    assert_ne!(value(&plain, 2), b"camellia payload");
    assert!(ends.acceptor.unwrap_iov(&mut plain)?);
    assert_eq!(value(&plain, 2), b"camellia payload");
    assert!(matches!(
        ends.initiator.wrap_iov(&mut layout(b"associated"), true),
        Err(Gss::NotNegotiated(_))
    ));
    Ok(())
}

/// A received header shorter than 16 bytes is a defective token even when
/// its token ID, flags and filler are right.
#[test]
fn short_token_headers_are_defective() -> Result<(), TestError> {
    let mut ends = establish(sequenced())?;
    let mic = vec![
        buffer(IovKind::Data, b"signed"),
        buffer(
            IovKind::MicToken,
            &[0x04, 0x04, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ];
    assert!(matches!(
        ends.acceptor.verify_mic_iov(&mic),
        Err(Gss::DefectiveToken(_))
    ));
    let mut wrap = vec![
        buffer(IovKind::Header, &[0x05, 0x04, 0x02, 0xff, 0x00, 0x00]),
        buffer(IovKind::Data, b"sealed"),
        IovBuffer::empty(IovKind::Trailer),
    ];
    assert!(matches!(
        ends.acceptor.unwrap_iov(&mut wrap),
        Err(Gss::DefectiveToken(_))
    ));
    Ok(())
}

/// A sealed token's header copy must repeat its outer header.
///
/// The copy repeats the token ID, flags, filler, EC and sequence number: an
/// outer header with another flag bit or another sequence number is refused,
/// rotated or with a TRAILER buffer.
#[test]
fn sealed_tokens_repeat_their_header() -> Result<(), TestError> {
    let mut ends = establish(sequenced())?;
    for detached in [true, false] {
        let mut good = vec![
            IovBuffer::empty(IovKind::Header),
            buffer(IovKind::Data, b"header copy"),
        ];
        if detached {
            good.push(IovBuffer::empty(IovKind::Trailer));
        }
        assert!(ends.initiator.wrap_iov(&mut good, true)?);
        for (offset, mask) in [(2, 0x80), (15, 0x01)] {
            let mut bad = patched(&good, 0, offset, mask);
            assert!(
                matches!(
                    ends.acceptor.unwrap_iov(&mut bad),
                    Err(Gss::DefectiveToken(_))
                ),
                "detached {detached}, offset {offset}"
            );
        }
        assert!(ends.acceptor.unwrap_iov(&mut good)?);
        assert_eq!(value(&good, 1), b"header copy");
    }
    Ok(())
}

/// A rotated integrity-only token carries its rotation count.
///
/// Without a TRAILER the checksum is rotated into the HEADER (RRC equals the
/// checksum length) and the token unwraps through the same layout; another
/// RRC is refused although the checksum does not cover it.
#[test]
fn rotated_integrity_tokens_carry_their_rotation() -> Result<(), TestError> {
    let mut ends = establish(sequenced())?;
    let mut good = vec![
        IovBuffer::empty(IovKind::Header),
        buffer(IovKind::Data, b"integrity only"),
    ];
    assert!(!ends.initiator.wrap_iov(&mut good, false)?);
    // The RRC of an AES256-SHA1 token is 12; its low byte becomes 0, 13, 4.
    for mask in [0x0c, 0x01, 0x08] {
        let mut bad = patched(&good, 0, 7, mask);
        assert!(
            matches!(ends.acceptor.unwrap_iov(&mut bad), Err(Gss::BadIov(_))),
            "rrc mask {mask}"
        );
    }
    assert!(!ends.acceptor.unwrap_iov(&mut good)?);
    assert_eq!(value(&good, 1), b"integrity only");
    Ok(())
}
