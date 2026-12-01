//! The `camellia` leaf's IOV case: a Camellia context refuses `SIGN_ONLY` bytes in a
//! sealed token.
#![cfg(feature = "camellia")]

use rskrb5_ng::{
    config::Config,
    crypto::CryptoPolicy,
    error::Gss,
    gss::{IovBuffer, IovKind},
};

use super::{
    context::TestError,
    iov_limits::{buffer, value},
    support::{establish_with, sequenced},
};

/// `camellia256-cts-cmac`, etype 26.
const CAMELLIA256: i32 = 26;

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
