//! The bounds of the IAKERB proxy token.
//!
//! A realm of at most 255 bytes, a token of at most 256 KiB, and DER lengths
//! in the short form below 128 or the long form with one to three length
//! octets (MIT `iakerb.c:203-330`).

use rskrb5_ng::{error::Iakerb, gss::iakerb::token::Token};

use super::context::TestError;

/// The IAKERB mechanism OID as a DER OBJECT IDENTIFIER.
const OID: [u8; 8] = [0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x02, 0x05];

/// The proxy token id.
const PROXY: [u8; 2] = [0x05, 0x01];

/// The longest token.
const MAX_TOKEN_BYTES: usize = 0x4_0000;

/// The longest target realm.
const MAX_REALM_BYTES: usize = 255;

/// The DER length octets of `length`, in the long form with `count` octets
/// or, for `count` 0, the shortest form.
fn length_octets(length: usize, count: usize) -> Vec<u8> {
    let bytes = length.to_be_bytes();
    if count == 0 {
        if length < 0x80 {
            return vec![u8::try_from(length).unwrap_or(0)];
        }
        let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(7);
        let significant = bytes.get(first..).unwrap_or_default();
        let mut out = vec![0x80 | u8::try_from(significant.len()).unwrap_or(0)];
        out.extend_from_slice(significant);
        return out;
    }
    let mut out = vec![0x80 | u8::try_from(count).unwrap_or(0)];
    out.extend_from_slice(
        bytes
            .get(bytes.len().saturating_sub(count)..)
            .unwrap_or_default(),
    );
    out
}

/// A DER TLV of `tag` and `content`, shortest length form.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    [&[tag][..], &length_octets(content.len(), 0), content].concat()
}

/// A proxy token for `realm` with an empty message, its frame length in the
/// long form with `count` octets (0: the shortest form).
fn token(realm: &[u8], count: usize) -> Vec<u8> {
    let header = tlv(0x30, &tlv(0xa1, &tlv(0x0c, realm)));
    let content = [OID.as_slice(), &PROXY, &header].concat();
    [&[0x60][..], &length_octets(content.len(), count), &content].concat()
}

/// A realm of 255 bytes encodes and decodes; one of 256 is refused both ways.
#[test]
fn realms_are_at_most_255_bytes() -> Result<(), TestError> {
    let longest = "R".repeat(MAX_REALM_BYTES);
    let encoded = Token::new(&longest, None, Vec::new()).encode()?;
    assert_eq!(encoded, token(longest.as_bytes(), 0));
    assert_eq!(Token::decode(&encoded)?.realm(), longest);
    let over = "R".repeat(MAX_REALM_BYTES.saturating_add(1));
    assert!(matches!(
        Token::new(&over, None, Vec::new()).encode(),
        Err(Iakerb::BadToken(_))
    ));
    assert!(matches!(
        Token::decode(&token(over.as_bytes(), 0)),
        Err(Iakerb::BadToken(_))
    ));
    Ok(())
}

/// A token of exactly 256 KiB encodes and decodes; one byte more is
/// `TokenTooLarge` both ways.
#[test]
fn tokens_are_at_most_256_kib() -> Result<(), TestError> {
    let probe = Token::new("EXAMPLE.COM", None, vec![0; 0x2_0000]).encode()?;
    let message = 0x2_0000_usize.saturating_add(MAX_TOKEN_BYTES.saturating_sub(probe.len()));
    let largest = Token::new("EXAMPLE.COM", None, vec![0; message]).encode()?;
    assert_eq!(largest.len(), MAX_TOKEN_BYTES);
    assert_eq!(Token::decode(&largest)?.message().len(), message);
    assert!(matches!(
        Token::new("EXAMPLE.COM", None, vec![0; message.saturating_add(1)]).encode(),
        Err(Iakerb::TokenTooLarge { maximum: MAX_TOKEN_BYTES, actual })
            if actual == MAX_TOKEN_BYTES.saturating_add(1)
    ));
    let over = [largest.as_slice(), &[0]].concat();
    assert!(matches!(
        Token::decode(&over),
        Err(Iakerb::TokenTooLarge {
            maximum: MAX_TOKEN_BYTES,
            actual: _,
        })
    ));
    Ok(())
}

/// The frame length may use one to three long-form octets; four octets and
/// the indefinite form 0x80 are refused.
#[test]
fn frame_lengths_use_at_most_three_octets() -> Result<(), TestError> {
    for count in [1, 2, 3] {
        assert_eq!(
            Token::decode(&token(b"EXAMPLE.COM", count))?.realm(),
            "EXAMPLE.COM"
        );
    }
    assert!(matches!(
        Token::decode(&token(b"EXAMPLE.COM", 4)),
        Err(Iakerb::BadToken(_))
    ));
    // A content of exactly 128 bytes behind the octet 0x80.
    let realm = vec![b'R'; 128_usize.saturating_sub(OID.len() + PROXY.len() + 6)];
    let shortest = token(&realm, 0);
    let content = shortest.get(3..).unwrap_or_default();
    assert_eq!(content.len(), 128);
    assert_eq!(Token::decode(&shortest)?.realm().len(), realm.len());
    let indefinite = [&[0x60, 0x80][..], content].concat();
    assert!(matches!(
        Token::decode(&indefinite),
        Err(Iakerb::BadToken(_))
    ));
    Ok(())
}

/// The `Debug` form names the realm and the lengths of the cookie and the
/// message, never their bytes.
#[test]
fn token_debug_shows_lengths() {
    assert!(format!("{:?}", Token::new("EXAMPLE.COM", None, Vec::new())).starts_with("Token"));
    assert!(format!("{:?}", Token::new("EXAMPLE.COM", None, Vec::new())).contains("EXAMPLE.COM"));
    assert!(
        format!(
            "{:?}",
            Token::new("EXAMPLE.COM", Some(vec![0xc0]), vec![0x5e; 3])
        )
        .contains("message_len: 3")
    );
}
