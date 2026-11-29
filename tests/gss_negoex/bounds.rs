//! The bounds of the MS-NEGOEX parser, with messages built here from the
//! MS-NEGOEX section 2.2 field tables.
//!
//! A token is at most 1 MiB; a message header is at least 40 bytes and each
//! message type's fixed header at least its size (NEGO 96, ALERT 72); a NEGO
//! message lists at most 64 schemes and 16 extensions and no critical
//! extension; an ALERT lists at most 16 alerts, and only a PULSE alert with
//! at least 8 value bytes can carry `ALERT_VERIFY_NO_KEY`.

use rskrb5_ng::{
    error::Negoex,
    gss::negoex::{Conversation, Message},
};

use super::context::TestError;

/// The longest token.
const MAX_TOKEN_LEN: usize = 0x10_0000;

/// The conversation id of every message.
const CONVERSATION: [u8; 16] = [0x42; 16];

/// `MESSAGE_TYPE_INITIATOR_NEGO`.
const INITIATOR_NEGO: u32 = 0;

/// `MESSAGE_TYPE_ALERT`.
const ALERT: u32 = 7;

/// `ALERT_TYPE_PULSE`.
const PULSE: u32 = 1;

/// The 40-byte `MESSAGE_HEADER` with `signature`.
fn header(signature: [u8; 8], kind: u32, header_len: u32, message_len: u32) -> Vec<u8> {
    let mut out = signature.to_vec();
    for field in [kind, 0, header_len, message_len] {
        out.extend_from_slice(&field.to_le_bytes());
    }
    out.extend_from_slice(&CONVERSATION);
    out
}

/// A `u32` from a count.
fn word(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// A NEGO message with a fixed header of `header_len` bytes (96 or more
/// padded with zeros, fewer cut), `schemes` schemes and the extension types
/// `extensions`, each extension with an empty value.
fn nego(header_len: usize, schemes: usize, extensions: &[u32]) -> Vec<u8> {
    let schemes_at = header_len;
    let extensions_at = schemes_at.saturating_add(schemes.saturating_mul(16));
    let total = extensions_at.saturating_add(extensions.len().saturating_mul(12));
    let mut fixed = vec![0x5a; 32];
    fixed.extend_from_slice(&0_u64.to_le_bytes());
    fixed.extend_from_slice(&word(schemes_at).to_le_bytes());
    fixed.extend_from_slice(&u16::try_from(schemes).unwrap_or(u16::MAX).to_le_bytes());
    fixed.extend_from_slice(&word(extensions_at).to_le_bytes());
    fixed.extend_from_slice(
        &u16::try_from(extensions.len())
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    fixed.resize(header_len.saturating_sub(40), 0);
    let mut out = header(*b"NEGOEXTS", INITIATOR_NEGO, word(header_len), word(total));
    out.extend_from_slice(&fixed);
    for index in 0..schemes {
        out.extend_from_slice(&[u8::try_from(index & 0xff).unwrap_or(0); 16]);
    }
    for kind in extensions {
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&word(total).to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
    }
    out
}

/// An ALERT message with a fixed header of `header_len` bytes and the
/// alerts `(type, value)`.
fn alert(header_len: usize, alerts: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let entries_at = header_len;
    let values_at = entries_at.saturating_add(alerts.len().saturating_mul(12));
    let mut entries = Vec::new();
    let mut values = Vec::new();
    for (kind, value) in alerts {
        entries.extend_from_slice(&kind.to_le_bytes());
        entries.extend_from_slice(&word(values_at.saturating_add(values.len())).to_le_bytes());
        entries.extend_from_slice(&word(value.len()).to_le_bytes());
        values.extend_from_slice(value);
    }
    let total = values_at.saturating_add(values.len());
    let mut fixed = vec![0x3c; 16];
    fixed.extend_from_slice(&0_u32.to_le_bytes());
    fixed.extend_from_slice(&word(entries_at).to_le_bytes());
    fixed.extend_from_slice(
        &u16::try_from(alerts.len())
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    fixed.resize(header_len.saturating_sub(40), 0);
    let mut out = header(*b"NEGOEXTS", ALERT, word(header_len), word(total));
    out.extend_from_slice(&fixed);
    out.extend_from_slice(&entries);
    out.extend_from_slice(&values);
    out
}

/// Parse `token` as the first token of an accepting conversation.
fn parse(token: &[u8]) -> Result<Vec<Message>, Negoex> {
    Conversation::accepting().parse(token)
}

/// Whether the one alert of `token` carries `ALERT_VERIFY_NO_KEY`.
fn verify_no_key(token: &[u8]) -> Result<bool, TestError> {
    match parse(token)?.as_slice() {
        [Message::Alert(alert)] => Ok(alert.is_verify_no_key()),
        _ => Err("one ALERT message".into()),
    }
}

/// A token of 1 MiB is parsed (and refused for its zero header), one byte
/// more is `TokenTooLarge`.
#[test]
fn tokens_are_at_most_1_mib() {
    assert!(matches!(
        parse(&vec![0; MAX_TOKEN_LEN]),
        Err(Negoex::InvalidMessageSize)
    ));
    assert!(matches!(
        parse(&vec![0; MAX_TOKEN_LEN.saturating_add(1)]),
        Err(Negoex::TokenTooLarge {
            maximum: MAX_TOKEN_LEN,
            actual: _,
        })
    ));
}

/// The header sizes are checked before the signature: a message longer
/// than the token, or a header length beyond the message, is a size error
/// even with a bad signature; a 40-byte header length passes the generic
/// check and reaches the signature check.
#[test]
fn header_sizes_are_checked_before_the_signature() {
    let truncated = header(*b"BADSIGNA", INITIATOR_NEGO, 96, 200);
    assert!(matches!(parse(&truncated), Err(Negoex::InvalidMessageSize)));
    let minimal = header(*b"BADSIGNA", INITIATOR_NEGO, 40, 40);
    assert!(matches!(
        parse(&minimal),
        Err(Negoex::InvalidMessageSignature)
    ));
}

/// A fixed header may be longer than its fields but not shorter.
///
/// The spare bytes are skipped; a short header is refused even when the
/// fields it does hold fit: NEGO needs 96 bytes, ALERT 72.
#[test]
fn fixed_headers_have_their_minimum_size() -> Result<(), TestError> {
    assert_eq!(parse(&nego(100, 1, &[]))?.len(), 1);
    assert!(matches!(
        parse(&nego(92, 1, &[])),
        Err(Negoex::InvalidMessageSize)
    ));
    assert_eq!(parse(&alert(80, &[]))?.len(), 1);
    assert!(matches!(
        parse(&alert(68, &[])),
        Err(Negoex::InvalidMessageSize)
    ));
    Ok(())
}

/// A NEGO message lists at most 64 schemes and 16 extensions.
#[test]
fn nego_lists_are_bounded() -> Result<(), TestError> {
    assert_eq!(parse(&nego(96, 64, &[]))?.len(), 1);
    assert!(matches!(
        parse(&nego(96, 65, &[])),
        Err(Negoex::TooManySchemes {
            maximum: 64,
            actual: 65
        })
    ));
    assert_eq!(parse(&nego(96, 1, &[1; 16]))?.len(), 1);
    assert!(matches!(
        parse(&nego(96, 1, &[1; 17])),
        Err(Negoex::TooManyEntries {
            maximum: 16,
            actual: 17,
            field: _,
        })
    ));
    Ok(())
}

/// Only an extension type with the high bit set is critical, and a critical
/// extension is refused; type 0 and type 1 are skipped.
#[test]
fn only_critical_extensions_are_refused() -> Result<(), TestError> {
    assert_eq!(parse(&nego(96, 1, &[0, 1, 0x7fff_ffff]))?.len(), 1);
    for critical in [0x8000_0000, 0x8000_0001] {
        assert!(matches!(
            parse(&nego(96, 1, &[critical])),
            Err(Negoex::UnsupportedCriticalExtension)
        ));
    }
    Ok(())
}

/// An ALERT message lists at most 16 alerts.
#[test]
fn alert_lists_are_bounded() -> Result<(), TestError> {
    assert!(!verify_no_key(&alert(72, &vec![(2, Vec::new()); 16]))?);
    assert!(matches!(
        parse(&alert(72, &vec![(2, Vec::new()); 17])),
        Err(Negoex::TooManyEntries {
            maximum: 16,
            actual: 17,
            field: _,
        })
    ));
    Ok(())
}

/// `ALERT_VERIFY_NO_KEY` counts only in a PULSE alert whose value holds the
/// 8-byte pulse; a shorter pulse is skipped, another alert type ignored.
#[test]
fn verify_no_key_needs_a_whole_pulse() -> Result<(), TestError> {
    let pulse = [8_u32.to_le_bytes(), 1_u32.to_le_bytes()].concat();
    assert!(verify_no_key(&alert(72, &[(PULSE, pulse.clone())]))?);
    assert!(!verify_no_key(&alert(72, &[(2, pulse)]))?);
    assert!(!verify_no_key(&alert(
        72,
        &[(PULSE, 8_u32.to_le_bytes().to_vec())]
    ))?);
    Ok(())
}
