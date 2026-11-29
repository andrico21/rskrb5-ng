//! The PA-SPAKE decoder at its bounds (RFC 9588 section 4).
//!
//! The message size, the group and factor counts, and the client's redacted
//! `Debug` (todo 29 mutation triage, lane B).

use core::error::Error;

use rskrb5_ng::preauth::spake::{Client, Group, Message, Policy};

/// One DER TLV with a definite length.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = content.len();
    let mut out = vec![tag];
    match (u8::try_from(length), u16::try_from(length)) {
        (Ok(short), _) if short < 0x80 => out.push(short),
        (Ok(one), _) => out.extend([0x81, one]),
        (_, Ok(two)) => {
            out.push(0x82);
            out.extend(two.to_be_bytes());
        }
        (_, Err(_)) => out.extend([0x83, 0, 0, 0]),
    }
    out.extend_from_slice(content);
    out
}

/// A support message offering `count` groups.
fn support(count: u8) -> Vec<u8> {
    let groups: Vec<u8> = (1..=count).flat_map(|group| tlv(0x02, &[group])).collect();
    tlv(0xa0, &tlv(0x30, &tlv(0xa0, &tlv(0x30, &groups))))
}

/// A challenge with a `pubkey_length`-byte element and `count` factors.
fn challenge(pubkey_length: usize, count: u8) -> Vec<u8> {
    let factors: Vec<u8> = (1..=count)
        .flat_map(|kind| tlv(0x30, &tlv(0xa0, &tlv(0x02, &[kind]))))
        .collect();
    let mut body = tlv(0xa0, &tlv(0x02, &[1]));
    body.extend(tlv(0xa1, &tlv(0x04, &vec![0x11; pubkey_length])));
    body.extend(tlv(0xa2, &tlv(0x30, &factors)));
    tlv(0xa1, &tlv(0x30, &body))
}

/// At least one and at most 16 groups.
#[test]
fn support_group_count_is_bounded() {
    assert!(Message::decode(&support(0)).is_err(), "no group");
    assert!(
        matches!(Message::decode(&support(16)), Ok(Message::Support { groups }) if groups.len() == 16),
        "16 groups"
    );
    assert!(Message::decode(&support(17)).is_err(), "17 groups");
}

/// At least one and at most 16 factors.
#[test]
fn challenge_factor_count_is_bounded() {
    assert!(Message::decode(&challenge(32, 0)).is_err(), "no factor");
    assert!(
        matches!(
            Message::decode(&challenge(32, 16)),
            Ok(Message::Challenge {
                group: _,
                pubkey: _,
                factors
            }) if factors.len() == 16
        ),
        "16 factors"
    );
    assert!(Message::decode(&challenge(32, 17)).is_err(), "17 factors");
}

/// A value of exactly `MAX_MESSAGE_BYTES` (4096) decodes; one byte more is refused.
#[test]
fn message_size_is_bounded() -> Result<(), Box<dyn Error>> {
    let sized = |total: usize| {
        (0..total)
            .map(|length| challenge(length, 1))
            .find(|bytes| bytes.len() == total)
            .ok_or("no challenge of that size")
    };
    assert!(Message::decode(&sized(4096)?).is_ok(), "at the bound");
    assert!(Message::decode(&sized(4097)?).is_err(), "over the bound");
    Ok(())
}

/// The client's `Debug` shows its policy.
#[test]
fn client_debug_shows_its_policy() {
    let p256 = format!("{:?}", Client::new(Policy::new([Group::P256])));
    let edwards = format!("{:?}", Client::new(Policy::new([Group::Edwards25519])));
    assert_ne!(p256, edwards);
}
