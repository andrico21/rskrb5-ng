//! The checks of `decode_reply` at their boundaries: the fixture's Mach
//! service and the macOS transport exchange these messages.

use crate::{
    Secret,
    error::Platform,
    mig::{INBAND_MAX, decode_reply, reply},
};

/// The failure of a malformed message.
const fn malformed(reason: &'static str) -> Platform {
    Platform::MalformedReply {
        cache_type: "KCM",
        reason,
    }
}

/// A reply of the fixture's service, `code` and `payload` in band, as the
/// client receives it: the kernel moves the sender's remote port into the
/// local field, so the remote port is null.
fn received(code: i32, payload: &[u8]) -> Result<Vec<u8>, Platform> {
    let message = reply(9, code, payload, 0)?;
    let ports = message.get(8..16).ok_or(malformed("test reply"))?;
    let (remote, local) = ports.split_at(4);
    Ok([
        message.get(..8).unwrap_or_default(),
        local,
        remote,
        message.get(16..).unwrap_or_default(),
    ]
    .concat())
}

/// A body of exactly 2048 bytes travels in band and decodes.
#[test]
fn an_inband_body_at_the_bound_decodes() -> Result<(), Platform> {
    // Given a reply whose body is exactly the in-band bound.
    let payload = vec![7_u8; INBAND_MAX];
    // When it is decoded.
    let decoded = decode_reply(&received(0, &payload)?)?;
    // Then the whole body is in band.
    assert_eq!(decoded, (0_i32, (Secret::from(payload), (0_u64, 0_u32))));
    Ok(())
}

/// The receive buffer is larger than the message: bytes after `msgh_size`
/// are not part of it; a size the count does not explain is refused.
#[test]
fn the_size_field_bounds_the_message() -> Result<(), Platform> {
    // Given a reply, the same reply in a larger buffer, one whose size claims
    // four more bytes, and one cut short of its size.
    let message = received(-5, &[1, 2, 3])?;
    let in_buffer = [message.as_slice(), &[0xff; 4]].concat();
    let mut grown = [message.as_slice(), &[0; 4]].concat();
    if let Some(size) = grown.get_mut(4..8) {
        size.copy_from_slice(&72_u32.to_le_bytes());
    }
    let cut = message.get(..64).unwrap_or_default();
    // When they are decoded.
    // Then the trailing bytes are ignored and the two disagreements are the
    // in-band count failure.
    let expected = (-5_i32, (Secret::from(vec![1_u8, 2, 3]), (0_u64, 0_u32)));
    assert_eq!(decode_reply(&message)?, expected);
    assert_eq!(decode_reply(&in_buffer)?, expected);
    let count = malformed("in-band count disagrees with the size");
    assert_eq!(decode_reply(&grown), Err(count));
    assert_eq!(decode_reply(cut), Err(count));
    Ok(())
}

/// A send-once notification is a dead server; a simple reply is a server
/// error only when it has the error reply's size and a nonzero code.
#[test]
fn notifications_and_simple_replies() -> Result<(), Platform> {
    // Given a send-once notification and simple replies with code 0, with
    // a wrong size, and with the right size and a code.
    let notification = [&[0_u8; 20][..], &0x47_u32.to_le_bytes(), &[0; 12]].concat();
    let simple = |size: u32, code: i32| {
        [
            &[0_u8; 4][..],
            &size.to_le_bytes(),
            &[0; 12],
            &101_u32.to_le_bytes(),
            &[0, 0, 0, 0, 1, 0, 0, 0],
            &code.to_le_bytes(),
            &[0; 4],
        ]
        .concat()
    };
    // When they are decoded.
    // Then each has its own typed failure.
    assert_eq!(
        decode_reply(&notification),
        Err(Platform::MachRpc { code: -308_i32 })
    );
    let no_error = malformed("simple reply without an error");
    assert_eq!(decode_reply(&simple(36_u32, 0_i32)), Err(no_error));
    assert_eq!(decode_reply(&simple(40_u32, -301_i32)), Err(no_error));
    let server_error = decode_reply(&simple(36_u32, -301_i32))
        .err()
        .ok_or(no_error)?;
    assert_eq!(server_error, Platform::MachRpc { code: -301_i32 });
    Ok(())
}
