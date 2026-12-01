//! `RPCSEC_GSS` record marking: `encode`, `fragment` and `decode`.

use rskrb5_ng::rpcsec_gss;

use crate::context::{Context as _, TestError};

/// A message is framed as one last fragment: its length with the top bit set.
#[test]
fn a_message_is_one_last_fragment() {
    assert_eq!(
        rpcsec_gss::encode_record(b"abc").as_slice(),
        [0x80, 0, 0, 3, b'a', b'b', b'c']
    );
    assert_eq!(rpcsec_gss::encode_record(b"").as_slice(), [0x80, 0, 0, 0]);
}

/// Fragments reassemble into the message and report the bytes they took.
#[test]
fn fragments_reassemble_up_to_the_last() -> Result<(), TestError> {
    // Given two fragments, the second the last, and the start of the next record.
    let bytes = [
        0, 0, 0, 2, b'a', b'b', 0x80, 0, 0, 4, b'c', b'd', b'e', b'f', 0x80, 0,
    ];
    // When the record is decoded, Then both fragments make the message.
    let (message, consumed) = rpcsec_gss::decode_record(&bytes)?.context("a whole record")?;
    assert_eq!(message.as_slice(), b"abcdef");
    assert_eq!(consumed, 14);
    // And a single empty last fragment is an empty message.
    let (empty, taken) = rpcsec_gss::decode_record(&[0x80, 0, 0, 0])?.context("an empty record")?;
    assert!(empty.is_empty(), "an empty last fragment holds no message");
    assert_eq!(taken, 4);
    Ok(())
}
