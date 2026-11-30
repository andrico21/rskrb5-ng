//! `Request::frame` and `reply_length` of the KCM wire format.

use rskrb5_ng::{
    ccache::kcm::wire::{self, Residual, calls},
    error::Kcm as Error,
};

use crate::context::{Context as _, TestError};

/// A request is its length as four big-endian bytes, then the request itself.
#[test]
fn request_frames_carry_their_length_and_body() -> Result<(), TestError> {
    // Given a request without a payload, Then the frame is the length and the opcode.
    assert_eq!(
        calls::get_default_cache().request().frame()?.as_slice(),
        [0, 0, 0, 4, 2, 0, 0, 0x14]
    );
    // And a request with a zero-terminated name follows it byte for byte.
    let name = Residual::new("0:777").context("a residual")?;
    assert_eq!(
        calls::get_principal(&name).request().frame()?.as_slice(),
        [
            0, 0, 0, 10, 2, 0, 0, 8, b'0', b':', b'7', b'7', b'7', 0
        ]
    );
    Ok(())
}

/// The announced reply length is kept up to the limit and refused above it.
#[test]
fn reply_length_is_exact_up_to_the_limit() -> Result<(), TestError> {
    assert_eq!(wire::reply_length([0, 0, 0, 0], 8)?, 0);
    assert_eq!(wire::reply_length([0, 0, 0, 5], 8)?, 5);
    assert_eq!(wire::reply_length([0, 0, 0, 8], 8)?, 8);
    assert!(matches!(
        wire::reply_length([0, 0, 0, 9], 8),
        Err(Error::ReplyTooBig {
            length: 9,
            limit: 8
        })
    ));
    Ok(())
}
