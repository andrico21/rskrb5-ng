//! The staging of a credential payload.

use super::{TestError, credential};
use crate::{
    capacity_observer_tests::{assert_never_reallocated, forget},
    ccache::keyring::payload::credential_bytes,
};

/// A credential payload is staged in a block of exactly its encoded length: the session key is in
/// it, and a block that a write outgrows would be freed with a prefix of it, unerased.
#[test]
fn a_credential_payload_is_never_reallocated() -> Result<(), TestError> {
    for ticket in [&b""[..], b"t", &[0x5A; 100], &[0x5A; 1000]] {
        let credential = credential("krbtgt/EXAMPLE.COM", 1_900_000_000, ticket);
        forget();
        let payload = credential_bytes(&credential)?;
        assert_never_reallocated(
            "keyring credential payload",
            &format!("ticket of {} bytes", ticket.len()),
            payload.len(),
        );
    }
    Ok(())
}
