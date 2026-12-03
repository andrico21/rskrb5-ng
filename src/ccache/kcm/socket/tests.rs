//! The ownership rule of the daemon socket.

use std::io;

use super::{Trust, judge, tolerate_closed_peer};
use crate::{
    error::{Kcm as Error, KcmRefusal},
    file_name,
};

/// A user that is neither root nor the user running the test is refused with
/// its id, or with the identity refusal where this process's user cannot be
/// read; root and a named user pass.
#[test]
fn a_stranger_is_refused_unless_named() -> Result<(), io::Error> {
    let own = file_name::process_identity().map(|(_real, effective)| effective);
    let stranger = match own {
        Ok(12_345) => 12_346_u32,
        Ok(_) | Err(_) => 12_345_u32,
    };
    let refusal = KcmRefusal::UntrustedOwner { uid: stranger };
    match (judge(&Trust::new(), stranger, refusal), own.is_ok()) {
        (Err(Error::Untrusted(KcmRefusal::UntrustedOwner { uid })), true) => {
            assert_eq!(uid, stranger, "the refusal names the owner");
        }
        (Err(Error::Untrusted(KcmRefusal::IdentityUnavailable)), false) => {}
        (other, _known) => return Err(io::Error::other(format!("{other:?}"))),
    }
    judge(&Trust::new().with_uid(stranger), stranger, refusal).map_err(io::Error::other)?;
    judge(&Trust::new(), 0, refusal).map_err(io::Error::other)?;
    Ok(())
}

/// A socket timeout that macOS refuses with `EINVAL` for a closed peer is tolerated; any other
/// failure is kept and success stays success.
#[test]
fn only_the_refusal_of_a_closed_peer_is_tolerated() {
    // Given the failure of a closed peer and another failure of arming a timeout.
    let closed_peer = tolerate_closed_peer(Err(io::ErrorKind::InvalidInput.into()));
    let other = tolerate_closed_peer(Err(io::ErrorKind::PermissionDenied.into()));
    // When success is passed through as well.
    let success = tolerate_closed_peer(Ok(()));
    // Then only the first failure is tolerated.
    assert!(closed_peer.is_ok(), "the closed peer is tolerated");
    assert!(success.is_ok(), "success stays success");
    assert_eq!(
        other.err().map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied),
        "another failure is kept"
    );
}
