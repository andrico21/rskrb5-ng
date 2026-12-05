//! Peer-controlled text never reaches an error `Display` raw (log forging, CWE-117).

use core::{
    error,
    fmt::{self, Display, Write as _},
};

#[cfg(feature = "spnego")]
use rskrb5_ng::error::Iakerb;
use rskrb5_ng::error::{Kadmin, Service};

/// Error type of the `Result`-returning tests.
type TestError = Box<dyn error::Error>;

/// Control characters a log line must not receive from a peer.
const CONTROL: [char; 3] = ['\u{1b}', '\n', '\0'];

/// A peer string that would forge a log line if printed raw.
const FORGED: &str = "x\u{1b}[31m\ny\0";

/// The `Display` text of `error`.
fn shown(error: &impl Display) -> Result<String, fmt::Error> {
    let mut text = String::new();
    write!(text, "{error}")?;
    Ok(text)
}

/// A ticket's server name comes from the cleartext AP-REQ before authentication.
#[test]
fn wrong_principal_escapes_the_ticket_name() -> Result<(), TestError> {
    let error = Service::WrongPrincipal {
        expected: "HTTP/host@EXAMPLE".to_owned(),
        actual: FORGED.to_owned(),
    };
    assert!(!shown(&error)?.contains(CONTROL));
    Ok(())
}

/// A kpasswd result text is server-controlled; its bytes stay in the fields.
#[test]
fn password_change_failed_keeps_peer_text_out_of_display() -> Result<(), TestError> {
    let error = Kadmin::PasswordChangeFailed {
        code: 5,
        text: FORGED.to_owned(),
        text_raw: FORGED.as_bytes().to_vec(),
    };
    let text = shown(&error)?;
    assert!(!text.contains(CONTROL));
    assert!(text.contains('5'), "the result code stays in Display");
    Ok(())
}

/// The realm of an IAKERB header is read before any authentication.
#[cfg(feature = "spnego")]
#[test]
fn realm_not_permitted_escapes_the_realm() -> Result<(), TestError> {
    let error = Iakerb::RealmNotPermitted(FORGED.to_owned());
    assert!(!shown(&error)?.contains(CONTROL));
    Ok(())
}
