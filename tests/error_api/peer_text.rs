//! Peer-controlled text never reaches an error `Display` raw (log forging, CWE-117).

use core::{
    error,
    fmt::{self, Display, Write as _},
};

#[cfg(feature = "tokio")]
use rskrb5_ng::client::transport::KdcProtocol;
#[cfg(feature = "spnego")]
use rskrb5_ng::error::Iakerb;
use rskrb5_ng::error::{Client, Fast, Kadmin, Keytab, Routing, Service};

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

/// Assert that `error` shows `FORGED` escaped: none of the control characters in `CONTROL`.
fn assert_escaped(error: &impl Display) -> Result<(), TestError> {
    let text = shown(error)?;
    assert!(
        !text.contains(CONTROL),
        "a peer string reached Display raw: {text:?}"
    );
    Ok(())
}

/// The name a keytab lookup misses is the cleartext ticket name of an AP-REQ.
#[test]
fn no_matching_key_escapes_the_ticket_name() -> Result<(), TestError> {
    assert_escaped(&Keytab::NoMatchingKey {
        principal: FORGED.to_owned(),
        realm: FORGED.to_owned(),
        kvno: 1,
        etype: 18,
    })
}

/// The authenticator's client name is chosen by the holder of a valid ticket.
#[test]
fn client_principal_mismatch_escapes_both_clients() -> Result<(), TestError> {
    assert_escaped(&Service::ClientPrincipalMismatch {
        authenticator: FORGED.to_owned(),
        ticket: FORGED.to_owned(),
    })
}

/// The service name of the ticket checks is the cleartext name of the AP-REQ.
#[test]
fn ticket_expired_escapes_the_service() -> Result<(), TestError> {
    assert_escaped(&Service::TicketExpired {
        service: FORGED.to_owned(),
        realm: FORGED.to_owned(),
    })
}

/// See [`ticket_expired_escapes_the_service`].
#[test]
fn ticket_not_yet_valid_escapes_the_service() -> Result<(), TestError> {
    assert_escaped(&Service::TicketNotYetValid {
        service: FORGED.to_owned(),
        realm: FORGED.to_owned(),
    })
}

/// See [`ticket_expired_escapes_the_service`].
#[test]
fn bad_client_address_escapes_the_service() -> Result<(), TestError> {
    assert_escaped(&Service::BadClientAddress {
        service: FORGED.to_owned(),
        realm: FORGED.to_owned(),
    })
}

/// See [`ticket_expired_escapes_the_service`].
#[test]
fn required_client_address_missing_escapes_the_service() -> Result<(), TestError> {
    assert_escaped(&Service::RequiredClientAddressMissing {
        service: FORGED.to_owned(),
        realm: FORGED.to_owned(),
    })
}

/// The client name of a KDC-REP is read before its encrypted part is checked.
#[test]
fn kdc_reply_client_mismatch_escapes_the_names() -> Result<(), TestError> {
    assert_escaped(&Client::PrincipalMismatch {
        expected: FORGED.to_owned(),
        actual: FORGED.to_owned(),
    })
}

/// The service name of a KDC-REP or of its ticket is read before the reply is checked.
#[test]
fn kdc_reply_service_mismatch_escapes_the_names() -> Result<(), TestError> {
    assert_escaped(&Client::ServicePrincipalMismatch {
        expected: FORGED.to_owned(),
        actual: FORGED.to_owned(),
    })
}

/// A referral names its realm in KDC-controlled text.
#[test]
fn referral_loop_escapes_the_realm() -> Result<(), TestError> {
    assert_escaped(&Client::ReferralLoop {
        realm: FORGED.to_owned(),
    })
}

/// A referral ticket names its service in KDC-controlled text.
#[test]
fn invalid_referral_ticket_escapes_the_service() -> Result<(), TestError> {
    assert_escaped(&Client::InvalidReferralTicket {
        service: FORGED.to_owned(),
    })
}

/// A session's ticket names its service in KDC-controlled text.
#[test]
fn invalid_tgt_session_escapes_the_service() -> Result<(), TestError> {
    assert_escaped(&Client::InvalidTgtSession {
        service: FORGED.to_owned(),
    })
}

/// A DNS SRV target and the other names of a DNS answer are not the resolver's.
#[cfg(feature = "tokio")]
#[test]
fn dns_srv_lookup_escapes_the_answer_text() -> Result<(), TestError> {
    assert_escaped(&Client::DnsSrvLookup {
        realm: "EXAMPLE.COM".to_owned(),
        protocol: KdcProtocol::Udp,
        message: FORGED.to_owned(),
    })
}

/// The armor ticket's service comes from a KDC reply or a cache.
#[test]
fn armor_ticket_escapes_the_service() -> Result<(), TestError> {
    assert_escaped(&Fast::ArmorTicket {
        realm: "EXAMPLE.COM".to_owned(),
        actual: FORGED.to_owned(),
    })
}

/// A realm path walked for a KDC-named realm.
#[test]
fn path_loop_escapes_the_realm() -> Result<(), TestError> {
    assert_escaped(&Routing::PathLoop {
        realm: FORGED.to_owned(),
    })
}
