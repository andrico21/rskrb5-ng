//! Peer-controlled text never reaches an error `Display` raw (log forging, CWE-117).

use core::{
    error,
    fmt::{self, Display, Write as _},
};

#[cfg(feature = "tokio")]
use rskrb5_ng::client::transport::KdcProtocol;
#[cfg(feature = "spnego")]
use rskrb5_ng::error::{Iakerb, Spnego};
use rskrb5_ng::{
    client::process_kdc_error,
    error::{
        ApRep, ApReq, AuthData, AuthMessage, Client, Config, Fast, Kadmin, KdcProxy, KdcRep,
        KdcReq, Keytab, KrbCred, KrbErrorCodec, KrbPriv, KrbSafe, Messages, Otp, Pac, Pkinit,
        Routing, Service, Spake, Ticket,
    },
    krb_error,
};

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

/// The decoder text of every message error: rasn echoes the peer's own bytes for a malformed date.
#[test]
fn every_decode_variant_escapes_the_decoder_text() -> Result<(), TestError> {
    let decoded = || FORGED.to_owned();
    let target = "message";
    let mut texts = vec![
        (
            "ApRep",
            shown(&ApRep::Decode {
                target,
                message: decoded(),
            })?,
        ),
        (
            "ApReq",
            shown(&ApReq::Decode {
                target,
                message: decoded(),
            })?,
        ),
        (
            "AuthData",
            shown(&AuthData::Decode {
                target,
                message: decoded(),
            })?,
        ),
        (
            "Client",
            shown(&Client::Decode {
                target,
                message: decoded(),
            })?,
        ),
        (
            "Fast",
            shown(&Fast::Codec {
                action: "decode",
                target,
                message: decoded(),
            })?,
        ),
        (
            "Kadmin",
            shown(&Kadmin::Decode {
                target,
                message: decoded(),
            })?,
        ),
        (
            "KdcRep",
            shown(&KdcRep::Decode {
                target,
                message: decoded(),
            })?,
        ),
        (
            "KdcReq",
            shown(&KdcReq::Decode {
                target,
                message: decoded(),
            })?,
        ),
        (
            "KrbCred",
            shown(&KrbCred::Decode {
                target,
                message: decoded(),
            })?,
        ),
        (
            "KrbErrorCodec",
            shown(&KrbErrorCodec::Decode {
                target,
                message: decoded(),
            })?,
        ),
        (
            "KrbPriv",
            shown(&KrbPriv::Decode {
                target,
                message: decoded(),
            })?,
        ),
        (
            "KrbSafe",
            shown(&KrbSafe::Decode {
                target,
                message: decoded(),
            })?,
        ),
        (
            "Messages",
            shown(&Messages::Decode {
                target,
                message: decoded(),
            })?,
        ),
        (
            "Service",
            shown(&Service::Decode {
                target,
                message: decoded(),
            })?,
        ),
        (
            "Ticket",
            shown(&Ticket::Decode {
                target,
                message: decoded(),
            })?,
        ),
        ("Pac", shown(&Pac::DerDecode(decoded()))?),
        ("Spake", shown(&Spake::Malformed { message: decoded() })?),
        ("Otp", shown(&Otp::Malformed { message: decoded() })?),
    ];
    #[cfg(feature = "spnego")]
    texts.push((
        "Spnego",
        shown(&Spnego::Decode {
            target,
            message: decoded(),
        })?,
    ));
    let raw: Vec<&str> = texts
        .iter()
        .filter(|(_, text)| text.contains(CONTROL))
        .map(|(owner, _)| *owner)
        .collect();
    assert!(
        raw.is_empty(),
        "decoder text reached Display raw in: {raw:?}"
    );
    Ok(())
}

/// A DER KRB-ERROR whose `stime` GeneralizedTime holds `FORGED_TIME` instead of a date.
fn krb_error_with_forged_stime() -> Result<Vec<u8>, TestError> {
    /// gokrb5 KRB-ERROR fixture without optional fields; its `stime` is `19940610060317Z`.
    const FIXTURE: &str = concat!(
        "7E60305EA003020105A10302011EA305020301E240A411180F3139393430363130303630",
        "3331375AA505020301E240A60302013CA9101B0E415448454E412E4D49542E454455AA1A",
        "3018A003020101A111300F1B066866747361691B056578747261",
    );
    /// The same 15 octets as the date, with the control characters of `CONTROL` inside.
    const FORGED_TIME: &[u8; 15] = b"x\x1b[31m\nFORGED!!";
    let mut wire = hex::decode(FIXTURE)?;
    let date = b"19940610060317Z";
    let at = wire
        .windows(date.len())
        .position(|window| window == date)
        .ok_or("the fixture holds its stime")?;
    wire[at..at + date.len()].copy_from_slice(FORGED_TIME);
    Ok(wire)
}

/// A malformed `KerberosTime` of an unauthenticated KRB-ERROR must not forge a log line.
#[test]
fn a_malformed_kerberos_time_is_escaped_in_the_decode_error() -> Result<(), TestError> {
    let wire = krb_error_with_forged_stime()?;
    let error = krb_error::decode(&wire)
        .err()
        .ok_or("the malformed date decodes")?;
    assert_escaped(&error)
}

/// The same bytes through the client's KDC-error entry point.
#[test]
fn a_malformed_kerberos_time_is_escaped_in_the_client_decode_error() -> Result<(), TestError> {
    let wire = krb_error_with_forged_stime()?;
    let error = process_kdc_error(&wire)
        .err()
        .ok_or("the malformed date decodes")?;
    assert_escaped(&error)
}

/// An S4U2Self user named by the KDC that no GeneralString holds comes back in the error.
#[test]
fn invalid_kerberos_string_escapes_the_value() -> Result<(), TestError> {
    assert_escaped(&Client::InvalidKerberosString(FORGED.to_owned()))?;
    assert_escaped(&Kadmin::InvalidKerberosString(FORGED.to_owned()))?;
    assert_escaped(&KrbCred::InvalidKerberosString(FORGED.to_owned()))?;
    #[cfg(feature = "spnego")]
    assert_escaped(&Spnego::InvalidKerberosString(FORGED.to_owned()))?;
    Ok(())
}

/// The client of a RECEIVED KRB-CRED is chosen by its sender.
#[test]
fn credential_owner_escapes_the_received_client() -> Result<(), TestError> {
    assert_escaped(&AuthMessage::CredentialOwner {
        expected: FORGED.to_owned(),
        found: FORGED.to_owned(),
    })
}

/// A referral realm is KDC text, and the next request's realm: the configuration lookups print it.
#[test]
fn config_lookups_escape_the_realm() -> Result<(), TestError> {
    assert_escaped(&Config::NoRealm(FORGED.to_owned()))?;
    assert_escaped(&Config::NoKdc(FORGED.to_owned()))?;
    assert_escaped(&Config::NoKpasswdServer(FORGED.to_owned()))
}

/// The discovery errors of the request that follows a referral print its realm.
#[cfg(feature = "tokio")]
#[test]
fn discovery_errors_escape_the_realm() -> Result<(), TestError> {
    let realm = || FORGED.to_owned();
    assert_escaped(&Client::DnsSrvLookup {
        realm: realm(),
        protocol: KdcProtocol::Udp,
        message: "no records".to_owned(),
    })?;
    assert_escaped(&Client::DnsServiceUnavailable {
        service: "_kerberos".to_owned(),
        realm: realm(),
    })?;
    assert_escaped(&Client::NoKdcEndpoints {
        realm: realm(),
        protocol: KdcProtocol::Tcp,
    })?;
    assert_escaped(&Client::KdcEndpointFailures {
        realm: realm(),
        protocol: KdcProtocol::Tcp,
        failures: Vec::new(),
    })
}

/// The armor ticket and the proxy's trust anchors are looked up for the realm of the request.
#[test]
fn armor_and_proxy_errors_escape_the_realm() -> Result<(), TestError> {
    assert_escaped(&KdcProxy::NoAnchors {
        realm: FORGED.to_owned(),
    })?;
    assert_escaped(&Fast::ArmorUnavailable {
        realm: FORGED.to_owned(),
    })?;
    assert_escaped(&Fast::ArmorTicket {
        realm: FORGED.to_owned(),
        actual: "krbtgt/EXAMPLE.COM@EXAMPLE.COM".to_owned(),
    })
}

/// A client referral (RFC 6806) moves the AS exchange to a realm the KDC names.
#[test]
fn client_referral_realm_is_escaped_where_the_as_exchange_reports_it() -> Result<(), TestError> {
    assert_escaped(&Client::EncryptedTimestampDisabled {
        realm: FORGED.to_owned(),
    })?;
    assert_escaped(&Pkinit::NoAnchors {
        realm: FORGED.to_owned(),
    })?;
    assert_escaped(&Pkinit::KdcName {
        realm: FORGED.to_owned(),
    })
}
