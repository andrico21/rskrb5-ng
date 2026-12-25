//! Independent owner observations for GSS plaintext staging.

use core::{
    cell::{Cell, RefCell},
    error::Error as StdError,
};

use rasn::der;
use zeroize::Zeroizing;

use super::{Error, GSSAPI_INITIATOR_SEAL_USAGE, GSSAPI_INITIATOR_SIGN_USAGE, MicToken, WrapToken};
use crate::{
    capacity_observer_tests::{assert_never_reallocated, forget},
    keytab::EncryptionKey,
};

/// Negotiation setters erase every old live token and MIC allocation before assignment.
#[test]
fn negotiation_replacements_erase_live_credentials() -> Result<(), hex::FromHexError> {
    let mut mechanism = super::Krb5MechToken::ap_req(hex::decode("41".repeat(16))?);
    let mut initial = super::NegTokenInit::krb5(vec![0x52; 17]);
    initial.set_mech_list_mic(Some(vec![0x63; 18].into()));
    let mut response = super::NegTokenResp::accept_completed().with_response_token(vec![0x74; 19]);
    response.set_mech_list_mic(Some(vec![0x85; 20].into()));
    EVENTS.with_borrow_mut(Vec::clear);
    mechanism.set_message(vec![0x96; 21].into());
    initial.set_mech_token(None);
    initial.set_mech_list_mic(None);
    response = response.with_response_token(vec![0xa7; 22]);
    response.set_mech_list_mic(None);
    EVENTS.with_borrow(|events| {
        assert_eq!(
            events.as_slice(),
            [
                ("mechanism-replace", 16, true),
                ("init-token-replace", 17, true),
                ("init-mic-replace", 18, true),
                ("response-token-replace", 19, true),
                ("response-mic-replace", 20, true),
            ]
        );
    });
    Ok(())
}

/// MIC and Wrap builders erase live prior plaintext and checksum allocations.
#[test]
fn gss_replacements_erase_live_credentials() -> Result<(), hex::FromHexError> {
    let mic = MicToken::new(0, 1)
        .with_payload(hex::decode("41".repeat(16))?)
        .with_checksum(Some(vec![0x52; 17]));
    let wrap = WrapToken::new(0, 2)
        .with_payload(vec![0x63; 18])
        .with_checksum(Some(vec![0x74; 19]));
    EVENTS.with_borrow_mut(Vec::clear);
    let mut replaced_mic = mic.with_payload(vec![0x85; 20]).with_checksum(None);
    let mut replaced_wrap = wrap.with_payload(vec![0x96; 21]).with_checksum(None);
    replaced_mic.clear_payload();
    replaced_wrap.clear_payload();
    EVENTS.with_borrow(|events| {
        assert_eq!(
            events.as_slice(),
            [
                ("mic-payload-replace", 16, true),
                ("mic-checksum-replace", 17, true),
                ("wrap-payload-replace", 18, true),
                ("wrap-checksum-replace", 19, true),
                ("mic-payload-replace", 20, true),
                ("wrap-payload-replace", 21, true),
            ]
        );
    });
    Ok(())
}

/// Dropping a MIC token, an unsealed Wrap token and a sealed Wrap token erases their checksums
/// and encrypted body before release.
#[test]
fn dropped_tokens_erase_their_checksums_and_bodies() -> Result<(), Error> {
    let key = EncryptionKey::new(17, vec![0x42; 16]);
    let mic = MicToken::new_initiator(vec![0x77; 5], &key)?;
    let signed = WrapToken::new_initiator(vec![0x77; 5], &key)?;
    let mut sealed = WrapToken::new_initiator(vec![0x77; 5], &key)?;
    sealed.encrypt_payload_with_confounder(&key, GSSAPI_INITIATOR_SEAL_USAGE, &[0x11; 16])?;
    DROPS.with_borrow_mut(Vec::clear);
    drop(mic);
    drop(signed);
    drop(sealed);
    DROPS.with_borrow(|events| {
        assert_eq!(
            events.as_slice(),
            [
                ("mic-checksum-drop", 12, true),
                ("wrap-checksum-drop", 12, true),
                ("wrap-body-drop", 61, true),
            ]
        );
    });
    Ok(())
}

/// Sealing and decrypting into an existing token erase replaced checksum and plaintext.
#[test]
fn sealed_wrap_replacements_erase_live_credentials() -> Result<(), Box<dyn StdError>> {
    let key = EncryptionKey::new(17, hex::decode("4142434445464748494a4b4c4d4e4f50")?);
    let mut token = WrapToken::new(0, 42)
        .with_payload(vec![0x52; 16])
        .with_checksum(Some(vec![0x63; 17]));
    EVENTS.with_borrow_mut(Vec::clear);
    token.encrypt_payload_with_confounder(&key, GSSAPI_INITIATOR_SEAL_USAGE, &[0; 16])?;
    let retained = token.decrypt_and_set_payload(&key, GSSAPI_INITIATOR_SEAL_USAGE)?;
    assert_eq!(retained, [0x52; 16]);
    EVENTS.with_borrow(|events| {
        let replacements = events
            .iter()
            .filter(|event| event.0.contains("replace"))
            .copied()
            .collect::<Vec<_>>();
        assert_eq!(
            replacements,
            [
                ("wrap-seal-checksum-replace", 17, true),
                ("wrap-payload-replace", 16, true)
            ]
        );
    });
    Ok(())
}

/// Completion verification erases its encoded offer on success and MIC failure.
#[test]
fn completion_offer_encoding_is_erased() -> Result<(), Box<dyn StdError>> {
    use core::time::Duration;
    use std::time::SystemTime;

    use crate::{
        ap_rep, ap_req,
        client::{AsRepSession, principal::Principal},
        ticket,
    };

    let request = ap_req::decode(include_bytes!("../../tests/fixtures/valid_ap_req.der"))?;
    let ticket_key = EncryptionKey::new(
        18,
        hex::decode("9cad00bbc72d703258e911dc18e6d5487cf737bf67fd111f0c2463ad6033bf51")?,
    );
    let part = ticket::decrypt_ticket_enc_part(&request.ticket, &ticket_key)?;
    let key = EncryptionKey::new(part.key.r#type, part.key.value.as_ref().to_vec());
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let session = AsRepSession::new(
        Principal::user("TEST.GOKRB5", "testuser1"),
        Principal::new("TEST.GOKRB5", 1, ["HTTP", "host.test.gokrb5"]),
        key,
        der::encode(&request.ticket)?.into(),
        [0; 4],
        now,
        now + Duration::from_secs(3600),
    );
    let context = super::init_sec_context_with_confounder(
        &session,
        super::InitiatorContextOptions::new().with_sequence_number(Some(42)),
        now,
        0,
        &[0x22; 16],
    )?;
    let auth = ap_req::decrypt_ap_req_authenticator(&context.ap_req, session.session_key(), 11)?;
    let reply_part = rasn_kerberos::EncApRepPart {
        ctime: auth.ctime,
        cusec: auth.cusec,
        subkey: None,
        seq_number: Some(42),
    };
    let reply = ap_rep::build_ap_rep_with_confounder(
        &reply_part,
        session.session_key(),
        None,
        &[0x23; 16],
    )?;
    let encoded = Zeroizing::new(context.spnego_token.encode()?);
    let list = super::negotiation::received_mech_types(&encoded)?;
    let mut mic = MicToken::new(super::GSS_TOKEN_FLAG_SENT_BY_ACCEPTOR, 42).with_payload(list);
    mic.set_checksum(session.session_key(), super::GSSAPI_ACCEPTOR_SIGN_USAGE)?;
    let mut response = super::NegTokenResp::accept_completed()
        .with_response_token(super::Krb5MechToken::ap_rep(ap_rep::encode(&reply)?).encode()?);
    response.supported_mech = Some(super::ObjectIdentifier::krb5());
    response.mech_list_mic = Some(Zeroizing::new(mic.encode()?));
    for valid in [true, false] {
        if !valid {
            mic = MicToken::new(super::GSS_TOKEN_FLAG_SENT_BY_ACCEPTOR, 42)
                .with_payload(super::negotiation::received_mech_types(&encoded)?);
            mic.set_checksum(
                &EncryptionKey::new(18, vec![0x99; 32]),
                super::GSSAPI_ACCEPTOR_SIGN_USAGE,
            )?;
            response.mech_list_mic = Some(Zeroizing::new(mic.encode()?));
        }
        EVENTS.with_borrow_mut(Vec::clear);
        let result = context.validate_completion(&response);
        if valid {
            result?;
        } else {
            assert!(matches!(result, Err(Error::InvalidMechListMic)));
        }
        EVENTS.with_borrow(|events| {
            let offer = events
                .iter()
                .filter(|event| event.0 == "completion-offer")
                .collect::<Vec<_>>();
            assert_eq!(offer.len(), 1, "completion offer owner never erased");
            assert!(
                offer
                    .iter()
                    .all(|event| event.1 == encoded.len() && event.2),
                "completion offer retained credential bytes"
            );
        });
    }
    Ok(())
}

/// A moved plaintext owner records whether the constructor adopts it before failing.
struct Adoption<'observer>(&'observer Cell<bool>);

impl From<Adoption<'_>> for Zeroizing<Vec<u8>> {
    #[inline]
    fn from(value: Adoption<'_>) -> Self {
        value.0.set(true);
        Self::new(vec![0x77; 5])
    }
}

/// Invalid key selection cannot bypass adoption of a consumed plaintext owner.
#[test]
fn rejected_constructors_adopt_plaintext() -> Result<(), Error> {
    for etype in [1_i32, 999_i32] {
        let key = EncryptionKey::new(etype, vec![0; 16]);
        for constructor in 0_u8..3 {
            let adopted = Cell::new(false);
            match constructor {
                0 => {
                    drop(
                        MicToken::new_initiator(Adoption(&adopted), &key)
                            .err()
                            .ok_or(Error::MissingGssChecksum)?,
                    );
                }
                1 => {
                    drop(
                        WrapToken::new_initiator(Adoption(&adopted), &key)
                            .err()
                            .ok_or(Error::MissingGssChecksum)?,
                    );
                }
                _ => {
                    drop(
                        WrapToken::new_initiator_sealed(Adoption(&adopted), &key)
                            .err()
                            .ok_or(Error::MissingGssChecksum)?,
                    );
                }
            }
            assert!(
                adopted.get(),
                "constructor {constructor} failed before adopting plaintext"
            );
        }
    }
    Ok(())
}

thread_local! {
    /// Allocation admission records, before any subsequent plaintext append.
    static CAPACITIES: RefCell<Vec<(&'static str, usize, usize)>> = const { RefCell::new(Vec::new()) };
    /// Erasures observed on this test thread.
    ///
    /// The drop of a staging block, the erasure of a value a setter replaces or clears, and the
    /// checksum that sealing a Wrap token replaces. Token destructors report to `DROPS` instead,
    /// so an operation's list is never mixed with another operation's.
    static EVENTS: RefCell<Vec<(&'static str, usize, bool)>> = const { RefCell::new(Vec::new()) };
    /// Erasures made by the destructors of tokens, kept apart so that a token dropped by one
    /// operation of this test does not add an event to another operation's list.
    static DROPS: RefCell<Vec<(&'static str, usize, bool)>> = const { RefCell::new(Vec::new()) };
}

/// Observe capacity before an owner can append authenticated headers to plaintext.
pub(super) fn observe_capacity(purpose: &'static str, length: usize, capacity: usize) {
    CAPACITIES.with_borrow_mut(|events| events.push((purpose, length, capacity)));
}

/// MIC and unsealed Wrap verification never grow an allocation containing plaintext.
#[test]
fn checksum_staging_has_capacity_before_plaintext() -> Result<(), Error> {
    let key = EncryptionKey::new(17, vec![0x42; 16]);
    let mic = MicToken::new_initiator(vec![0x77; 5], &key)?;
    let wrap = WrapToken::new_initiator(vec![0x77; 5], &key)?;
    CAPACITIES.with_borrow_mut(Vec::clear);
    mic.verify(&key, GSSAPI_INITIATOR_SIGN_USAGE)?;
    wrap.verify(&key, GSSAPI_INITIATOR_SEAL_USAGE)?;
    CAPACITIES.with_borrow(|events| {
        assert_eq!(events.len(), 2);
        for &(purpose, length, capacity) in events {
            assert!(
                capacity >= 21,
                "{purpose}: length={length}, capacity={capacity}"
            );
        }
    });
    Ok(())
}

/// Observe initialized bytes a destructor erased, before deallocation, without unsafe access.
pub(super) fn observe_drop(purpose: &'static str, bytes: &[u8]) {
    DROPS.with_borrow_mut(|events| {
        events.push((purpose, bytes.len(), bytes.iter().all(|byte| *byte == 0)));
    });
}

/// Observe initialized bytes after erasure, before deallocation, without unsafe access.
pub(super) fn observe(purpose: &'static str, bytes: &[u8]) {
    EVENTS.with_borrow_mut(|events| {
        events.push((purpose, bytes.len(), bytes.iter().all(|byte| *byte == 0)));
    });
}

/// Each operation must erase exactly its own staging, including malformed-header exits.
#[test]
fn every_staging_owner_erases_its_live_bytes() -> Result<(), Error> {
    let key = EncryptionKey::new(17, vec![0x42; 16]);
    drop(super::scratch::Scratch::new(vec![0x55], "observer-control"));
    assert_events(&[("observer-control", 1, true)]);
    EVENTS.with_borrow_mut(Vec::clear);
    let mic = MicToken::new_initiator(vec![0x77; 5], &key)?;
    assert_events(&[("mic-checksum", 21, true)]);
    mic.verify(&key, GSSAPI_INITIATOR_SIGN_USAGE)?;
    assert_events(&[("mic-checksum", 21, true)]);
    let mut wrap = WrapToken::new_initiator(vec![0x77; 5], &key)?;
    assert_events(&[("wrap-checksum", 21, true)]);
    let wire = wrap.encode()?;
    assert_events(&[("wrap-encode", 33, true)]);
    drop(WrapToken::decode(&wire, false)?);
    assert_events(&[("wrap-decode", 17, true)]);
    wrap.encrypt_payload_with_confounder(&key, GSSAPI_INITIATOR_SEAL_USAGE, &[0x11; 16])?;
    assert_events(&[
        ("wrap-seal-checksum-replace", 12, true),
        ("wrap-seal", 33, true),
    ]);
    wrap.verify(&key, GSSAPI_INITIATOR_SEAL_USAGE)?;
    assert_events(&[("wrap-decrypt", 5, true), ("wrap-verify", 5, true)]);
    wrap.snd_seq_num = 1;
    assert!(matches!(
        wrap.decrypt_payload(&key, GSSAPI_INITIATOR_SEAL_USAGE),
        Err(Error::InvalidGssEncryptedHeader)
    ));
    assert_events(&[("wrap-decrypt", 33, true)]);
    Ok(())
}

/// Public payload storage keeps its erasing owner on replacement and decryption.
#[test]
fn payload_storage_requires_zeroizing_owners() -> Result<(), Error> {
    let key = EncryptionKey::new(17, vec![0x42; 16]);
    let mic = MicToken::new(0, 0)
        .with_payload(vec![1])
        .with_payload(vec![2]);
    let payload: &Option<Zeroizing<Vec<u8>>> = &mic.payload;
    assert_eq!(
        payload.as_ref().map(|bytes| bytes.as_slice()),
        Some([2].as_slice())
    );
    let mut wrap = WrapToken::new_initiator_sealed_with_confounder(vec![3], &key, &[0; 16])?;
    assert_eq!(
        wrap.decrypt_and_set_payload(&key, GSSAPI_INITIATOR_SEAL_USAGE)?,
        &[3]
    );
    let stored: &Option<Zeroizing<Vec<u8>>> = &wrap.payload;
    assert_eq!(
        stored.as_ref().map(|bytes| bytes.as_slice()),
        Some([3].as_slice())
    );
    Ok(())
}

/// Consuming constructors accept the caller's zeroizing allocation directly.
#[test]
fn constructors_accept_zeroizing_payloads() -> Result<(), Error> {
    let key = EncryptionKey::new(17, vec![0x42; 16]);
    let payload = Zeroizing::new(vec![0x77; 5]);
    let mic = MicToken::new_initiator(payload.clone(), &key)?;
    let wrap = WrapToken::new_initiator_sealed_with_confounder(payload, &key, &[0; 16])?;
    assert_eq!(mic.payload.as_ref().map(|bytes| bytes.len()), Some(5));
    assert_eq!(
        wrap.decrypt_payload(&key, GSSAPI_INITIATOR_SEAL_USAGE)?,
        vec![0x77; 5]
    );
    Ok(())
}

/// Failed crypto operations erase their staging without changing stored plaintext.
#[test]
fn failed_operations_erase_staging() -> Result<(), Error> {
    let key = EncryptionKey::new(17, vec![0x42; 16]);
    let mut wrap = WrapToken::new(0, 42).with_payload(vec![0x77; 5]);
    EVENTS.with_borrow_mut(Vec::clear);
    assert!(matches!(
        wrap.encrypt_payload_with_confounder(&key, GSSAPI_INITIATOR_SEAL_USAGE, &[]),
        Err(Error::Crypto(_))
    ));
    assert_events(&[("wrap-seal", 21, true)]);
    assert_eq!(
        wrap.payload.as_ref().map(|bytes| bytes.as_slice()),
        Some([0x77; 5].as_slice())
    );
    let unsupported = EncryptionKey::new(999, vec![0; 16]);
    assert!(matches!(
        wrap.set_checksum(&unsupported, GSSAPI_INITIATOR_SEAL_USAGE),
        Err(Error::UnsupportedEtype(999_i32))
    ));
    assert_events(&[("wrap-checksum", 21, true)]);
    let mic = MicToken::new(0, 0).with_payload(vec![0x77; 5]);
    assert!(matches!(
        mic.verify(&unsupported, GSSAPI_INITIATOR_SIGN_USAGE),
        Err(Error::UnsupportedEtype(999_i32))
    ));
    assert_events(&[("mic-checksum", 21, true)]);
    wrap.encrypt_payload_with_confounder(&key, GSSAPI_INITIATOR_SEAL_USAGE, &[0; 16])?;
    assert_events(&[("wrap-seal", 21, true)]);
    wrap.ec = 100;
    assert!(matches!(
        wrap.decrypt_payload(&key, GSSAPI_INITIATOR_SEAL_USAGE),
        Err(Error::GssDecryptedTokenTooShort {
            minimum: _,
            actual: _
        })
    ));
    assert_events(&[("wrap-decrypt", 21, true)]);
    Ok(())
}

/// Consume the complete event list, so an unrelated owner's erasure cannot mask a missing one.
fn assert_events(expected: &[(&str, usize, bool)]) {
    EVENTS.with_borrow_mut(|events| {
        assert_eq!(events.as_slice(), expected);
        events.clear();
    });
}

/// Genuine credential encoding and both successful and failing parsing erase their staging.
#[test]
fn credential_staging_is_erased() -> Result<(), Error> {
    let credential = include_bytes!("../../tests/fixtures/valid_ap_req.der");
    EVENTS.with_borrow_mut(Vec::clear);
    let mechanism = super::Krb5MechToken::ap_req(credential.to_vec()).encode()?;
    EVENTS.with_borrow_mut(|events| {
        assert_eq!(events.len(), 1, "mechanism staging erasure missing");
        assert!(
            events.iter().all(|event| event.2),
            "staging retained credential bytes"
        );
        events.clear();
    });
    let mut init = super::NegTokenInit::krb5(mechanism.clone());
    init.mech_list_mic = Some(Zeroizing::new(vec![0x42; 16]));
    let token = super::Token::Init(init);
    let header = super::negotiate_header(&token)?;
    EVENTS.with_borrow_mut(|events| {
        assert_eq!(
            events.iter().map(|event| event.0).collect::<Vec<_>>(),
            [
                "init-token-field",
                "init-token-octets",
                "init-mic-field",
                "init-mic-octets",
                "init-sequence",
                "init-fields",
                "token-choice",
                "token-content",
                "header-encode",
            ]
        );
        assert!(
            events.iter().all(|event| event.2),
            "encoder staging retained bytes"
        );
        events.clear();
    });
    drop(super::parse_negotiate_header(&header)?);
    EVENTS.with_borrow_mut(|events| {
        assert_eq!(events.len(), 1, "decoded header staging missing");
        assert!(
            events.iter().all(|event| event.2),
            "decoded credential retained"
        );
        events.clear();
    });
    drop(
        super::parse_negotiate_header("Negotiate AQIDBA==")
            .err()
            .ok_or(Error::EmptyInput)?,
    );
    assert_events(&[("header-decode", 4, true)]);
    let mut response = super::NegTokenResp::accept_completed().with_response_token(mechanism);
    response.mech_list_mic = Some(Zeroizing::new(vec![0x42; 16]));
    drop(super::response_token_header(&response)?);
    EVENTS.with_borrow_mut(|events| {
        assert_eq!(
            events.iter().map(|event| event.0).collect::<Vec<_>>(),
            [
                "response-token-field",
                "response-token-octets",
                "response-mic-field",
                "response-mic-octets",
                "response-sequence",
                "response-fields",
                "header-encode",
            ]
        );
        assert!(
            events.iter().all(|event| event.2),
            "response staging retained bytes"
        );
        events.clear();
    });
    Ok(())
}

/// Payload sizes around the block and header boundaries of the token encodings.
const PAYLOAD_SIZES: [usize; 7] = [0, 1, 15, 16, 17, 255, 256];

/// Octets of the MIC and Wrap token headers (RFC 4121 sections 4.2.6.1 and 4.2.6.2).
const GSS_HEADER_OCTETS: usize = 16;

/// Octets of an HMAC-SHA1-96 checksum, the checksum of the AES-128 key the tests use.
const AES_CHECKSUM_OCTETS: usize = 12;

/// Octets of the `fields` staged before the mechanism token of an offer that selects Kerberos 5:
/// the explicit `mechTypes` element, `A0 0D 30 0B 06 09` and the nine content octets.
const INIT_PREFIX_OCTETS: usize = 15;

/// Octets of the `fields` of an `accept-completed` or `accept-incomplete` response before its
/// token: the five of the `negState` element and the thirteen of the `supportedMech` element.
const RESPONSE_PREFIX_OCTETS: usize = 18;

/// Octets of the `fields` of a rejection before its token: the `negState` element only.
const REJECT_PREFIX_OCTETS: usize = 5;

/// Slack of the first reservation of a `fields` block: the headers of the token and the MIC.
const FIRST_RESERVATION_SLACK: usize = 64;

/// Slack of the reservation of the MIC element of a `fields` block.
const MIC_RESERVATION_SLACK: usize = 32;

/// The MIC checksum input is staged in a block sized for the payload and the header, and no write
/// to it grows it.
#[test]
fn mic_checksum_staging_is_sized_once() -> Result<(), Error> {
    let key = EncryptionKey::new(17, vec![0x42; 16]);
    for size in PAYLOAD_SIZES {
        forget();
        drop(MicToken::new_initiator(vec![0x77; size], &key)?);
        assert_never_reallocated(
            "spnego mic compute_checksum",
            &format!("payload of {size} octets"),
            size + GSS_HEADER_OCTETS,
        );
    }
    Ok(())
}

/// The Wrap checksum input is staged in a block sized for the payload and the header, and no
/// write to it grows it.
#[test]
fn wrap_checksum_staging_is_sized_once() -> Result<(), Error> {
    let key = EncryptionKey::new(17, vec![0x42; 16]);
    for size in PAYLOAD_SIZES {
        forget();
        drop(WrapToken::new_initiator(vec![0x77; size], &key)?);
        assert_never_reallocated(
            "spnego wrap compute_checksum",
            &format!("payload of {size} octets"),
            size + GSS_HEADER_OCTETS,
        );
    }
    Ok(())
}

/// The unsealed Wrap encoding is staged in a block sized for the header, the payload and the
/// checksum, and no write to it grows it.
#[test]
fn wrap_encode_staging_is_sized_once() -> Result<(), Error> {
    let key = EncryptionKey::new(17, vec![0x42; 16]);
    for size in PAYLOAD_SIZES {
        let token = WrapToken::new_initiator(vec![0x77; size], &key)?;
        assert_eq!(token.checksum().map(<[u8]>::len), Some(AES_CHECKSUM_OCTETS));
        forget();
        drop(token.encode()?);
        assert_never_reallocated(
            "spnego wrap encode",
            &format!("payload of {size} octets"),
            GSS_HEADER_OCTETS + size + AES_CHECKSUM_OCTETS,
        );
    }
    Ok(())
}

/// The sealed Wrap plaintext is staged in a block sized once for the payload, the filler and the
/// embedded header.
///
/// AES has no filler; DES3 pads the payload and the filler to its eight-octet block, so a payload
/// that is not a multiple of eight has a filler.
#[test]
fn wrap_seal_staging_is_sized_once() -> Result<(), Error> {
    let aes = EncryptionKey::new(17, vec![0x42; 16]);
    let des3 = EncryptionKey::new(16, vec![0x42; 24]);
    for size in PAYLOAD_SIZES {
        forget();
        let aes_sealed =
            WrapToken::new_initiator_sealed_with_confounder(vec![0x77; size], &aes, &[0x55; 16])?;
        assert_eq!(aes_sealed.ec, 0);
        assert_never_reallocated(
            "spnego wrap seal",
            &format!("aes, payload of {size} octets"),
            size + GSS_HEADER_OCTETS,
        );
        forget();
        let des3_sealed =
            WrapToken::new_initiator_sealed_with_confounder(vec![0x77; size], &des3, &[0x55; 8])?;
        let filler = size.wrapping_neg() & 7;
        assert_eq!(usize::from(des3_sealed.ec), filler);
        assert_never_reallocated(
            "spnego wrap seal",
            &format!("des3, payload of {size} octets"),
            size + filler + GSS_HEADER_OCTETS,
        );
    }
    Ok(())
}

/// The Kerberos mechanism token content is staged in the block of the encoded OID, reserved for
/// the token identifier and the message before the first write, and no write to it grows it.
#[test]
fn mechanism_token_staging_is_reserved_once() -> Result<(), Error> {
    for size in PAYLOAD_SIZES.into_iter().filter(|size| *size > 0) {
        let mut reserved = super::encode_oid(&super::ObjectIdentifier::krb5())?;
        reserved.reserve(2 + size);
        forget();
        drop(super::Krb5MechToken::ap_req(vec![0x41; size]).encode()?);
        assert_never_reallocated(
            "spnego mechanism encode",
            &format!("message of {size} octets"),
            reserved.capacity(),
        );
    }
    Ok(())
}

/// The elements of an offer are staged in a block reserved for the mechanism token and the MIC
/// before the token is written, and for the MIC alone when there is no token.
#[test]
fn offer_fields_staging_is_reserved_once() -> Result<(), Error> {
    let mic_sizes = [None, Some(0), Some(1), Some(17), Some(256)];
    for token_size in PAYLOAD_SIZES {
        for mic_size in mic_sizes {
            let mut offer = super::NegTokenInit::krb5(vec![0x52; token_size]);
            offer.set_mech_list_mic(mic_size.map(|size| Zeroizing::new(vec![0x63; size])));
            forget();
            drop(offer.encode()?);
            let case = format!("token of {token_size} octets, MIC {mic_size:?}");
            let reserved =
                INIT_PREFIX_OCTETS + token_size + mic_size.unwrap_or(0) + FIRST_RESERVATION_SLACK;
            assert_never_reallocated("spnego init fields token", &case, reserved);
            if mic_size.is_some() {
                assert_never_reallocated("spnego init fields mic", &case, reserved);
            }
        }
    }
    for mic_size in PAYLOAD_SIZES {
        let mut offer = super::NegTokenInit::krb5(vec![0x52; 1]);
        offer.set_mech_token(None);
        offer.set_mech_list_mic(Some(Zeroizing::new(vec![0x63; mic_size])));
        forget();
        drop(offer.encode()?);
        assert_never_reallocated(
            "spnego init fields mic",
            &format!("no token, MIC of {mic_size} octets"),
            INIT_PREFIX_OCTETS + mic_size + MIC_RESERVATION_SLACK,
        );
    }
    Ok(())
}

/// A constructor of a response that carries no token yet.
type ResponseBase = fn() -> super::NegTokenResp;

/// The elements of a response are staged in a block reserved for the response token and the MIC
/// before the token is written, and for the MIC alone when there is no token.
#[test]
fn response_fields_staging_is_reserved_once() -> Result<(), Error> {
    let mic_sizes = [None, Some(0), Some(1), Some(17), Some(256)];
    let bases: [(&str, usize, ResponseBase); 3] = [
        (
            "accept-completed",
            RESPONSE_PREFIX_OCTETS,
            super::NegTokenResp::accept_completed,
        ),
        (
            "accept-incomplete",
            RESPONSE_PREFIX_OCTETS,
            super::NegTokenResp::accept_incomplete_krb5,
        ),
        ("reject", REJECT_PREFIX_OCTETS, super::NegTokenResp::reject),
    ];
    for (name, prefix, base) in bases {
        for token_size in PAYLOAD_SIZES {
            for mic_size in mic_sizes {
                let mut response = base().with_response_token(vec![0x74; token_size]);
                response.set_mech_list_mic(mic_size.map(|size| Zeroizing::new(vec![0x85; size])));
                forget();
                drop(response.encode()?);
                let case = format!("{name}, token of {token_size} octets, MIC {mic_size:?}");
                let reserved =
                    prefix + token_size + mic_size.unwrap_or(0) + FIRST_RESERVATION_SLACK;
                assert_never_reallocated("spnego response fields token", &case, reserved);
                if mic_size.is_some() {
                    assert_never_reallocated("spnego response fields mic", &case, reserved);
                }
            }
        }
        for mic_size in PAYLOAD_SIZES {
            let mut response = base();
            response.set_mech_list_mic(Some(Zeroizing::new(vec![0x85; mic_size])));
            forget();
            drop(response.encode()?);
            assert_never_reallocated(
                "spnego response fields mic",
                &format!("{name}, no token, MIC of {mic_size} octets"),
                prefix + mic_size + MIC_RESERVATION_SLACK,
            );
        }
    }
    Ok(())
}
