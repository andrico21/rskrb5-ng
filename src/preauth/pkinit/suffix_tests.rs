//! A byte after the one DER value of an internal PKINIT decoder refuses the message.
//!
//! `rasn::der::decode` reads exactly one value since rasn 0.30 (X.690 8.1.1.1); 0.29 ignored what
//! followed. Each case decodes a well-formed message, then the same message with one more byte.

use std::time::UNIX_EPOCH;

use rasn::{der, types::OctetString};
use rasn_kerberos::{EncryptedData, EncryptionKey as KeyBlock};

use super::TestError;
use crate::{
    client::principal::Principal,
    crypto::selection,
    error::Pkinit as Error,
    keytab::EncryptionKey,
    preauth::pkinit::{
        CertificatePolicy, DhGroup, KEY_USAGE_PA_PKINIT_KX, KdcTrust, asn1, exchange::ReplyInput,
        ops, outgoing,
    },
};

/// `message` and the same bytes with a zero byte after them.
fn with_suffix(message: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    let mut longer = message.clone();
    longer.push(0);
    (message, longer)
}

/// An outgoing PA-PK-AS-REQ is admitted, and refused with a byte after it.
#[test]
fn outgoing_request_refuses_a_trailing_byte() -> Result<(), TestError> {
    let (exact, longer) = with_suffix(der::encode(&asn1::PaPkAsReq {
        signed_auth_pack: vec![0x30].into(),
        trusted_certifiers: None,
        kdc_pk_id: None,
    })?);
    outgoing(&exact)?;
    assert!(
        matches!(
            outgoing(&longer),
            Err(Error::Malformed {
                structure: "PA-PK-AS-REQ",
                reason: _
            })
        ),
        "a PA-PK-AS-REQ with a trailing byte was admitted"
    );
    Ok(())
}

/// The KDC's PA-PK-AS-REP is read as a PA-PK-AS-REP only when nothing follows it; the exact RSA
/// alternative is refused by policy, which a trailing byte must not reach.
#[test]
fn reply_refuses_a_trailing_byte() -> Result<(), TestError> {
    let (exact, longer) = with_suffix(der::encode(&asn1::PaPkAsRep::EncKeyPack(
        OctetString::from(vec![0x30]),
    ))?);
    let trust = KdcTrust::new(Vec::new());
    let policy = CertificatePolicy::default();
    let client = Principal::new("EXAMPLE.TEST", 1, ["alice"]);
    let server = Principal::new("EXAMPLE.TEST", 2, ["krbtgt", "EXAMPLE.TEST"]);
    let outcome = |pk_as_rep: &[u8]| {
        ops::reply(
            (DhGroup::P256, &[]),
            1,
            (&trust, &policy),
            &ReplyInput {
                pk_as_rep,
                request: &[],
                client: &client,
                server: &server,
                etype: 18,
                now: UNIX_EPOCH,
            },
        )
    };
    assert!(
        matches!(outcome(&exact), Err(Error::Policy(_))),
        "the exact RSA alternative is refused by policy"
    );
    assert!(
        matches!(
            outcome(&longer),
            Err(Error::Malformed {
                structure: "PA-PK-AS-REP",
                reason: _
            })
        ),
        "a PA-PK-AS-REP with a trailing byte was read"
    );
    Ok(())
}

/// The reason `ops::verify_anonymous` refuses `kx` with, for an enctype 18 reply key and another
/// session key.
fn refusal(kx: &[u8]) -> Result<&'static str, String> {
    let reply = EncryptionKey::new(18, vec![0x31; 32]);
    let session = EncryptionKey::new(18, vec![0x32; 32]);
    match ops::verify_anonymous(kx, &reply, &session) {
        Err(Error::Anonymous { reason }) => Ok(reason),
        other => Err(format!("not an anonymous-reply refusal: {other:?}")),
    }
}

/// `EncryptedData` of enctype 18 holding `cipher`, as DER.
fn sealed(cipher: Vec<u8>) -> Result<Vec<u8>, TestError> {
    Ok(der::encode(&EncryptedData {
        etype: 18,
        kvno: None,
        cipher: cipher.into(),
    })?)
}

/// `PA-PKINIT-KX` is read as an `EncryptedData` only when nothing follows it; with a byte after
/// it the exchange is refused before the cipher text is read.
#[test]
fn anonymous_key_exchange_refuses_a_trailing_byte_after_the_encrypted_data() -> Result<(), TestError>
{
    let (exact, longer) = with_suffix(sealed(vec![0; 32])?);
    // The exact message fails further on: its cipher text is no cipher text.
    assert_eq!(refusal(&exact)?, "PA-PKINIT-KX does not decrypt");
    assert_eq!(refusal(&longer)?, "PA-PKINIT-KX is not EncryptedData");
    Ok(())
}

/// The plaintext of `PA-PKINIT-KX` is read as an `EncryptionKey` only when nothing follows it;
/// with a byte after it the exchange is refused before the keys are compared.
#[test]
fn anonymous_key_exchange_refuses_a_trailing_byte_after_the_key() -> Result<(), TestError> {
    let reply = EncryptionKey::new(18, vec![0x31; 32]);
    let kind = selection::enctype(18)?.ok_or("enctype 18")?;
    let key = der::encode(&KeyBlock {
        r#type: 18,
        value: vec![0x41; 32].into(),
    })?;
    let (exact, longer) = with_suffix(key);
    let kx = |plaintext: &[u8]| -> Result<Vec<u8>, TestError> {
        sealed(kind.encrypt_message_with_confounder(
            reply.value(),
            plaintext,
            KEY_USAGE_PA_PKINIT_KX,
            &[7; 16],
        )?)
    };
    // The exact key is read and found not to be the session key.
    assert_eq!(
        refusal(&kx(&exact)?)?,
        "the session key is not the PKINIT key exchange"
    );
    assert_eq!(
        refusal(&kx(&longer)?)?,
        "PA-PKINIT-KX holds no EncryptionKey"
    );
    Ok(())
}
