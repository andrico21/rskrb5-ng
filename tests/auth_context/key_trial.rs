//! The key trial of `rd_cred`: which refusals end it and which go on to the next key.

use rasn::{der, types::Integer};
use rskrb5_ng::{
    config::Config,
    crypto::{CryptoPolicy, KerberosEtype, Use},
    error::{AuthMessage as Error, KrbCred as CredError, Policy},
    keytab::EncryptionKey,
    krb_cred::{self, decode_enc_krb_cred_part},
    messages::{AuthContext, CredentialTransport, MessagePolicy},
};

use super::{
    forwarding::{FIXTURE_PART, credentials},
    support::{acceptor, initiator_subkey, session_key},
};
use crate::context::{Context as _, TestError};

/// The clock of the timestamp the gokrb5 `EncKrbCredPart` fixture carries (1994-06-10T06:03:17Z).
const FIXTURE_TIME: u64 = 771_228_197;

/// The text of the refusal, which the derived `Debug` of the context error does not print.
fn shown<T>(outcome: &Result<T, Error>) -> String {
    outcome
        .as_ref()
        .map_or_else(ToString::to_string, |_delivered| "delivered".to_owned())
}

/// A KRB-CRED of the fixture credentials whose encrypted part is `plaintext`, sealed under `key` with a zero confounder.
fn sealed(plaintext: &[u8], key: &EncryptionKey) -> Result<Vec<u8>, TestError> {
    let (tickets, _part) = krb_cred::ccache_credentials_to_krb_cred_parts(&credentials()?)?;
    let cipher = KerberosEtype::from_etype_id(key.etype())
        .context("the etype of the key")?
        .encrypt_message_with_confounder(key.value(), plaintext, 14, &[0; 16])?;
    let message = rasn_kerberos::KrbCred {
        pvno: Integer::from(5_i32),
        msg_type: Integer::from(22_i32),
        tickets,
        enc_part: rasn_kerberos::EncryptedData {
            etype: key.etype(),
            kvno: None,
            cipher: cipher.into(),
        },
    };
    Ok(der::encode(&message)?)
}

/// A KRB-CRED of the fixture credentials, timestamped at the fixture clock with microseconds `usec`, sealed under `key`.
fn sealed_with_usec(usec: i32, key: &EncryptionKey) -> Result<Vec<u8>, TestError> {
    let (_tickets, mut part) = krb_cred::ccache_credentials_to_krb_cred_parts(&credentials()?)?;
    part.timestamp = decode_enc_krb_cred_part(&hex::decode(FIXTURE_PART)?)?.timestamp;
    part.usec = Some(Integer::from(usec));
    sealed(&der::encode(&part)?, key)
}

/// The receiving end: it reads under the sub-key `initiator_subkey` and falls back to the session key.
fn receiver_with_subkey() -> Result<AuthContext, TestError> {
    Ok(acceptor(MessagePolicy::new(), FIXTURE_TIME)?.with_subkeys(None, Some(initiator_subkey())))
}

/// Pins that a KRB-CRED that authenticated under the receive sub-key and then fails its own checks reports that failure, not an integrity failure of the session key tried next.
#[test]
fn a_credential_refused_after_it_authenticated_reports_its_own_error() -> Result<(), TestError> {
    let subkey = initiator_subkey();
    let range = receiver_with_subkey()?.rd_cred(
        &sealed_with_usec(1_000_000, &subkey)?,
        CredentialTransport::Encrypted,
    );
    assert!(
        matches!(
            &range,
            Err(Error::Cred(CredError::InvalidMessage {
                field: "usec",
                expected: _,
                actual: _
            }))
        ),
        "{}",
        shown(&range)
    );

    let malformed = receiver_with_subkey()?.rd_cred(
        &sealed(&[0x30, 0x03, 0x02, 0x01], &subkey)?,
        CredentialTransport::Encrypted,
    );
    assert!(
        matches!(
            &malformed,
            Err(Error::Cred(CredError::Decode {
                target: _,
                message: _
            }))
        ),
        "{}",
        shown(&malformed)
    );
    Ok(())
}

/// Pins the neighbours of the refusal above: both ends of the microseconds range are accepted under either key, and a message that authenticates under no key is still an integrity failure after every key.
#[test]
fn the_key_trial_still_ends_in_an_integrity_failure_for_a_wrong_key() -> Result<(), TestError> {
    for key in [initiator_subkey(), session_key()] {
        for usec in [0_i32, 999_999_i32] {
            let delivered = receiver_with_subkey()?.rd_cred(
                &sealed_with_usec(usec, &key)?,
                CredentialTransport::Encrypted,
            )?;
            assert_eq!(delivered.content().len(), 2, "usec {usec}");
        }
        let range = receiver_with_subkey()?.rd_cred(
            &sealed_with_usec(1_000_000, &key)?,
            CredentialTransport::Encrypted,
        );
        assert!(
            matches!(
                &range,
                Err(Error::Cred(CredError::InvalidMessage {
                    field: "usec",
                    expected: _,
                    actual: _
                }))
            ),
            "{}",
            shown(&range)
        );
    }

    let aes128 = EncryptionKey::new(17, vec![0x22; 16]);
    let mut other_etype =
        acceptor(MessagePolicy::new(), FIXTURE_TIME)?.with_subkeys(None, Some(aes128));
    let delivered = other_etype.rd_cred(
        &sealed_with_usec(5, &session_key())?,
        CredentialTransport::Encrypted,
    );
    assert_eq!(
        delivered.as_ref().map(|got| got.content().len()).ok(),
        Some(2),
        "{}",
        shown(&delivered)
    );

    let stranger = EncryptionKey::new(18, vec![0x77; 32]);
    let refused = receiver_with_subkey()?.rd_cred(
        &sealed_with_usec(5, &stranger)?,
        CredentialTransport::Encrypted,
    );
    assert!(
        matches!(&refused, Err(Error::Cred(CredError::Crypto(_)))),
        "{}",
        shown(&refused)
    );
    Ok(())
}

/// Pins that a key the crypto policy refuses ends the trial with the policy refusal, before the next key is tried: a sub-key of an enctype the policy does not permit is not skipped in favour of the session key that would have opened the message.
#[test]
fn a_key_the_policy_refuses_ends_the_trial() -> Result<(), TestError> {
    let config = Config::parse("[libdefaults]\n permitted_enctypes = aes256-cts-hmac-sha1-96\n")?;
    let policy = MessagePolicy::new()
        .with_crypto_policy(CryptoPolicy::from_libdefaults(&config.libdefaults)?);
    let aes128 = EncryptionKey::new(17, vec![0x22; 16]);
    let mut receiver = acceptor(policy, FIXTURE_TIME)?.with_subkeys(None, Some(aes128));
    let refused = receiver.rd_cred(
        &sealed_with_usec(5, &session_key())?,
        CredentialTransport::Encrypted,
    );
    assert!(
        matches!(
            &refused,
            Err(Error::Policy(Policy::EnctypeNotPermitted {
                etype: 17_i32,
                usage: Use::ImportedCredential
            }))
        ),
        "{}",
        shown(&refused)
    );
    Ok(())
}

/// Pins the order of the trial: the receive sub-key first, the session key last, so a message that opens under neither reports the failure of the session key, whatever the sub-key's enctype (MIT `krb5_rd_cred` tries `recv_subkey`, then `key`).
#[test]
fn a_message_that_opens_under_no_key_reports_the_session_key_failure() -> Result<(), TestError> {
    let aes128 = EncryptionKey::new(17, vec![0x22; 16]);
    let stranger = EncryptionKey::new(18, vec![0x77; 32]);
    let mut receiver =
        acceptor(MessagePolicy::new(), FIXTURE_TIME)?.with_subkeys(None, Some(aes128));
    let refused = receiver.rd_cred(
        &sealed_with_usec(5, &stranger)?,
        CredentialTransport::Encrypted,
    );
    assert!(
        matches!(&refused, Err(Error::Cred(CredError::Crypto(_)))),
        "{}",
        shown(&refused)
    );
    Ok(())
}
