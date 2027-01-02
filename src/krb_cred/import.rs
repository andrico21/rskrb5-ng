//! Policy-checked semantic import, separate from raw ASN.1 conversion.

use super::{convert_credentials, decode, decrypt_part, ticket_error};
use crate::{
    ccache::Credential,
    crypto::{CryptoPolicy, Use},
    error::{KrbCred as Error, Policy},
    keytab::EncryptionKey,
    ticket,
};

/// Import decrypted credentials only after checking every ticket and session key.
///
/// MIT refuses a ticket whose `tkt-vno` is not 5 while it decodes the KRB-CRED
/// (`asn1_k_encode.c:30`, `:360`, `asn1_encode.c:1229-1230`, `rd_cred.c:161-163`); every checked
/// import refuses it here.
///
/// # Errors
/// Returns [`Error::InvalidMessage`] for a ticket whose `tkt-vno` is not 5, typed policy errors
/// before conversion, or raw conversion errors.
#[inline]
pub fn decrypted(
    policy: &CryptoPolicy,
    credential: &rasn_kerberos::KrbCred,
    part: &rasn_kerberos::EncKrbCredPart,
) -> Result<Vec<Credential>, Error> {
    for ticket in &credential.tickets {
        ticket::validate(ticket).map_err(ticket_error)?;
    }
    for info in &part.ticket_info {
        policy.check_use(info.key.r#type, Use::ImportedCredential)?;
    }
    for ticket in &credential.tickets {
        policy.check_use(ticket.enc_part.etype, Use::ImportedCredential)?;
    }
    convert_credentials(credential, part)
}

/// Decrypt and import credentials with explicit runtime permission.
///
/// # Errors
/// Rejects wrapping/ticket enctypes before decryption and session enctypes as
/// soon as authenticated plaintext exposes them, before credential conversion,
/// and returns [`Error::InvalidMessage`] for a `usec` outside `0..=999999` or a
/// ticket whose `tkt-vno` is not 5.
#[inline]
pub fn decrypt(
    policy: &CryptoPolicy,
    credential: &rasn_kerberos::KrbCred,
    key: &EncryptionKey,
) -> Result<Vec<Credential>, Error> {
    policy.check_use(key.etype(), Use::ImportedCredential)?;
    policy.check_use(credential.enc_part.etype, Use::ImportedCredential)?;
    for ticket in &credential.tickets {
        policy.check_use(ticket.enc_part.etype, Use::ImportedCredential)?;
    }
    let part = decrypt_part(credential, key)?;
    decrypted(policy, credential, &part)
}

/// Open a KRB-CRED's encrypted part under `first`, then under each of `then`, until a key
/// authenticates it (the key trial of MIT `krb5_rd_cred`, `rd_cred.c:58-69`).
///
/// Each key is checked against `ImportedCredential` before it is tried, and a policy refusal
/// ends the trial. Only what a key that does not open the message produces
/// ([`Error::KeyEtypeMismatch`], [`Error::Crypto`]) goes on to the next key: any other error is a
/// refusal of a message that authenticated (a `usec` outside `0..=999999`, malformed DER) and
/// ends the trial at once. An enctype with no profile ([`Error::UnsupportedEtype`]) cannot reach
/// this point: the policy admits only enctypes that have one. When no key opens the message the
/// failure of the last key is returned.
///
/// # Errors
/// Returns the errors above, as `E`.
pub(crate) fn decrypt_part_under<'key, E>(
    policy: &CryptoPolicy,
    credential: &rasn_kerberos::KrbCred,
    first: &EncryptionKey,
    then: impl IntoIterator<Item = &'key EncryptionKey>,
) -> Result<rasn_kerberos::EncKrbCredPart, E>
where
    E: From<Policy> + From<Error>,
{
    let mut outcome = try_key::<E>(policy, credential, first)?;
    for key in then {
        if outcome.is_ok() {
            break;
        }
        outcome = try_key::<E>(policy, credential, key)?;
    }
    outcome.map_err(E::from)
}

/// One step of the trial: `Ok(Err(_))` is a failure of this key alone, `Err(_)` ends the trial.
///
/// # Errors
/// Returns a policy refusal of the key or any error that is not a failure of the key alone.
fn try_key<E>(
    policy: &CryptoPolicy,
    credential: &rasn_kerberos::KrbCred,
    key: &EncryptionKey,
) -> Result<Result<rasn_kerberos::EncKrbCredPart, Error>, E>
where
    E: From<Policy> + From<Error>,
{
    policy.check_use(key.etype(), Use::ImportedCredential)?;
    match decrypt_part(credential, key) {
        Ok(part) => Ok(Ok(part)),
        Err(
            error @ (Error::KeyEtypeMismatch {
                key_etype: _,
                encrypted_data_etype: _,
            }
            | Error::Crypto(_)),
        ) => Ok(Err(error)),
        Err(error) => Err(E::from(error)),
    }
}

/// Decode and import a protected KRB-CRED under explicit runtime policy.
///
/// # Errors
/// Returns policy, DER, `usec` range or ticket version ([`Error::InvalidMessage`])
/// or authenticated conversion errors.
#[inline]
pub fn decode_decrypt(
    policy: &CryptoPolicy,
    bytes: &[u8],
    key: &EncryptionKey,
) -> Result<Vec<Credential>, Error> {
    policy.check_use(key.etype(), Use::ImportedCredential)?;
    decrypt(policy, &decode(bytes)?, key)
}
