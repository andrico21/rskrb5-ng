//! Preauthentication challenge request construction.

use std::time::SystemTime;

use super::{
    AsReq, BuiltAsReq, EncryptionKey, Error, KDC_ERR_PREAUTH_REQUIRED, KdcError, KerberosEtype,
    Keytab, PA_ENC_TIMESTAMP, PA_FX_COOKIE, PreauthKeyInfo, Principal, build_as_req,
    build_preauthenticated_as_req_at, padata_contains, preauth_retry_options, process_kdc_error,
    select_keytab_reply_key, select_preauth_key_info,
};
use crate::{crypto::Use, error::Keytab as KeytabError};

/// Choose the first requested/offered enctype with a key for the exact client identity.
///
/// # Errors
/// Returns [`Error::NoSupportedPreauthEtype`] for an empty intersection; other keytab errors propagate.
pub(super) fn challenge_key(
    keytab: &Keytab,
    client: &Principal,
    error: &KdcError,
    requested: &[i32],
) -> Result<(EncryptionKey, u32), Error> {
    for etype in requested {
        if KerberosEtype::from_etype_id(*etype).is_none() {
            continue;
        }
        let info = error
            .preauth_key_info
            .iter()
            .find(|info| info.etype == *etype);
        if !error.preauth_key_info.is_empty() && info.is_none() {
            continue;
        }
        let fallback = PreauthKeyInfo::new(*etype);
        match select_keytab_reply_key(keytab, client, info.unwrap_or(&fallback)) {
            Ok(selected) => return Ok(selected),
            Err(Error::Keytab(KeytabError::NoMatchingKey {
                principal: _,
                realm: _,
                kvno: _,
                etype: _,
            })) => {}
            Err(source) => return Err(source),
        }
    }
    Err(Error::NoSupportedPreauthEtype {
        requested: requested.to_vec(),
    })
}

/// RFC 4120 `KDC_ERR_PREAUTH_FAILED`.
const PREAUTH_FAILED: i32 = 24;

/// Whether the KDC supplied an implemented hint from the original enctype list.
fn usable_hints(error: &KdcError, requested: &AsReq) -> bool {
    error.preauth_key_info.iter().any(|info| {
        requested.etypes().contains(&info.etype)
            && KerberosEtype::from_etype_id(info.etype).is_some()
    })
}

/// Build at most one cookie-only discovery request after a hint-free optimistic failure.
///
/// # Errors
/// Returns decoding or request construction errors; malformed hints never trigger discovery.
pub(super) fn discovery_request(
    initial: &BuiltAsReq,
    requested: &AsReq,
    response: &[u8],
) -> Result<Option<BuiltAsReq>, Error> {
    if !requested.assume_preauthentication() {
        return Ok(None);
    }
    let error = process_kdc_error(response)?;
    if error.error_code != PREAUTH_FAILED || usable_hints(&error, requested) {
        return Ok(None);
    }
    let data: Vec<_> = error
        .method_data
        .into_iter()
        .filter(|pa| pa.r#type == PA_FX_COOKIE)
        .collect();
    let probe = requested
        .clone()
        .with_assume_preauthentication(false)
        .with_fast_negotiation(false)
        .with_padata(data);
    build_as_req(initial.client.clone(), initial.service.clone(), probe).map(Some)
}

/// Require a usable error25 after discovery, never another recovery or an unverified AS-REP.
///
/// # Errors
/// Returns the KDC error or decode error when no guided encrypted-timestamp request is possible.
pub(super) fn validate_discovery(response: &[u8], requested: &AsReq) -> Result<(), Error> {
    let error = process_kdc_error(response)?;
    if error.error_code == KDC_ERR_PREAUTH_REQUIRED && usable_hints(&error, requested) {
        Ok(())
    } else {
        Err(Error::Kdc(Box::new(error)))
    }
}

/// Admit error25 that offers PA-ENC-TIMESTAMP, or error24 for an optimistic exchange with
/// usable key hints.
///
/// The caller sends this request once, then processes the final reply directly;
/// this helper never loops or changes the encrypted-timestamp mechanism. A challenge that does
/// not offer the timestamp is not answered with one: MIT runs a mechanism only for an offered
/// type and fails with `KRB5_PREAUTH_FAILED` otherwise (`preauth2.c` `process_pa_data`), and an
/// unoffered timestamp would hand a realm that removed it a password-derived known plaintext.
/// # Errors
/// Returns the original KDC error for nonoptimistic, hint-free, unusable or unoffered failures.
pub(super) fn challenge(bytes: &[u8], requested: &AsReq) -> Result<KdcError, Error> {
    let error = process_kdc_error(bytes)?;
    let guided_failure = error.error_code == PREAUTH_FAILED
        && requested.assume_preauthentication()
        && usable_hints(&error, requested);
    let offered = error.error_code == KDC_ERR_PREAUTH_REQUIRED
        && padata_contains(&error.method_data, PA_ENC_TIMESTAMP);
    if offered || guided_failure {
        Ok(error)
    } else {
        Err(Error::Kdc(Box::new(error)))
    }
}

/// Answer a required-preauth challenge or hinted optimistic failure with an AS-REQ
/// keyed from `password`.
///
/// # Errors
///
/// Returns [`Error::Kdc`] for any other KDC error, and errors from key-info
/// selection, password key derivation and request building.
#[cfg(any(feature = "tokio", test))]
pub(super) fn password_preauth_request(
    client: Principal,
    service: Principal,
    password: &[u8],
    requested: AsReq,
    kdc_error_bytes: &[u8],
) -> Result<(BuiltAsReq, EncryptionKey), Error> {
    password_preauth_request_at(
        (client, service),
        password,
        requested,
        kdc_error_bytes,
        None,
    )
}

/// [`password_preauth_request`] with the encrypted timestamp taken from `at` when
/// given (the KDC's clock under `kdc_timesync`).
///
/// # Errors
///
/// Returns the errors of [`password_preauth_request`].
pub(super) fn password_preauth_request_at(
    (client, service): (Principal, Principal),
    password: &[u8],
    requested: AsReq,
    kdc_error_bytes: &[u8],
    at: Option<(SystemTime, u32)>,
) -> Result<(BuiltAsReq, EncryptionKey), Error> {
    let policy = super::crypto_policy::request(requested.crypto_policy(), requested.etypes())?;
    super::crypto_policy::padata(&policy, requested.padata())?;
    let error = challenge(kdc_error_bytes, &requested)?;
    let key_info = select_preauth_key_info(&error, requested.etypes())?;
    policy.check_use(key_info.etype, Use::ReplyKey)?;
    let reply_key = super::password_derivation::derive(&policy, &client, password, &key_info)?;
    let options = preauth_retry_options(requested, error.method_data());
    let request =
        build_preauthenticated_as_req_at(client, service, options, &reply_key, (None, at))?;
    Ok((request, reply_key))
}

/// Answer a required-preauth challenge or hinted optimistic failure with an AS-REQ
/// keyed from the keytab.
///
/// # Errors
///
/// Returns [`Error::Kdc`] for any other KDC error, and errors from key-info
/// selection, keytab lookup and request building.
#[cfg(feature = "tokio")]
pub(super) fn keytab_preauth_request(
    client: Principal,
    service: Principal,
    keytab: &Keytab,
    requested: AsReq,
    kdc_error_bytes: &[u8],
) -> Result<(BuiltAsReq, EncryptionKey), Error> {
    keytab_preauth_request_at((client, service), keytab, requested, kdc_error_bytes, None)
}

/// [`keytab_preauth_request`] with the encrypted timestamp taken from `at` when
/// given (the KDC's clock under `kdc_timesync`).
///
/// # Errors
///
/// Returns the errors of [`keytab_preauth_request`].
pub(super) fn keytab_preauth_request_at(
    (client, service): (Principal, Principal),
    keytab: &Keytab,
    requested: AsReq,
    kdc_error_bytes: &[u8],
    at: Option<(SystemTime, u32)>,
) -> Result<(BuiltAsReq, EncryptionKey), Error> {
    let policy = super::crypto_policy::request(requested.crypto_policy(), requested.etypes())?;
    super::crypto_policy::padata(&policy, requested.padata())?;
    let error = challenge(kdc_error_bytes, &requested)?;
    let (reply_key, kvno) = challenge_key(keytab, &client, &error, requested.etypes())?;
    policy.check_use(reply_key.etype(), Use::ReplyKey)?;
    let options = preauth_retry_options(requested, error.method_data());
    let request =
        build_preauthenticated_as_req_at(client, service, options, &reply_key, (Some(kvno), at))?;
    Ok((request, reply_key))
}
