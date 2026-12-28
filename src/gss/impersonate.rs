//! Impersonation and proxy credentials.
//!
//! `gss_acquire_cred_impersonate_name` and the proxy credentials of MIT 1.22.2
//! `s4u_gss_glue.c:33-303`: an impersonator credential obtains an `S4U2Self`
//! evidence ticket for a user (`kg_impersonate_name`), and a proxy credential
//! for that user gets its service tickets by `S4U2Proxy` with the evidence; an
//! acceptor whose credential can also initiate composes a proxy credential
//! from the ticket it accepted (`kg_compose_deleg_cred`,
//! `accept_sec_context.c:944-957`). The exchanges are
//! `client::Tokio::s4u2self_identity` and `client::Tokio::s4u2proxy`.

use zeroize::Zeroizing;

#[cfg(feature = "tokio")]
use super::Config;
use super::{CCache, Credential, CredentialUsage, Error, Name, Principal, TgsRepSession, cred};
#[cfg(feature = "tokio")]
use crate::client::{Tokio, transport::KdcProtocol};
use crate::{ap_req, service::ValidatedApReq, ticket};

/// A proxy credential of `client`, holding `evidence`, with `impersonator`.
pub(super) fn proxy(evidence: &TgsRepSession, impersonator: &Credential) -> Credential {
    let mut cache = CCache::new(cred::cache_principal(evidence.client()));
    drop(cache.upsert_credential(cred::entry_of(evidence)));
    let mut credential = cred::empty(CredentialUsage::Initiate);
    credential.name = Some(Name::from_principal(evidence.client()));
    credential.cache = Some(cache);
    credential.impersonator = Some(Box::new(cred::duplicate(impersonator)));
    credential
}

/// The evidence ticket of an accepted AP-REQ, for a proxy credential
/// (`kg_compose_deleg_cred`).
///
/// # Errors
///
/// Returns the AP-REQ and ticket encoding errors.
pub(super) fn evidence(
    request: &[u8],
    client: &Principal,
    validated: &ValidatedApReq,
) -> Result<TgsRepSession, Error> {
    let message = ap_req::decode(request)?;
    let ticket = ticket::encode(&message.ticket).map_err(Error::Ticket)?;
    let service = Principal::new(
        validated.service().realm.clone(),
        validated.service().name_type,
        validated.service().components.clone(),
    );
    Ok(TgsRepSession::new(
        client.clone(),
        service,
        validated.session_key().clone(),
        Zeroizing::new(ticket),
        [0; 4],
        validated.ticket_start(),
        validated.ticket_end(),
    ))
}

/// The impersonator's client, with the keytab it needs for `S4U2Self`.
///
/// # Errors
///
/// Returns [`Error::WrongCredentialUsage`] for an acceptor-only credential and
/// [`Error::NoCredential`] without a name or a keytab.
#[cfg(feature = "tokio")]
fn impersonator_client(impersonator: &Credential, config: &Config) -> Result<Tokio, Error> {
    if impersonator.usage == CredentialUsage::Accept {
        return Err(Error::WrongCredentialUsage("initiate"));
    }
    let principal = impersonator
        .name
        .as_ref()
        .map(|name| name.principal().clone())
        .ok_or(Error::NoCredential("the impersonator has no name"))?;
    let keytab = impersonator
        .client_keytab
        .as_ref()
        .or(impersonator.keytab.as_ref())
        .ok_or(Error::NoCredential(
            "impersonation needs the impersonator's keytab",
        ))?;
    Ok(Tokio::with_keytab(
        config.clone(),
        KdcProtocol::Auto,
        principal,
        keytab.clone(),
    ))
}

/// `gss_acquire_cred_impersonate_name`.
///
/// # Errors
///
/// Returns the errors of [`super::Credential::acquire_impersonate_name`].
///
/// # Cancel safety
///
/// cancel-safe: the credential is built only after the exchange completes.
#[cfg(feature = "tokio")]
pub(super) async fn acquire(
    impersonator: &Credential,
    user: &Name,
    config: &Config,
) -> Result<Credential, Error> {
    use crate::{
        error::Routing,
        routing::{
            CertificateIdentity,
            impersonation::{DelegationOptions, S4uIdentity},
        },
    };

    let mut client = impersonator_client(impersonator, config)?;
    let identity = match user.certificate() {
        Some(certificate) => {
            let realm = client.client_principal().realm.clone();
            S4uIdentity::Certificate(
                CertificateIdentity::new(certificate.to_vec(), realm).map_err(|invalid| {
                    if matches!(invalid, Routing::EmptyRealm) {
                        Error::NoCredential("the impersonator's name has no realm")
                    } else {
                        Error::BadName("a certificate an S4U2Self request cannot carry")
                    }
                })?,
            )
        }
        None => S4uIdentity::Principal(Principal::new(
            user.principal().realm.clone(),
            user.principal().name_type,
            user.principal().components.clone(),
        )),
    };
    let evidence = client
        .s4u2self_identity(identity, DelegationOptions::new())
        .await
        .map_err(Error::Client)?;
    Ok(proxy(&evidence, impersonator))
}

/// The `S4U2Proxy` ticket of a proxy credential for `service`.
///
/// The impersonator's client is built before the evidence is looked up, so an
/// impersonator that is acceptor-only, has no name or has no keytab (only an
/// imported credential can hold one) is refused for that, not for missing
/// evidence; MIT refuses a nameless or acceptor-only impersonator first
/// (`s4u_gss_glue.c:226-231`).
///
/// # Errors
///
/// Returns [`Error::NoCredential`] without the evidence ticket, and the
/// errors of the impersonator's client and of the `S4U2Proxy` exchange.
///
/// # Cancel safety
///
/// cancel-safe: the ticket is returned, nothing is kept.
#[cfg(feature = "tokio")]
pub(super) async fn proxy_ticket(
    credential: &Credential,
    service: Principal,
    config: &Config,
) -> Result<TgsRepSession, Error> {
    let impersonator = credential
        .impersonator
        .as_deref()
        .ok_or(Error::NoCredential("not a proxy credential"))?;
    let mut client = impersonator_client(impersonator, config)?;
    let own = client.client_principal().components.clone();
    let evidence = credential
        .cache
        .as_ref()
        .and_then(|cache| {
            cache
                .credentials()
                .iter()
                .find(|entry| entry.server().components == own)
        })
        .map(cred::session_of)
        .ok_or(Error::NoCredential(
            "the proxy credential holds no evidence",
        ))?;
    client
        .s4u2proxy(&evidence, service)
        .await
        .map_err(Error::Client)
}

/// A proxy credential whose impersonator has no name.
#[cfg(test)]
#[cfg(feature = "tokio")]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error as StdError;

    use super::{Config, CredentialUsage, Error, Principal, cred, proxy_ticket};

    /// FU-GSS-P17: a proxy credential whose impersonator has no name is refused for that name.
    ///
    /// No crate path makes such a credential (an imported one can hold it). The impersonator's
    /// client is built before the evidence is looked up, so the refusal names the missing name,
    /// as MIT refuses a nameless impersonator first (`s4u_gss_glue.c:226-231`).
    #[tokio::test]
    async fn a_proxy_credential_with_a_nameless_impersonator_is_refused_for_its_name()
    -> Result<(), Box<dyn StdError>> {
        let mut credential = cred::empty(CredentialUsage::Initiate);
        credential.impersonator = Some(Box::new(cred::empty(CredentialUsage::Initiate)));
        let service = Principal::new("EXAMPLE.COM", 2, ["HTTP", "host"]);
        let found = proxy_ticket(&credential, service, &Config::new()).await;
        assert!(
            matches!(
                found,
                Err(Error::NoCredential("the impersonator has no name"))
            ),
            "{found:?}"
        );
        Ok(())
    }
}
