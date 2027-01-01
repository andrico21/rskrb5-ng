//! The krb5 mechanism's acceptor.
//!
//! The krb5 mechanism's acceptor (MIT 1.22.2 `accept_sec_context.c:406-621`
//! for the checksum and channel bindings, `:665-1150` for the context and the
//! AP-REP).

use alloc::sync::Arc;
use core::cell::RefCell;

use zeroize::Zeroizing;

use super::{
    Accepted, Acceptor, AcceptorOptions, ChannelBindings, ContextFlags, Credential,
    CredentialUsage, EncryptionKey, Error, EstablishedContext, Name, ObjectIdentifier, Principal,
    bindings,
    checksum::{self, Extensions},
    context::Mechanism,
    cred, dce,
    iakerb::finished::{self, Fault},
    impersonate, initiator, seq,
};
use crate::{
    ap_req,
    ccache::CCache,
    error::Service,
    krb_cred::{self, import},
    service::{self, ValidatedApReq, Validator},
    spnego::Krb5MechToken,
};

/// The AP-REP.
mod answer;
/// The authenticator checks.
mod authenticator;

use answer::reply;
use authenticator::check;

/// The longest context token, in bytes.
const MAX_TOKEN_LEN: usize = 0x4_0000;
/// The flags the acceptor takes from the initiator's checksum
/// (`accept_sec_context.c:413-416`).
const INITIATOR_FLAGS: ContextFlags = ContextFlags::from_bits(
    ContextFlags::INTEG.bits()
        | ContextFlags::CONF.bits()
        | ContextFlags::MUTUAL.bits()
        | ContextFlags::REPLAY.bits()
        | ContextFlags::SEQUENCE.bits()
        | ContextFlags::DCE_STYLE.bits()
        | ContextFlags::IDENTIFY.bits()
        | ContextFlags::EXTENDED_ERROR.bits(),
);
/// The AP option `mutual-required` (RFC 4120 section 5.5.1, bit 2).
const MUTUAL_REQUIRED_BIT: usize = 2;

/// An acceptor of `credential`'s keys.
///
/// # Errors
///
/// Returns the errors of [`super::Acceptor::new`].
pub(super) fn new(
    credential: &Credential,
    options: AcceptorOptions,
) -> Result<Acceptor<'_>, Error> {
    if credential.usage == CredentialUsage::Initiate {
        return Err(Error::WrongCredentialUsage("accept"));
    }
    let keytab = credential
        .keytab
        .as_ref()
        .ok_or(Error::WrongCredentialUsage("accept"))?;
    let mut validator =
        Validator::new(keytab).with_replay_store(Arc::clone(cred::replay_store(credential)))?;
    if let Some(name) = &credential.name {
        validator.set_acceptor_name(cred::acceptor_name(name, options.ignore_acceptor_hostname));
    }
    Ok(Acceptor {
        validator,
        options,
        credential: Some(credential),
    })
}

/// What the checksum told the acceptor.
struct Checked {
    /// The initiator's flags.
    flags: ContextFlags,
    /// Whether matching bindings were present.
    bound: bool,
    /// The delegated KRB-CRED.
    delegation: Option<Zeroizing<Vec<u8>>>,
}

/// A client principal from the validator's form.
fn principal(value: &service::Principal) -> Principal {
    Principal::new(
        value.realm.clone(),
        value.name_type,
        value.components.clone(),
    )
}

/// The delegated credential: the KRB-CRED decrypted in the initiator subkey, then the session key.
///
/// MIT reads it through `krb5_rd_cred` as one unit (`rd_and_store_for_creds`,
/// `accept_sec_context.c:161-237`; the key trial `rd_cred.c:58-69`) and keeps the first credential
/// only: it initializes the cache for `creds[0]->client`, stores `creds[0]` and frees the rest
/// (`accept_sec_context.c:213-217`, `:264-265`). The other credentials are dropped here too,
/// because ticket selection never looks at the client.
///
/// # Errors
///
/// Returns [`Error::DelegatedCredential`] when it does not decode, no key opens it, or it is
/// refused after one did, [`Error::DefectiveToken`] when it holds no credential, and
/// [`Error::NoCredential`] when its first credential names a client without name components
/// (MIT 1.22.2 accepts that one).
fn delegated(validated: &ValidatedApReq, bytes: &[u8]) -> Result<Credential, Error> {
    let policy = validated.crypto_policy();
    let message = krb_cred::decode(bytes).map_err(Error::DelegatedCredential)?;
    let session = validated.session_key();
    let (lead, then) = validated
        .subkey()
        .map_or((session, None), |subkey| (subkey, Some(session)));
    let part = import::decrypt_part_under(policy, &message, lead, then)
        .map_err(Error::DelegatedCredential)?;
    let credentials =
        import::decrypted(policy, &message, &part).map_err(Error::DelegatedCredential)?;
    let first = credentials.into_iter().next().ok_or(Error::DefectiveToken(
        "the delegated KRB-CRED holds no credential",
    ))?;
    let mut cache = CCache::new(first.client().clone());
    drop(cache.upsert_credential(first));
    cred::from_ccache(cache)
}

/// Whether the AP-REQ `request` asks for mutual authentication.
///
/// # Errors
///
/// Returns the AP-REQ decoding errors.
fn mutual_required(request: &[u8]) -> Result<bool, Error> {
    Ok(ap_req::decode(request)?
        .ap_options
        .0
        .get(MUTUAL_REQUIRED_BIT)
        .is_some_and(|bit| *bit))
}

/// An AP-REQ as it arrived: its DER and the mechanism of its frame, `None`
/// for a raw (DCE-style) one.
pub(super) struct Request<'token> {
    /// The DER AP-REQ.
    der: &'token [u8],
    /// The mechanism of the frame.
    frame: Option<ObjectIdentifier>,
}

impl<'token> Request<'token> {
    /// The AP-REQ `der`, framed with `frame` or raw.
    pub(super) const fn new(der: &'token [u8], frame: Option<ObjectIdentifier>) -> Self {
        Self { der, frame }
    }
}

/// Accept the initiator's first token.
///
/// # Errors
///
/// Returns the errors of [`super::Acceptor::accept_sec_context`].
pub(super) fn accept(acceptor: &mut Acceptor<'_>, token: &[u8]) -> Result<Accepted, Error> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(Error::TokenTooLarge {
            maximum: MAX_TOKEN_LEN,
            actual: token.len(),
        });
    }
    // A raw AP-REQ is the DCE-style first leg (`accept_sec_context.c:770-776`).
    let raw = dce::is_raw_ap_req(token);
    let mech = if raw {
        None
    } else {
        Some(Krb5MechToken::decode(token)?)
    };
    let der = match &mech {
        Some(framed) => framed
            .ap_req_bytes()
            .ok_or(Error::DefectiveToken("the first token is not an AP-REQ"))?,
        None => token,
    };
    let request = Request::new(der, mech.as_ref().map(|framed| framed.oid().clone()));
    establish(acceptor, &request, Extensions::KRB5)
}

/// Validate an AP-REQ and establish its context.
///
/// The mechanism's extension record is applied before the replay cache
/// commits the authenticator (MIT `krb5_gss_accept_sec_context_ext`,
/// `accept_sec_context.c:665-1150`).
///
/// # Errors
///
/// Returns the errors of [`super::Acceptor::accept_sec_context`] and the
/// [`Fault`] of the `IAKERB-FINISHED`.
pub(super) fn establish<E>(
    acceptor: &mut Acceptor<'_>,
    request: &Request<'_>,
    extensions: Extensions<'_>,
) -> Result<Accepted, E>
where
    E: From<Error> + From<Fault> + From<Service>,
{
    let mutual = mutual_required(request.der)?;
    let found = RefCell::new(None);
    let options = &acceptor.options;
    let validated = acceptor.validator.validate_ap_req_with_check(
        request.der,
        |authenticator, _session_key| {
            *found.borrow_mut() = Some(check::<E>(authenticator, options, extensions)?);
            Ok::<(), E>(())
        },
    )?;
    let checked = found
        .into_inner()
        .ok_or(Error::UnexpectedStep("the authenticator was not checked"))?;
    let outcome = Outcome {
        request,
        validated,
        checked,
        mutual,
        mechanism: extensions.mechanism(),
    };
    Ok(context(acceptor.credential, outcome)?)
}

/// A validated AP-REQ and what its checks found.
struct Outcome<'request, 'token> {
    /// The AP-REQ as it arrived.
    request: &'request Request<'token>,
    /// The validated AP-REQ.
    validated: ValidatedApReq,
    /// What the authenticator checksum told.
    checked: Checked,
    /// Whether the AP options ask for mutual authentication.
    mutual: bool,
    /// The mechanism of the context.
    mechanism: Mechanism,
}

/// The established context and its AP-REP of a validated AP-REQ; `own` is the
/// acceptor's credential, which composes a proxy credential when it can also
/// initiate.
///
/// # Errors
///
/// Returns the DCE-style, delegation, sequence, key and AP-REP errors, and
/// [`Error::NoCredential`] for an own credential that can also initiate but
/// has no name when the initiator delegates no credential.
fn context(own: Option<&Credential>, outcome: Outcome<'_, '_>) -> Result<Accepted, Error> {
    let Outcome {
        request,
        validated,
        checked,
        mutual,
        mechanism,
    } = outcome;
    let raw = request.frame.is_none();
    let dce_style = checked.flags.contains(ContextFlags::DCE_STYLE);
    if raw != dce_style {
        // Only DCE-style initiators send raw AP-REQs (`accept_sec_context.c:855-860`).
        return Err(Error::DefectiveToken(
            "a raw AP-REQ needs DCE style and DCE style needs a raw AP-REQ",
        ));
    }
    let mut flags = checked.flags.intersection(INITIATOR_FLAGS)
        | ContextFlags::TRANS
        | ContextFlags::PROT_READY;
    if checked.bound {
        flags = flags | ContextFlags::CHANNEL_BOUND;
    }
    // Every delegated KRB-CRED is read, DCE style included, as MIT's
    // `process_checksum` reads it on every first leg and fails the accept when
    // it cannot (`accept_sec_context.c:571-577`, `:841-848`); DCE style then
    // drops it and never returns a delegated credential (`:349-352`, `:1086-1087`).
    let from_initiator = match &checked.delegation {
        Some(bytes) => {
            let credential = delegated(&validated, bytes)?;
            if dce_style {
                drop(credential);
                None
            } else {
                flags = flags | ContextFlags::DELEG;
                Some(Box::new(credential))
            }
        }
        None => None,
    };
    // An acceptor that can also initiate composes a proxy credential when the
    // initiator delegates none (`kg_compose_deleg_cred`,
    // `accept_sec_context.c:944-957`); a nameless one fails the accept, DCE
    // style included, as MIT's refusal does (`s4u_gss_glue.c:226-231`,
    // `accept_sec_context.c:952-956`). A DCE-style first leg composes nothing:
    // MIT returns no output of that leg (`accept_sec_context.c:1086-1087`).
    let delegated_credential = match (from_initiator, own) {
        (None, Some(both))
            if both.usage == CredentialUsage::Both && checked.delegation.is_none() =>
        {
            if both.name.is_none() {
                return Err(Error::NoCredential("the impersonator has no name"));
            }
            if dce_style {
                None
            } else {
                let client = principal(validated.client());
                let evidence = impersonate::evidence(request.der, &client, &validated)?;
                flags = flags | ContextFlags::DELEG;
                Some(Box::new(impersonate::proxy(&evidence, both)))
            }
        }
        (other, _) => other,
    };
    if mutual || dce_style {
        // DCE style implies mutual authentication (`accept_sec_context.c:980-981`).
        flags = flags | ContextFlags::MUTUAL;
    }
    let received = validated.sequence_number().ok_or(Error::DefectiveToken(
        "the authenticator has no sequence number",
    ))?;
    let (send, subkey, output_token) = if flags.contains(ContextFlags::MUTUAL) {
        let (send, subkey, answer) = reply(&validated, request.frame.as_ref(), dce_style)?;
        (send, subkey, Some(answer))
    } else {
        (received, None, None)
    };
    let context = EstablishedContext {
        initiated: false,
        source: Name::from_principal(&principal(validated.client())),
        target: Name::from_principal(&principal(validated.service())),
        flags,
        session_key: validated.session_key().clone(),
        initiator_subkey: validated.subkey().cloned(),
        acceptor_subkey: subkey,
        send_sequence: u64::from(send),
        window: seq::Window::new(
            u64::from(received),
            flags.contains(ContextFlags::REPLAY),
            flags.contains(ContextFlags::SEQUENCE),
        ),
        expires: validated.ticket_end(),
        crypto_policy: validated.crypto_policy().clone(),
        delegated: delegated_credential,
        pac: validated.pac().cloned(),
        auth_indicators: validated.auth_indicators().to_vec(),
        open: !dce_style,
        mechanism,
    };
    Ok(Accepted {
        context,
        output_token,
    })
}
