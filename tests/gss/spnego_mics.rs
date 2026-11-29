//! The `mechListMIC` exchange of SPNEGO over the GSS Kerberos mechanism.
//!
//! The MIC is a GSS MIC of the established context over the DER `mechTypes`
//! as the initiator sent them (RFC 4178 section 5, MIT `handle_mic`): the
//! acceptor checks the initiator's MIC, the initiator checks the acceptor's,
//! and a continuation after a non-first Kerberos selection needs one.

use rskrb5_ng::{
    error::{Gss, Spnego},
    gss::{self, AcceptorOptions, ContextFlags, Credential, InitStep, InitiatorOptions},
    spnego::{self, AcceptStep, NegTokenInit, NegTokenResp, Token, oid::ObjectIdentifier},
};
use zeroize::Zeroizing;

use super::{
    context::{Context as _, TestError},
    support::{HOST, cache, cached, keytab, target, ticket_for},
};

/// The DER content of the krb5 mechanism OID 1.2.840.113554.1.2.2.
const KRB5_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];

/// The DER `mechTypes` of an offer of krb5 alone.
fn krb5_list() -> Vec<u8> {
    [&[0x30, 0x0b, 0x06, 0x09][..], &KRB5_OID].concat()
}

/// An initiator credential holding a ticket for the default service.
fn credential() -> Result<Credential, TestError> {
    Ok(Credential::from_ccache(cache(vec![cached(&ticket_for(
        HOST,
        &[],
    )?)?]))?)
}

/// A SPNEGO acceptor over the default service's keytab.
fn acceptor(store: &Credential) -> Result<spnego::Acceptor<'_>, TestError> {
    Ok(spnego::Acceptor::new(gss::Acceptor::new(
        store,
        AcceptorOptions::new(),
    )?))
}

/// The DER content of the krb5 OID is its nine arc bytes.
#[test]
fn krb5_oid_content_is_its_arcs() -> Result<(), TestError> {
    assert_eq!(ObjectIdentifier::krb5().to_der_content()?, KRB5_OID);
    Ok(())
}

/// An established (non-mutual) initiator's MIC over the offered list is
/// verified and answered with the acceptor's MIC; a MIC over another list is
/// refused.
#[test]
fn acceptors_verify_the_initiators_mic() -> Result<(), TestError> {
    let credential = credential()?;
    let store = Credential::from_keytab(keytab(&[HOST]));
    for honest in [true, false] {
        let mut mechanism = gss::Initiator::new(
            target(HOST)?,
            InitiatorOptions::new().with_flags(ContextFlags::CONF | ContextFlags::INTEG),
        );
        let InitStep::Complete(Some(token)) = mechanism.init_sec_context(&credential, None)? else {
            return Err("a non-mutual initiator completes at once".into());
        };
        let mut context = mechanism.into_established()?;
        let signed = if honest {
            krb5_list()
        } else {
            b"another list".to_vec()
        };
        let mut offer = NegTokenInit::krb5(token);
        offer.set_mech_list_mic(Some(Zeroizing::new(context.get_mic(&signed)?)));
        let mut spnego = acceptor(&store)?;
        let result = spnego.accept_sec_context(&Token::Init(offer).encode()?);
        if !honest {
            assert!(matches!(
                result,
                Err(Gss::Spnego(Spnego::InvalidMechListMic))
            ));
            continue;
        }
        let AcceptStep::Complete(accepted) = result? else {
            return Err("the offer completes the acceptor".into());
        };
        let answer = accepted.output_token().context("an answer")?.to_vec();
        let Token::Resp(response) = Token::decode(&answer)? else {
            return Err("a NegTokenResp".into());
        };
        let mic = response.mech_list_mic().context("the acceptor's MIC")?;
        context.verify_mic(&krb5_list(), mic)?;
    }
    Ok(())
}

/// The SPNEGO initiator verifies a MIC in the acceptor's answer with its
/// established context: the acceptor's MIC over the offered list completes
/// it, a MIC over another list is refused.
#[test]
fn initiators_verify_the_acceptors_mic() -> Result<(), TestError> {
    let credential = credential()?;
    let store = Credential::from_keytab(keytab(&[HOST]));
    for honest in [true, false] {
        let mut initiator =
            spnego::Initiator::new(gss::Initiator::new(target(HOST)?, InitiatorOptions::new()));
        let InitStep::Continue(first) = initiator.init_sec_context(&credential, None)? else {
            return Err("mutual authentication waits for the acceptor".into());
        };
        let mut spnego = acceptor(&store)?;
        let AcceptStep::Complete(accepted) = spnego.accept_sec_context(&first)? else {
            return Err("an optimistic token completes the acceptor".into());
        };
        let answer = accepted.output_token().context("an answer")?.to_vec();
        let mut context = accepted.into_context();
        let Token::Resp(mut response) = Token::decode(&answer)? else {
            return Err("a NegTokenResp".into());
        };
        let signed = if honest {
            krb5_list()
        } else {
            b"another list".to_vec()
        };
        response.set_mech_list_mic(Some(Zeroizing::new(context.get_mic(&signed)?)));
        let result =
            initiator.init_sec_context(&credential, Some(&Token::Resp(response).encode()?));
        if honest {
            assert!(matches!(result?, InitStep::Complete(None)));
        } else {
            assert!(matches!(
                result,
                Err(Gss::Spnego(Spnego::InvalidMechListMic))
            ));
        }
    }
    Ok(())
}

/// After an offer that lists another mechanism before Kerberos and carries
/// no token, the continuation that brings the token must carry a MIC.
#[test]
fn continuations_after_a_non_first_selection_need_a_mic() -> Result<(), TestError> {
    let credential = credential()?;
    let store = Credential::from_keytab(keytab(&[HOST]));
    let mut mechanism = gss::Initiator::new(target(HOST)?, InitiatorOptions::new());
    let InitStep::Continue(krb5) = mechanism.init_sec_context(&credential, None)? else {
        return Err("mutual authentication waits for the acceptor".into());
    };
    let mut offer = NegTokenInit::krb5(Vec::new());
    offer.set_mech_token(None);
    offer.set_mech_types(vec![
        ObjectIdentifier::from_arcs(vec![1, 3, 6, 1, 4, 1, 311, 2, 2, 10])?,
        ObjectIdentifier::krb5(),
    ]);
    let mut spnego = acceptor(&store)?;
    let AcceptStep::Continue(_) = spnego.accept_sec_context(&Token::Init(offer).encode()?)? else {
        return Err("the acceptor waits for the token".into());
    };
    let next =
        Token::Resp(NegTokenResp::accept_incomplete_krb5().with_response_token(krb5)).encode()?;
    assert!(matches!(
        spnego.accept_sec_context(&next),
        Err(Gss::Spnego(Spnego::MissingMechListMic))
    ));
    Ok(())
}
