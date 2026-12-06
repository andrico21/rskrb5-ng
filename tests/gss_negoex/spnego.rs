//! `NegoEx` under SPNEGO (RFC 4178).
//!
//! The `NegoEx` OID is in the mechanism list, the `NegoEx` messages are in the
//! mechanism tokens, and the acceptor has MIT 1.22.2's states
//! (`spnego_mech.c`: `get_negotiable_mechs`, `acc_ctx_new`, `init_ctx_cont`).

use alloc::sync::Arc;

use rskrb5_ng::{
    error::{Gss, Negoex, Spnego},
    extensions::{Extension, Registry},
    gss::{
        InitStep,
        negoex::{Context, Mechanism, Request},
    },
    spnego::{
        NegState, NegTokenInit, NegTokenResp, Token,
        negoex::{AcceptStep, Accepted, Acceptor, Initiator},
        oid::ObjectIdentifier,
    },
};

use super::{
    context::{Context as _, TestError},
    negoextest::{Knobs, OID_FIRST, OID_SECOND, Registered, TestMechanism},
};

/// `NegoEx` message signature.
const SIGNATURE: &[u8] = b"NEGOEXTS";

/// A registry with both test mechanisms registered.
fn registry() -> Result<Registry, TestError> {
    let mut registry = Registry::new();
    for oid in [OID_FIRST, OID_SECOND] {
        registry.register(Extension::GssMechanism(Arc::new(Registered {
            id: format!("negoextest-{}", oid.last().copied().unwrap_or(0)),
            oid: oid.to_vec(),
        })))?;
    }
    Ok(registry)
}

/// `NegoEx` contexts of `hops` hops, offering both mechanisms.
fn contexts(hops: u8) -> Result<(Context, Context), TestError> {
    contexts_with(Knobs {
        hops,
        ..Knobs::default()
    })
}

/// `NegoEx` contexts under `knobs`, offering both mechanisms.
fn contexts_with(knobs: Knobs) -> Result<(Context, Context), TestError> {
    let registry = registry()?;
    let mechanisms: Vec<Arc<dyn Mechanism>> = vec![
        TestMechanism::shared(&OID_FIRST, knobs.clone()),
        TestMechanism::shared(&OID_SECOND, knobs),
    ];
    Ok((
        Context::initiator(&registry, &mechanisms, Request::new())?,
        Context::acceptor(&registry, &mechanisms, Request::new())?,
    ))
}

/// The first `NegTokenInit` of an initiator, decoded.
fn init_token(bytes: &[u8]) -> Result<NegTokenInit, TestError> {
    let Token::Init(init) = Token::decode(bytes)? else {
        return Err("a NegTokenInit was expected".into());
    };
    Ok(init)
}

/// A `NegTokenResp`, decoded.
fn resp_token(bytes: &[u8]) -> Result<NegTokenResp, TestError> {
    Ok(NegTokenResp::decode(bytes)?)
}

/// One hop completes both sides.
///
/// The `NegoEx` OID is the offered mechanism list, the mechanism token holds
/// `NEGOEX` messages, the acceptor completes at once with `accept-completed` and
/// the `NegoEx` answer, and the initiator completes on it.
#[test]
fn one_hop_negotiation_completes() -> Result<(), TestError> {
    let (ours, theirs) = contexts(1)?;
    let mut initiator = Initiator::new(ours);
    let mut acceptor = Acceptor::new(theirs);
    let InitStep::Continue(first) = initiator.init_sec_context(None)? else {
        return Err("the initiator waits for the acceptor".into());
    };
    let init = init_token(&first)?;
    assert_eq!(init.mech_types(), &[ObjectIdentifier::negoex()]);
    assert!(
        init.mech_token()
            .is_some_and(|token| token.starts_with(SIGNATURE)),
        "the mechanism token is the NegoEx INITIATOR_NEGO..VERIFY run"
    );
    let AcceptStep::Complete(accepted) = acceptor.accept_sec_context(&first)? else {
        return Err("one hop completes the acceptor".into());
    };
    let answer = accepted.output_token().to_vec();
    let resp = resp_token(&answer)?;
    assert_eq!(resp.neg_state(), Some(NegState::AcceptCompleted));
    assert_eq!(resp.supported_mech(), Some(&ObjectIdentifier::negoex()));
    assert!(
        resp.response_token()
            .is_some_and(|token| token.starts_with(SIGNATURE))
    );
    assert_eq!(
        accepted.mechanism().oid().arcs(),
        &[2, 25, 1_414_534_758],
        "the first mechanism was selected"
    );
    let InitStep::Complete(None) = initiator.init_sec_context(Some(&answer))? else {
        return Err("the answer completes the initiator".into());
    };
    let _session = initiator.into_session()?;
    let _theirs = accepted.into_session();
    Ok(())
}

/// Three hops: each side's step carries a `NegTokenResp` with `accept-incomplete`
/// until the mechanism and the `VERIFY` exchange end; the acceptor's first reply
/// names the mechanism and the later ones do not.
#[test]
fn multi_hop_negotiation_continues() -> Result<(), TestError> {
    let (ours, theirs) = contexts(3)?;
    let mut initiator = Initiator::new(ours);
    let mut acceptor = Acceptor::new(theirs);
    let InitStep::Continue(mut token) = initiator.init_sec_context(None)? else {
        return Err("the first token".into());
    };
    let mut accepted = None;
    let mut replies = 0_usize;
    for _ in 0_u8..10 {
        match acceptor.accept_sec_context(&token)? {
            AcceptStep::Continue(reply) => {
                let resp = resp_token(&reply)?;
                assert_eq!(resp.neg_state(), Some(NegState::AcceptIncomplete));
                assert_eq!(
                    resp.supported_mech().is_some(),
                    replies == 0,
                    "only the first reply names the mechanism"
                );
                replies += 1;
                token = reply;
            }
            AcceptStep::Complete(done) => {
                token = done.output_token().to_vec();
                accepted = Some(done);
            }
            _ => return Err("an unexpected acceptor step".into()),
        }
        match initiator.init_sec_context(Some(&token))? {
            InitStep::Continue(next) => token = next,
            InitStep::Complete(None) => break,
            InitStep::Complete(Some(_)) | _ => return Err("unexpected initiator step".into()),
        }
    }
    assert!(accepted.is_some(), "the acceptor completed");
    let _session = initiator.into_session()?;
    Ok(())
}

/// The acceptor refuses an offer that lacks the `NegoEx` OID.
#[test]
fn an_offer_without_negoex_is_refused() -> Result<(), TestError> {
    let (_ours, theirs) = contexts(1)?;
    let mut acceptor = Acceptor::new(theirs);
    let kerberos_only = Token::Init(NegTokenInit::krb5(vec![1, 2, 3])).encode()?;
    let failure = acceptor
        .accept_sec_context(&kerberos_only)
        .err()
        .context("a Kerberos-only offer is not a NegoEx offer")?;
    assert!(
        matches!(failure, Gss::Spnego(Spnego::UnsupportedMechanism(_))),
        "{failure}"
    );
    Ok(())
}

/// A `NegoEx` OID listed after another mechanism is selected with `request-mic`
/// and no token, and the initiator's `NegTokenResp` carries the first `NegoEx` token.
#[test]
fn a_later_offer_requests_a_mic_and_reselects() -> Result<(), TestError> {
    let (ours, theirs) = contexts(1)?;
    let mut initiator = Initiator::new(ours);
    let mut acceptor = Acceptor::new(theirs);
    let InitStep::Continue(first) = initiator.init_sec_context(None)? else {
        return Err("the first token".into());
    };
    let mut init = init_token(&first)?;
    let nego = init.mech_token().context("the token")?.to_vec();
    init.set_mech_types(vec![ObjectIdentifier::krb5(), ObjectIdentifier::negoex()]);
    init.set_mech_token(Some(vec![0x60, 0x00].into()));
    let AcceptStep::Continue(reply) = acceptor.accept_sec_context(&Token::Init(init).encode()?)?
    else {
        return Err("a later selection waits for the initiator's token".into());
    };
    let resp = resp_token(&reply)?;
    assert_eq!(resp.neg_state(), Some(NegState::RequestMic));
    assert_eq!(resp.supported_mech(), Some(&ObjectIdentifier::negoex()));
    assert!(resp.response_token().is_none());
    let mut next = NegTokenResp::reject();
    next.set_neg_state(Some(NegState::AcceptIncomplete));
    next.set_supported_mech(None);
    next.set_response_token(Some(nego.into()));
    let AcceptStep::Complete(_) = acceptor.accept_sec_context(&next.encode()?)? else {
        return Err("the NegoEx token completes one hop".into());
    };
    Ok(())
}

/// A `NegTokenResp` that rejects, names another mechanism or reports an
/// incomplete state after completion is refused by the initiator.
#[test]
fn the_initiator_refuses_bad_answers() -> Result<(), TestError> {
    let (ours, _theirs) = contexts(1)?;
    let mut initiator = Initiator::new(ours);
    let InitStep::Continue(_first) = initiator.init_sec_context(None)? else {
        return Err("the first token".into());
    };
    let reject = NegTokenResp::reject().encode()?;
    assert!(initiator.init_sec_context(Some(&reject)).is_err(), "reject");
    let (offered, _unused) = contexts(1)?;
    let mut second = Initiator::new(offered);
    drop(second.init_sec_context(None)?);
    let mut other = NegTokenResp::accept_completed();
    other.set_supported_mech(Some(ObjectIdentifier::krb5()));
    other.set_response_token(Some(vec![1].into()));
    let failure = second
        .init_sec_context(Some(&other.encode()?))
        .err()
        .context("another mechanism was not offered")?;
    assert!(
        matches!(failure, Gss::Spnego(Spnego::UnsupportedMechanism(_))),
        "{failure}"
    );
    Ok(())
}

/// QA failure scenario through SPNEGO: a `VERIFY` message with a wrong checksum in
/// the acceptor's response token fails the initiator's context.
#[test]
fn a_wrong_verify_checksum_fails_through_spnego() -> Result<(), TestError> {
    let (ours, theirs) = contexts(1)?;
    let mut initiator = Initiator::new(ours);
    let mut acceptor = Acceptor::new(theirs);
    let InitStep::Continue(first) = initiator.init_sec_context(None)? else {
        return Err("the first token".into());
    };
    let AcceptStep::Complete(accepted) = acceptor.accept_sec_context(&first)? else {
        return Err("one hop completes the acceptor".into());
    };
    let mut resp = resp_token(accepted.output_token())?;
    let mut token = resp.response_token().context("a token")?.to_vec();
    let last = token.len() - 1;
    *token.get_mut(last).context("a byte")? ^= 0x01;
    resp.set_response_token(Some(token.into()));
    let failure = initiator
        .init_sec_context(Some(&resp.encode()?))
        .err()
        .context("a wrong checksum must fail")?;
    assert!(
        matches!(failure, Gss::Negoex(Negoex::InvalidChecksum)),
        "{failure}"
    );
    assert!(
        initiator.into_session().is_err(),
        "no session after a failure"
    );
    Ok(())
}

/// Run `hops` hops until the acceptor completes: the initiator that has not
/// read the acceptor's last answer yet, the accepted context, and that answer.
fn until_accepted(
    (ours, theirs): (Context, Context),
) -> Result<(Initiator, Accepted, Vec<u8>), TestError> {
    let mut initiator = Initiator::new(ours);
    let mut acceptor = Acceptor::new(theirs);
    let InitStep::Continue(mut token) = initiator.init_sec_context(None)? else {
        return Err("the first token".into());
    };
    for _ in 0_u8..10 {
        match acceptor.accept_sec_context(&token)? {
            AcceptStep::Continue(reply) => {
                let InitStep::Continue(next) = initiator.init_sec_context(Some(&reply))? else {
                    return Err("the initiator continues until the acceptor completes".into());
                };
                token = next;
            }
            AcceptStep::Complete(accepted) => {
                let answer = accepted.output_token().to_vec();
                return Ok((initiator, *accepted, answer));
            }
            _ => return Err("an unexpected acceptor step".into()),
        }
    }
    Err("the acceptor never completed".into())
}

/// When the initiator's last token completes its `NegoEx` context, the
/// acceptor's `accept-completed` carries no token and completes the initiator,
/// which then reports the mechanism the acceptor selected.
#[test]
fn a_tokenless_completion_ends_a_completed_initiator() -> Result<(), TestError> {
    // Given two hops, after which the initiator's VERIFY is the last message,
    let (mut initiator, accepted, answer) = until_accepted(contexts(2)?)?;
    let resp = resp_token(&answer)?;
    assert_eq!(resp.neg_state(), Some(NegState::AcceptCompleted));
    assert!(
        resp.response_token().is_none(),
        "no mechanism token is left"
    );
    // when the initiator reads the acceptor's completion,
    let InitStep::Complete(None) = initiator.init_sec_context(Some(&answer))? else {
        return Err("the tokenless completion completes the initiator".into());
    };
    // then it reports the acceptor's mechanism.
    assert_eq!(initiator.selected().as_ref(), Some(accepted.mechanism()));
    Ok(())
}

/// A completed initiator refuses a completion that still carries a token.
#[test]
fn a_completed_initiator_refuses_a_spurious_token() -> Result<(), TestError> {
    // Given the initiator whose last token completed its context,
    let (mut initiator, _accepted, answer) = until_accepted(contexts(2)?)?;
    // when the acceptor's completion carries a mechanism token,
    let mut resp = resp_token(&answer)?;
    resp.set_response_token(Some(SIGNATURE.to_vec().into()));
    // then the initiator refuses it.
    let failure = initiator
        .init_sec_context(Some(&resp.encode()?))
        .err()
        .context("a spurious token must fail")?;
    assert!(matches!(failure, Gss::DefectiveToken(_)), "{failure}");
    Ok(())
}

/// With a mechanism that offers integrity, a completion that carries a
/// `mechListMIC` fails, since this module exchanges none, and a completion
/// without one completes.
#[test]
fn a_mic_in_the_completion_of_an_integrity_context_is_refused() -> Result<(), TestError> {
    let integrity = || {
        contexts_with(Knobs {
            hops: 2,
            integ: true,
            ..Knobs::default()
        })
    };
    // Given an initiator whose last token completed an integrity context,
    let (mut initiator, _accepted, answer) = until_accepted(integrity()?)?;
    // when the acceptor's completion carries a mechListMIC,
    let mut resp = resp_token(&answer)?;
    resp.set_mech_list_mic(Some(vec![0x30, 0x00].into()));
    let failure = initiator
        .init_sec_context(Some(&resp.encode()?))
        .err()
        .context("a mechListMIC must fail")?;
    // then the initiator refuses it,
    assert!(
        matches!(failure, Gss::Negoex(Negoex::MechListMicUnsupported)),
        "{failure}"
    );
    // and the completion without one completes the same kind of context.
    let (mut plain, _plain_accepted, plain_answer) = until_accepted(integrity()?)?;
    let InitStep::Complete(None) = plain.init_sec_context(Some(&plain_answer))? else {
        return Err("a completion without a mechListMIC completes".into());
    };
    Ok(())
}

/// The `NegoEx` messages of `token`, each with its type and its bytes.
fn negoex_messages(token: &[u8]) -> Result<Vec<(u32, Vec<u8>)>, TestError> {
    let mut messages = Vec::new();
    let mut offset = 0_usize;
    while let Some(header) = token.get(offset..offset.saturating_add(24)) {
        let kind = u32::from_le_bytes(header.get(8..12).context("type")?.try_into()?);
        let length = usize::try_from(u32::from_le_bytes(
            header.get(20..24).context("length")?.try_into()?,
        ))?;
        let end = offset.saturating_add(length);
        messages.push((kind, token.get(offset..end).context("message")?.to_vec()));
        offset = end;
    }
    Ok(messages)
}

/// An answer that leaves the initiator nothing to send and its context incomplete is refused.
///
/// It is a stalled step, not the completion: here the acceptor's last `VERIFY`
/// is replaced by a well-formed meta-data message at its sequence number.
#[test]
fn an_answer_that_completes_nothing_is_refused() -> Result<(), TestError> {
    // Given three hops, so the acceptor's last answer is its VERIFY alone,
    let (ours, theirs) = contexts(3)?;
    let mut initiator = Initiator::new(ours);
    let mut acceptor = Acceptor::new(theirs);
    let InitStep::Continue(mut token) = initiator.init_sec_context(None)? else {
        return Err("the first token".into());
    };
    let mut metadata = None;
    let mut answer = None;
    for _ in 0_u8..10 {
        match acceptor.accept_sec_context(&token)? {
            AcceptStep::Continue(reply) => {
                let resp = resp_token(&reply)?;
                for (kind, bytes) in negoex_messages(resp.response_token().unwrap_or_default())? {
                    if kind == 3 && metadata.is_none() {
                        metadata = Some(bytes);
                    }
                }
                let InitStep::Continue(next) = initiator.init_sec_context(Some(&reply))? else {
                    return Err("the initiator continues until the acceptor completes".into());
                };
                token = next;
            }
            AcceptStep::Complete(accepted) => {
                answer = Some(accepted.output_token().to_vec());
                break;
            }
            _ => return Err("an unexpected acceptor step".into()),
        }
    }
    let mut resp = resp_token(&answer.context("the acceptor completed")?)?;
    let last = negoex_messages(resp.response_token().context("the last answer")?)?;
    let [(6, verify)] = last.as_slice() else {
        return Err(format!("the last answer is one VERIFY: {last:?}").into());
    };
    // and the acceptor's meta-data message renumbered to that VERIFY's place,
    let mut replacement = metadata.context("the acceptor's meta-data")?;
    let sequence = verify.get(12..16).context("the sequence number")?;
    replacement
        .get_mut(12..16)
        .context("the sequence number")?
        .copy_from_slice(sequence);
    resp.set_response_token(Some(replacement.into()));
    // when the initiator reads it,
    let failure = initiator
        .init_sec_context(Some(&resp.encode()?))
        .err()
        .context("an answer that completes nothing must fail")?;
    // then it fails as a step without a token.
    assert!(matches!(failure, Gss::UnexpectedStep(_)), "{failure}");
    Ok(())
}

/// A `mechListMIC` in the `NegTokenInit` of an integrity context is refused.
///
/// This module exchanges none, so it fails the acceptor's context, as one in a
/// `NegTokenResp` does.
#[test]
fn a_mic_in_the_negtokeninit_of_an_integrity_context_is_refused() -> Result<(), TestError> {
    let integrity = || {
        contexts_with(Knobs {
            hops: 1,
            integ: true,
            ..Knobs::default()
        })
    };
    // Given the first token of an initiator over an integrity context,
    let (ours, theirs) = integrity()?;
    let InitStep::Continue(first) = Initiator::new(ours).init_sec_context(None)? else {
        return Err("the initiator waits for the acceptor".into());
    };
    // when the NegTokenInit carries a mechListMIC,
    let mut init = init_token(&first)?;
    init.set_mech_list_mic(Some(vec![0x30, 0x00].into()));
    let failure = Acceptor::new(theirs)
        .accept_sec_context(&Token::Init(init).encode()?)
        .err()
        .context("a peer-sent MIC must fail the context")?;
    // then the acceptor refuses it,
    assert!(
        matches!(failure, Gss::Negoex(Negoex::MechListMicUnsupported)),
        "{failure}"
    );
    // and the same token without one completes the same kind of context.
    let (plain_ours, plain_theirs) = integrity()?;
    let InitStep::Continue(plain_first) = Initiator::new(plain_ours).init_sec_context(None)? else {
        return Err("the initiator waits for the acceptor".into());
    };
    let AcceptStep::Complete(_accepted) =
        Acceptor::new(plain_theirs).accept_sec_context(&plain_first)?
    else {
        return Err("a NegTokenInit without a mechListMIC completes".into());
    };
    Ok(())
}
