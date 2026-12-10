//! A proxy token the acceptor refuses leaves it as it was: the same exchange
//! then completes, the `IAKERB-FINISHED` transcript included.

use rskrb5_ng::{
    error::Iakerb,
    gss::{
        Acceptor, AcceptorOptions, Credential, InitStep, InitiatorOptions,
        iakerb::{AcceptStep, Context, KdcRelay, RelayFailure, token::Token},
    },
};

use super::{
    context::TestError,
    kdc::{Kdc, Relay},
    seal::REALM,
    support::{config, keytab, password_credential, policy, target},
};

/// A relay that answers its first request with a web page, and every later
/// one through the KDC.
struct JunkOnce<'kdc> {
    /// The relay behind it.
    inner: Relay<'kdc>,
    /// Whether the junk answer is still to be sent.
    pending: bool,
}

impl KdcRelay for JunkOnce<'_> {
    fn relay(&mut self, realm: &str, request: &[u8]) -> Result<Vec<u8>, RelayFailure> {
        if self.pending {
            self.pending = false;
            return Ok(b"HTTP/1.1 200 OK\r\n\r\n".to_vec());
        }
        self.inner.relay(realm, request)
    }
}

/// How the acceptor refuses before the exchange proper.
enum Refusal {
    /// The relay fails once and the same token is sent again.
    RelayFailed,
    /// The relay answers once with something that is not a KDC reply.
    BadReply,
    /// A token for a realm outside the policy, then the real one.
    RealmNotPermitted,
    /// A token whose message is not a KDC request, then the real one.
    RequestRefused,
}

/// One whole exchange (AS, TGS, AP-REQ) in which the acceptor first refuses
/// the way `refusal` says, and then gets the real tokens.
fn exchange_after(refusal: &Refusal) -> Result<(), TestError> {
    let kdc = Kdc::new();
    let credential = password_credential(true)?;
    let store = Credential::from_keytab(keytab());
    let mut acceptor = Acceptor::new(&store, AcceptorOptions::new())?;
    let mut context = Context::acceptor(policy()?);
    let mut initiator = Context::initiator(&config()?, target()?, InitiatorOptions::new())?;
    let mut relay = JunkOnce {
        inner: Relay::new(&kdc),
        pending: matches!(refusal, Refusal::BadReply),
    };
    let InitStep::Continue(mut next) = initiator.init_sec_context(&credential, None)? else {
        return Err("the first step sends a relay token".into());
    };
    let first = Token::decode(&next)?;
    let refused = match refusal {
        Refusal::RelayFailed => {
            relay.inner.failure = Some(RelayFailure::Other("a transient failure".to_owned()));
            let outcome = context.accept_sec_context(&mut acceptor, &mut relay, &next);
            relay.inner.failure = None;
            outcome
        }
        Refusal::BadReply => context.accept_sec_context(&mut acceptor, &mut relay, &next),
        Refusal::RealmNotPermitted => {
            let foreign = Token::new("OTHER.EXAMPLE", None, first.message().to_vec());
            context.accept_sec_context(&mut acceptor, &mut relay, &foreign.encode()?)
        }
        Refusal::RequestRefused => {
            let junk = Token::new(REALM, None, b"GET / HTTP/1.1\r\n\r\n".to_vec());
            context.accept_sec_context(&mut acceptor, &mut relay, &junk.encode()?)
        }
    };
    assert!(
        matches!(
            (refusal, &refused),
            (Refusal::RelayFailed, Err(Iakerb::RelayFailed(_)))
                | (Refusal::BadReply, Err(Iakerb::BadRelayReply(_)))
                | (
                    Refusal::RealmNotPermitted,
                    Err(Iakerb::RealmNotPermitted(_))
                )
                | (Refusal::RequestRefused, Err(Iakerb::RequestRefused(_)))
        ),
        "{refused:?}"
    );
    loop {
        let AcceptStep::Continue(reply) =
            context.accept_sec_context(&mut acceptor, &mut relay, &next)?
        else {
            return Ok(());
        };
        let (InitStep::Continue(token) | InitStep::Complete(Some(token))) =
            initiator.init_sec_context(&credential, Some(&reply))?
        else {
            return Err("the initiator keeps sending".into());
        };
        next = token;
    }
}

/// A relay failure does not end the acceptor: the same token is accepted again
/// and the exchange completes.
#[test]
fn a_failed_relay_leaves_the_acceptor_as_it_was() -> Result<(), TestError> {
    exchange_after(&Refusal::RelayFailed)
}

/// A relay answer that is not a KDC reply does not end the acceptor either.
#[test]
fn a_refused_relay_reply_leaves_the_acceptor_as_it_was() -> Result<(), TestError> {
    exchange_after(&Refusal::BadReply)
}

/// A realm outside the policy is refused without a trace in the transcript.
#[test]
fn a_refused_realm_leaves_the_acceptor_as_it_was() -> Result<(), TestError> {
    exchange_after(&Refusal::RealmNotPermitted)
}

/// A message that is not a KDC request is refused without a trace in the transcript.
#[test]
fn a_refused_request_leaves_the_acceptor_as_it_was() -> Result<(), TestError> {
    exchange_after(&Refusal::RequestRefused)
}

/// A request whose answer would overflow the transcript is refused without a
/// trace in it, no round included: with one round allowed, a small token is
/// still answered afterwards.
#[test]
fn a_transcript_overflow_leaves_the_acceptor_as_it_was() -> Result<(), TestError> {
    // Given a transcript bound that holds the first request but not its answer,
    let kdc = Kdc::new();
    let credential = password_credential(true)?;
    let mut initiator = Context::initiator(&config()?, target()?, InitiatorOptions::new())?;
    let InitStep::Continue(request) = initiator.init_sec_context(&credential, None)? else {
        return Err("the first step sends a relay token".into());
    };
    let store = Credential::from_keytab(keytab());
    let mut acceptor = Acceptor::new(&store, AcceptorOptions::new())?;
    let mut context = Context::acceptor(
        policy()?
            .with_max_rounds(1)
            .with_max_transcript_bytes(request.len()),
    );
    let mut relay = Relay::new(&kdc);
    // when the acceptor refuses that request,
    let refused = context.accept_sec_context(&mut acceptor, &mut relay, &request);
    assert!(
        matches!(refused, Err(Iakerb::TranscriptTooLarge { maximum: _ })),
        "{refused:?}"
    );
    // (a request that exactly fits is relayed; only its answer overflows)
    assert_eq!(relay.asked.len(), 1, "the request fits and is relayed");
    // then the request is not in the transcript, the refused answer used no round,
    // and realm discovery still fits.
    let discovery = Token::new("", None, Vec::new()).encode()?;
    let answered = context.accept_sec_context(&mut acceptor, &mut relay, &discovery);
    assert!(
        matches!(answered, Ok(AcceptStep::Continue(_))),
        "{answered:?}"
    );
    Ok(())
}

/// An over-bound request never reaches the application's relay, which is
/// where the cost of a request lies.
#[test]
fn a_request_over_the_transcript_bound_is_not_relayed() -> Result<(), TestError> {
    // Given a transcript bound one byte below the request,
    let kdc = Kdc::new();
    let credential = password_credential(true)?;
    let mut initiator = Context::initiator(&config()?, target()?, InitiatorOptions::new())?;
    let InitStep::Continue(request) = initiator.init_sec_context(&credential, None)? else {
        return Err("the first step sends a relay token".into());
    };
    let store = Credential::from_keytab(keytab());
    let mut acceptor = Acceptor::new(&store, AcceptorOptions::new())?;
    let mut context =
        Context::acceptor(policy()?.with_max_transcript_bytes(request.len().saturating_sub(1)));
    let mut relay = Relay::new(&kdc);
    // when the acceptor is given that request,
    let refused = context.accept_sec_context(&mut acceptor, &mut relay, &request);
    // then it is refused and the relay was never asked.
    assert!(
        matches!(refused, Err(Iakerb::TranscriptTooLarge { maximum: _ })),
        "{refused:?}"
    );
    assert!(relay.asked.is_empty(), "the relay was asked");
    Ok(())
}

/// A refused over-bound request counts no round, so presenting it again and
/// again never costs the relay a call.
#[test]
fn an_oversize_request_never_reaches_the_relay_however_often_it_is_presented()
-> Result<(), TestError> {
    // Given a context with two rounds and a transcript bound below the request,
    let kdc = Kdc::new();
    let credential = password_credential(true)?;
    let mut initiator = Context::initiator(&config()?, target()?, InitiatorOptions::new())?;
    let InitStep::Continue(request) = initiator.init_sec_context(&credential, None)? else {
        return Err("the first step sends a relay token".into());
    };
    let store = Credential::from_keytab(keytab());
    let mut acceptor = Acceptor::new(&store, AcceptorOptions::new())?;
    let bounded = policy()?
        .with_max_rounds(2)
        .with_max_transcript_bytes(request.len().saturating_sub(1));
    let mut context = Context::acceptor(bounded);
    let mut relay = Relay::new(&kdc);
    // when the same request is presented fifty times,
    for _attempt in 0_u8..50 {
        let refused = context.accept_sec_context(&mut acceptor, &mut relay, &request);
        // then every one is a size refusal (never a round limit),
        assert!(
            matches!(refused, Err(Iakerb::TranscriptTooLarge { maximum: _ })),
            "{refused:?}"
        );
    }
    // and the relay was never called.
    assert!(relay.asked.is_empty(), "the relay was asked");
    Ok(())
}
