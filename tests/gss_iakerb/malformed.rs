//! Malformed, reordered and out-of-turn tokens are errors, never panics.

use rskrb5_ng::{
    error::Iakerb,
    gss::{
        Acceptor, AcceptorOptions, Credential, InitStep, InitiatorOptions,
        iakerb::{AcceptStep, Context, RelayPolicy, token::Token},
    },
};

use super::{
    context::{Context as _, TestError},
    kdc::{Kdc, Relay},
    seal::REALM,
    support::{NoRelay, config, establish, keytab, password_credential, policy, target},
};

/// Inputs no IAKERB end accepts.
fn garbage() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        vec![0],
        vec![0x60],
        vec![0x60, 0x00],
        vec![0x60, 0x80],
        vec![0x60, 0x84, 0xff, 0xff, 0xff, 0xff],
        vec![0x6e, 0x03, 0x01, 0x02, 0x03],
        b"GET / HTTP/1.1\r\n\r\n".to_vec(),
        vec![0xff; 64],
    ]
}

/// The acceptor and the initiator refuse every garbage input and every prefix
/// of a valid token.
#[test]
fn garbage_is_refused_by_both_ends() -> Result<(), TestError> {
    let kdc = Kdc::new();
    let credential = password_credential(true)?;
    let pair = establish(&credential, &kdc)?;
    let mut inputs = garbage();
    for token in &pair.tokens {
        inputs.extend((0..token.len()).map(|end| token.get(..end).unwrap_or_default().to_vec()));
    }
    let store = Credential::from_keytab(keytab());
    for input in &inputs {
        let mut acceptor = Acceptor::new(&store, AcceptorOptions::new())?;
        let outcome = Context::acceptor(policy()?).accept_sec_context(
            &mut acceptor,
            &mut NoRelay::default(),
            input,
        );
        assert!(
            !matches!(outcome, Ok(AcceptStep::Complete(_))),
            "the acceptor established a context from {} bytes",
            input.len()
        );
        let mut initiator = Context::initiator(&config()?, target()?, InitiatorOptions::new())?;
        drop(initiator.init_sec_context(&credential, None)?);
        assert!(
            initiator
                .init_sec_context(&credential, Some(input))
                .is_err(),
            "the initiator took {} bytes",
            input.len()
        );
    }
    Ok(())
}

/// A step out of turn is an error: a token before the first step, a first step
/// with a token, and anything after the context is established.
#[test]
fn steps_out_of_turn_are_errors() -> Result<(), TestError> {
    let kdc = Kdc::new();
    let credential = password_credential(true)?;
    let mut fresh = Context::initiator(&config()?, target()?, InitiatorOptions::new())?;
    let early = Token::new(REALM, None, vec![0x6b, 0x00]).encode()?;
    assert!(matches!(
        fresh.init_sec_context(&credential, Some(&early)),
        Err(Iakerb::UnexpectedStep(_))
    ));
    assert!(matches!(
        fresh.into_established(),
        Err(Iakerb::UnexpectedStep(_))
    ));
    // Given a finished acceptor context,
    let store = Credential::from_keytab(keytab());
    let mut acceptor = Acceptor::new(&store, AcceptorOptions::new())?;
    let mut context = Context::acceptor(policy()?);
    let mut initiator = Context::initiator(&config()?, target()?, InitiatorOptions::new())?;
    let mut relay = Relay::new(&kdc);
    let InitStep::Continue(mut next) = initiator.init_sec_context(&credential, None)? else {
        return Err("the first step sends a relay token".into());
    };
    loop {
        let step = context.accept_sec_context(&mut acceptor, &mut relay, &next)?;
        let AcceptStep::Continue(reply) = step else {
            break;
        };
        let answer = initiator.init_sec_context(&credential, Some(&reply))?;
        let (InitStep::Continue(token) | InitStep::Complete(Some(token))) = answer else {
            return Err("the initiator keeps sending".into());
        };
        next = token;
    }
    // then another token is out of turn, as is a second AP-REQ.
    let again = context.accept_sec_context(&mut acceptor, &mut relay, &next);
    assert!(matches!(again, Err(Iakerb::UnexpectedStep(_))), "{again:?}");
    assert!(!Context::acceptor(policy()?).is_established());
    Ok(())
}

/// A reply delivered to the wrong request is refused by the initiator's own
/// exchange: the second probe answer cannot stand in for the first.
#[test]
fn a_reordered_reply_is_refused() -> Result<(), TestError> {
    let kdc = Kdc::new();
    let credential = password_credential(true)?;
    let outcome = super::support::establish_with(&credential, &kdc, policy()?, |turn, token| {
        // Replace the first answer with a discovery-looking token without a message.
        if turn == 0 {
            return Ok(Token::new(REALM, None, Vec::new()).encode()?);
        }
        Ok(token)
    });
    assert!(
        outcome.is_err(),
        "a reply without a KDC message must not complete the exchange"
    );
    Ok(())
}

/// The acceptor's real answer to the initiator's `request`.
fn answer_to(kdc: &Kdc, request: &[u8]) -> Result<Vec<u8>, TestError> {
    let store = Credential::from_keytab(keytab());
    let mut acceptor = Acceptor::new(&store, AcceptorOptions::new())?;
    let mut relay = Relay::new(kdc);
    let AcceptStep::Continue(answer) =
        Context::acceptor(policy()?).accept_sec_context(&mut acceptor, &mut relay, request)?
    else {
        return Err("a request is answered with a proxy token".into());
    };
    Ok(answer)
}

/// The initiator after its first request, and the acceptor's real answer to it.
fn awaiting_the_answer(
    credential: &Credential,
    kdc: &Kdc,
) -> Result<(Context, Vec<u8>), TestError> {
    let mut initiator = Context::initiator(&config()?, target()?, InitiatorOptions::new())?;
    let InitStep::Continue(request) = initiator.init_sec_context(credential, None)? else {
        return Err("the first step sends a relay token".into());
    };
    Ok((initiator, answer_to(kdc, &request)?))
}

/// A token that is too large or that no proxy token decodes from is refused
/// without ending the initiator: the acceptor's real answer is still taken.
#[test]
fn a_garbage_token_does_not_end_the_initiator() -> Result<(), TestError> {
    let credential = password_credential(true)?;
    let (mut initiator, answer) = awaiting_the_answer(&credential, &Kdc::new())?;
    let oversize = vec![0x60; RelayPolicy::DEFAULT_MAX_MESSAGE_BYTES + 1];
    let refused = initiator.init_sec_context(&credential, Some(&oversize));
    assert!(
        matches!(
            refused,
            Err(Iakerb::TokenTooLarge {
                maximum: _,
                actual: _
            })
        ),
        "{refused:?}"
    );
    for junk in garbage() {
        assert!(
            initiator
                .init_sec_context(&credential, Some(&junk))
                .is_err(),
            "the initiator took {} bytes",
            junk.len()
        );
    }
    let next = initiator.init_sec_context(&credential, Some(&answer))?;
    assert!(matches!(next, InitStep::Continue(_)), "{next:?}");
    Ok(())
}

/// A failure after the token was read (the acceptor reports that no KDC
/// answered) ends the initiator: even the real answer is then out of turn.
#[test]
fn a_reported_relay_failure_ends_the_initiator() -> Result<(), TestError> {
    let credential = password_credential(true)?;
    let (mut initiator, answer) = awaiting_the_answer(&credential, &Kdc::new())?;
    let no_kdc = Kdc::error(85, (1_i32, &["krbtgt", REALM]), None)?;
    let refused = initiator.init_sec_context(
        &credential,
        Some(&Token::new(REALM, None, no_kdc).encode()?),
    );
    assert!(matches!(refused, Err(Iakerb::KdcNotFound)), "{refused:?}");
    let after = initiator.init_sec_context(&credential, Some(&answer));
    assert!(matches!(after, Err(Iakerb::UnexpectedStep(_))), "{after:?}");
    Ok(())
}

/// `answer` re-wrapped with the longest proxy cookie that still makes a token
/// within the message bound.
fn with_longest_cookie(answer: &[u8]) -> Result<Vec<u8>, TestError> {
    let reply = Token::decode(answer)?;
    (0..=RelayPolicy::DEFAULT_MAX_MESSAGE_BYTES)
        .rev()
        .find_map(|length| {
            Token::new(
                reply.realm(),
                Some(vec![0x55; length]),
                reply.message().to_vec(),
            )
            .encode()
            .ok()
        })
        .context("a proxy token at the message bound")
}

/// A cookie at the bound makes the initiator's next request unsendable.
///
/// The initiator echoes the proxy's cookie, so `inflated` (an answer with a
/// cookie at the bound) makes that request too large. Require that refusal, and
/// that it ends the initiator: nothing was sent, so even the real `answer` and
/// a first step are out of turn.
fn assert_ended_by_an_unsendable_request(
    mut initiator: Context,
    credential: &Credential,
    (inflated, answer): (&[u8], &[u8]),
) {
    let refused = initiator.init_sec_context(credential, Some(inflated));
    assert!(
        matches!(
            refused,
            Err(Iakerb::TokenTooLarge {
                maximum: _,
                actual: _
            })
        ),
        "{refused:?}"
    );
    let after = initiator.init_sec_context(credential, Some(answer));
    assert!(matches!(after, Err(Iakerb::UnexpectedStep(_))), "{after:?}");
    let restart = initiator.init_sec_context(credential, None);
    assert!(
        matches!(restart, Err(Iakerb::UnexpectedStep(_))),
        "{restart:?}"
    );
    assert!(!initiator.is_established());
}

/// The second AS request echoes the cookie of the first answer: the refusal of
/// that request ends the initiator.
#[test]
fn an_unsendable_request_ends_the_initiator() -> Result<(), TestError> {
    let credential = password_credential(true)?;
    let (initiator, answer) = awaiting_the_answer(&credential, &Kdc::new())?;
    let inflated = with_longest_cookie(&answer)?;
    assert_ended_by_an_unsendable_request(initiator, &credential, (&inflated, &answer));
    Ok(())
}

/// The first TGS request echoes the cookie of the answer that completed the AS
/// exchange: the refusal of that request ends the initiator.
#[test]
fn an_unsendable_ticket_request_ends_the_initiator() -> Result<(), TestError> {
    let kdc = Kdc::new();
    let credential = password_credential(true)?;
    let (mut initiator, answer) = awaiting_the_answer(&credential, &kdc)?;
    let InitStep::Continue(second) = initiator.init_sec_context(&credential, Some(&answer))? else {
        return Err("the AS exchange asks again with its pre-authentication".into());
    };
    let as_reply = answer_to(&kdc, &second)?;
    let inflated = with_longest_cookie(&as_reply)?;
    assert_ended_by_an_unsendable_request(initiator, &credential, (&inflated, &as_reply));
    Ok(())
}
