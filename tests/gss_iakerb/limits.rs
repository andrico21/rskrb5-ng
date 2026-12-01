//! The bounds an IAKERB acceptor enforces and the state both ends report.
//!
//! A policy realm is 1 to 255 bytes; a received token and an answer are at
//! most the policy's message bound, the transcript at most its transcript
//! bound, and a relayed KDC reply at most the message bound (MIT
//! `iakerb.c:380-457`); the AS-REQ nonce is a random 31-bit value; both ends
//! report whether they are established.

use rasn::der;
use rskrb5_ng::{
    error::Iakerb,
    gss::{
        Acceptor, AcceptorOptions, Credential, InitStep, InitiatorOptions,
        iakerb::{AcceptStep, Context, KdcRelay, RelayFailure, RelayPolicy, token::Token},
    },
};

use super::{
    context::{Context as _, TestError},
    kdc::{Kdc, Relay},
    seal::REALM,
    support::{config, keytab, password_credential, target},
};

/// The KRB-ERROR application tag, a reply the acceptor relays.
const KRB_ERROR_TAG: u8 = 0x7e;

/// A relay that answers every request with `length` bytes of a KRB-ERROR tag.
struct Fixed {
    /// The reply length.
    length: usize,
}

impl KdcRelay for Fixed {
    fn relay(&mut self, _realm: &str, _request: &[u8]) -> Result<Vec<u8>, RelayFailure> {
        Ok(vec![KRB_ERROR_TAG; self.length])
    }
}

/// The initiator's first token: a proxy token carrying an AS-REQ for the
/// realm.
fn first_token() -> Result<Vec<u8>, TestError> {
    let mut initiator = Context::initiator(&config()?, target()?, InitiatorOptions::new())?;
    assert!(!initiator.is_established());
    match initiator.init_sec_context(&password_credential(true)?, None)? {
        InitStep::Continue(token) => Ok(token),
        InitStep::Complete(_) | _ => Err("the first step continues".into()),
    }
}

/// One acceptor step on `token` under `policy`, the relay answering with
/// `reply` bytes.
fn accept(policy: RelayPolicy, token: &[u8], reply: usize) -> Result<AcceptStep, Iakerb> {
    let store = Credential::from_keytab(keytab());
    let mut acceptor = Acceptor::new(&store, AcceptorOptions::new())
        .map_err(|_refused| Iakerb::BadToken("acceptor"))?;
    Context::acceptor(policy).accept_sec_context(&mut acceptor, &mut Fixed { length: reply }, token)
}

/// The length of the acceptor's answer that wraps a `reply`-byte KDC reply.
fn answer_len(reply: usize) -> Result<usize, TestError> {
    Ok(Token::new(REALM, None, vec![KRB_ERROR_TAG; reply])
        .encode()?
        .len())
}

/// A realm of 255 bytes is a valid policy realm, one of 256 is not.
#[test]
fn policy_realms_are_at_most_255_bytes() -> Result<(), TestError> {
    let longest = "R".repeat(255);
    assert_eq!(RelayPolicy::new(&longest)?.local_realm(), longest);
    assert!(
        RelayPolicy::new(REALM)?
            .with_realm(&longest)?
            .permits(&longest)
    );
    let over = "R".repeat(256);
    assert!(matches!(
        RelayPolicy::new(&over),
        Err(Iakerb::InvalidPolicy(_))
    ));
    assert!(matches!(
        RelayPolicy::new(REALM)?.with_realm(&over),
        Err(Iakerb::InvalidPolicy(_))
    ));
    Ok(())
}

/// A received token as long as the message bound is relayed, one byte over
/// it is `TokenTooLarge`.
#[test]
fn received_tokens_are_bounded_by_the_message_bound() -> Result<(), TestError> {
    let token = first_token()?;
    let bound = token.len();
    assert!(answer_len(1)? <= bound);
    let at_bound = RelayPolicy::new(REALM)?.with_max_message_bytes(bound);
    assert!(matches!(
        accept(at_bound, &token, 1)?,
        AcceptStep::Continue(_)
    ));
    let under = RelayPolicy::new(REALM)?.with_max_message_bytes(bound.saturating_sub(1));
    assert!(matches!(
        accept(under, &token, 1),
        Err(Iakerb::TokenTooLarge {
            maximum: _,
            actual: _
        })
    ));
    Ok(())
}

/// The transcript holds exactly the request and the answer when the bound is
/// their sum; one byte less is `TranscriptTooLarge`.
#[test]
fn transcripts_are_bounded_by_the_transcript_bound() -> Result<(), TestError> {
    let token = first_token()?;
    let total = token.len().saturating_add(answer_len(1)?);
    let exact = RelayPolicy::new(REALM)?.with_max_transcript_bytes(total);
    assert!(matches!(accept(exact, &token, 1)?, AcceptStep::Continue(_)));
    let short = RelayPolicy::new(REALM)?.with_max_transcript_bytes(total.saturating_sub(1));
    assert!(matches!(
        accept(short, &token, 1),
        Err(Iakerb::TranscriptTooLarge { maximum: _ })
    ));
    Ok(())
}

/// A KDC reply as long as the message bound passes the reply check (and its
/// answer then exceeds the bound), one byte more is a bad relay reply.
#[test]
fn relayed_replies_are_bounded_by_the_message_bound() -> Result<(), TestError> {
    let token = first_token()?;
    let bound = 4096;
    let policy = || -> Result<RelayPolicy, TestError> {
        Ok(RelayPolicy::new(REALM)?.with_max_message_bytes(bound))
    };
    assert!(matches!(
        accept(policy()?, &token, bound),
        Err(Iakerb::TokenTooLarge {
            maximum: _,
            actual: _
        })
    ));
    assert!(matches!(
        accept(policy()?, &token, bound.saturating_add(1)),
        Err(Iakerb::BadRelayReply(_))
    ));
    Ok(())
}

/// The AS-REQ nonces of sixteen initiators are below 2^31 and not all equal.
#[test]
fn as_request_nonces_are_random_31_bit_values() -> Result<(), TestError> {
    let mut nonces = Vec::new();
    for _ in 0_u8..16 {
        let token = Token::decode(&first_token()?)?;
        let request: rasn_kerberos::AsReq = der::decode(token.message())?;
        nonces.push(request.0.req_body.nonce);
    }
    assert!(
        nonces.iter().all(|nonce| *nonce < 1_u32 << 31_u32),
        "{nonces:x?}"
    );
    let first = nonces.first().copied().context("sixteen nonces")?;
    assert!(nonces.iter().any(|nonce| *nonce != first), "{nonces:x?}");
    Ok(())
}

/// An acceptor context is not established before the AP-REQ and is after
/// it; the initiator's likewise.
#[test]
fn both_ends_report_establishment() -> Result<(), TestError> {
    let kdc = Kdc::new();
    let credential = password_credential(true)?;
    let mut initiator = Context::initiator(&config()?, target()?, InitiatorOptions::new())?;
    let mut acceptor_context = Context::acceptor(RelayPolicy::new(REALM)?);
    let store = Credential::from_keytab(keytab());
    let mut acceptor = Acceptor::new(&store, AcceptorOptions::new())?;
    let mut relay = Relay::new(&kdc);
    let mut input: Option<Vec<u8>> = None;
    for _ in 0_u8..20 {
        assert!(!acceptor_context.is_established());
        let InitStep::Continue(token) =
            initiator.init_sec_context(&credential, input.as_deref())?
        else {
            return Err("the initiator waits until the AP-REP".into());
        };
        match acceptor_context.accept_sec_context(&mut acceptor, &mut relay, &token)? {
            AcceptStep::Continue(reply) => input = Some(reply),
            AcceptStep::Complete(accepted) => {
                assert!(acceptor_context.is_established());
                let reply = accepted.output_token().context("an AP-REP")?.to_vec();
                assert!(!initiator.is_established());
                assert!(matches!(
                    initiator.init_sec_context(&credential, Some(&reply))?,
                    InitStep::Complete(None)
                ));
                assert!(initiator.is_established());
                return Ok(());
            }
            _ => return Err("an unknown acceptor step".into()),
        }
    }
    Err("the context completes within 20 steps".into())
}
