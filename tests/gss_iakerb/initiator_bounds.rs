//! The initiator's transcript bound, driven through its steps.
//!
//! A hostile acceptor sends replies of the 256 KiB message bound that each
//! keep the AS exchange going: a `KDC_ERR_PREAUTH_REQUIRED` and, after the
//! encrypted timestamp, a `KDC_ERR_PREAUTH_EXPIRED` that restarts the
//! exchange once. Three such replies fit the 1 MiB transcript, the fourth does
//! not.

use rasn::der;
use rskrb5_ng::{
    error::Iakerb,
    gss::{
        InitStep, InitiatorOptions,
        iakerb::{Context, RelayPolicy, token::Token},
    },
};

use super::{
    context::{Context as _, TestError},
    kdc::Kdc,
    seal::{ETYPE, PREAUTH_REQUIRED, REALM, USER, text},
    support::{config, password_credential, target},
};

/// `KDC_ERR_PREAUTH_EXPIRED`.
const PREAUTH_EXPIRED: i32 = 90;
/// The `PA-DATA` type of the padding: one no mechanism knows.
const PADDING_TYPE: i32 = 9999;

/// A proxy token of a KRB-ERROR of `code` whose e-data holds the offers of
/// the KDC and `padding` bytes of an unknown `PA-DATA` type.
fn demand(code: i32, padding: usize) -> Result<Vec<u8>, TestError> {
    let info = rasn_kerberos::EtypeInfo2::from([rasn_kerberos::EtypeInfo2Entry {
        etype: ETYPE,
        salt: Some(text(&format!("{REALM}{USER}"))?),
        s2kparams: None,
    }]);
    let offers = rasn_kerberos::MethodData::from([
        rasn_kerberos::PaData {
            r#type: 19,
            value: der::encode(&info)?.into(),
        },
        rasn_kerberos::PaData {
            r#type: 2,
            value: Vec::new().into(),
        },
        rasn_kerberos::PaData {
            r#type: PADDING_TYPE,
            value: vec![0; padding].into(),
        },
    ]);
    let error = Kdc::error(
        code,
        (2_i32, &["krbtgt", REALM]),
        Some(der::encode(&offers)?),
    )?;
    Ok(Token::new(REALM, None, error).encode()?)
}

/// The same token, padded to exactly `size` bytes.
fn sized(code: i32, size: usize) -> Result<Vec<u8>, TestError> {
    // Start below the size: a token over the message bound is not encoded.
    let mut padding = size
        .saturating_sub(demand(code, 0)?.len())
        .saturating_sub(64);
    for _ in 0_u8..4 {
        let token = demand(code, padding)?;
        if token.len() == size {
            return Ok(token);
        }
        padding = padding.saturating_add(size.saturating_sub(token.len()));
    }
    Err("the padding does not size the token".into())
}

/// Four replies of the message bound: three fit the transcript bound, the
/// fourth is refused with it, and the refusal leaves the context as it was.
#[test]
fn a_transcript_over_its_bound_is_refused_at_the_initiator() -> Result<(), TestError> {
    // Given an initiator that sent its first AS-REQ,
    let credential = password_credential(true)?;
    let mut context = Context::initiator(&config()?, target()?, InitiatorOptions::new())?;
    let first = context.init_sec_context(&credential, None)?;
    assert!(matches!(first, InitStep::Continue(_)));
    // when the acceptor answers with replies of the message bound,
    let replies = [
        PREAUTH_REQUIRED,
        PREAUTH_EXPIRED,
        PREAUTH_REQUIRED,
        PREAUTH_REQUIRED,
    ];
    let mut outcomes = Vec::new();
    for code in replies {
        let reply = sized(code, RelayPolicy::DEFAULT_MAX_MESSAGE_BYTES)?;
        outcomes.push(context.init_sec_context(&credential, Some(&reply)));
    }
    // then the first three are taken and answered with the next request,
    let fourth = outcomes.pop().context("the fourth outcome")?;
    for outcome in &outcomes {
        assert!(matches!(outcome, Ok(InitStep::Continue(_))), "{outcome:?}");
    }
    // and the fourth is over the 1 MiB transcript bound,
    assert!(
        matches!(
            fourth,
            Err(Iakerb::TranscriptTooLarge { maximum: 0x10_0000 })
        ),
        "{fourth:?}"
    );
    // while the context still takes the real answer: a small one, which the
    // exchange refuses as its own error (a second request for preauthentication).
    let small = demand(PREAUTH_REQUIRED, 0)?;
    let answered = context.init_sec_context(&credential, Some(&small));
    assert!(matches!(answered, Err(Iakerb::Client(_))), "{answered:?}");
    Ok(())
}
