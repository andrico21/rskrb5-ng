//! The `VERIFY` key usages and the scheme and metadata rules of a context.
//!
//! The key usages are checked against an independent computation (MS-NEGOEX
//! section 3.1.5.5; MIT `negoex_ctx.c:421-426`); the scheme and metadata
//! rules are those of a context's first steps.
//!
//! MIT makes a checksum with the usage of the other side and verifies one
//! with its own: the initiator's `VERIFY` carries the RFC 3961 checksum of
//! the transcript under usage 25 (`NEGOEX_KEYUSAGE_ACCEPTOR_CHECKSUM`), the
//! acceptor's under usage 23 (`NEGOEX_KEYUSAGE_INITIATOR_CHECKSUM`). The
//! test mechanism's checksum key is 32 bytes, the first byte 1 for the
//! initiator and 0 for the acceptor, AES256-SHA1.

use alloc::sync::Arc;
use core::iter;

use rskrb5_ng::{
    crypto::KerberosEtype,
    error::Negoex,
    extensions::{Extension, Registry},
    gss::negoex::{
        AuthScheme, Context, Mechanism, MechanismStep, ProviderFailure, RandomSource, Request,
        Role, Session, VerifyKeys,
    },
};

use super::{
    context::{Context as _, TestError},
    negoextest::{Knobs, OID_FIRST, OID_SECOND, Registered, TestMechanism},
};

/// A random source of 0x42 bytes.
struct Fixed;

impl RandomSource for Fixed {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), Negoex> {
        bytes.fill(0x42);
        Ok(())
    }
}

/// A context of either role over both test mechanisms.
fn context(initiator: bool) -> Result<Context, TestError> {
    context_of(initiator, &[OID_FIRST, OID_SECOND], &Knobs::default())
}

/// A context of either role over the test mechanisms `oids` with `knobs`.
fn context_of(initiator: bool, oids: &[[u8; 6]], knobs: &Knobs) -> Result<Context, TestError> {
    let mut registry = Registry::new();
    for oid in [OID_FIRST, OID_SECOND] {
        registry.register(Extension::GssMechanism(Arc::new(Registered {
            id: format!("negoextest-{}", oid.last().copied().unwrap_or(0)),
            oid: oid.to_vec(),
        })))?;
    }
    let mechanisms: Vec<Arc<dyn Mechanism>> = oids
        .iter()
        .map(|oid| TestMechanism::shared(oid, knobs.clone()))
        .collect();
    Ok(if initiator {
        Context::initiator(&registry, &mechanisms, Request::new())?
    } else {
        Context::acceptor(&registry, &mechanisms, Request::new())?
    }
    .with_random_source(Arc::new(Fixed)))
}

/// The offset of the first `VERIFY` message in `token` and its checksum,
/// read from the MS-NEGOEX 2.2.6.5 fields (checksum offset at 68, length at
/// 72, both relative to the message).
fn verify_in(token: &[u8]) -> Result<(usize, Vec<u8>), TestError> {
    let mut offset = 0_usize;
    while let Some(rest) = token.get(offset..).filter(|rest| !rest.is_empty()) {
        let field = |at: usize| -> Result<usize, TestError> {
            let bytes = rest
                .get(at..at.saturating_add(4))
                .context("a header field")?;
            Ok(usize::try_from(u32::from_le_bytes(<[u8; 4]>::try_from(
                bytes,
            )?))?)
        };
        if field(8)? == 6 {
            let start = field(68)?;
            let sum = rest
                .get(start..start.saturating_add(field(72)?))
                .context("the checksum")?;
            return Ok((offset, sum.to_vec()));
        }
        offset = offset.saturating_add(field(20)?);
    }
    Err("a VERIFY message".into())
}

/// The RFC 3961 checksum of `data` under the test key whose first byte is
/// `first`, with `usage`.
fn checksum(first: u8, data: &[u8], usage: u32) -> Result<Vec<u8>, TestError> {
    let mut key = vec![0_u8; 32];
    *key.first_mut().context("a key byte")? = first;
    Ok(KerberosEtype::from_etype_id(18)
        .context("AES256-SHA1")?
        .checksum(&key, data, usage)?)
}

/// The initiator's `VERIFY` uses usage 25 over its first token, the
/// acceptor's usage 23 over the initiator's token and its own.
#[test]
fn verify_checksums_use_the_peer_usage() -> Result<(), TestError> {
    let mut initiator = context(true)?;
    let mut acceptor = context(false)?;
    let first = initiator
        .step(None)?
        .into_token()
        .context("a first token")?;
    let (at, sent) = verify_in(&first)?;
    let covered = first.get(..at).context("the transcript")?;
    assert_eq!(sent, checksum(1, covered, 25)?);
    let second = acceptor
        .step(Some(&first))?
        .into_token()
        .context("an answer")?;
    let (answer_at, answered) = verify_in(&second)?;
    let transcript = [
        first.as_slice(),
        second.get(..answer_at).context("the answer")?,
    ]
    .concat();
    assert_eq!(answered, checksum(0, &transcript, 23)?);
    Ok(())
}

/// The last OID byte of the second test mechanism, which knobs name it by.
const SECOND: u8 = 0x2c;

/// An acceptor keeps only the schemes the initiator offered.
#[test]
fn acceptors_keep_only_the_offered_schemes() -> Result<(), TestError> {
    let mut initiator = context_of(true, &[OID_FIRST], &Knobs::default())?;
    let mut acceptor = context(false)?;
    let first = initiator
        .step(None)?
        .into_token()
        .context("a first token")?;
    let _answer = acceptor.step(Some(&first))?;
    let offered: Vec<_> = acceptor
        .mechanisms()
        .iter()
        .map(|mechanism| mechanism.oid().clone())
        .collect();
    let only: Vec<_> = initiator
        .mechanisms()
        .iter()
        .map(|mechanism| mechanism.oid().clone())
        .collect();
    assert_eq!(offered, only);
    Ok(())
}

/// The peer's metadata goes to the mechanism of its scheme: metadata only
/// for the first mechanism leaves the second, whose exchange would fail,
/// untouched.
#[test]
fn metadata_reaches_the_mechanism_of_its_scheme() -> Result<(), TestError> {
    let quiet = Knobs {
        init_query_none: Some(SECOND),
        ..Knobs::default()
    };
    let failing = Knobs {
        accept_exchange_fail: Some(SECOND),
        ..Knobs::default()
    };
    let mut initiator = context_of(true, &[OID_FIRST, OID_SECOND], &quiet)?;
    let mut acceptor = context_of(false, &[OID_FIRST, OID_SECOND], &failing)?;
    let first = initiator
        .step(None)?
        .into_token()
        .context("a first token")?;
    let _answer = acceptor.step(Some(&first))?;
    assert_eq!(acceptor.mechanisms().len(), 2);
    Ok(())
}

/// An acceptor takes only an `INITIATOR_NEGO`: a first token whose NEGO
/// message is an `ACCEPTOR_NEGO` has no NEGO for it.
#[test]
fn acceptors_need_an_initiator_nego() -> Result<(), TestError> {
    let mut initiator = context(true)?;
    let mut first = initiator
        .step(None)?
        .into_token()
        .context("a first token")?;
    // The first message's type field: 0 (INITIATOR_NEGO) becomes 1.
    *first.get_mut(8).context("a message type")? = 1;
    assert!(matches!(
        context(false)?.step(Some(&first)),
        Err(Negoex::MissingNegoMessage)
    ));
    Ok(())
}

/// The message types of `token`, in order.
fn message_types(token: &[u8]) -> Result<Vec<u32>, TestError> {
    let mut types = Vec::new();
    let mut offset = 0_usize;
    while let Some(rest) = token.get(offset..).filter(|rest| !rest.is_empty()) {
        let field = |at: usize| -> Result<u32, TestError> {
            let bytes = rest
                .get(at..at.saturating_add(4))
                .context("a header field")?;
            Ok(u32::from_le_bytes(<[u8; 4]>::try_from(bytes)?))
        };
        types.push(field(8)?);
        offset = offset.saturating_add(usize::try_from(field(20)?)?);
    }
    Ok(types)
}

/// `MESSAGE_TYPE_CHALLENGE`.
const CHALLENGE: u32 = 4;

/// An optimistic `AP_REQUEST` the acceptor's mechanism refuses is forgotten
/// (MIT `negoex_ctx.c:409-414`): the first answer carries no CHALLENGE,
/// not even the failure token the mechanism offered.
#[test]
fn refused_optimistic_tokens_are_forgotten() -> Result<(), TestError> {
    let refusing = Knobs {
        accept_fail: Some(0x66),
        ..Knobs::default()
    };
    let mut initiator = context(true)?;
    let mut acceptor = context_of(false, &[OID_FIRST, OID_SECOND], &refusing)?;
    let first = initiator
        .step(None)?
        .into_token()
        .context("a first token")?;
    let answer = acceptor
        .step(Some(&first))?
        .into_token()
        .context("an answer")?;
    let types = message_types(&answer)?;
    assert!(!types.contains(&CHALLENGE), "{types:?}");
    assert_eq!(types.first(), Some(&1));
    Ok(())
}

/// A refused non-optimistic `AP_REQUEST` skips the `VERIFY` message it carries.
///
/// The acceptor's mechanism refuses with an error token. MIT verifies only
/// after `GSS_S_COMPLETE` (`negoex_ctx.c:764-769`): the answer is the
/// mechanism's error token alone, with no ALERT for the acceptor's missing
/// verify key.
#[test]
fn failing_mechanism_with_an_error_token_skips_the_verify_message() -> Result<(), TestError> {
    let refusing = Knobs {
        accept_fail: Some(0x66),
        ..Knobs::default()
    };
    let mut initiator =
        context_of(true, &[OID_FIRST], &Knobs::default())?.with_optimistic_token(false);
    let mut acceptor = context_of(false, &[OID_FIRST], &refusing)?;
    let first = initiator
        .step(None)?
        .into_token()
        .context("a first token")?;
    let answer = acceptor
        .step(Some(&first))?
        .into_token()
        .context("an answer")?;
    let request = initiator
        .step(Some(&answer))?
        .into_token()
        .context("the AP_REQUEST")?;
    assert_eq!(message_types(&request)?, [5, 6]);
    let refusal = acceptor
        .step(Some(&request))?
        .into_token()
        .context("the error token")?;
    assert_eq!(message_types(&refusal)?, [CHALLENGE]);
    assert!(refusal.ends_with(b"fail"), "{refusal:02x?}");
    Ok(())
}

/// A mechanism whose acceptor refuses every token with an empty output token.
struct Refusing;

/// The session of [`Refusing`].
struct RefusingSession;

/// The DER content of the OID 2.25.1 of [`Refusing`].
const REFUSING_OID: [u8; 2] = [0x69, 0x01];

impl Session for RefusingSession {
    fn query_meta_data(&mut self, _request: &Request) -> Result<Vec<u8>, ProviderFailure> {
        Ok(Vec::new())
    }

    fn exchange_meta_data(
        &mut self,
        _request: &Request,
        _metadata: &[u8],
    ) -> Result<(), ProviderFailure> {
        Ok(())
    }

    fn init_sec_context(
        &mut self,
        _request: &Request,
        _input: Option<&[u8]>,
    ) -> Result<MechanismStep, ProviderFailure> {
        Ok(MechanismStep::continue_needed(Some(vec![1])))
    }

    fn accept_sec_context(
        &mut self,
        _request: &Request,
        _input: &[u8],
    ) -> Result<MechanismStep, ProviderFailure> {
        Err(ProviderFailure::new("refused").with_output_token(Vec::new()))
    }

    fn keys(&self) -> VerifyKeys {
        VerifyKeys::none()
    }
}

impl Mechanism for Refusing {
    fn oid(&self) -> &[u8] {
        &REFUSING_OID
    }

    fn auth_scheme(&self) -> AuthScheme {
        let [first, second] = REFUSING_OID;
        AuthScheme::from_bytes([first, second, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    }

    fn session(&self, _role: Role) -> Box<dyn Session> {
        Box::new(RefusingSession)
    }
}

/// A non-optimistic `AP_REQUEST` the acceptor's mechanism refuses with an
/// empty output token is the mechanism's error, not an empty CHALLENGE.
#[test]
fn refusals_without_a_token_are_errors() -> Result<(), TestError> {
    let mut registry = Registry::new();
    registry.register(Extension::GssMechanism(Arc::new(Registered {
        id: "refusing".to_owned(),
        oid: REFUSING_OID.to_vec(),
    })))?;
    let mechanisms: Vec<Arc<dyn Mechanism>> = vec![Arc::new(Refusing)];
    let mut initiator = Context::initiator(&registry, &mechanisms, Request::new())?
        .with_random_source(Arc::new(Fixed))
        .with_optimistic_token(false);
    let mut acceptor = Context::acceptor(&registry, &mechanisms, Request::new())?
        .with_random_source(Arc::new(Fixed));
    let first = initiator
        .step(None)?
        .into_token()
        .context("a first token")?;
    assert!(
        !message_types(&first)?.contains(&5),
        "no optimistic AP_REQUEST"
    );
    let answer = acceptor
        .step(Some(&first))?
        .into_token()
        .context("an answer")?;
    let request = initiator
        .step(Some(&answer))?
        .into_token()
        .context("the AP_REQUEST")?;
    assert!(matches!(
        acceptor.step(Some(&request)),
        Err(Negoex::Provider(_))
    ));
    Ok(())
}

/// An initiator offered the first test mechanism `count` times.
fn many(count: usize) -> Result<Context, Negoex> {
    let mut registry = Registry::new();
    registry
        .register(Extension::GssMechanism(Arc::new(Registered {
            id: "negoextest-first".to_owned(),
            oid: OID_FIRST.to_vec(),
        })))
        .map_err(|_duplicate| Negoex::NoAvailableMechs)?;
    let mechanisms: Vec<Arc<dyn Mechanism>> =
        iter::repeat_with(|| TestMechanism::shared(&OID_FIRST, Knobs::default()))
            .take(count)
            .collect();
    Context::initiator(&registry, &mechanisms, Request::new())
}

/// The mechanism count is checked first: 64 mechanisms pass it (and the
/// repeated scheme is refused next), 65 are `TooManySchemes`.
#[test]
fn contexts_offer_at_most_64_mechanisms() {
    assert!(matches!(many(64), Err(Negoex::DuplicateScheme(_))));
    assert!(matches!(
        many(65),
        Err(Negoex::TooManySchemes {
            maximum: 64,
            actual: 65
        })
    ));
}

/// A message header with the fixed conversation id of [`Fixed`].
fn header(kind: u32, sequence: u32, header_len: u32, message_len: u32) -> Vec<u8> {
    let mut out = b"NEGOEXTS".to_vec();
    for field in [kind, sequence, header_len, message_len] {
        out.extend_from_slice(&field.to_le_bytes());
    }
    out.extend_from_slice(&[0x42; 16]);
    out
}

/// An initiator commits only to a mechanism that started.
///
/// A non-optimistic initiator whose first mechanism never started keeps
/// negotiating when the acceptor's answer carries a VERIFY message (for
/// another scheme) and selects the acceptor's only scheme; it does not
/// commit to its own first mechanism (MIT `check_optimistic_result`).
#[test]
fn unstarted_mechanisms_are_not_committed() -> Result<(), TestError> {
    let mut initiator = context(true)?.with_optimistic_token(false);
    let first = initiator
        .step(None)?
        .into_token()
        .context("a first token")?;
    assert_eq!(message_types(&first)?, [0, 2, 2]);
    let mut second_scheme = [0_u8; 16];
    for (slot, byte) in second_scheme.iter_mut().zip(OID_SECOND) {
        *slot = byte;
    }
    let mut answer = header(1, 3, 96, 112);
    answer.extend_from_slice(&[0x24; 32]);
    answer.extend_from_slice(&0_u64.to_le_bytes());
    answer.extend_from_slice(&96_u32.to_le_bytes());
    answer.extend_from_slice(&1_u16.to_le_bytes());
    answer.extend_from_slice(&112_u32.to_le_bytes());
    answer.extend_from_slice(&0_u16.to_le_bytes());
    answer.extend_from_slice(&[0; 4]);
    answer.extend_from_slice(&second_scheme);
    answer.extend_from_slice(&header(6, 4, 80, 80));
    answer.extend_from_slice(&[0x99; 16]);
    for field in [20_u32, 1, 16, 80, 0, 0] {
        answer.extend_from_slice(&field.to_le_bytes());
    }
    let step = initiator.step(Some(&answer))?;
    let request = step.token().context("the AP_REQUEST")?;
    assert!(message_types(request)?.contains(&5));
    Ok(())
}
