//! A failed initiator step ends the context, whatever the error.
//!
//! One table row per failure arm a caller can drive: each drives a context into
//! the arm, fails it, and then presents every input the phase could still take
//! (a first step, and the acceptor's real answer). An ended context answers
//! each with `UnexpectedStep`; a context that kept its phase would not. The
//! documented exceptions (a token that is too large or that no proxy token
//! decodes from) keep the context, and their rows say so.
//!
//! Four failure arms have no row. Three cannot be driven: a credential that
//! names no client is refused at the first step, but every constructor of a
//! credential that may initiate gives it a name; `TicketCreds::new` fails only
//! for a ticket-granting ticket that is not `krbtgt/<realm>`, which the cache
//! lookup and the AS exchange both guarantee, so neither TGS start can fail;
//! and the TGS exchange never asks for a prompt (only the AS exchange builds
//! one), so its prompt arm is never taken. The fourth, `acquired::holding`,
//! fails only for a cache whose primary principal has no components:
//! `Credential::from_ccache` refuses such a cache and the other ways to load
//! one need a file, which a hermetic test does not make.

use rskrb5_ng::{
    ccache::{CCache, Credential as Entry, CredentialTimes, EncryptionKey, Principal},
    client::stepwise::{Answer, Prompt, Responder},
    error::{Client, Gss, Iakerb},
    extensions::ProviderError,
    gss::{
        Acceptor, AcceptorOptions, ContextFlags, Credential, InitStep, InitiatorOptions, Name,
        NameType,
        iakerb::{AcceptStep, Context, RelayPolicy, token::Token},
    },
};
use zeroize::Zeroizing;

use super::{
    context::{Context as _, TestError},
    kdc::{Kdc, Relay},
    seal::{REALM, S_PRINCIPAL_UNKNOWN, USER},
    support::{config, keytab, password_credential, policy, target},
};

/// The AS-REQ application tag.
const AS_REQ: u8 = 0x6a;
/// The TGS-REQ application tag.
const TGS_REQ: u8 = 0x6c;
/// `KDC_ERR_C_PRINCIPAL_UNKNOWN`.
const C_PRINCIPAL_UNKNOWN: i32 = 6;
/// `KRB_AP_ERR_IAKERB_KDC_NOT_FOUND`.
const KDC_NOT_FOUND: i32 = 85;
/// `KRB_AP_ERR_IAKERB_KDC_NO_RESPONSE`.
const KDC_NO_RESPONSE: i32 = 86;

/// A responder that declines every prompt.
struct Declining;

impl Responder for Declining {
    fn respond(&mut self, _prompt: &Prompt) -> Result<Answer, ProviderError> {
        Err("declined".into())
    }
}

/// Where [`drive`] stops.
enum Stop {
    /// After the acceptor answers the first token.
    First,
    /// After the acceptor answers the first request that carries this tag.
    Request(u8),
    /// When the acceptor completes: the initiator awaits the AP-REP.
    Complete,
}

/// An initiator in front of one failing step.
struct Case {
    /// The initiator.
    context: Context,
    /// The credential it steps with.
    credential: Credential,
    /// Whether the step goes through a responder that declines.
    responder: bool,
    /// The input that fails: `None` is the first step.
    failing: Option<Vec<u8>>,
    /// The acceptor's real next token.
    real: Vec<u8>,
}

impl Case {
    /// One step of the initiator on `input`.
    fn step(&mut self, input: Option<&[u8]>) -> Result<InitStep, Iakerb> {
        if self.responder {
            self.context
                .init_sec_context_with_responder(&self.credential, &mut Declining, input)
        } else {
            self.context.init_sec_context(&self.credential, input)
        }
    }
}

/// What a row expects of the context after its failing step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum After {
    /// The context is ended.
    Ended,
    /// The context is as it was: the real answer is still taken.
    Kept,
}

/// One failure arm.
struct Row {
    /// The arm, as the failing source line reads.
    arm: &'static str,
    /// Whether the error of the failing step is the arm's own.
    reason: fn(&Iakerb) -> bool,
    /// Builds the case against `kdc`.
    build: fn(&Kdc) -> Result<Case, TestError>,
    /// What the context is after the failure.
    after: After,
}

/// The initiator that drives both ends to `stop`: the context and the
/// acceptor's last token (the answer to the request that stopped the drive).
fn drive(
    (kdc, credential): (&Kdc, &Credential),
    options: InitiatorOptions,
    stop: &Stop,
) -> Result<(Context, Vec<u8>), TestError> {
    let store = Credential::from_keytab(keytab());
    let mut acceptor = Acceptor::new(&store, AcceptorOptions::new())?;
    let mut ends = Context::acceptor(policy()?);
    let mut relay = Relay::new(kdc);
    let mut initiator = Context::initiator(&config()?, target()?, options)?;
    let mut input: Option<Vec<u8>> = None;
    for _ in 0_u8..40 {
        let turn = initiator.init_sec_context(credential, input.as_deref())?;
        let (InitStep::Continue(token) | InitStep::Complete(Some(token))) = turn else {
            return Err("the initiator sends a token".into());
        };
        let tag = Token::decode(&token)
            .ok()
            .and_then(|proxy| proxy.message().first().copied());
        match ends.accept_sec_context(&mut acceptor, &mut relay, &token)? {
            AcceptStep::Continue(reply) => {
                let stops = match *stop {
                    Stop::First => true,
                    Stop::Request(wanted) => tag == Some(wanted),
                    Stop::Complete => false,
                };
                if stops {
                    return Ok((initiator, reply));
                }
                input = Some(reply);
            }
            AcceptStep::Complete(done) => {
                let ap_rep = done.output_token().context("the AP-REP")?.to_vec();
                return Ok((initiator, ap_rep));
            }
            _ => return Err("an unknown acceptor step".into()),
        }
    }
    Err("the exchange does not end".into())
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

/// A proxy token of `message` for the realm.
fn proxy(message: Vec<u8>) -> Result<Vec<u8>, TestError> {
    Ok(Token::new(REALM, None, message).encode()?)
}

/// A proxy token that carries the KRB-ERROR `code`.
fn krb_error(code: i32) -> Result<Vec<u8>, TestError> {
    proxy(Kdc::error(code, (1_i32, &["krbtgt", REALM]), None)?)
}

/// A token that no step takes but the acceptor's real answer is not.
fn stray() -> Result<Vec<u8>, TestError> {
    proxy(vec![0x6b, 0x00])
}

/// A fresh initiator with `credential`, before its first step.
fn fresh(credential: Credential, responder: bool) -> Result<Case, TestError> {
    Ok(Case {
        context: Context::initiator(&config()?, target()?, InitiatorOptions::new())?,
        credential,
        responder,
        failing: None,
        real: stray()?,
    })
}

/// A credential that names the client and holds neither a password, a keytab
/// nor a ticket.
fn name_only() -> Result<Credential, TestError> {
    Ok(Credential::from_ccache(CCache::new(Principal::new(
        REALM,
        1,
        vec![USER.to_owned()],
    )))?)
}

/// A credential whose cache holds a live service ticket for the target with
/// an RC4 session key, which the default policy refuses.
fn refused_ticket() -> Result<Credential, TestError> {
    let client = Principal::new(REALM, 1, vec![USER.to_owned()]);
    let server = target()?.principal().clone();
    let mut times = CredentialTimes::default();
    times.auth_time = 1_700_000_000;
    times.start_time = 1_700_000_000;
    times.end_time = u32::MAX;
    let mut cache = CCache::new(client.clone());
    drop(cache.upsert_credential(Entry::new(
        client,
        Principal::new(server.realm, server.name_type, server.components),
        EncryptionKey::new(23, vec![0x11; 16]),
        times,
        [0; 4],
        Zeroizing::new(vec![0x61, 0x00]),
    )));
    Ok(Credential::from_ccache(cache)?)
}

/// The initiator that awaits the answer to the first request carrying `tag`,
/// failing on `failing`.
fn awaiting(kdc: &Kdc, tag: u8, failing: Vec<u8>) -> Result<Case, TestError> {
    let credential = password_credential(true)?;
    let (context, real) = drive(
        (kdc, &credential),
        InitiatorOptions::new(),
        &Stop::Request(tag),
    )?;
    Ok(Case {
        context,
        credential,
        responder: false,
        failing: Some(failing),
        real,
    })
}

/// The initiator that awaits the AP-REP, failing on `failing`.
fn awaiting_the_ap_rep(kdc: &Kdc, failing: Vec<u8>) -> Result<Case, TestError> {
    let credential = password_credential(true)?;
    let (context, real) = drive((kdc, &credential), InitiatorOptions::new(), &Stop::Complete)?;
    Ok(Case {
        context,
        credential,
        responder: false,
        failing: Some(failing),
        real,
    })
}

/// The AP-REP of another context: another KDC's exchange.
fn another_ap_rep() -> Result<Vec<u8>, TestError> {
    let credential = password_credential(true)?;
    let (_, other) = drive(
        (&Kdc::new(), &credential),
        InitiatorOptions::new(),
        &Stop::Complete,
    )?;
    Ok(other)
}

/// The AP-REP of `kdc`'s exchange with its application tag spoiled, so that
/// the frame is right and the body does not decode.
fn spoiled_ap_rep(kdc: &Kdc) -> Result<Vec<u8>, TestError> {
    let credential = password_credential(true)?;
    let (_, mut token) = drive((kdc, &credential), InitiatorOptions::new(), &Stop::Complete)?;
    let at = token
        .windows(3)
        .position(|window| window == [0x02, 0x00, 0x6f])
        .context("the AP-REP application tag")?;
    *token
        .get_mut(at.saturating_add(2))
        .context("the tag byte")? = 0xff;
    Ok(token)
}

/// The arms of the first step, the responder and the realm discovery.
fn opening_rows() -> Vec<Row> {
    vec![
        Row {
            arm: "start: an acceptor credential",
            reason: |error| matches!(error, Iakerb::Gss(Gss::WrongCredentialUsage(_))),
            build: |_| fresh(Credential::from_keytab(keytab()), false),
            after: After::Ended,
        },
        Row {
            arm: "start: a target without a host",
            reason: |error| matches!(error, Iakerb::Gss(Gss::BadName(_))),
            build: |_| {
                let mut case = fresh(password_credential(true)?, false)?;
                let bare = Name::import(b"HTTP@", NameType::HostbasedService)?;
                case.context = Context::initiator(&config()?, bare, InitiatorOptions::new())?;
                Ok(case)
            },
            after: After::Ended,
        },
        Row {
            arm: "begin: no ticket source",
            reason: |error| matches!(error, Iakerb::Gss(Gss::NoCredential(_))),
            build: |_| fresh(name_only()?, false),
            after: After::Ended,
        },
        Row {
            arm: "advance: the responder declines the password prompt",
            reason: |error| matches!(error, Iakerb::Client(Client::Responder(_))),
            build: |kdc| {
                let mut case = fresh(name_only()?, true)?;
                let InitStep::Continue(request) = case.step(None)? else {
                    return Err("the first step sends a probe".into());
                };
                case.failing = Some(answer_to(kdc, &request)?);
                Ok(case)
            },
            after: After::Ended,
        },
        Row {
            arm: "advance: a password prompt of a step without a responder",
            reason: |error| matches!(error, Iakerb::UnsupportedPrompt),
            build: |kdc| {
                let mut case = fresh(name_only()?, true)?;
                let InitStep::Continue(request) = case.step(None)? else {
                    return Err("the first step sends a probe".into());
                };
                case.responder = false;
                case.failing = Some(answer_to(kdc, &request)?);
                Ok(case)
            },
            after: After::Ended,
        },
        Row {
            arm: "proxied: a discovery answer without a realm",
            reason: |error| matches!(error, Iakerb::BadToken(_)),
            build: |kdc| {
                let credential = password_credential(false)?;
                let (context, real) =
                    drive((kdc, &credential), InitiatorOptions::new(), &Stop::First)?;
                Ok(Case {
                    context,
                    credential,
                    responder: false,
                    failing: Some(Token::new("", None, Vec::new()).encode()?),
                    real,
                })
            },
            after: After::Ended,
        },
    ]
}

/// The arms of the relayed AS and TGS exchanges.
fn exchange_rows() -> Vec<Row> {
    vec![
        Row {
            arm: "proxied: KDC_NOT_FOUND",
            reason: |error| matches!(error, Iakerb::KdcNotFound),
            build: |kdc| awaiting(kdc, AS_REQ, krb_error(KDC_NOT_FOUND)?),
            after: After::Ended,
        },
        Row {
            arm: "proxied: KDC_NO_RESPONSE",
            reason: |error| matches!(error, Iakerb::KdcNoResponse),
            build: |kdc| awaiting(kdc, AS_REQ, krb_error(KDC_NO_RESPONSE)?),
            after: After::Ended,
        },
        Row {
            arm: "proxied: an empty KDC message in the AS exchange",
            reason: |error| matches!(error, Iakerb::BadToken(_)),
            build: |kdc| awaiting(kdc, AS_REQ, proxy(Vec::new())?),
            after: After::Ended,
        },
        Row {
            arm: "proxied: an empty KDC message in the TGS exchange",
            reason: |error| matches!(error, Iakerb::BadToken(_)),
            build: |kdc| awaiting(kdc, TGS_REQ, proxy(Vec::new())?),
            after: After::Ended,
        },
        Row {
            arm: "advance: an AS exchange error",
            reason: |error| matches!(error, Iakerb::Client(_)),
            build: |kdc| awaiting(kdc, AS_REQ, krb_error(C_PRINCIPAL_UNKNOWN)?),
            after: After::Ended,
        },
        Row {
            arm: "advance: a malformed AS-REP",
            reason: |error| matches!(error, Iakerb::Client(_)),
            build: |kdc| awaiting(kdc, AS_REQ, proxy(vec![0x6b, 0x00])?),
            after: After::Ended,
        },
        Row {
            arm: "advance: a TGS exchange error",
            reason: |error| matches!(error, Iakerb::Client(_)),
            build: |kdc| awaiting(kdc, TGS_REQ, krb_error(S_PRINCIPAL_UNKNOWN)?),
            after: After::Ended,
        },
        Row {
            arm: "advance: a malformed TGS-REP",
            reason: |error| matches!(error, Iakerb::Client(_)),
            build: |kdc| awaiting(kdc, TGS_REQ, proxy(vec![0x6d, 0x00])?),
            after: After::Ended,
        },
    ]
}

/// The arms of the AP exchange and the two documented exceptions.
fn closing_rows() -> Vec<Row> {
    vec![
        Row {
            arm: "ap_request: a cached service ticket the policy refuses",
            reason: |error| matches!(error, Iakerb::Gss(Gss::Policy(_))),
            build: |_| fresh(refused_ticket()?, false),
            after: After::Ended,
        },
        Row {
            arm: "ap_request: a DCE-style request",
            reason: |error| matches!(error, Iakerb::Gss(Gss::NotNegotiated(_))),
            build: |kdc| {
                let credential = password_credential(true)?;
                let options = InitiatorOptions::new().with_flags(ContextFlags::DCE_STYLE);
                let (context, real) = drive((kdc, &credential), options, &Stop::Request(TGS_REQ))?;
                Ok(Case {
                    context,
                    credential,
                    responder: false,
                    failing: Some(real.clone()),
                    real,
                })
            },
            after: After::Ended,
        },
        Row {
            arm: "reply: an IAKERB proxy token where the AP-REP is awaited",
            reason: |error| matches!(error, Iakerb::UnexpectedStep(_)),
            build: |kdc| awaiting_the_ap_rep(kdc, stray()?),
            after: After::Ended,
        },
        Row {
            arm: "reply: bytes that do not frame",
            reason: |error| matches!(error, Iakerb::BadToken(_)),
            build: |kdc| awaiting_the_ap_rep(kdc, vec![0xff; 8]),
            after: After::Ended,
        },
        Row {
            arm: "reply: an empty token",
            reason: |error| matches!(error, Iakerb::BadToken(_)),
            build: |kdc| awaiting_the_ap_rep(kdc, Vec::new()),
            after: After::Ended,
        },
        Row {
            arm: "reply: an AP-REP frame whose body does not decode",
            reason: |error| matches!(error, Iakerb::ApRep(_)),
            build: |kdc| awaiting_the_ap_rep(kdc, spoiled_ap_rep(kdc)?),
            after: After::Ended,
        },
        Row {
            arm: "reply: the AP-REP of another context",
            reason: |error| matches!(error, Iakerb::Gss(_)),
            build: |kdc| awaiting_the_ap_rep(kdc, another_ap_rep()?),
            after: After::Ended,
        },
        Row {
            arm: "exception: a token over the message bound",
            reason: |error| {
                matches!(
                    error,
                    Iakerb::TokenTooLarge {
                        maximum: _,
                        actual: _
                    }
                )
            },
            build: |kdc| {
                awaiting(
                    kdc,
                    AS_REQ,
                    vec![0x60; RelayPolicy::DEFAULT_MAX_MESSAGE_BYTES + 1],
                )
            },
            after: After::Kept,
        },
        Row {
            arm: "exception: a token no proxy token decodes from",
            reason: |error| matches!(error, Iakerb::BadToken(_)),
            build: |kdc| awaiting(kdc, AS_REQ, vec![0x60, 0x00]),
            after: After::Kept,
        },
    ]
}

/// Every failure arm of the initiator and the two documented exceptions.
fn rows() -> Vec<Row> {
    let mut all = opening_rows();
    all.extend(exchange_rows());
    all.extend(closing_rows());
    all
}

/// Every failure arm of the initiator ends the context; the documented
/// exceptions keep it.
#[test]
fn every_failure_arm_ends_the_initiator() -> Result<(), TestError> {
    let kdc = Kdc::new();
    for row in rows() {
        let mut case = (row.build)(&kdc)?;
        let failing = case.failing.clone();
        let failed = case.step(failing.as_deref());
        assert!(
            failed.as_ref().is_err_and(row.reason),
            "{}: the step did not fail for its own arm: {failed:?}",
            row.arm
        );
        let real = case.real.clone();
        match row.after {
            After::Ended => {
                for probe in [None, Some(real.as_slice())] {
                    let later = case.step(probe);
                    assert!(
                        matches!(later, Err(Iakerb::UnexpectedStep(_))),
                        "{}: the context took {:?} after the failure: {later:?}",
                        row.arm,
                        probe.map(<[u8]>::len)
                    );
                }
                assert!(!case.context.is_established(), "{}", row.arm);
            }
            After::Kept => {
                let later = case.step(Some(&real));
                assert!(
                    matches!(later, Ok(InitStep::Continue(_))),
                    "{}: the real answer is refused: {later:?}",
                    row.arm
                );
            }
        }
    }
    Ok(())
}
