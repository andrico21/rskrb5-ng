//! The PKINIT scenarios against the fake KDC.
//!
//! Certificate login, anonymous PKINIT, and every rejection the client owes (wrong EKU, wrong SAN,
//! untrusted chain, RSA key transport, wrong nonce, malformed CMS, a wrong
//! or missing anonymous key exchange).

use alloc::sync::Arc;
use std::{
    sync::{Mutex, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use rasn::der;
use rskrb5_ng::{
    Config,
    client::{
        AsRepSession,
        options::AsReq,
        principal::Principal,
        stepwise::{Exchange as _, ExchangeStep, InitCreds, InitCredsOptions, StepInput},
    },
    error::{Client as ClientError, Pkinit},
    extensions::ProviderError,
    keytab::{EncryptionKey, Entry as KeytabEntry, Keytab, Principal as KeytabPrincipal},
    preauth::{
        fast::AnonymousArmor as _,
        pkinit::{
            AnonymousArmorSource, AnonymousOptions, CertificatePolicy, DhGroup, EkuChecking,
            Exchange, Identity, IdentityProvider, KDC_OPTION_REQUEST_ANONYMOUS, KdcTrust,
            PA_AS_FRESHNESS,
        },
    },
};

use crate::kdc::{
    AHEAD_SECONDS, Behaviour, CA_EC, CLIENT_KEY, CLIENT_NOT_TRUSTED, CLIENT_PEM, FRESHNESS, Kdc,
    Naming, REALM, TestError, Transport, plain_reply,
};

/// A check of the PKINIT error a scenario ends with.
type Check = fn(&Pkinit) -> bool;

/// The request template: AES256 only.
pub(crate) fn request() -> AsReq {
    AsReq::new(SystemTime::now(), 0x1234_5678)
        .with_etypes(vec![18_i32])
        .with_fast_negotiation(false)
}

/// The client principal.
pub(crate) fn client() -> Principal {
    Principal::user(REALM, "pkinituser")
}

/// A certificate exchange under `policy`.
pub(crate) fn exchange(policy: CertificatePolicy) -> Result<Exchange, TestError> {
    Ok(Exchange::new(
        Identity::from_pem(CLIENT_PEM, CLIENT_KEY)?,
        KdcTrust::from_pem(CA_EC)?,
        policy.with_group(DhGroup::P256),
    ))
}

/// Drive `engine` against `kdc` to its end.
pub(crate) fn run(
    engine: &mut InitCreds<'_>,
    kdc: &mut Kdc,
) -> Result<Result<Principal, ClientError>, TestError> {
    let mut input: Option<Vec<u8>> = None;
    for _ in 0_u8..6 {
        let step = match &input {
            None => engine.step(StepInput::Start),
            Some(reply) => engine.step(StepInput::Reply(reply)),
        };
        match step {
            Err(error) => return Ok(Err(error)),
            Ok(ExchangeStep::Outbound(outbound)) => input = Some(kdc.answer(outbound.message())?),
            Ok(ExchangeStep::Complete(session)) => return Ok(Ok(session.client().clone())),
            Ok(other) => return Err(format!("unexpected step {other:?}").into()),
        }
    }
    Err("the exchange did not finish".into())
}

/// The PKINIT error of an outcome.
pub(crate) fn pkinit_error(outcome: &Result<Principal, ClientError>) -> Option<&Pkinit> {
    match outcome {
        Err(ClientError::Pkinit(error)) => Some(error),
        _ => None,
    }
}

/// A certificate login completes and echoes the freshness token.
#[test]
fn certificate_login_completes_with_the_freshness_token() -> Result<(), TestError> {
    // Given a KDC that offers a freshness token and a client with a certificate.
    let mut kdc = Kdc::new(Behaviour::Honest, true);
    let mut engine = InitCreds::with_pkinit(
        client(),
        exchange(CertificatePolicy::default())?,
        InitCredsOptions::new(request()),
    );
    // When the exchange runs.
    let outcome = run(&mut engine, &mut kdc)?;
    // Then it completes for the client, echoing the token and checksumming the body.
    assert_eq!(
        outcome.map_err(|error| error.to_string())?,
        client(),
        "client"
    );
    let pack = kdc.auth_packs().first().ok_or("no AuthPack")?;
    assert_eq!(
        pack.pk_authenticator.freshness_token.as_deref(),
        Some(FRESHNESS),
        "freshness token"
    );
    // And each request has a nonce of its own: the first keeps the caller's, and the
    // PKAuthenticator carries the nonce of the request body it is sent in (MIT
    // `pkinit_clnt.c` `nonce = request->nonce`; RFC 4556 section 3.2.1 allows another).
    let [first, second] = kdc.request_nonces() else {
        return Err(format!("expected two requests, got {:?}", kdc.request_nonces()).into());
    };
    assert_eq!(
        *first, 0x1234_5678,
        "the first request keeps the caller's nonce"
    );
    assert_ne!(first, second, "the follow-up request draws a new nonce");
    assert_eq!(
        pack.pk_authenticator.nonce, *second,
        "the PKAuthenticator nonce is the nonce of its request body"
    );
    assert!(
        kdc.checksums_match(),
        "paChecksum and paChecksum2 bind the body"
    );
    Ok(())
}

/// An AS-REP that answers the first request's nonce is refused for the request that follows.
#[test]
fn a_reply_to_the_first_requests_nonce_is_refused_for_the_follow_up() -> Result<(), TestError> {
    // Given a KDC whose AS-REP echoes the nonce of the first request, not of the one it answers.
    let mut kdc = Kdc::new(Behaviour::FirstRequestNonce, true);
    let mut engine = InitCreds::with_pkinit(
        client(),
        exchange(CertificatePolicy::default())?,
        InitCredsOptions::new(request()),
    );
    // When the exchange runs.
    let outcome = run(&mut engine, &mut kdc)?;
    // Then the reply is refused as a nonce mismatch: it carries the first nonce where the
    // follow-up request's own nonce is expected.
    let [first, second] = kdc.request_nonces() else {
        return Err(format!("expected two requests, got {:?}", kdc.request_nonces()).into());
    };
    assert_ne!(first, second, "the requests differ in their nonce");
    assert!(
        matches!(
            &outcome,
            Err(ClientError::NonceMismatch { expected, actual }) if expected == second && actual == first
        ),
        "{outcome:?}"
    );
    Ok(())
}

/// `[plugins] clpreauth` `disable = pkinit` refuses an exchange built for PKINIT
/// before anything is sent: no other mechanism takes its place.
#[test]
fn disabled_pkinit_refuses_the_exchange_before_sending() -> Result<(), TestError> {
    let profile = Config::parse("[plugins]\n clpreauth = {\n disable = pkinit\n }\n")?;
    let mut engine = InitCreds::with_pkinit(
        client(),
        exchange(CertificatePolicy::default())?,
        InitCredsOptions::new(request()),
    );
    engine.configure(&profile);
    let error = engine
        .step(StepInput::Start)
        .err()
        .ok_or("the first request went out")?;
    assert!(
        matches!(
            error,
            ClientError::PreauthMechanismDisabled {
                mechanism: "pkinit"
            }
        ),
        "{error}"
    );
    Ok(())
}

/// No freshness token is sent when the KDC offers none.
#[test]
fn no_freshness_token_is_sent_when_none_is_offered() -> Result<(), TestError> {
    let mut kdc = Kdc::new(Behaviour::Honest, false);
    let mut engine = InitCreds::with_pkinit(
        client(),
        exchange(CertificatePolicy::default())?,
        InitCredsOptions::new(request()),
    );
    let outcome = run(&mut engine, &mut kdc)?;
    assert!(outcome.is_ok(), "{outcome:?}");
    let pack = kdc.auth_packs().first().ok_or("no AuthPack")?;
    assert_eq!(pack.pk_authenticator.freshness_token, None, "no token");
    Ok(())
}

/// A KDC certificate without the KDC EKU is rejected under kpKDC.
#[test]
fn kdc_certificate_without_the_kdc_eku_is_rejected_under_kp_kdc() -> Result<(), TestError> {
    // Given pkinit_eku_checking = kpKDC (the default) and a KDC certificate
    // that names the TGS but lacks id-pkinit-KPKdc.
    let mut kdc = Kdc::new(Behaviour::NoEku, true);
    let mut engine = InitCreds::with_pkinit(
        client(),
        exchange(CertificatePolicy::default().with_eku_checking(EkuChecking::KpKdc))?,
        InitCredsOptions::new(request()),
    );
    // When the exchange runs, then the reply is refused for its key purpose.
    let outcome = run(&mut engine, &mut kdc)?;
    assert!(
        matches!(pkinit_error(&outcome), Some(Pkinit::KeyPurpose)),
        "{outcome:?}"
    );
    Ok(())
}

/// A KDC certificate without the EKU is accepted under `none`.
#[test]
fn kdc_certificate_without_the_eku_is_accepted_under_none() -> Result<(), TestError> {
    let mut kdc = Kdc::new(Behaviour::NoEku, true);
    let mut engine = InitCreds::with_pkinit(
        client(),
        exchange(CertificatePolicy::default().with_eku_checking(EkuChecking::None))?,
        InitCredsOptions::new(request()),
    );
    let outcome = run(&mut engine, &mut kdc)?;
    assert!(outcome.is_ok(), "{outcome:?}");
    Ok(())
}

/// Malformed or forged KDC replies are rejected.
#[test]
fn rejections_of_the_kdc_reply() -> Result<(), TestError> {
    let cases: [(Behaviour, Check); 6] = [
        (Behaviour::WrongSan, |error| {
            matches!(error, Pkinit::KdcName { realm: _ })
        }),
        (Behaviour::Untrusted, |error| {
            matches!(error, Pkinit::Certificate { reason: _ })
        }),
        (Behaviour::EncKeyPack, |error| {
            matches!(error, Pkinit::Policy(_))
        }),
        (Behaviour::WrongNonce, |error| {
            matches!(
                error,
                Pkinit::NonceMismatch {
                    expected: _,
                    actual: _
                }
            )
        }),
        (Behaviour::MalformedCms, |error| {
            matches!(
                error,
                Pkinit::Malformed {
                    structure: _,
                    reason: _
                }
            )
        }),
        (Behaviour::NoPreauth, |error| {
            matches!(error, Pkinit::Unexpected { reason: _ })
        }),
    ];
    for (behaviour, check) in cases {
        let mut kdc = Kdc::new(behaviour, true);
        let mut engine = InitCreds::with_pkinit(
            client(),
            exchange(CertificatePolicy::default())?,
            InitCredsOptions::new(request()),
        );
        let outcome = run(&mut engine, &mut kdc)?;
        assert!(
            pkinit_error(&outcome).is_some_and(check),
            "{behaviour:?}: {outcome:?}"
        );
    }
    Ok(())
}

/// An anonymous exchange against `kdc`.
fn anonymous(kdc: &mut Kdc) -> Result<Result<Principal, ClientError>, TestError> {
    let options = InitCredsOptions::new(request()).with_anonymous(AnonymousOptions::Full);
    let mut engine = InitCreds::with_pkinit(
        AnonymousOptions::client(REALM),
        Exchange::anonymous(
            KdcTrust::from_pem(CA_EC)?,
            CertificatePolicy::default().with_group(DhGroup::P256),
        ),
        options,
    );
    run(&mut engine, kdc)
}

/// Anonymous PKINIT yields the anonymous principal.
#[test]
fn anonymous_pkinit_yields_the_anonymous_principal() -> Result<(), TestError> {
    // Given a KDC that issues fully anonymous tickets with PA-PKINIT-KX.
    let mut kdc = Kdc::new(Behaviour::Honest, true);
    // When the client asks for anonymous credentials.
    let outcome = anonymous(&mut kdc)?;
    // Then the ticket names WELLKNOWN/ANONYMOUS@WELLKNOWN:ANONYMOUS and no
    // certificate was sent.
    assert_eq!(
        outcome.map_err(|error| error.to_string())?,
        AnonymousOptions::Full.expected_client(REALM),
        "anonymous client"
    );
    assert!(!kdc.auth_packs().is_empty(), "an AuthPack was sent");
    Ok(())
}

/// An anonymous reply without PA-PKINIT-KX is rejected.
#[test]
fn anonymous_reply_without_the_key_exchange_is_rejected() -> Result<(), TestError> {
    for behaviour in [Behaviour::MissingKx, Behaviour::WrongKx] {
        let mut kdc = Kdc::new(behaviour, true);
        let outcome = anonymous(&mut kdc)?;
        assert!(
            matches!(
                pkinit_error(&outcome),
                Some(Pkinit::Anonymous { reason: _ })
            ),
            "{behaviour:?}: {outcome:?}"
        );
    }
    Ok(())
}

/// Realm-exposed anonymity requires the anonymous reply name.
#[test]
fn realm_exposed_anonymity_requires_the_anonymous_name() -> Result<(), TestError> {
    // Given a keytab client that asks for realm-exposed anonymity.
    let key = EncryptionKey::new(18, vec![0x21_u8; 32]);
    let mut keytab = Keytab::new();
    keytab.entries_mut().push(KeytabEntry::new(
        KeytabPrincipal::new(REALM, 1, vec!["pkinituser".to_owned()]),
        0,
        3,
        key.clone(),
        3,
    ));
    let options = InitCredsOptions::new(request()).with_anonymous(AnonymousOptions::RealmExposed);
    assert_ne!(
        options.request().kdc_option_bits() & KDC_OPTION_REQUEST_ANONYMOUS,
        0,
        "request-anonymous is set"
    );
    for (naming, accepted) in [(Naming::RealmExposed, true), (Naming::Client, false)] {
        let mut engine = InitCreds::with_keytab(client(), keytab.clone(), options.clone());
        let Ok(ExchangeStep::Outbound(outbound)) = engine.step(StepInput::Start) else {
            return Err("no request".into());
        };
        let reply = plain_reply(outbound.message(), &key, naming)?;
        // When the KDC names the client as `naming`, then only the anonymous
        // name in the client's realm completes.
        match engine.step(StepInput::Reply(&reply)) {
            Ok(ExchangeStep::Complete(session)) => {
                assert!(accepted, "{naming:?} completed");
                assert_eq!(
                    session.client(),
                    &AnonymousOptions::RealmExposed.expected_client(REALM),
                    "anonymous client"
                );
            }
            Err(ClientError::PrincipalMismatch {
                expected: _,
                actual: _,
            }) => assert!(!accepted, "{naming:?}"),
            other => return Err(format!("{naming:?}: {other:?}").into()),
        }
    }
    Ok(())
}

/// The anonymous armor source obtains an anonymous TGT.
#[test]
fn anonymous_armor_source_obtains_an_anonymous_tgt() -> Result<(), TestError> {
    // Given the anonymous-armor provider over a blocking transport to the KDC.
    let mut source = AnonymousArmorSource::new(
        Transport(Kdc::new(Behaviour::Honest, true)),
        KdcTrust::from_pem(CA_EC)?,
        CertificatePolicy::default().with_group(DhGroup::P256),
    );
    // When FAST asks it for the realm's armor ticket.
    let ticket: AsRepSession = source
        .armor_ticket(REALM)
        .map_err(|error| error.to_string())?;
    // Then it is an anonymous TGT of the realm's TGS.
    assert_eq!(
        ticket.client(),
        &AnonymousOptions::Full.expected_client(REALM),
        "client"
    );
    assert_eq!(ticket.service(), &Principal::tgt_service(REALM), "service");
    Ok(())
}

/// An identity provider that hands out the client certificate, or fails,
/// and records whom it was asked for.
struct Provider {
    /// Whether it supplies the identity.
    supplies: bool,
    /// The clients it was asked for.
    asked: Mutex<Vec<Principal>>,
}

impl IdentityProvider for Provider {
    fn identity(&self, client: &Principal) -> Result<Identity, ProviderError> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(client.clone());
        if self.supplies {
            Ok(Identity::from_pem(CLIENT_PEM, CLIENT_KEY)?)
        } else {
            Err("the smart card is absent".into())
        }
    }
}

/// A provider exchange over `provider` that trusts the fixture CA.
fn provider_exchange(provider: &Arc<Provider>) -> Result<Exchange, TestError> {
    let shared: Arc<dyn IdentityProvider> = Arc::<Provider>::clone(provider);
    Ok(Exchange::with_provider(
        shared,
        KdcTrust::from_pem(CA_EC)?,
        CertificatePolicy::default().with_group(DhGroup::P256),
    ))
}

/// The D8 identity provider supplies the certificate the client signs with:
/// it is asked once, for the client, and the login completes.
#[test]
fn provider_identity_authenticates_the_client() -> Result<(), TestError> {
    // Given a provider that supplies the client certificate.
    let provider = Arc::new(Provider {
        supplies: true,
        asked: Mutex::new(Vec::new()),
    });
    let mut kdc = Kdc::new(Behaviour::Honest, true);
    let mut engine = InitCreds::with_pkinit(
        client(),
        provider_exchange(&provider)?,
        InitCredsOptions::new(request()),
    );
    // When the exchange runs.
    let outcome = run(&mut engine, &mut kdc)?;
    // Then it completes for the client after one signed AuthPack.
    assert_eq!(outcome.map_err(|error| error.to_string())?, client());
    assert_eq!(kdc.auth_packs().len(), 1);
    assert!(kdc.checksums_match(), "the AuthPack binds the request body");
    let asked = provider
        .asked
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    assert_eq!(asked.as_slice(), [client()]);
    Ok(())
}

/// A provider that fails ends the exchange with its failure before any
/// PA-PK-AS-REQ is sent.
#[test]
fn provider_failure_ends_the_exchange_before_sending() -> Result<(), TestError> {
    // Given a provider that cannot supply an identity.
    let provider = Arc::new(Provider {
        supplies: false,
        asked: Mutex::new(Vec::new()),
    });
    let mut kdc = Kdc::new(Behaviour::Honest, true);
    let mut engine = InitCreds::with_pkinit(
        client(),
        provider_exchange(&provider)?,
        InitCredsOptions::new(request()),
    );
    // When the exchange runs.
    let outcome = run(&mut engine, &mut kdc)?;
    // Then the provider's failure is the outcome and the KDC saw no AuthPack.
    assert!(
        matches!(pkinit_error(&outcome), Some(Pkinit::Provider(_))),
        "{outcome:?}"
    );
    assert!(kdc.auth_packs().is_empty(), "no PA-PK-AS-REQ was sent");
    let asked = provider
        .asked
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    assert_eq!(asked.as_slice(), [client()]);
    Ok(())
}

/// Seconds since the Unix epoch of now.
fn now_seconds() -> Result<i64, TestError> {
    Ok(i64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?)
}

/// Under `kdc_timesync` the `PKAuthenticator` carries the KDC's time from its
/// `PREAUTH_REQUIRED` error (MIT `pkinit_clnt.c` uses the preauth request
/// time, `get_in_tkt.c:1425-1439`); without it, the local time.
#[test]
fn kdc_timesync_dates_the_pk_authenticator_in_kdc_time() -> Result<(), TestError> {
    for (timesync, offset) in [(true, i64::try_from(AHEAD_SECONDS)?), (false, 0)] {
        // Given a KDC whose clock runs two hours ahead.
        let mut kdc = Kdc::new(Behaviour::Ahead, false);
        let mut engine = InitCreds::with_pkinit(
            client(),
            exchange(CertificatePolicy::default())?,
            InitCredsOptions::new(request()).with_kdc_timesync(timesync),
        );
        // When the exchange runs.
        let before = now_seconds()?;
        let outcome = run(&mut engine, &mut kdc)?;
        let after = now_seconds()?;
        // Then the authenticator time is the KDC's under timesync, else local.
        assert!(outcome.is_ok(), "{timesync}: {outcome:?}");
        let pack = kdc.auth_packs().first().ok_or("no AuthPack")?;
        let ctime = pack.pk_authenticator.ctime.0.timestamp();
        assert!(
            (before + offset - 5..=after + offset + 5).contains(&ctime),
            "{timesync}: ctime {ctime} for local {before}..{after}"
        );
    }
    Ok(())
}

/// A KDC that answers the PA-PK-AS-REQ with a KRB-ERROR ends the exchange
/// with that error.
#[test]
fn kdc_error_to_the_pk_as_req_is_the_outcome() -> Result<(), TestError> {
    let mut kdc = Kdc::new(Behaviour::Refused, true);
    let mut engine = InitCreds::with_pkinit(
        client(),
        exchange(CertificatePolicy::default())?,
        InitCredsOptions::new(request()),
    );
    let outcome = run(&mut engine, &mut kdc)?;
    assert!(
        matches!(&outcome, Err(ClientError::Kdc(error)) if error.error_code() == CLIENT_NOT_TRUSTED),
        "{outcome:?}"
    );
    assert_eq!(kdc.auth_packs().len(), 1);
    Ok(())
}

/// An empty PA-AS-FRESHNESS offer carries no token, so none is echoed
/// (RFC 8070 section 2).
#[test]
fn empty_freshness_offer_sends_no_token() -> Result<(), TestError> {
    let mut kdc = Kdc::new(Behaviour::EmptyFreshness, false);
    let mut engine = InitCreds::with_pkinit(
        client(),
        exchange(CertificatePolicy::default())?,
        InitCredsOptions::new(request()),
    );
    let outcome = run(&mut engine, &mut kdc)?;
    assert!(outcome.is_ok(), "{outcome:?}");
    let pack = kdc.auth_packs().first().ok_or("no AuthPack")?;
    assert_eq!(pack.pk_authenticator.freshness_token, None, "no token");
    Ok(())
}

/// The first request asks the KDC for a freshness token with one empty `PA-AS-FRESHNESS`.
#[test]
fn the_first_request_asks_for_a_freshness_token() -> Result<(), TestError> {
    let mut engine = InitCreds::with_pkinit(
        client(),
        exchange(CertificatePolicy::default())?,
        InitCredsOptions::new(request()),
    );
    let ExchangeStep::Outbound(first) = engine.step(StepInput::Start)? else {
        return Err("the exchange starts with a request".into());
    };
    let decoded: rasn_kerberos::AsReq = der::decode(first.message())?;
    let asked: Vec<_> = decoded
        .0
        .padata
        .unwrap_or_default()
        .into_iter()
        .filter(|entry| entry.r#type == PA_AS_FRESHNESS)
        .collect();
    let [entry] = asked.as_slice() else {
        return Err(format!("one PA-AS-FRESHNESS, got {}", asked.len()).into());
    };
    assert!(entry.value.is_empty(), "an empty request for a token");
    Ok(())
}
