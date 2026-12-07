//! FAST through the stepwise AS engine against the fake KDC.
//!
//! The armored encrypted-challenge login, every tamper rejection, the policies and the
//! authenticated canonicalization.

use core::{error::Error as _, time::Duration};
use std::time::{SystemTime, UNIX_EPOCH};

use rasn::der;
use rskrb5_ng::{
    Config,
    ccache::{
        CCache, Credential, CredentialTimes, EncryptionKey as CacheKey, Principal as CachePrincipal,
    },
    client::{
        AsRepSession, KDC_OPTION_CANONICALIZE,
        options::AsReq,
        principal::Principal,
        stepwise::{Exchange as _, ExchangeStep, InitCreds, InitCredsOptions, StepInput},
    },
    error::{Client as ClientError, Fast},
    extensions::ProviderError,
    keytab::{Entry, Keytab, Principal as KeytabPrincipal},
    preauth::fast::{
        AnonymousArmor, ArmorCache, ArmorSource, Exchange, MAX_COOKIE_BYTES, Outcome,
        PA_ENCRYPTED_CHALLENGE, PA_FX_FAST, Policy,
    },
};

use super::kdc::{CLIENT, Kdc, REALM, Tamper, TestError};

/// The client's keytab.
pub(crate) fn keytab(kdc: &Kdc) -> Keytab {
    let mut keys = Keytab::new();
    for realm in [REALM, OTHER] {
        keys.entries_mut().push(Entry::new(
            KeytabPrincipal::new(realm, 1, vec![CLIENT.to_owned()]),
            1_893_553_440,
            1,
            kdc.client_key().clone(),
            1,
        ));
    }
    keys
}

/// The realm the referral tests are referred to.
pub(crate) const OTHER: &str = "OTHER.TEST";

/// An anonymous-armor provider (the hook todo 8 fills with anonymous PKINIT)
/// that hands out the KDC's armor TGT of whichever realm is asked for.
struct PerRealm(Vec<AsRepSession>);

impl AnonymousArmor for PerRealm {
    fn armor_ticket(&mut self, realm: &str) -> Result<AsRepSession, ProviderError> {
        self.0
            .iter()
            .find(|ticket| ticket.service().realm == realm)
            .cloned()
            .ok_or_else(|| format!("no armor for {realm}").into())
    }
}

/// An exchange that requires FAST, armored anonymously in [`REALM`] and in [`OTHER`].
pub(crate) fn armored_in_both_realms(kdc: &Kdc) -> Result<Exchange, TestError> {
    Ok(Exchange::new(
        Policy::Required,
        ArmorSource::Anonymous(Box::new(PerRealm(vec![
            kdc.armor_ticket_in(REALM)?,
            kdc.armor_ticket_in(OTHER)?,
        ]))),
    ))
}

/// The realm each request of `kdc` went to.
pub(crate) fn request_realms(kdc: &Kdc) -> Result<Vec<String>, TestError> {
    kdc.requests()
        .iter()
        .map(|request| {
            let rasn_kerberos::AsReq(outer) = der::decode(request)?;
            Ok(String::from_utf8(outer.req_body.realm.as_bytes().to_vec())?)
        })
        .collect()
}

/// Exchange options; `canonicalize` sets the KDC option.
pub(crate) fn options(canonicalize: bool) -> InitCredsOptions {
    let request = AsReq::new(SystemTime::now(), 0x2a2a_2a2a).with_etypes(vec![18_i32]);
    InitCredsOptions::new(if canonicalize {
        request.with_kdc_option_bits(KDC_OPTION_CANONICALIZE)
    } else {
        request
    })
}

/// Run a keytab exchange armored by `fast` against `kdc`.
fn login(
    kdc: &mut Kdc,
    fast: &mut Exchange,
    canonicalize: bool,
) -> Result<AsRepSession, ClientError> {
    login_under(kdc, fast, (canonicalize, None))
}

/// Run a keytab exchange armored by `fast` against `kdc`, adopting `profile` when given.
fn login_under(
    kdc: &mut Kdc,
    fast: &mut Exchange,
    (canonicalize, profile): (bool, Option<&Config>),
) -> Result<AsRepSession, ClientError> {
    let mut exchange = InitCreds::with_keytab(
        Principal::user(REALM, CLIENT),
        keytab(kdc),
        options(canonicalize),
    )
    .with_armor(fast);
    if let Some(found) = profile {
        exchange.configure(found);
    }
    drive(kdc, &mut exchange)
}

/// The most round trips an exchange against the test KDC may take.
const MAX_ROUND_TRIPS: usize = 16;

/// Step `exchange` against `kdc` to its end.
///
/// An exchange that is still asking after [`MAX_ROUND_TRIPS`] round trips is an error, so that
/// an engine that never completes fails the test instead of looping for ever.
pub(crate) fn drive(
    kdc: &mut Kdc,
    exchange: &mut InitCreds<'_>,
) -> Result<AsRepSession, ClientError> {
    let mut step = exchange.step(StepInput::Start)?;
    for _ in 0..MAX_ROUND_TRIPS {
        match step {
            ExchangeStep::Outbound(outbound) => {
                let reply = kdc
                    .handle(outbound.message())
                    .map_err(|error| ClientError::Transport(error.to_string()))?;
                step = exchange.step(StepInput::Reply(&reply))?;
            }
            ExchangeStep::Complete(session) => return Ok(*session),
            ExchangeStep::Prompt(_) | _ => {
                return Err(ClientError::Transport("unexpected step".to_owned()));
            }
        }
    }
    Err(ClientError::Transport(
        "the exchange did not complete".to_owned(),
    ))
}

/// An exchange under `policy` armored with the KDC's armor TGT.
pub(crate) fn armored(kdc: &Kdc, policy: Policy) -> Result<Exchange, TestError> {
    Ok(Exchange::new(
        policy,
        ArmorSource::Ticket(Box::new(kdc.armor_ticket()?)),
    ))
}

/// What a tamper case expects of the FAST failure.
type Expectation = fn(&Fast) -> bool;

/// The FAST failure inside an exchange error.
pub(crate) fn fast_cause(error: &ClientError) -> Option<&Fast> {
    let mut source = error.source();
    while let Some(current) = source {
        if let Some(fast) = current.downcast_ref::<Fast>() {
            return Some(fast);
        }
        source = current.source();
    }
    None
}

/// The armored encrypted-challenge login.
///
/// Two armored requests, the second answering the challenge with the KDC's cookie, and an armored AS-REP whose
/// finished message, KDC challenge, strengthen key and enc-pa-rep checksum
/// over the armored request all verify.
#[test]
fn required_fast_logs_in_with_the_encrypted_challenge() -> Result<(), TestError> {
    let mut kdc = Kdc::new();
    let mut fast = armored(&kdc, Policy::Required)?;
    let session = login(&mut kdc, &mut fast, false)?;
    assert_eq!(
        session.client(),
        &Principal::user(REALM, CLIENT),
        "the client"
    );
    assert!(
        kdc.challenge_verified(),
        "the KDC verified the encrypted challenge"
    );
    assert_eq!(kdc.requests().len(), 2, "one challenge round");
    for request in kdc.requests() {
        let rasn_kerberos::AsReq(outer) = der::decode(request)?;
        let types: Vec<i32> = outer
            .padata
            .unwrap_or_default()
            .iter()
            .map(|entry| entry.r#type)
            .collect();
        assert_eq!(
            types,
            vec![PA_FX_FAST],
            "the outer request carries only PA-FX-FAST"
        );
    }
    assert_eq!(fast.outcome(), Some(Outcome::Armored), "the outcome");
    fast.require_armored()?;
    Ok(())
}

/// `[plugins] clpreauth` `disable = encrypted_challenge` leaves the armored
/// exchange without the mechanism that answers the KDC's challenge: it is never
/// answered, and nothing else takes its place silently.
#[test]
fn disabled_encrypted_challenge_is_never_answered() -> Result<(), TestError> {
    let profile = Config::parse(
        "[libdefaults]\n default_realm = FAST.TEST\n[plugins]\n clpreauth = {\n disable = encrypted_challenge\n }\n",
    )?;
    let mut kdc = Kdc::new();
    let mut fast = armored(&kdc, Policy::Required)?;
    let outcome = login_under(&mut kdc, &mut fast, (false, Some(&profile)));
    assert!(
        outcome.is_err(),
        "the exchange completed without the mechanism"
    );
    assert!(
        !kdc.challenge_verified(),
        "an encrypted challenge reached the KDC"
    );
    let mut enabled_kdc = Kdc::new();
    let mut enabled = armored(&enabled_kdc, Policy::Required)?;
    let other = Config::parse(
        "[libdefaults]\n default_realm = FAST.TEST\n[plugins]\n clpreauth = {\n disable = pkinit\n }\n",
    )?;
    drop(login_under(
        &mut enabled_kdc,
        &mut enabled,
        (false, Some(&other)),
    )?);
    assert!(enabled_kdc.challenge_verified());
    Ok(())
}

/// Each tamper switch makes the exchange fail with the FAST failure naming the
/// broken rule, before any credential is released.
#[test]
fn tampered_replies_are_rejected() -> Result<(), TestError> {
    let cases: [(Tamper, Expectation); 13] = [
        (Tamper::DropFinished, |fast| {
            matches!(fast, Fast::MissingFinished)
        }),
        (Tamper::TicketChecksum, |fast| {
            matches!(fast, Fast::TicketChecksum)
        }),
        (Tamper::TicketChecksumType, |fast| {
            matches!(
                fast,
                Fast::Crypto(_)
                    | Fast::ChecksumType {
                        expected: _,
                        actual: _
                    }
            )
        }),
        (Tamper::Nonce, |fast| {
            matches!(
                fast,
                Fast::NonceMismatch {
                    expected: _,
                    actual: _
                }
            )
        }),
        (Tamper::DropKdcChallenge, |fast| {
            matches!(fast, Fast::ChallengeReply { what: _ })
        }),
        (Tamper::KdcChallengeKey, |fast| {
            matches!(fast, Fast::ChallengeReply { what: _ })
        }),
        (Tamper::DropStrengthenKey, |fast| {
            matches!(fast, Fast::ChallengeReply { what: _ })
        }),
        (Tamper::ErrorStrengthenKey, |fast| {
            matches!(
                fast,
                Fast::Malformed {
                    structure: _,
                    reason: _
                }
            )
        }),
        (Tamper::ErrorWithoutFxError, |fast| {
            matches!(
                fast,
                Fast::Malformed {
                    structure: _,
                    reason: _
                }
            )
        }),
        (Tamper::UnarmoredError, |fast| {
            matches!(fast, Fast::UnarmoredError { code: 25_i32 })
        }),
        (Tamper::UnarmoredReply, |fast| {
            matches!(fast, Fast::Unarmored)
        }),
        (
            Tamper::OversizedCookie,
            |fast| matches!(fast, Fast::CookieTooLarge { limit } if *limit == MAX_COOKIE_BYTES),
        ),
        (Tamper::ErrorCiphertext, |fast| {
            matches!(fast, Fast::Crypto(_))
        }),
    ];
    for (tamper, expected) in cases {
        let mut kdc = Kdc::tampering(tamper);
        let mut fast = armored(&kdc, Policy::Required)?;
        let error = login(&mut kdc, &mut fast, false)
            .err()
            .ok_or("tampered reply accepted")?;
        let cause = fast_cause(&error);
        assert!(cause.is_some_and(expected), "{tamper:?}: {error}");
    }
    Ok(())
}

/// A tampered reply ciphertext or strengthen key never yields a credential.
#[test]
fn tampered_reply_keys_are_rejected() -> Result<(), TestError> {
    for tamper in [Tamper::ReplyCiphertext, Tamper::StrengthenKey] {
        let mut kdc = Kdc::tampering(tamper);
        let mut fast = armored(&kdc, Policy::Required)?;
        assert!(
            login(&mut kdc, &mut fast, false).is_err(),
            "{tamper:?} accepted"
        );
    }
    Ok(())
}

/// QA failure scenario: under `Required` a KDC reply without
/// `KrbFastFinished` is rejected.
#[test]
fn required_rejects_a_reply_without_finished() -> Result<(), TestError> {
    let mut kdc = Kdc::tampering(Tamper::DropFinished);
    let mut fast = armored(&kdc, Policy::Required)?;
    let error = login(&mut kdc, &mut fast, false).err().ok_or("accepted")?;
    assert!(
        matches!(fast_cause(&error), Some(Fast::MissingFinished)),
        "{error}"
    );
    Ok(())
}

/// `Required` without armor fails before anything is sent.
#[test]
fn required_without_armor_sends_nothing() -> Result<(), TestError> {
    let mut kdc = Kdc::new();
    let mut fast = Exchange::new(Policy::Required, ArmorSource::None);
    let error = login(&mut kdc, &mut fast, false)
        .err()
        .ok_or("sent unarmored")?;
    assert!(
        matches!(
            fast_cause(&error),
            Some(Fast::ArmorUnavailable { realm: _ })
        ),
        "{error}"
    );
    assert!(kdc.requests().is_empty(), "nothing reached the KDC");
    assert!(fast.require_armored().is_err(), "no armored outcome");
    Ok(())
}

/// `Opportunistic` and `Off` without armor send the plain request and report
/// it; such an exchange never satisfies a caller that requires FAST.
#[test]
fn unarmored_exchanges_report_their_outcome() -> Result<(), TestError> {
    for policy in [Policy::Opportunistic, Policy::Off] {
        let kdc = Kdc::new();
        let source = if policy == Policy::Off {
            ArmorSource::Ticket(Box::new(kdc.armor_ticket()?))
        } else {
            ArmorSource::None
        };
        let mut fast = Exchange::new(policy, source);
        let mut exchange =
            InitCreds::with_keytab(Principal::user(REALM, CLIENT), keytab(&kdc), options(false))
                .with_armor(&mut fast);
        let ExchangeStep::Outbound(outbound) = exchange.step(StepInput::Start)? else {
            return Err("expected a request".into());
        };
        let rasn_kerberos::AsReq(request) = der::decode(outbound.message())?;
        assert!(
            !request
                .padata
                .unwrap_or_default()
                .iter()
                .any(|entry| entry.r#type == PA_FX_FAST),
            "{policy:?}: unarmored request"
        );
        drop(exchange);
        assert_eq!(fast.outcome(), Some(Outcome::Unarmored), "{policy:?}");
        assert!(
            matches!(fast.require_armored(), Err(Fast::NotArmored)),
            "{policy:?}"
        );
    }
    Ok(())
}

/// `Opportunistic` with armor runs armored and is as strict as `Required`.
#[test]
fn opportunistic_with_armor_is_armored_and_strict() -> Result<(), TestError> {
    let mut kdc = Kdc::new();
    let mut fast = armored(&kdc, Policy::Opportunistic)?;
    drop(login(&mut kdc, &mut fast, false)?);
    assert_eq!(fast.outcome(), Some(Outcome::Armored), "armored");
    let mut tampered = Kdc::tampering(Tamper::UnarmoredReply);
    let mut strict = armored(&tampered, Policy::Opportunistic)?;
    assert!(
        login(&mut tampered, &mut strict, false).is_err(),
        "no downgrade after armoring"
    );
    Ok(())
}

/// A client name the KDC canonicalized is accepted only when the caller asked
/// for canonicalization and FAST authenticated it.
#[test]
fn canonicalization_is_accepted_only_under_fast() -> Result<(), TestError> {
    let mut kdc = Kdc::canonicalizing("alice.canonical");
    let mut fast = armored(&kdc, Policy::Required)?;
    let session = login(&mut kdc, &mut fast, true)?;
    assert_eq!(
        session.client(),
        &Principal::user(REALM, "alice.canonical"),
        "the canonical client"
    );
    let rasn_kerberos::AsReq(outer) = der::decode(kdc.requests().first().ok_or("no request")?)?;
    let options = u32::from_be_bytes(outer.req_body.kdc_options.0.as_raw_slice().try_into()?);
    assert_ne!(
        options & KDC_OPTION_CANONICALIZE,
        0,
        "the armored request asks for canonicalization"
    );
    let mut strict = Kdc::canonicalizing("alice.canonical");
    let mut unasked = armored(&strict, Policy::Required)?;
    let error = login(&mut strict, &mut unasked, false)
        .err()
        .ok_or("changed client accepted")?;
    assert!(
        matches!(
            error,
            ClientError::PrincipalMismatch {
                expected: _,
                actual: _
            }
        ),
        "{error}"
    );
    Ok(())
}

/// A client referral (RFC 6806 section 7) is followed only when asked for and armored.
///
/// The caller asked for canonicalization and the armor authenticated the
/// referral; the referred realm is armored again, and without armor for it the
/// exchange fails closed.
#[test]
fn client_referrals_are_followed_only_when_armored_and_asked_for() -> Result<(), TestError> {
    let mut kdc = Kdc::referring(OTHER);
    let mut fast = Exchange::new(
        Policy::Required,
        ArmorSource::Anonymous(Box::new(PerRealm(vec![
            kdc.armor_ticket_in(REALM)?,
            kdc.armor_ticket_in(OTHER)?,
        ]))),
    );
    let session = login(&mut kdc, &mut fast, true)?;
    assert_eq!(
        session.client(),
        &Principal::user(OTHER, CLIENT),
        "the referred client"
    );
    assert_eq!(
        request_realms(&kdc)?,
        vec![REALM.to_owned(), OTHER.to_owned(), OTHER.to_owned()],
        "the referral restarts in the referred realm"
    );
    let mut unasked = Kdc::referring(OTHER);
    let mut plain = armored(&unasked, Policy::Required)?;
    let error = login(&mut unasked, &mut plain, false)
        .err()
        .ok_or("referral followed without canonicalize")?;
    assert_eq!(
        request_realms(&unasked)?,
        vec![REALM.to_owned()],
        "no restart: {error}"
    );
    let mut stranded = Kdc::referring(OTHER);
    let mut single = armored(&stranded, Policy::Required)?;
    let refused = login(&mut stranded, &mut single, true)
        .err()
        .ok_or("referred realm used without its armor")?;
    assert!(
        matches!(
            fast_cause(&refused),
            Some(Fast::ArmorTicket {
                realm: _,
                actual: _
            })
        ),
        "{refused}"
    );
    Ok(())
}

/// The encrypted challenge is sent only inside FAST, as the KDC offers it.
#[test]
fn the_challenge_travels_only_inside_the_armor() -> Result<(), TestError> {
    let mut kdc = Kdc::new();
    let mut fast = armored(&kdc, Policy::Required)?;
    drop(login(&mut kdc, &mut fast, false)?);
    for request in kdc.requests() {
        let rasn_kerberos::AsReq(outer) = der::decode(request)?;
        assert!(
            !outer
                .padata
                .unwrap_or_default()
                .iter()
                .any(|entry| entry.r#type == PA_ENCRYPTED_CHALLENGE),
            "no outer challenge"
        );
    }
    Ok(())
}

/// The armor cache yields its unexpired TGT of the realm, nothing else.
#[test]
fn the_armor_cache_yields_the_realm_tgt() -> Result<(), TestError> {
    let kdc = Kdc::new();
    let ticket = kdc.armor_ticket()?;
    let now = SystemTime::now();
    let seconds = |offset: i64| -> Result<u32, TestError> {
        let base = i64::try_from(now.duration_since(UNIX_EPOCH)?.as_secs())?;
        Ok(u32::try_from(base.checked_add(offset).ok_or("time")?)?)
    };
    let host = || {
        CachePrincipal::new(
            REALM,
            3,
            vec!["host".to_owned(), "armor.fast.test".to_owned()],
        )
    };
    let times = |end: u32| -> Result<CredentialTimes, TestError> {
        let mut value = CredentialTimes::default();
        value.auth_time = seconds(-60)?;
        value.start_time = value.auth_time;
        value.end_time = end;
        Ok(value)
    };
    let cache = |end: u32| -> Result<CCache, TestError> {
        let mut cache = CCache::new(host());
        cache.credentials_mut().push(Credential::new(
            host(),
            CachePrincipal::new(REALM, 2, vec!["krbtgt".to_owned(), REALM.to_owned()]),
            CacheKey::new(18, ticket.session_key().value().to_vec()),
            times(end)?,
            [0x40, 0x60, 0, 0],
            ticket.ticket().clone(),
        ));
        Ok(cache)
    };
    let live = ArmorCache::new(cache(seconds(3600)?)?);
    let armor = live.armor_ticket(REALM, now).ok_or("no armor ticket")?;
    assert_eq!(
        armor.service(),
        &Principal::tgt_service(REALM),
        "the realm TGT"
    );
    assert!(
        live.armor_ticket("OTHER.TEST", now).is_none(),
        "another realm"
    );
    let expired = ArmorCache::new(cache(seconds(-1)?)?);
    assert!(expired.armor_ticket(REALM, now).is_none(), "expired");
    let end = UNIX_EPOCH
        .checked_add(Duration::from_secs(u64::from(seconds(3600)?)))
        .ok_or("time")?;
    assert!(
        live.armor_ticket(REALM, end).is_none(),
        "expired at its end time"
    );
    Ok(())
}

/// Debug output of the FAST owners names no key or ticket byte.
#[test]
fn debug_output_is_redacted() -> Result<(), TestError> {
    let kdc = Kdc::new();
    let ticket = kdc.armor_ticket()?;
    let key = format!("{:?}", ticket.session_key().value());
    let mut fast = armored(&kdc, Policy::Required)?;
    let text = format!("{fast:?} {:?}", ArmorSource::Ticket(Box::new(ticket)));
    assert!(!text.contains(&key), "{text}");
    let mut kdc_two = Kdc::new();
    drop(login(&mut kdc_two, &mut fast, false));
    assert!(!format!("{fast:?}").contains("0x33"), "no key bytes");
    Ok(())
}

/// Under `kdc_timesync` the encrypted challenge is dated in the KDC's time,
/// learnt from its `PREAUTH_REQUIRED` error (MIT `preauth_ec.c:96-142` with
/// `get_in_tkt.c:1425-1439`); without it, in the local time.
#[test]
fn kdc_timesync_dates_the_encrypted_challenge_in_kdc_time() -> Result<(), TestError> {
    for (timesync, offset) in [(true, 7_200_i64), (false, 0)] {
        // Given a KDC whose clock runs two hours ahead.
        let mut kdc = Kdc::ahead(7_200);
        let mut fast = armored(&kdc, Policy::Required)?;
        let mut exchange = InitCreds::with_keytab(
            Principal::user(REALM, CLIENT),
            keytab(&kdc),
            options(false).with_kdc_timesync(timesync),
        )
        .with_armor(&mut fast);
        // When the armored login answers the challenge.
        let before = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
        let session = drive(&mut kdc, &mut exchange)?;
        let after = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
        // Then the challenge carries the KDC's time under timesync, else the local time.
        assert_eq!(session.client(), &Principal::user(REALM, CLIENT));
        let stamp = kdc.challenge_time().ok_or("no verified challenge")?;
        assert!(
            (before + offset - 5..=after + offset + 5).contains(&stamp),
            "{timesync}: challenge time {stamp} for local {before}..{after}"
        );
    }
    Ok(())
}

/// An armored `PREAUTH_REQUIRED` that does not offer the encrypted challenge
/// is not answered with one (RFC 6113 section 5.4.6; MIT runs a module only
/// for a PA type the KDC offers).
#[test]
fn unoffered_encrypted_challenge_is_not_answered() -> Result<(), TestError> {
    // Given an armored KDC that offers only the etype information.
    let mut kdc = Kdc::without_challenge_offer();
    let mut fast = armored(&kdc, Policy::Required)?;
    let mut exchange =
        InitCreds::with_keytab(Principal::user(REALM, CLIENT), keytab(&kdc), options(false))
            .with_armor(&mut fast);
    // When the exchange answers its PREAUTH_REQUIRED.
    let ExchangeStep::Outbound(first) = exchange.step(StepInput::Start)? else {
        return Err("expected the first request".into());
    };
    let error = kdc.handle(first.message())?;
    let ExchangeStep::Outbound(retry) = exchange.step(StepInput::Reply(&error))? else {
        return Err("expected the preauthenticated retry".into());
    };
    drop(kdc.handle(retry.message()));
    // Then the inner retry carries no encrypted challenge.
    let retried = kdc.inner_padata().get(1).ok_or("no inner retry")?;
    assert!(!retried.contains(&PA_ENCRYPTED_CHALLENGE), "{retried:?}");
    assert!(!kdc.challenge_verified(), "no challenge was answered");
    Ok(())
}

/// An armored `PREAUTH_REQUIRED` that does not offer the encrypted timestamp is not answered
/// with one.
///
/// The exchange ends with the KDC's error and sends nothing more (MIT `preauth2.c`
/// `process_pa_data` runs a module only for an offered PA type and fails with
/// `KRB5_PREAUTH_FAILED` when none answered).
#[test]
fn unoffered_encrypted_timestamp_is_not_answered() -> Result<(), TestError> {
    // Given an armored KDC that offers neither the encrypted challenge nor the timestamp.
    let mut kdc = Kdc::without_preauth_offers();
    let mut fast = armored(&kdc, Policy::Required)?;
    let mut exchange =
        InitCreds::with_keytab(Principal::user(REALM, CLIENT), keytab(&kdc), options(false))
            .with_armor(&mut fast);
    let ExchangeStep::Outbound(first) = exchange.step(StepInput::Start)? else {
        return Err("expected the first request".into());
    };
    let error = kdc.handle(first.message())?;
    // When the exchange answers its PREAUTH_REQUIRED.
    let refusal = exchange.step(StepInput::Reply(&error));
    // Then it ends with the KDC's error and no second inner request was made.
    assert!(
        matches!(&refusal, Err(ClientError::Kdc(kdc_error)) if kdc_error.error_code() == 25_i32),
        "{:?}",
        refusal.map(|_step| ())
    );
    assert_eq!(kdc.inner_padata().len(), 1);
    Ok(())
}

/// Every inner request of an armored conversation carries a new nonce (RFC 6113 section
/// 5.4.3): the KDC's authenticated reply to one round cannot answer another.
#[test]
fn armored_requests_carry_a_fresh_nonce_each_round() -> Result<(), TestError> {
    // Given an armored login that needs the PREAUTH_REQUIRED round and the encrypted challenge.
    let mut kdc = Kdc::new();
    let mut fast = armored(&kdc, Policy::Required)?;
    drop(login(&mut kdc, &mut fast, false)?);
    // Then the two inner requests have different nonces, the first the caller's.
    let nonces = kdc.inner_nonces();
    assert_eq!(nonces.len(), 2);
    assert_eq!(nonces.first(), Some(&0x2a2a_2a2a));
    assert_ne!(nonces.first(), nonces.get(1));
    Ok(())
}

/// The armor ticket must be the realm's TGT: another service of the realm is refused.
#[test]
fn armor_ticket_for_another_service_is_refused() -> Result<(), TestError> {
    let mut kdc = Kdc::new();
    let mut ticket = kdc.armor_ticket()?;
    ticket.set_service(Principal::new(
        REALM,
        3,
        vec!["HTTP".to_owned(), "www.fast.test".to_owned()],
    ));
    let mut fast = Exchange::new(Policy::Required, ArmorSource::Ticket(Box::new(ticket)));
    let error = login(&mut kdc, &mut fast, false)
        .err()
        .ok_or("a service ticket armored the request")?;
    assert!(
        matches!(
            fast_cause(&error),
            Some(Fast::ArmorTicket {
                realm: _,
                actual: _
            })
        ),
        "{error}"
    );
    Ok(())
}

/// A cookie of exactly `MAX_COOKIE_BYTES` is echoed, once.
#[test]
fn largest_cookie_is_echoed_once() -> Result<(), TestError> {
    let mut kdc = Kdc::with_cookie(vec![0x43; MAX_COOKIE_BYTES]);
    let mut fast = armored(&kdc, Policy::Required)?;
    drop(login(&mut kdc, &mut fast, false)?);
    let last = kdc.inner_padata().last().ok_or("an inner request")?;
    assert_eq!(
        last.iter().filter(|kind| **kind == 133_i32).count(),
        1,
        "{last:?}"
    );
    Ok(())
}

/// After an optimistic request fails with `PREAUTH_FAILED` and a cookie, the
/// cookie-only discovery request carries that cookie exactly once.
#[test]
fn discovery_request_echoes_the_cookie_once() -> Result<(), TestError> {
    let mut kdc = Kdc::tampering(Tamper::OptimisticFailure);
    let mut fast = armored(&kdc, Policy::Required)?;
    let request = AsReq::new(SystemTime::now(), 0x2a2a_2a2a)
        .with_etypes(vec![18_i32])
        .with_assume_preauthentication(true);
    let mut exchange = InitCreds::with_keytab(
        Principal::user(REALM, CLIENT),
        keytab(&kdc),
        InitCredsOptions::new(request),
    )
    .with_armor(&mut fast);
    let outcome = drive(&mut kdc, &mut exchange);
    let padata = kdc.inner_padata();
    let probe = padata
        .get(1)
        .ok_or_else(|| format!("no discovery request: {outcome:?}"))?;
    assert!(
        !probe.contains(&2_i32),
        "the probe is not optimistic: {padata:?}"
    );
    assert_eq!(
        probe.iter().filter(|kind| **kind == 133_i32).count(),
        1,
        "{padata:?}"
    );
    Ok(())
}

/// An explicit AS service moves to the referred realm with the client (MIT replaces the
/// request's server realm when the client realm changes, `get_in_tkt.c:488-493,821-825,1745-1759`).
#[test]
fn an_explicit_service_follows_the_client_realm_across_a_referral() -> Result<(), TestError> {
    let service = Principal::new(REALM, 2, ["kadmin", "changepw"]);
    // control: no referral, explicit service in the client's realm completes.
    let mut plain_kdc = Kdc::new();
    let mut plain_fast = armored(&plain_kdc, Policy::Required)?;
    let mut control = InitCreds::with_keytab(
        Principal::user(REALM, CLIENT),
        keytab(&plain_kdc),
        options(true).with_service(service.clone()),
    )
    .with_armor(&mut plain_fast);
    let done = drive(&mut plain_kdc, &mut control).map_err(|error| format!("control: {error}"))?;
    assert_eq!(done.service().realm, REALM, "control");

    let mut kdc = Kdc::referring(OTHER);
    let mut fast = Exchange::new(
        Policy::Required,
        ArmorSource::Anonymous(Box::new(PerRealm(vec![
            kdc.armor_ticket_in(REALM)?,
            kdc.armor_ticket_in(OTHER)?,
        ]))),
    );
    let mut exchange = InitCreds::with_keytab(
        Principal::user(REALM, CLIENT),
        keytab(&kdc),
        options(true).with_service(service),
    )
    .with_armor(&mut fast);
    let session = drive(&mut kdc, &mut exchange).map_err(|error| format!("referral: {error}"))?;
    assert_eq!(
        session.service().realm,
        OTHER,
        "the service follows the client realm"
    );
    Ok(())
}

/// The profile of a realm that sets `disable_encrypted_timestamp`.
fn timestamp_disabled_for(realm: &str) -> Result<Config, TestError> {
    Ok(Config::parse(&format!(
        "[realms]\n {realm} = {{\n  disable_encrypted_timestamp = true\n }}\n"
    ))?)
}

/// The encrypted timestamp stays disabled across a client referral, whichever realm sets it.
///
/// MIT never sets `encts_disabled` back to false and reads the referred realm's profile too
/// (`get_in_tkt.c:758-772,815-818`).
#[test]
fn disabled_encrypted_timestamp_survives_a_referral() -> Result<(), TestError> {
    let mut permitted = Kdc::referring_timestamp_only(OTHER);
    let mut permitted_fast = Exchange::new(
        Policy::Required,
        ArmorSource::Anonymous(Box::new(PerRealm(vec![
            permitted.armor_ticket_in(REALM)?,
            permitted.armor_ticket_in(OTHER)?,
        ]))),
    );
    drop(login(&mut permitted, &mut permitted_fast, true));
    assert!(
        permitted
            .inner_padata()
            .iter()
            .any(|types| types.contains(&2_i32)),
        "control: no realm disables it, so the referred realm gets the timestamp: {:?}",
        permitted.inner_padata()
    );
    for (disabling, what) in [
        (REALM, "the first realm disables it"),
        (OTHER, "the referred realm disables it"),
    ] {
        let mut kdc = Kdc::referring_timestamp_only(OTHER);
        let mut fast = Exchange::new(
            Policy::Required,
            ArmorSource::Anonymous(Box::new(PerRealm(vec![
                kdc.armor_ticket_in(REALM)?,
                kdc.armor_ticket_in(OTHER)?,
            ]))),
        );
        let profile = timestamp_disabled_for(disabling)?;
        let outcome = login_under(&mut kdc, &mut fast, (true, Some(&profile)));
        assert!(
            matches!(&outcome, Err(ClientError::EncryptedTimestampDisabled { realm }) if realm == OTHER),
            "{what}: {:?}",
            outcome.as_ref().err().map(ToString::to_string)
        );
        assert!(
            kdc.inner_padata()
                .iter()
                .all(|types| !types.contains(&2_i32)),
            "{what}: a request carried PA-ENC-TIMESTAMP: {:?}",
            kdc.inner_padata()
        );
    }
    Ok(())
}
