//! Deterministic fake-KDC exchanges, prompts and cancellation.

use alloc::sync::Arc;
use core::{
    error::Error,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use std::{sync::Mutex, time::UNIX_EPOCH};

use rasn::{der, types::Integer};
use zeroize::Zeroizing;

use super::{
    super::{KDC_ERR_PREAUTH_REQUIRED, PA_ENC_TIMESTAMP, PA_ETYPE_INFO2, Password, options::AsReq},
    Answer, ArmorRequest, ArmoredExchange, ArmoredReply, ExchangeStep, InitCreds, InitCredsOptions,
    Principal, StepInput,
    init::State,
    order,
};
use crate::{
    error::Client as ClientError,
    extensions::ProviderError,
    iana::error_code::KDC_ERR_PREAUTH_EXPIRED,
    keytab::{self, EncryptionKey, Keytab, key_bytes::EVENTS as KEY_EVENTS},
};

/// A KDC time as a Kerberos time.
fn kerberos_time(seconds: u64) -> Result<rasn_kerberos::KerberosTime, Box<dyn Error>> {
    let time = UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .ok_or("time")?;
    Ok(rasn_kerberos::KerberosTime(
        chrono::DateTime::<chrono::Utc>::from(time).into(),
    ))
}

/// A `PREAUTH_REQUIRED` error offering AES256 with the MIT default salt and the encrypted
/// timestamp.
fn preauth_required() -> Result<Vec<u8>, Box<dyn Error>> {
    preauth_required_offering(&[PA_ETYPE_INFO2, PA_ENC_TIMESTAMP])
}

/// A `PREAUTH_REQUIRED` error whose METHOD-DATA holds the PA types `offered` (the
/// ETYPE-INFO2 carries AES256 with the MIT default salt; the others are empty).
fn preauth_required_offering(offered: &[i32]) -> Result<Vec<u8>, Box<dyn Error>> {
    let info = rasn_kerberos::EtypeInfo2::from([rasn_kerberos::EtypeInfo2Entry {
        etype: 18,
        salt: Some(rasn_kerberos::KerberosString::try_from(
            "TEST.GOKRB5testuser1".to_owned(),
        )?),
        s2kparams: None,
    }]);
    let offers = offered
        .iter()
        .map(|pa_type| {
            Ok(rasn_kerberos::PaData {
                r#type: *pa_type,
                value: if *pa_type == PA_ETYPE_INFO2 {
                    der::encode(&info)?.into()
                } else {
                    Vec::new().into()
                },
            })
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let method_data = rasn_kerberos::MethodData::from(offers);
    let realm = rasn_kerberos::KerberosString::try_from("TEST.GOKRB5".to_owned())?;
    let tgs = rasn_kerberos::PrincipalName {
        r#type: 2,
        string: vec![
            rasn_kerberos::KerberosString::try_from("krbtgt".to_owned())?,
            realm.clone(),
        ],
    };
    Ok(der::encode(&rasn_kerberos::KrbError {
        pvno: Integer::from(5_i32),
        msg_type: Integer::from(30_i32),
        ctime: None,
        cusec: None,
        stime: kerberos_time(1_893_553_440)?,
        susec: Integer::from(0_i32),
        error_code: KDC_ERR_PREAUTH_REQUIRED,
        crealm: None,
        cname: None,
        realm,
        sname: tgs,
        e_text: None,
        e_data: Some(der::encode(&method_data)?.into()),
    })?)
}

/// A password whose drop is observed.
fn observed_password(erased: &Arc<AtomicBool>) -> Password {
    let mut password = Password::from_vec(b"passwordvalue".to_vec());
    password.observe_erasure(Arc::clone(erased));
    password
}

/// An exchange abandoned after the challenge erases the prompted password and
/// the derived reply key when it is dropped.
#[test]
fn cancellation_drops_every_secret() -> Result<(), Box<dyn Error>> {
    let client = Principal::user("TEST.GOKRB5", "testuser1");
    let request = AsReq::new(UNIX_EPOCH, 7).with_etypes(vec![18_i32]);
    let mut exchange = InitCreds::with_password(client, None, InitCredsOptions::new(request));
    let erased = Arc::new(AtomicBool::new(false));

    assert!(matches!(
        exchange.step(StepInput::Start)?,
        ExchangeStep::Outbound(_)
    ));
    assert!(matches!(
        exchange.step(StepInput::Reply(&preauth_required()?))?,
        ExchangeStep::Prompt(_)
    ));
    let answer = Answer::Password(observed_password(&erased));
    assert!(matches!(
        exchange.step(StepInput::Answer(answer))?,
        ExchangeStep::Outbound(_)
    ));
    KEY_EVENTS.with_borrow_mut(Vec::clear);
    drop(exchange);

    assert!(
        erased.load(Ordering::SeqCst),
        "the password was still plaintext at drop"
    );
    KEY_EVENTS.with_borrow(|events| assert_eq!(events.as_slice(), [(32, true)]));
    Ok(())
}

/// An exchange abandoned at its prompt erases an answer it never used.
#[test]
fn unanswered_exchange_holds_no_secret() -> Result<(), Box<dyn Error>> {
    let client = Principal::user("TEST.GOKRB5", "testuser1");
    let erased = Arc::new(AtomicBool::new(false));
    let now = UNIX_EPOCH
        .checked_add(Duration::from_secs(1_893_553_447))
        .ok_or("time")?;
    let request = AsReq::new(now, 7).with_etypes(vec![18_i32]);
    let exchange = InitCreds::with_password(
        client,
        Some(observed_password(&erased)),
        InitCredsOptions::new(request),
    );
    drop(exchange);
    assert!(erased.load(Ordering::SeqCst));
    Ok(())
}

/// A password answer is refused when the exchange does not await a password, even in a state
/// that takes one: it keeps the password it has.
#[test]
fn a_password_answer_is_refused_when_none_is_awaited() -> Result<(), Box<dyn Error>> {
    // Given an exchange that holds its password, set to the state that takes an answer.
    let client = Principal::user("TEST.GOKRB5", "testuser1");
    let request = AsReq::new(UNIX_EPOCH, 7).with_etypes(vec![18_i32]);
    let held = Password::from_vec(b"held".to_vec());
    let mut exchange = InitCreds::with_password(client, Some(held), InitCredsOptions::new(request));
    exchange.state = State::PasswordForInitial;
    // When another password is answered.
    let other = Answer::Password(Password::from_vec(b"other".to_vec()));
    let refused = exchange
        .step(StepInput::Answer(other))
        .err()
        .ok_or("the answer was accepted")?;
    // Then it is refused as unexpected, and no request is built from it.
    assert!(
        matches!(
            refused,
            ClientError::UnexpectedStepInput {
                expected: "a KDC reply"
            }
        ),
        "{refused}"
    );
    Ok(())
}

/// A `PREAUTH_REQUIRED` that does not offer the encrypted timestamp is not answered with one.
///
/// Whether the password is known or still to be prompted, the exchange ends with the KDC's
/// error and neither a request nor a prompt follows (MIT `preauth2.c` `process_pa_data`).
#[test]
fn an_unoffered_encrypted_timestamp_is_not_answered() -> Result<(), Box<dyn Error>> {
    for password in [Some(Password::from_vec(b"passwordvalue".to_vec())), None] {
        // Given an exchange whose first request met a challenge offering only the etype info.
        let client = Principal::user("TEST.GOKRB5", "testuser1");
        let request = AsReq::new(UNIX_EPOCH, 7).with_etypes(vec![18_i32]);
        let prompted = password.is_none();
        let mut exchange =
            InitCreds::with_password(client, password, InitCredsOptions::new(request));
        assert!(matches!(
            exchange.step(StepInput::Start)?,
            ExchangeStep::Outbound(_)
        ));
        // When the challenge arrives.
        let offered = preauth_required_offering(&[PA_ETYPE_INFO2])?;
        let refusal = exchange.step(StepInput::Reply(&offered));
        // Then the KDC's error ends the exchange (no timestamp request, no password prompt).
        assert!(
            matches!(&refusal, Err(ClientError::Kdc(error)) if error.error_code() == KDC_ERR_PREAUTH_REQUIRED),
            "prompted={prompted}: {:?}",
            refusal.map(|_step| ())
        );
    }
    Ok(())
}

/// The PA types of `offers` in the order `preferred` puts them.
fn types_in_order(offers: &[rasn_kerberos::PaData], preferred: &[i32]) -> Vec<i32> {
    order::sorted(offers, preferred)
        .iter()
        .map(|offer| offer.r#type)
        .collect()
}

/// MIT `sort_krb5_padata_sequence`: preferred types move to the front in
/// preference order; the rest keep the KDC's order.
#[test]
fn preferred_types_move_to_the_front() {
    let offers = vec![
        rasn_kerberos::PaData {
            r#type: 2_i32,
            value: Vec::from([0_u8; 0]).into(),
        },
        rasn_kerberos::PaData {
            r#type: 136_i32,
            value: Vec::from([0_u8; 0]).into(),
        },
        rasn_kerberos::PaData {
            r#type: 17_i32,
            value: Vec::from([0_u8; 0]).into(),
        },
        rasn_kerberos::PaData {
            r#type: 133_i32,
            value: Vec::from([0_u8; 0]).into(),
        },
        rasn_kerberos::PaData {
            r#type: 16_i32,
            value: Vec::from([0_u8; 0]).into(),
        },
    ];
    assert_eq!(
        types_in_order(&offers, &[17_i32, 16_i32, 15_i32, 14_i32]),
        [17_i32, 16_i32, 2_i32, 136_i32, 133_i32]
    );
    assert_eq!(
        types_in_order(&offers, &[]),
        [2_i32, 136_i32, 17_i32, 133_i32, 16_i32]
    );
    assert_eq!(
        types_in_order(&offers, &[99_i32, 133_i32]),
        [133_i32, 2_i32, 136_i32, 17_i32, 16_i32]
    );
}

/// A fake armor: requests pass through unchanged, the cookie each request is
/// asked to echo is recorded, and each reply comes back with the next scripted
/// cookie and strengthen key.
struct ScriptedArmor {
    /// The cookie of each armored request, in order.
    echoed: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
    /// `(cookie, strengthen key)` of the replies still to unwrap, last first.
    replies: Vec<(Vec<u8>, EncryptionKey)>,
}

impl ArmoredExchange for ScriptedArmor {
    fn armor_request(
        &mut self,
        request: &ArmorRequest<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        self.echoed
            .lock()
            .map_err(|_poisoned| "poisoned")?
            .push(request.cookie.map(<[u8]>::to_vec));
        Ok(Zeroizing::new(request.request.to_vec()))
    }

    fn unwrap_reply(&mut self, reply: &[u8]) -> Result<ArmoredReply, ProviderError> {
        let (cookie, key) = self.replies.pop().ok_or("no scripted reply")?;
        Ok(ArmoredReply::new(
            Zeroizing::new(reply.to_vec()),
            Some(key),
            Some(cookie),
        ))
    }
}

/// A keytab with the AES256 key of `testuser1@TEST.GOKRB5`.
fn testuser1_keytab() -> Keytab {
    let mut keytab = Keytab::new();
    keytab.entries_mut().push(keytab::Entry::new(
        keytab::Principal::new("TEST.GOKRB5", 1, ["testuser1"]),
        0,
        1,
        EncryptionKey::new(18, vec![7_u8; 32]),
        1,
    ));
    keytab
}

/// The FAST seam threads the KDC's newest cookie into the next armored request,
/// and a newer strengthen key erases the one it replaces.
#[test]
fn armored_replies_thread_cookies_and_erase_replaced_strengthen_keys() -> Result<(), Box<dyn Error>>
{
    let client = Principal::user("TEST.GOKRB5", "testuser1");
    let keytab = testuser1_keytab();
    let echoed = Arc::new(Mutex::new(Vec::new()));
    let armor = ScriptedArmor {
        echoed: Arc::clone(&echoed),
        replies: vec![
            (
                b"second-cookie".to_vec(),
                EncryptionKey::new(18, vec![9_u8; 32]),
            ),
            (
                b"first-cookie".to_vec(),
                EncryptionKey::new(17, vec![8_u8; 16]),
            ),
        ],
    };
    let request = AsReq::new(UNIX_EPOCH, 7).with_etypes(vec![18_i32]);
    let mut exchange =
        InitCreds::with_keytab(client, keytab, InitCredsOptions::new(request)).with_armor(armor);

    assert!(matches!(
        exchange.step(StepInput::Start)?,
        ExchangeStep::Outbound(_)
    ));
    assert!(matches!(
        exchange.step(StepInput::Reply(&preauth_required()?))?,
        ExchangeStep::Outbound(_)
    ));
    KEY_EVENTS.with_borrow_mut(Vec::clear);
    let finished = exchange.step(StepInput::Reply(&preauth_required()?));

    assert!(
        finished.is_err(),
        "a KRB-ERROR does not finish the exchange"
    );
    assert_eq!(
        *echoed.lock().map_err(|_poisoned| "poisoned")?,
        [None, Some(b"first-cookie".to_vec())]
    );
    KEY_EVENTS.with_borrow(|events| {
        assert_eq!(
            events
                .iter()
                .filter(|event| event.0 == 16)
                .collect::<Vec<_>>(),
            [&(16, true)],
            "the replaced 16-byte strengthen key is erased once: {events:?}"
        );
        assert!(events.iter().all(|event| event.1), "{events:?}");
    });
    Ok(())
}

/// A `KDC_ERR_PREAUTH_EXPIRED` error answering the exchange.
fn preauth_expired() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut error: rasn_kerberos::KrbError = der::decode(&preauth_required()?)?;
    error.error_code = KDC_ERR_PREAUTH_EXPIRED;
    Ok(der::encode(&error)?)
}

/// A restart after `KDC_ERR_PREAUTH_EXPIRED` erases the reply key and the strengthen key the
/// failed try built, and drops its cookie.
#[test]
fn restart_erases_the_reply_key_and_the_strengthen_key() -> Result<(), Box<dyn Error>> {
    // Given an armored keytab exchange whose preauthenticated request is out: the reply key
    // (32 bytes), a strengthen key (20 bytes) and a cookie are held.
    let echoed = Arc::new(Mutex::new(Vec::new()));
    let armor = ScriptedArmor {
        echoed: Arc::clone(&echoed),
        replies: vec![
            (
                b"expired-cookie".to_vec(),
                EncryptionKey::new(17, vec![9_u8; 24]),
            ),
            (
                b"first-cookie".to_vec(),
                EncryptionKey::new(17, vec![8_u8; 20]),
            ),
        ],
    };
    let request = AsReq::new(UNIX_EPOCH, 7).with_etypes(vec![18_i32]);
    let mut exchange = InitCreds::with_keytab(
        Principal::user("TEST.GOKRB5", "testuser1"),
        testuser1_keytab(),
        InitCredsOptions::new(request),
    )
    .with_armor(armor);
    assert!(matches!(
        exchange.step(StepInput::Start)?,
        ExchangeStep::Outbound(_)
    ));
    assert!(matches!(
        exchange.step(StepInput::Reply(&preauth_required()?))?,
        ExchangeStep::Outbound(_)
    ));
    KEY_EVENTS.with_borrow_mut(Vec::clear);
    // When the KDC answers it with PREAUTH_EXPIRED, which a new strengthen key (24 bytes) and
    // cookie accompany.
    let restarted = exchange.step(StepInput::Reply(&preauth_expired()?))?;
    // Then the exchange starts over with no cookie, and every key it held was erased as it was
    // dropped: the old strengthen key it replaced, the reply key, and the new strengthen key
    // as the exchange's copy and as the armored reply's.
    assert!(matches!(restarted, ExchangeStep::Outbound(_)));
    assert_eq!(
        *echoed.lock().map_err(|_poisoned| "poisoned")?,
        [None, Some(b"first-cookie".to_vec()), None]
    );
    KEY_EVENTS.with_borrow(|events| {
        let erased = |length: usize| {
            events
                .iter()
                .filter(|event| **event == (length, true))
                .count()
        };
        assert!(events.iter().all(|event| event.1), "{events:?}");
        assert_eq!(erased(20), 1, "the replaced strengthen key: {events:?}");
        assert_eq!(erased(24), 2, "the new strengthen key's copies: {events:?}");
        assert_eq!(erased(32), 1, "the reply key: {events:?}");
    });
    Ok(())
}
