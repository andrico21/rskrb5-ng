//! Survivor-driven KCM tests (todo 29).
//!
//! Daemon statuses, count limits, the opcodes a store sends and the wire limits.

extern crate alloc;

use alloc::sync::Arc;
use core::{
    error::Error as StdError,
    sync::atomic::{AtomicBool, Ordering},
};
use std::{
    io,
    os::unix::net::UnixStream,
    sync::{Mutex, PoisonError},
};

use rskrb5_ng::{
    ccache::{
        CCache, Credential, CredentialTimes, EncryptionKey, Principal,
        kcm::wire::{MAX_REPLY_SIZE, MAX_REQUEST_SIZE, Uuid},
        stores::CredentialStore as _,
    },
    error::{Ccache as CcacheError, Kcm},
};

use super::{
    fake::{Fake, Features},
    mock::{Script, Scripted, TestError, ok, read_request, reply, skip_request, transport_error},
    transport::store,
};

/// `KRB5_CC_NOTFOUND`.
const CC_NOTFOUND: i32 = -1_765_328_243;
/// `KRB5_CC_END`.
const CC_END: i32 = -1_765_328_242;
/// `KRB5_CC_IO`.
const CC_IO: i32 = -1_765_328_191;
/// `KRB5_FCC_NOFILE`.
const FCC_NOFILE: i32 = -1_765_328_189;
/// `KRB5_FCC_INTERNAL`.
const FCC_INTERNAL: i32 = -1_765_328_188;
/// `KRB5_CC_NOSUPP`.
const CC_NOSUPP: i32 = -1_765_328_137;
/// A status no client acts on.
const OTHER: i32 = 12_345;

/// What the scripted daemon answers.
#[derive(Clone)]
enum Answer {
    /// Success with a payload.
    Ok(Vec<u8>),
    /// A failure in the body status.
    Status(i32),
    /// A failure in the transport status.
    Transport(i32),
}

/// The principal `realm`/`name` as the daemon marshals it (version 4, big-endian).
fn principal_bytes(realm: &str, name: &str) -> Vec<u8> {
    let part = |text: &str| {
        let mut bytes = u32::try_from(text.len())
            .unwrap_or(0)
            .to_be_bytes()
            .to_vec();
        bytes.extend_from_slice(text.as_bytes());
        bytes
    };
    [
        1_u32.to_be_bytes().to_vec(),
        1_u32.to_be_bytes().to_vec(),
        part(realm),
        part(name),
    ]
    .concat()
}

/// The opcodes a scripted daemon has seen.
type Seen = Arc<Mutex<Vec<u16>>>;

/// A scripted daemon and the opcodes it has seen.
type Served = (Scripted, Seen);

/// A daemon that answers each request by `rule(opcode)`, records every opcode,
/// and ends when the client closes the connection.
fn serve<R>(label: &str, rule: R) -> Result<Served, TestError>
where
    R: Fn(u16) -> Answer + Send + 'static,
{
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let script: Script = Box::new(move |stream: &mut UnixStream| -> io::Result<()> {
        while let Ok((opcode, _parameters)) = read_request(stream) {
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(opcode);
            match rule(opcode) {
                Answer::Ok(payload) => ok(stream, &payload)?,
                Answer::Status(code) => reply(stream, 0, code, &[])?,
                Answer::Transport(code) => transport_error(stream, code)?,
            }
        }
        Ok(())
    });
    Ok((Scripted::start(label, vec![script])?, seen))
}

/// The opcodes the daemon has seen.
fn opcodes(seen: &Seen) -> Vec<u16> {
    seen.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// A daemon holding one initialized cache whose credential list answers `list`.
fn listing_rule(list: Answer) -> impl Fn(u16) -> Answer + Send + 'static {
    move |opcode| match opcode {
        8 => Answer::Ok(principal_bytes("TEST.RSKRB5", "alice")),
        13_001 => list.clone(),
        9 => Answer::Ok(Vec::new()),
        22 => Answer::Ok(0_i32.to_be_bytes().to_vec()),
        _ => Answer::Status(OTHER),
    }
}

/// The three unsupported statuses, in the body and (for one) the transport, make a
/// load fall back to the UUID list; no other status does.
#[test]
fn only_unsupported_statuses_fall_back_to_the_uuid_list() -> Result<(), TestError> {
    for answer in [
        Answer::Status(CC_IO),
        Answer::Status(CC_NOSUPP),
        Answer::Status(FCC_INTERNAL),
        Answer::Transport(FCC_INTERNAL),
    ] {
        let (daemon, seen) = serve("fallback", listing_rule(answer))?;
        let cache = store(daemon.path())?.resolve("0:1")?;
        assert_eq!(cache.load()?.credentials().len(), 0);
        assert!(opcodes(&seen).contains(&9), "the UUID list was asked");
    }
    let (daemon, seen) = serve("no-fallback", listing_rule(Answer::Status(OTHER)))?;
    let cache = store(daemon.path())?.resolve("0:1")?;
    let outcome = cache.load();
    assert!(
        matches!(
            outcome,
            Err(CcacheError::Kcm(Kcm::Daemon {
                code: OTHER,
                opcode: _
            }))
        ),
        "{:?}",
        outcome.err()
    );
    assert!(
        !opcodes(&seen).contains(&9),
        "no fallback for an ordinary refusal"
    );
    Ok(())
}

/// A credential list of exactly 0x4000 UUIDs is read; one more is refused.
#[test]
fn the_credential_uuid_count_is_bounded_inclusively() -> Result<(), TestError> {
    for (count, refused) in [(0x4000_usize, false), (0x4001, true)] {
        let rule = move |opcode: u16| match opcode {
            8 => Answer::Ok(principal_bytes("TEST.RSKRB5", "alice")),
            13_001 => Answer::Status(CC_NOSUPP),
            9 => Answer::Ok(vec![0_u8; count * 16]),
            _ => Answer::Status(OTHER),
        };
        let (daemon, _seen) = serve("uuid-count", rule)?;
        let outcome = store(daemon.path())?.resolve("0:1")?.load();
        let too_many = matches!(
            outcome,
            Err(CcacheError::Kcm(Kcm::TooManyEntries { limit: 0x4000 }))
        );
        assert_eq!(too_many, refused, "{count}: {:?}", outcome.err());
    }
    Ok(())
}

/// A cache list of exactly 0x4000 UUIDs is read; one more is refused.
#[test]
fn the_cache_uuid_count_is_bounded_inclusively() -> Result<(), TestError> {
    for (count, refused) in [(0x4000_usize, false), (0x4001, true)] {
        let rule = move |opcode: u16| match opcode {
            18 => Answer::Ok(vec![0_u8; count * 16]),
            _ => Answer::Status(OTHER),
        };
        let (daemon, _seen) = serve("cache-count", rule)?;
        let outcome = store(daemon.path())?.collection("")?.caches();
        let too_many = matches!(
            outcome,
            Err(CcacheError::Kcm(Kcm::TooManyEntries { limit: 0x4000 }))
        );
        assert_eq!(too_many, refused, "{count}");
    }
    Ok(())
}

/// A missing default cache is "not found" for each of the three missing statuses.
#[test]
fn each_missing_status_means_no_primary_cache() -> Result<(), TestError> {
    for code in [FCC_NOFILE, CC_NOTFOUND, CC_END] {
        let (daemon, _seen) = serve("missing", move |_opcode| Answer::Status(code))?;
        let outcome = store(daemon.path())?.collection("")?.primary();
        assert!(
            matches!(outcome, Err(CcacheError::CacheNotFound { name: _ })),
            "{code}: {:?}",
            outcome.err()
        );
    }
    let (daemon, _seen) = serve("refused", |_opcode| Answer::Status(OTHER))?;
    let outcome = store(daemon.path())?.collection("")?.primary();
    assert!(matches!(
        outcome,
        Err(CcacheError::Kcm(Kcm::Daemon {
            code: OTHER,
            opcode: _
        }))
    ));
    Ok(())
}

/// Enumeration: a missing list is empty, another failure is an error, a vanished
/// cache is skipped and another failure of a lookup is an error.
#[test]
fn cache_enumeration_separates_missing_from_failing() -> Result<(), TestError> {
    // The list itself is missing: an empty collection.
    let (missing_daemon, _missing_seen) = serve("list-missing", |_opcode| Answer::Status(CC_END))?;
    assert_eq!(
        store(missing_daemon.path())?
            .collection("")?
            .caches()?
            .count(),
        0
    );
    // The list fails: an error.
    let (failing_daemon, _failing_seen) = serve("list-fails", |_opcode| Answer::Status(OTHER))?;
    let failed = store(failing_daemon.path())?.collection("")?.caches();
    assert!(matches!(
        &failed,
        Err(CcacheError::Kcm(Kcm::Daemon {
            code: OTHER,
            opcode: _
        }))
    ));
    // Two UUIDs; the lookup of the first is missing, the second names a cache.
    for (lookup, expected) in [
        (Answer::Status(CC_END), Some(1_usize)),
        (Answer::Status(OTHER), None),
    ] {
        let first_lookup = AtomicBool::new(true);
        let rule = move |opcode: u16| match opcode {
            18 => Answer::Ok(vec![7_u8; 32]),
            19 => {
                if first_lookup.swap(false, Ordering::SeqCst) {
                    lookup.clone()
                } else {
                    Answer::Ok(b"0:9\0".to_vec())
                }
            }
            _ => Answer::Status(OTHER),
        };
        let (lookup_daemon, _lookup_seen) = serve("lookups", rule)?;
        let listed = store(lookup_daemon.path())?.collection("")?.caches();
        match (listed, expected) {
            (Ok(cursor), Some(count)) => assert_eq!(cursor.count(), count),
            (
                Err(CcacheError::Kcm(Kcm::Daemon {
                    code: OTHER,
                    opcode: _,
                })),
                None,
            ) => {}
            (other, _) => return Err(format!("{:?}", other.err()).into()),
        }
    }
    Ok(())
}

/// A refused `REPLACE` is the answer: only an unsupported or missing one is retried
/// as initialize and store.
#[test]
fn a_refused_replace_is_not_retried_as_initialize() -> Result<(), TestError> {
    let (daemon, seen) = serve("replace", |opcode| match opcode {
        13_002 => Answer::Status(OTHER),
        _ => Answer::Ok(Vec::new()),
    })?;
    let cache = store(daemon.path())?.resolve("0:1")?;
    let outcome = cache.replace(&CCache::new(Principal::new(
        "TEST.RSKRB5",
        1,
        vec!["alice".to_owned()],
    )));
    assert!(
        matches!(
            outcome,
            Err(CcacheError::Kcm(Kcm::Daemon {
                code: OTHER,
                opcode: _
            }))
        ),
        "{:?}",
        outcome.err()
    );
    assert!(
        !opcodes(&seen).contains(&4),
        "no initialize after a refusal"
    );
    Ok(())
}

/// A credential of `client` for `service`.
fn credential(client: &Principal, service: &str, tag: u8) -> Credential {
    let mut times = CredentialTimes::default();
    times.auth_time = 1000;
    times.end_time = 2_000_000_000;
    Credential::new(
        client.clone(),
        Principal::new(
            "TEST.RSKRB5",
            1,
            vec![service.to_owned(), "TEST.RSKRB5".to_owned()],
        ),
        EncryptionKey::new(18, vec![tag; 32]),
        times,
        [0x40, 0, 0, 0],
        vec![tag; 24].into(),
    )
}

/// A new server is stored with `STORE`; only a replaced one rewrites the cache; removing
/// an absent server writes nothing.
#[test]
fn store_and_remove_send_the_minimal_opcodes() -> Result<(), TestError> {
    let fake = Fake::start(Features {
        replace: true,
        cred_list: true,
    })?;
    let cache = store(fake.path())?.resolve("0:1")?;
    let alice = Principal::new("TEST.RSKRB5", 1, vec!["alice".to_owned()]);
    cache.initialize(&alice)?;
    cache.store(credential(&alice, "krbtgt", 1))?;
    let before_append = fake.seen().len();
    // Same client, another server: appended with STORE (6), no REPLACE (13002).
    cache.store(credential(&alice, "host", 2))?;
    let appended: Vec<u16> = fake.seen().split_at(before_append).1.to_vec();
    assert!(
        appended.contains(&6) && !appended.contains(&13_002),
        "{appended:?}"
    );
    assert_eq!(cache.load()?.credentials().len(), 2);
    // Removing a server the cache does not hold changes nothing and sends no REPLACE.
    let before_remove = fake.seen().len();
    let absent = Principal::new(
        "TEST.RSKRB5",
        1,
        vec!["absent".to_owned(), "TEST.RSKRB5".to_owned()],
    );
    assert_eq!(cache.remove(&absent)?, 0);
    assert!(!fake.seen().split_at(before_remove).1.contains(&13_002));
    Ok(())
}

/// The wire limits and the UUID rendering.
#[test]
fn wire_limits_and_uuid_debug_are_exact() -> Result<(), TestError> {
    assert_eq!(MAX_REPLY_SIZE, 0x00A0_0000);
    assert_eq!(MAX_REQUEST_SIZE, 0x00A0_0000);
    let bytes: [u8; 16] = (0_u8..16)
        .collect::<Vec<u8>>()
        .try_into()
        .map_err(|_wrong| "sixteen bytes")?;
    assert_eq!(
        format!("{:?}", Uuid::new(bytes)),
        "Uuid(000102030405060708090a0b0c0d0e0f)"
    );
    Ok(())
}

/// The debug rendering of a cache handle names its session.
#[test]
fn a_cache_handle_debug_names_its_session() -> Result<(), Box<dyn StdError>> {
    let fake = Fake::start(Features {
        replace: true,
        cred_list: true,
    })?;
    let cache = store(fake.path())?.resolve("0:1")?;
    let shown = format!("{cache:?}");
    assert!(shown.contains("Session"), "{shown}");
    Ok(())
}

/// The Tokio client: its reply limit and its broken flag.
#[cfg(feature = "tokio")]
mod tokio_limits {
    use core::time::Duration;

    use rskrb5_ng::{
        ccache::kcm::{async_client::Client, wire::calls},
        error::Kcm as Error,
    };
    use tokio::{
        io::{AsyncWriteExt as _, duplex},
        time::timeout,
    };

    use super::{MAX_REPLY_SIZE, TestError};

    /// How long a call may take before the test fails instead of waiting.
    const BOUND: Duration = Duration::from_secs(5);

    /// A reply longer than a lowered limit is refused, and a limit above the maximum is lowered.
    #[tokio::test]
    async fn the_reply_limit_is_lowered_never_raised() -> Result<(), TestError> {
        let (mut daemon, near) = duplex(64);
        daemon.write_all(&1025_u32.to_be_bytes()).await?;
        let mut client = Client::new(near).with_reply_limit(1024);
        // Bounded, so that a limit that is too high fails here instead of waiting for a body.
        let lowered = timeout(BOUND, client.call(&calls::get_default_cache())).await;
        assert!(
            matches!(
                lowered,
                Ok(Err(Error::ReplyTooBig {
                    length: 1025,
                    limit: 1024
                }))
            ),
            "{lowered:?}"
        );
        let announced = u32::try_from(MAX_REPLY_SIZE)?.saturating_add(1);
        let (mut huge_daemon, huge_near) = duplex(64);
        huge_daemon.write_all(&announced.to_be_bytes()).await?;
        let mut unlimited = Client::new(huge_near).with_reply_limit(usize::MAX);
        let capped = timeout(BOUND, unlimited.call(&calls::get_default_cache())).await;
        assert!(
            matches!(capped, Ok(Err(Error::ReplyTooBig { length: _, limit })) if limit == MAX_REPLY_SIZE),
            "{capped:?}"
        );
        Ok(())
    }

    /// A call that succeeds leaves the client usable.
    #[tokio::test]
    async fn a_good_call_does_not_break_the_client() -> Result<(), TestError> {
        let (mut daemon, near) = duplex(64);
        daemon
            .write_all(&[0_u8, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, b'0', b':', b'4', 0])
            .await?;
        let mut client = Client::new(near);
        assert_eq!(
            client.call(&calls::get_default_cache()).await?.as_str(),
            "0:4"
        );
        assert!(!client.is_broken());
        Ok(())
    }
}

/// Only a broken pipe on an idle connection is retried: a write that times out
/// is the answer, and the request is not sent again on a new connection.
#[test]
fn a_write_timeout_is_not_retried_on_a_new_connection() -> Result<(), TestError> {
    use core::time::Duration;
    use std::{sync::mpsc, thread};

    use rskrb5_ng::error::KcmStage;

    let (release, held) = mpsc::channel::<()>();
    // The first connection is accepted and then left unread by a holder thread, so
    // that the daemon accepts a second connection should the client open one.
    let stalled: Script = Box::new(move |stream| {
        let kept = stream.try_clone()?;
        drop(thread::spawn(move || {
            let _released: Result<(), mpsc::RecvError> = held.recv();
            drop(kept);
        }));
        Ok(())
    });
    let serving: Script = Box::new(|stream| {
        skip_request(stream)?;
        ok(stream, &[])
    });
    let daemon = Scripted::start("write-timeout", vec![stalled, serving])?;
    let store = store(daemon.path())?.with_timeout(Duration::from_millis(150));
    let alice = Principal::new("TEST.RSKRB5", 1, vec!["alice".to_owned()]);
    let mut big = CCache::new(alice.clone());
    big.credentials_mut().push(Credential::new(
        alice,
        Principal::new(
            "TEST.RSKRB5",
            2,
            vec!["krbtgt".to_owned(), "TEST.RSKRB5".to_owned()],
        ),
        EncryptionKey::new(18, vec![1; 32]),
        CredentialTimes::default(),
        [0; 4],
        vec![7; 0x0040_0000].into(),
    ));
    let outcome = store.resolve("0:1")?.replace(&big);
    assert!(
        matches!(
            &outcome,
            Err(CcacheError::Kcm(Kcm::Io { stage: KcmStage::Write, source })) if source.kind() == io::ErrorKind::TimedOut
        ),
        "{:?}",
        outcome.err()
    );
    release.send(())?;
    drop(daemon);
    Ok(())
}
