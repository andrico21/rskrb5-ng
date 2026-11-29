//! Survivor-driven replay store tests (todo 29).
//!
//! The tag of a ciphertext, the skew ceiling, name-type-blind keys and a FIFO.

use core::time::Duration;
use std::time::UNIX_EPOCH;

use rskrb5_ng::{
    error::Replay as Error,
    replay::{Admission, Evidence, MemoryReplayStore, Presentation, Store as _, Tag},
    service::Principal,
};

use super::support::tag_of;
use crate::context::TestError;

/// The tag is the checksum at the end of the ciphertext, not its head.
#[test]
fn the_tag_is_the_trailing_checksum() -> Result<(), TestError> {
    let ciphertext: Vec<u8> = (0_u8..20).collect();
    let tail = Tag::from_checksum(ciphertext.get(8..).ok_or("the ciphertext has a tail")?);
    assert_eq!(Tag::from_ciphertext(&ciphertext, 12), Some(tail));
    assert_eq!(Tag::from_ciphertext(&ciphertext, 21), None);
    // aes256-cts-hmac-sha1-96 carries a 12-byte checksum.
    assert_eq!(Tag::from_authenticator(18, &ciphertext), tail);
    Ok(())
}

/// The memory store refuses a validator whose skew exceeds its ceiling.
#[test]
fn the_memory_store_enforces_its_skew_ceiling() -> Result<(), Error> {
    let store = MemoryReplayStore::new();
    store.ensure_skew(Duration::from_secs(1))?;
    assert!(matches!(
        store.ensure_skew(Duration::from_hours(24)),
        Err(Error::SkewExceeded {
            maximum: _,
            requested: _
        })
    ));
    Ok(())
}

/// The memory key ignores the name types of the service and the client.
#[test]
fn the_memory_key_ignores_name_types() -> Result<(), TestError> {
    let store = MemoryReplayStore::new();
    let at = UNIX_EPOCH + Duration::from_secs(1_000_000);
    let presented = |service_type: i32, client_type: i32| {
        let presentation = Presentation::new(
            Principal::new(
                "EXAMPLE.TEST".to_owned(),
                service_type,
                vec!["HTTP".to_owned()],
            ),
            Principal::new(
                "EXAMPLE.TEST".to_owned(),
                client_type,
                vec!["alice".to_owned()],
            ),
            1_000_000,
            7,
        );
        Evidence::new(tag_of(1), [1; 32], presentation).with_window(at, Duration::from_mins(5))
    };
    assert_eq!(store.admit(&presented(1_i32, 1_i32))?, Admission::Fresh);
    // Same key, other name types: the same authenticator, with another digest to
    // show that the key (not the digest) recognises it.
    for (service_type, client_type) in [(3_i32, 1_i32), (1_i32, 10_i32), (2_i32, 2_i32)] {
        let mut again = presented(service_type, client_type);
        again.digest = [2; 32];
        assert_eq!(
            store.admit(&again)?,
            Admission::Replayed,
            "{service_type} {client_type}"
        );
    }
    Ok(())
}

/// `dfl:` refuses a cache file that is a FIFO (a non-regular file, not a symlink).
#[cfg(unix)]
#[test]
fn dfl_refuses_a_fifo_cache_file() -> Result<(), TestError> {
    use std::{fs, os::unix::fs::MetadataExt as _, process::Command};

    use rskrb5_ng::replay::File2ReplayStore;

    use super::support::{TempDir, evidence};
    use crate::env::{in_child, run_in_child};

    const NAME: &str = "replay_store::mutants::dfl_refuses_a_fifo_cache_file";
    if !in_child(NAME) {
        let directory = TempDir::new("dfl-fifo")?;
        let probe = directory.path().join("owner-probe");
        fs::write(&probe, b"")?;
        let uid = fs::metadata(&probe)?.uid();
        fs::remove_file(&probe)?;
        let fifo = directory.path().join(format!("krb5_{uid}.rcache2"));
        let made = Command::new("mkfifo").arg(&fifo).status()?;
        assert!(made.success(), "mkfifo");
        run_in_child(
            NAME,
            &[("KRB5RCACHEDIR", Some(directory.path().as_os_str()))],
        );
        return Ok(());
    }
    let outcome = File2ReplayStore::dfl()?.admit(&evidence(1, 1_000_000)?);
    assert!(
        matches!(outcome, Err(Error::UnsafeFile { path: _, reason: _ })),
        "{outcome:?}"
    );
    Ok(())
}

/// The validator reports the replay store it was given.
#[test]
fn the_validator_reports_its_replay_store() -> Result<(), TestError> {
    use alloc::sync::Arc;

    use rskrb5_ng::{keytab::Keytab, service::Validator};

    let keytab = Keytab::new();
    assert!(Validator::new(&keytab).replay_store().is_none());
    let validator =
        Validator::new(&keytab).with_replay_store(Arc::new(MemoryReplayStore::new()))?;
    assert!(validator.replay_store().is_some());
    Ok(())
}
