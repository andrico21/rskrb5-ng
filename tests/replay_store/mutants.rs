//! Survivor-driven replay store tests (todo 29).
//!
//! The tag of a ciphertext, the skew ceiling, name-type-blind keys and a FIFO.

use alloc::sync::Arc;
use core::time::Duration;
use std::{path::PathBuf, time::UNIX_EPOCH};

use rskrb5_ng::{
    error::Replay as Error,
    replay::{
        Admission, Evidence, File2ReplayStore, MemoryReplayStore, Presentation, Store as _, Tag,
    },
    service::Principal,
};

use super::support::{MemoryFs, evidence, tag_of};
use crate::context::TestError;

/// The hash seed of the file model: bytes 0 to 15.
const SEED: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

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

    use super::support::TempDir;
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

/// The record pair a tag hashes to in the first table, as `(offset, stamp-of-first)`.
fn first_table_offset(index: u32) -> Result<usize, TestError> {
    let seeded = MemoryFs::with_bytes(&SEED);
    let store =
        File2ReplayStore::new(PathBuf::from("memory")).with_file_system(Arc::new(seeded.clone()));
    assert_eq!(store.admit(&evidence(index, 1_000_000)?)?, Admission::Fresh);
    let bytes = seeded.bytes()?;
    let (_, body) = bytes.split_at(16);
    let (slots, _tail) = body.as_chunks::<16>();
    let slot = slots
        .iter()
        .position(|record| record.get(12..).is_some_and(|stamp| stamp != [0, 0, 0, 0]))
        .ok_or("the tag was stored")?;
    Ok(slot.saturating_mul(16).saturating_add(16))
}

/// A pair whose first slot is empty and whose second is held takes the tag at once,
/// without walking on to the later tables (MIT `rc_file2.c` `store`).
#[test]
fn an_empty_first_slot_of_a_held_pair_is_used_at_once() -> Result<(), TestError> {
    let offset = first_table_offset(7)?;
    // A file whose first-table pair for the tag is held by two other tags.
    let mut crafted = SEED.to_vec();
    crafted.resize(offset.saturating_add(32), 0);
    for (slot, mark) in [(0_usize, 0xAA_u8), (16, 0xBB)] {
        let start = offset.saturating_add(slot);
        let record = crafted
            .get_mut(start..start.saturating_add(16))
            .ok_or("the pair fits")?;
        let (tag, stamp) = record.split_at_mut(12);
        tag.fill(mark);
        stamp.copy_from_slice(&1_000_000_u32.to_be_bytes());
    }
    // The tag goes to a later table, since the first-table pair is full.
    let first = MemoryFs::with_bytes(&crafted);
    let store =
        File2ReplayStore::new(PathBuf::from("memory")).with_file_system(Arc::new(first.clone()));
    assert_eq!(store.admit(&evidence(7, 1_000_000)?)?, Admission::Fresh);
    assert_eq!(store.admit(&evidence(7, 1_000_000)?)?, Admission::Replayed);
    // The first slot of the pair is emptied; the second stays held.
    let mut emptied = first.bytes()?;
    emptied
        .get_mut(offset..offset.saturating_add(16))
        .ok_or("the first slot exists")?
        .fill(0);
    let second = MemoryFs::with_bytes(&emptied);
    let again =
        File2ReplayStore::new(PathBuf::from("memory")).with_file_system(Arc::new(second.clone()));
    assert_eq!(
        again.admit(&evidence(7, 1_000_000)?)?,
        Admission::Fresh,
        "the empty first slot is taken before any later table is read"
    );
    let after = second.bytes()?;
    assert_eq!(
        after.get(offset..offset.saturating_add(12)),
        Some(tag_of(7).as_bytes().as_slice())
    );
    Ok(())
}

/// A tag whose pair lies beyond the end of the file is taken after one read of that pair: the
/// walk does not go on through tables the file cannot hold (MIT `rc_file2.c` `store`).
#[test]
fn a_pair_beyond_the_end_of_the_file_is_taken_after_one_read() -> Result<(), TestError> {
    // Given a file that holds only its seed.
    let seeded = MemoryFs::with_bytes(&SEED);
    let store =
        File2ReplayStore::new(PathBuf::from("memory")).with_file_system(Arc::new(seeded.clone()));
    // When a first tag is admitted.
    assert_eq!(store.admit(&evidence(7, 1_000_000)?)?, Admission::Fresh);
    // Then the file was read twice: its seed, and the pair of the first table.
    assert_eq!(seeded.reads()?, 2);
    Ok(())
}
