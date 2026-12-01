//! Survivor-driven keyring tests (todo 29).
//!
//! The store's type name, removal by server and the one-cache collection.
//!
//! Every cache goes through [`Scratch`], which destroys it when its test ends, by a panic
//! too: the user's key quota (200 keys, `/proc/sys/kernel/keys/maxkeys`) is shared by all
//! the tests of this binary and by every other run of it, and the kernel frees the keys of
//! a process only a moment after it exits.

extern crate alloc;

use alloc::collections::BTreeSet;
use core::time::Duration;
use std::{
    fs, process,
    sync::mpsc,
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use rskrb5_ng::ccache::{
    file_store,
    keyring::Keyring,
    stores::{CacheVersion, CredentialStore as _},
};

use crate::support::{Scratch, TestError, available, credential, open, principal};

/// The built-in store reports the MIT type name.
#[test]
fn the_keyring_store_reports_its_type() {
    assert_eq!(Keyring::new().cache_type(), "KEYRING");
}

/// Removal drops only the named server; the other credentials stay.
#[test]
fn removal_keeps_the_other_servers() -> Result<(), TestError> {
    if !available("removal_keeps_the_other_servers")? {
        return Ok(());
    }
    let cache = Scratch::new(open("process:rskrb5ng-mutants-remove")?);
    cache.initialize(&principal("alice"))?;
    cache.store(credential("krbtgt/EXAMPLE.COM", b"tgt".to_vec()))?;
    cache.store(credential("host/a.example.com", b"a".to_vec()))?;
    cache.store(credential("host/b.example.com", b"b".to_vec()))?;
    assert_eq!(cache.remove(&principal("host/a.example.com"))?, 1);
    let left = cache.load()?;
    assert_eq!(left.credentials().len(), 2);
    assert!(left.get_entry(&["krbtgt", "EXAMPLE.COM"]).is_some());
    assert!(left.get_entry(&["host", "b.example.com"]).is_some());
    assert!(left.get_entry(&["host", "a.example.com"]).is_none());
    Ok(())
}

/// A collection of one named cache lists it, accepts a switch to itself and
/// refuses a switch to any other cache.
#[test]
fn a_single_cache_collection_switches_only_to_itself() -> Result<(), TestError> {
    if !available("a_single_cache_collection_switches_only_to_itself")? {
        return Ok(());
    }
    let name = "KEYRING:process:rskrb5ng-mutants-single:first";
    let collection = file_store::collection(name, CacheVersion::V4)?;
    let first = Scratch::new(collection.primary()?);
    first.initialize(&principal("alice"))?;
    let other = Scratch::new(open("process:rskrb5ng-mutants-single:second")?);
    other.initialize(&principal("bob"))?;
    collection.switch(&*first)?;
    assert!(
        collection.switch(&*other).is_err(),
        "a cache of another name is outside the collection"
    );
    Ok(())
}

/// The cache keyring's expiry column of `/proc/keys`: `None` when the keyring is
/// not listed, else the text the kernel prints (`perm` for a key that never
/// expires).
fn expiry_of(description: &str) -> Result<Option<String>, TestError> {
    Ok(fs::read_to_string("/proc/keys")?
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|fields| {
            fields
                .get(8)
                .is_some_and(|field| field.strip_suffix(':') == Some(description))
        })
        .and_then(|fields| fields.get(3).map(|column| (*column).to_owned())))
}

/// The most attempts the test makes to store a credential within one clock second; an
/// attempt takes milliseconds, so one second change per attempt is already rare.
const ATTEMPTS: u8 = 10;

/// The seconds since the epoch.
fn now_secs() -> Result<u32, TestError> {
    Ok(u32::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?)
}

/// Initializing a cache again drops the credentials it held.
#[test]
fn initializing_again_clears_the_cache() -> Result<(), TestError> {
    if !available("initializing_again_clears_the_cache")? {
        return Ok(());
    }
    let cache = Scratch::new(open("process:rskrb5ng-mutants-reinit")?);
    cache.initialize(&principal("alice"))?;
    cache.store(credential("host/a.example.com", b"a".to_vec()))?;
    assert_eq!(cache.load()?.credentials().len(), 1);
    cache.initialize(&principal("bob"))?;
    assert_eq!(cache.load()?.credentials(), []);
    Ok(())
}

/// A stored credential that ends in the future gives its cache keyring a
/// kernel expiry.
#[test]
fn a_cache_with_a_live_credential_expires_in_the_kernel() -> Result<(), TestError> {
    if !available("a_cache_with_a_live_credential_expires_in_the_kernel")? {
        return Ok(());
    }
    let subsidiary = format!("rskrb5ng-mutants-expiry-{}", process::id());
    let cache = Scratch::new(open(&format!("process:{subsidiary}"))?);
    cache.initialize(&principal("alice"))?;
    assert_eq!(expiry_of(&subsidiary)?.as_deref(), Some("perm"));
    cache.store(credential("host/a.example.com", b"a".to_vec()))?;
    let expiry = expiry_of(&subsidiary)?.ok_or("the cache keyring is listed")?;
    assert_ne!(expiry, "perm");
    Ok(())
}

/// A cache whose last credential ends in the current second lingers one
/// second instead of living forever.
///
/// The credential's end must be the second the store reads the clock in, so an attempt
/// counts only when the clock shows that second again after the store; the kernel
/// reads its own clock between the two. Each attempt has a cache of its own: a cache
/// that already lingers can expire between its initialization and the store into it.
#[test]
fn a_cache_whose_credentials_ended_now_still_expires() -> Result<(), TestError> {
    if !available("a_cache_whose_credentials_ended_now_still_expires")? {
        return Ok(());
    }
    for attempt in 0..ATTEMPTS {
        let subsidiary = format!("rskrb5ng-mutants-ended-{}-{attempt}", process::id());
        let cache = Scratch::new(open(&format!("process:{subsidiary}"))?);
        cache.initialize(&principal("alice"))?;
        let end = now_secs()?;
        let mut ended = credential("host/a.example.com", b"a".to_vec());
        ended.times_mut().end_time = end;
        cache.store(ended)?;
        if now_secs()? == end {
            assert_ne!(expiry_of(&subsidiary)?.as_deref(), Some("perm"));
            return Ok(());
        }
    }
    Err(format!("the clock second changed during each of {ATTEMPTS} attempts").into())
}

/// New unique caches are named with the prefix and eight letters or digits, drawn from
/// the whole alphabet, and the names are found without looping.
///
/// Keeping the wrong side of the byte rejection leaves 7 byte values, so at most 7
/// distinct letters; 48 draws from 62 characters show 7 or fewer with a probability
/// below 1e-30.
#[test]
fn a_new_unique_cache_gets_eight_random_characters() -> Result<(), TestError> {
    if !available("a_new_unique_cache_gets_eight_random_characters")? {
        return Ok(());
    }
    let (sender, receiver) = mpsc::channel();
    drop(thread::spawn(move || {
        let named = (|| -> Result<Vec<String>, TestError> {
            let collection = file_store::collection(
                "KEYRING:process:rskrb5ng-mutants-unique",
                CacheVersion::V4,
            )?;
            let mut names = Vec::new();
            // Each name reserves a keyring until it is destroyed, so every draw is destroyed
            // at once, and six names are enough: each key counts against the user's quota of
            // 200 until the kernel reclaims it.
            for _draw in 0..6_u8 {
                names.push(Scratch::new(collection.new_unique()?).name());
            }
            Ok(names)
        })();
        drop(sender.send(named.map_err(|error| error.to_string())));
    }));
    let names = receiver
        .recv_timeout(Duration::from_secs(5))
        .map_err(|_unfinished| "the unique names were not found within 5 s")??;
    let mut letters = BTreeSet::new();
    for name in &names {
        let random = name
            .rsplit(':')
            .next()
            .and_then(|last| last.strip_prefix("krb_ccache_"))
            .ok_or("a unique name has no krb_ccache_ prefix")?;
        assert_eq!(random.len(), 8, "{name}");
        assert!(random.chars().all(|letter| letter.is_ascii_alphanumeric()));
        letters.extend(random.chars());
    }
    assert!(
        letters.len() > 7,
        "48 draws from 62 characters used only {letters:?}"
    );
    Ok(())
}
