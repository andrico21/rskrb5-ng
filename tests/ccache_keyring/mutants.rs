//! Survivor-driven keyring tests (todo 29).
//!
//! The store's type name, removal by server and the one-cache collection.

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

use crate::support::{TestError, available, credential, open, principal};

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
    let cache = open("process:rskrb5ng-mutants-remove")?;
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
    cache.destroy()?;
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
    let first = collection.primary()?;
    first.initialize(&principal("alice"))?;
    let other = open("process:rskrb5ng-mutants-single:second")?;
    other.initialize(&principal("bob"))?;
    collection.switch(first.as_ref())?;
    assert!(
        collection.switch(other.as_ref()).is_err(),
        "a cache of another name is outside the collection"
    );
    first.destroy()?;
    other.destroy()?;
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
    let cache = open("process:rskrb5ng-mutants-reinit")?;
    cache.initialize(&principal("alice"))?;
    cache.store(credential("host/a.example.com", b"a".to_vec()))?;
    assert_eq!(cache.load()?.credentials().len(), 1);
    cache.initialize(&principal("bob"))?;
    assert_eq!(cache.load()?.credentials(), []);
    cache.destroy()?;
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
    let cache = open(&format!("process:{subsidiary}"))?;
    cache.initialize(&principal("alice"))?;
    assert_eq!(expiry_of(&subsidiary)?.as_deref(), Some("perm"));
    cache.store(credential("host/a.example.com", b"a".to_vec()))?;
    let expiry = expiry_of(&subsidiary)?.ok_or("the cache keyring is listed")?;
    assert_ne!(expiry, "perm");
    cache.destroy()?;
    Ok(())
}

/// A cache whose last credential ends in the current second lingers one
/// second instead of living forever.
#[test]
fn a_cache_whose_credentials_ended_now_still_expires() -> Result<(), TestError> {
    if !available("a_cache_whose_credentials_ended_now_still_expires")? {
        return Ok(());
    }
    let subsidiary = format!("rskrb5ng-mutants-ended-{}", process::id());
    let cache = open(&format!("process:{subsidiary}"))?;
    for _attempt in 0..3_u8 {
        cache.initialize(&principal("alice"))?;
        let end = now_secs()?;
        let mut ended = credential("host/a.example.com", b"a".to_vec());
        ended.times_mut().end_time = end;
        cache.store(ended)?;
        if now_secs()? != end {
            continue;
        }
        assert_ne!(expiry_of(&subsidiary)?.as_deref(), Some("perm"));
        break;
    }
    cache.destroy()?;
    Ok(())
}

/// New unique caches are named with the prefix and eight letters or digits, drawn from
/// the whole alphabet, and the names are found without looping.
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
            // Each name reserves one key of the process keyring until the process ends; the
            // user's key quota is 200 and the other tests of this binary share it.
            for _draw in 0..24_u8 {
                names.push(collection.new_unique()?.name());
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
        "192 draws from 62 characters used only {letters:?}"
    );
    Ok(())
}
