//! Survivor-driven keyring tests (todo 29).
//!
//! The store's type name, removal by server and the one-cache collection.

use rskrb5_ng::ccache::{
    file_store,
    keyring::Keyring,
    stores::{CacheCollection as _, CacheVersion, CredentialStore as _},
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
