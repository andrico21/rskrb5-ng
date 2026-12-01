//! Initialization, replacement and the collection's name and switch against
//! the in-memory LSA.

use core::error::Error as StdError;

use rskrb5_ng::ccache::{CCache, Principal, stores::CredentialStore as _};

use super::{Error, REALM, credential, platform, server, store};
use crate::error::Platform;

/// Initializing a principal purges exactly the tickets of that client in
/// that realm (`krb5_lcc_initialize`).
#[test]
#[cfg_attr(
    miri,
    ignore = "KRB-CRED encoding reaches bitvec 1.1.1 through rasn, whose Miri findings are third-party"
)]
fn initialize_purges_one_client() -> Result<(), Box<dyn StdError>> {
    // Given tickets of alice and bob in the fixture realm and of alice in
    // another realm.
    let (writable, memory) = store(true);
    let cache = writable.resolve("")?;
    let alice = Principal::new(REALM, 1, vec!["alice".to_owned()]);
    for client in [
        alice.clone(),
        Principal::new(REALM, 1, vec!["bob".to_owned()]),
        Principal::new("OTHER.TEST", 1, vec!["alice".to_owned()]),
    ] {
        let mut ticket = credential(&[1; 32], 1000);
        ticket.set_client(client);
        cache.store(ticket)?;
    }
    // When alice of the fixture realm is initialized.
    cache.initialize(&alice)?;
    // Then bob's ticket and alice's ticket of the other realm are left.
    let clients: Vec<(String, Vec<String>)> = memory
        .tickets()
        .iter()
        .map(|ticket| {
            (
                ticket.client().realm.clone(),
                ticket.client().components.clone(),
            )
        })
        .collect();
    assert_eq!(
        clients,
        [
            (REALM.to_owned(), vec!["bob".to_owned()]),
            ("OTHER.TEST".to_owned(), vec!["alice".to_owned()])
        ]
    );
    Ok(())
}

/// A read-only store refuses a replacement and changes nothing.
#[test]
fn replace_needs_authorization() -> Result<(), Box<dyn StdError>> {
    // Given a read-only store.
    let (read_only, memory) = store(false);
    // When a cache replacement is asked.
    let refused = read_only
        .resolve("")?
        .replace(&CCache::new(server()))
        .err()
        .ok_or("replaced")?;
    // Then it is the typed authorization error and the LSA is untouched.
    assert_eq!(
        platform(&refused),
        Some(Platform::MutationNotAuthorized {
            cache_type: "MSLSA"
        })
    );
    assert!(memory.tickets().is_empty(), "the LSA was not changed");
    Ok(())
}

/// The collection carries its cache's name and switches only to that cache.
#[test]
fn collection_name_and_switch() -> Result<(), Box<dyn StdError>> {
    // Given the collection of the `MSLSA:` cache and a handle of another name.
    let (read_only, _memory) = store(false);
    let collection = read_only.collection("")?;
    let foreign = read_only.resolve("elsewhere")?;
    // When it is switched to the other handle and to its own cache.
    let refused = collection
        .switch(foreign.as_ref())
        .err()
        .ok_or("switched to another cache")?;
    collection.switch(collection.primary()?.as_ref())?;
    // Then only its own cache is accepted, and the refusal names both.
    assert_eq!(collection.name(), "MSLSA:");
    assert!(
        matches!(
            &refused,
            Error::OutsideCollection { name, collection: owner }
                if name == "MSLSA:elsewhere" && owner == "MSLSA:"
        ),
        "{refused}"
    );
    Ok(())
}
