//! The `API:` store against the session's CCAPI with caches of its own: a
//! lifecycle, the collection and the typed refusals.
//!
//! Each test uses fresh cache names and destroys its caches. They switch the
//! session's default cache, so they run where the other CCAPI tests run: in
//! the macOS fixture job (`--ignored`, one thread).

use core::{
    error::Error as StdError,
    sync::atomic::{AtomicU32, Ordering},
};
use std::{
    process,
    time::{SystemTime, UNIX_EPOCH},
};

use rskrb5_ng::{
    ccache::{
        AuthorizationDataEntry, Credential, CredentialTimes, EncryptionKey, HostAddress, Principal,
        stores::{CacheHandle, CredentialStore as _},
    },
    error::Ccache as Error,
};

use crate::{error::Platform, macos::ApiStore};

/// The number of caches named so far by this process.
static NAMED: AtomicU32 = AtomicU32::new(0);

/// A fresh cache name in the UUID form CCAPI gives its caches.
fn fresh() -> Result<String, Box<dyn StdError>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.subsec_nanos();
    let serial = NAMED.fetch_add(1, Ordering::SeqCst);
    Ok(format!(
        "{:08X}-E29E-4{:03X}-8000-{:012X}",
        process::id(),
        serial & 0xfff,
        u64::from(nanos)
    ))
}

/// The platform failure inside a cache error.
fn platform(error: &Error) -> Option<Platform> {
    if let Error::Io(io) = error {
        io.get_ref()
            .and_then(|inner| inner.downcast_ref::<Platform>())
            .copied()
    } else {
        None
    }
}

/// The client of the test tickets.
fn alice() -> Principal {
    Principal::new("E.RSKRB5-NG.TEST", 1, vec!["alice".to_owned()])
}

/// A ticket of alice for `HTTP/host@realm` with key `key`.
///
/// Its flags (forwardable, renewable, pre-authent) are in the set Apple's
/// CCAPI keeps (`MITKerberosShim` `ccache.c`, `KRB5_CCAPI_TKT_FLG_*`), and
/// its server is NT-PRINCIPAL: the CCAPI text form carries no name type.
fn ticket(realm: &str, host: &str, key: u8) -> Credential {
    let mut times = CredentialTimes::default();
    times.auth_time = 1_000;
    times.start_time = 1_001;
    times.end_time = 2_000_000_000;
    times.renew_till = 2_000_000_001;
    Credential::new(
        alice(),
        Principal::new(realm, 1, vec!["HTTP".to_owned(), host.to_owned()]),
        EncryptionKey::new(18, vec![key; 32]),
        times,
        [0x40, 0xa0, 0, 0],
        vec![0x61, 0x03, 0x02, 0x01, key].into(),
    )
}

/// An initialized cache of alice named `name`.
fn cache(name: &str) -> Result<Box<dyn CacheHandle>, Error> {
    let handle = ApiStore.resolve(name)?;
    handle.initialize(&alice())?;
    Ok(handle)
}

/// The servers of `credentials`, sorted.
fn servers(credentials: &[Credential]) -> Vec<String> {
    let mut names: Vec<String> = credentials
        .iter()
        .map(|credential| {
            format!(
                "{}@{}",
                credential.server().components.join("/"),
                credential.server().realm
            )
        })
        .collect();
    names.sort();
    names
}

/// Tickets round-trip with every field Apple's CCAPI returns, and a removal
/// takes exactly the tickets of the server's realm and name.
///
/// The framework reads back neither `is_skey` nor authorization data
/// (`MITKerberosShim` `ccache.c`, `make_ccred_from_cred`).
#[test]
#[ignore = "needs the macOS CI session's CCAPI and switches its default cache"]
fn tickets_round_trip_and_removal_is_exact() -> Result<(), Box<dyn StdError>> {
    // Given a cache with a ticket carrying addresses, authorization data, a
    // second ticket and is_skey, and two plain tickets that share either the
    // realm or the name with it.
    let name = fresh()?;
    let handle = cache(&name)?;
    let full = ticket("E.RSKRB5-NG.TEST", "web", 1)
        .with_is_skey(true)
        .with_addresses(vec![HostAddress::new(2, vec![192, 0, 2, 7])])
        .with_auth_data(vec![AuthorizationDataEntry::new(1, vec![0x30, 0].into())])
        .with_second_ticket(vec![0x61, 0x01, 0x00].into());
    let other_realm = ticket("OTHER.RSKRB5-NG.TEST", "web", 2);
    let other_name = ticket("E.RSKRB5-NG.TEST", "other", 3);
    for credential in [&full, &other_realm, &other_name] {
        handle.store(credential.clone())?;
    }
    // When the cache is read, the full ticket's server removed, and the
    // cache read again.
    let loaded = handle.load()?;
    let removed = handle.remove(full.server())?;
    let left = handle.load()?;
    handle.destroy()?;
    // Then every ticket came back with the fields the framework keeps, and
    // the removal took one ticket: the one with both the realm and the name.
    let returned = full.with_is_skey(false).with_auth_data(Vec::new());
    assert_eq!(loaded.default_principal(), &alice());
    assert_eq!(loaded.credentials().len(), 3);
    for credential in [&returned, &other_realm, &other_name] {
        assert!(
            loaded.credentials().contains(credential),
            "{credential:?} not in {:?}",
            loaded.credentials()
        );
    }
    assert_eq!(removed, 1);
    assert_eq!(
        servers(left.credentials()),
        servers(&[other_realm, other_name])
    );
    Ok(())
}

/// The switched-to cache is the default, the primary and the first of the
/// collection; every cache is listed under its name; a new cache gets a
/// listed name, whose empty default principal cannot be read.
#[test]
#[ignore = "needs the macOS CI session's CCAPI and switches its default cache"]
fn collection_lists_switches_and_creates() -> Result<(), Box<dyn StdError>> {
    // Given two caches of alice.
    let (first, second) = (fresh()?, fresh()?);
    let (one, two) = (cache(&first)?, cache(&second)?);
    let collection = ApiStore.collection("")?;
    // When the collection switches to the first and to the second cache, is
    // listed, and makes a new cache.
    collection.switch(one.as_ref())?;
    collection.switch(two.as_ref())?;
    let primary = collection.primary()?.name();
    let default = ApiStore.resolve("")?.name();
    let names: Vec<String> = collection.caches()?.map(|handle| handle.name()).collect();
    let created = collection.new_unique()?;
    let created_name = created.name();
    let after: Vec<String> = collection.caches()?.map(|handle| handle.name()).collect();
    let blank = created
        .load()
        .err()
        .ok_or("read a cache without a principal")?;
    created.destroy()?;
    one.destroy()?;
    two.destroy()?;
    // Then the second cache leads, both are listed, and so is the new one.
    let second_name = format!("API:{second}");
    assert_eq!(
        (primary.as_str(), default.as_str()),
        (second_name.as_str(), second_name.as_str())
    );
    assert_eq!(names.first(), Some(&second_name));
    assert!(names.contains(&format!("API:{first}")), "{names:?}");
    assert!(created_name.len() > "API:".len(), "{created_name}");
    assert!(
        after.contains(&created_name),
        "{created_name} not in {after:?}"
    );
    assert_eq!(
        platform(&blank),
        Some(Platform::Ccapi { code: -1_i32 }),
        "{blank}"
    );
    Ok(())
}

/// A cache that does not exist is `CacheNotFound`; names with a NUL byte and
/// tickets CCAPI cannot carry or read back are the CCAPI failure -1.
#[test]
#[ignore = "needs the macOS CI session's CCAPI and switches its default cache"]
fn refusals_are_typed() -> Result<(), Box<dyn StdError>> {
    // Given a name never created, a name with a NUL byte, a ticket with a
    // negative enctype, and one whose client has an empty component.
    let absent = ApiStore.resolve(&fresh()?)?;
    let nul = ApiStore.resolve("rskrb5\0ng")?;
    let name = fresh()?;
    let handle = cache(&name)?;
    let negative = Credential::new(
        alice(),
        Principal::new(
            "E.RSKRB5-NG.TEST",
            2,
            vec!["HTTP".to_owned(), "neg".to_owned()],
        ),
        EncryptionKey::new(-1, vec![4; 32]),
        CredentialTimes::default(),
        [0; 4],
        vec![0x61, 0x01, 0x00].into(),
    );
    let mut empty_component = ticket("E.RSKRB5-NG.TEST", "web", 5);
    empty_component.set_client(Principal::new(
        "E.RSKRB5-NG.TEST",
        1,
        vec!["a".to_owned(), String::new()],
    ));
    // When they are read, initialized and stored.
    let not_found = absent.load().err().ok_or("loaded an absent cache")?;
    let nul_load = nul.load().err().ok_or("loaded a NUL name")?;
    let nul_initialize = nul.initialize(&alice()).err().ok_or("created a NUL name")?;
    let negative_store = handle
        .store(negative)
        .err()
        .ok_or("stored a negative enctype")?;
    handle.store(empty_component)?;
    let unreadable = handle.load().err().ok_or("read an empty component")?;
    handle.destroy()?;
    // Then each has its typed failure.
    assert!(
        matches!(not_found, Error::CacheNotFound { name: _ }),
        "{not_found}"
    );
    let minus_one = Some(Platform::Ccapi { code: -1_i32 });
    for (label, error) in [
        ("NUL load", &nul_load),
        ("NUL initialize", &nul_initialize),
        ("negative enctype", &negative_store),
        ("empty component", &unreadable),
    ] {
        assert_eq!(platform(error), minus_one, "{label}: {error}");
    }
    Ok(())
}

/// A ticket with `count` addresses.
fn addressed(count: usize) -> Result<Credential, Box<dyn StdError>> {
    let addresses = (0..count)
        .map(|index| {
            Ok(HostAddress::new(
                2,
                u32::try_from(index)?.to_be_bytes().to_vec(),
            ))
        })
        .collect::<Result<Vec<_>, Box<dyn StdError>>>()?;
    Ok(ticket("E.RSKRB5-NG.TEST", "listed", 6).with_addresses(addresses))
}

/// A read takes at most 1023 list entries and their NULL terminator; a
/// list of 1024 entries is the CCAPI failure -1.
#[test]
#[ignore = "needs the macOS CI session's CCAPI and switches its default cache"]
fn address_lists_are_bounded() -> Result<(), Box<dyn StdError>> {
    // Given a cache holding a ticket with 1023 addresses, and one holding a
    // ticket with 1024.
    let (within_name, beyond_name) = (fresh()?, fresh()?);
    let (within, beyond) = (cache(&within_name)?, cache(&beyond_name)?);
    within.store(addressed(1023)?)?;
    beyond.store(addressed(1024)?)?;
    // When both are read.
    let read = within.load()?;
    let refused = beyond.load().err().ok_or("read 1024 addresses")?;
    within.destroy()?;
    beyond.destroy()?;
    // Then the bounded list is read whole and the longer one is refused.
    let counts: Vec<usize> = read
        .credentials()
        .iter()
        .map(|credential| credential.addresses().len())
        .collect();
    assert_eq!(counts, [1023]);
    assert_eq!(
        platform(&refused),
        Some(Platform::Ccapi { code: -1_i32 }),
        "{refused}"
    );
    Ok(())
}
