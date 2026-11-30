//! Each operation of the fixture with the status codes Heimdal and MIT use:
//! the macOS tests rely on them when they serve the fixture over Mach.

use core::{error::Error, str::from_utf8};

use rskrb5_ng::ccache::{
    Credential, CredentialTimes, EncryptionKey, Principal,
    kcm::{
        seam::KcmTransport as _,
        wire::{Residual, Uuid, calls},
    },
};

use super::{send, status};
use crate::{kcm_fixture::Fixture, marshal};

/// `KRB5_FCC_NOFILE`.
const NO_CACHE: i32 = -1_765_328_189;
/// `KRB5_CC_NOTFOUND`.
const NOT_FOUND: i32 = -1_765_328_243;

/// The residual `name`.
fn residual(name: &str) -> Result<Residual, Box<dyn Error>> {
    Residual::new(name).ok_or_else(|| format!("residual {name}").into())
}

/// A ticket of `client` for `HTTP/host@realm`.
fn ticket(client: &Principal, realm: &str, host: &str) -> Credential {
    let mut times = CredentialTimes::default();
    times.end_time = 2_000_000_000;
    Credential::new(
        client.clone(),
        Principal::new(realm, 2, vec!["HTTP".to_owned(), host.to_owned()]),
        EncryptionKey::new(18, vec![9; 32]),
        times,
        [0x40, 0, 0, 0],
        vec![0x61, 0x01, 0x00].into(),
    )
}

/// `REMOVE_CRED` of the tickets for `server` from the cache `name`: the
/// match flags and fields, then the server principal.
fn remove(
    fixture: &Fixture,
    name: &str,
    server: &Principal,
) -> Result<(i32, Vec<u8>), Box<dyn Error>> {
    let args = [&[0_u8; 8][..], &marshal::principal(server)?].concat();
    let request = [&[2_u8, 0, 0, 11][..], name.as_bytes(), &[0], &args].concat();
    Ok(status(&fixture.call(&request)?)?)
}

/// Generated caches are listed, and each UUID names its own cache.
#[test]
fn generated_caches_are_listed_and_named_by_uuid() -> Result<(), Box<dyn Error>> {
    // Given the fixture.
    let fixture = Fixture::default();
    // When two caches are generated, listed, and looked up by each UUID and
    // by an unknown one.
    let first = send(&fixture, &calls::gen_new())?;
    let second = send(&fixture, &calls::gen_new())?;
    let (listed, uuids) = send(&fixture, &calls::get_cache_uuid_list())?;
    let (chunks, rest) = uuids.as_chunks::<16>();
    let names = chunks
        .iter()
        .map(|uuid| send(&fixture, &calls::get_cache_by_uuid(Uuid::new(*uuid))))
        .collect::<Result<Vec<_>, _>>()?;
    let unknown = send(&fixture, &calls::get_cache_by_uuid(Uuid::new([0xee; 16])))?;
    // Then two caches exist under distinct NUL-terminated names, each UUID
    // names its own cache, and an unknown UUID names none.
    assert_eq!((first.0, second.0, listed), (0_i32, 0_i32, 0_i32));
    assert!(
        first.1.len() > 1 && first.1.ends_with(&[0]),
        "{:?}",
        first.1
    );
    assert_ne!(first.1, second.1);
    assert!(rest.is_empty(), "whole UUIDs");
    assert_eq!(names, [first, second]);
    assert_eq!(unknown.0, NO_CACHE);
    Ok(())
}

/// The default cache is `fixture` until another one is set.
#[test]
fn the_default_cache_is_the_one_set() -> Result<(), Box<dyn Error>> {
    // Given the fixture.
    let fixture = Fixture::default();
    // When the default is read, set and read again.
    let initial = send(&fixture, &calls::get_default_cache())?;
    let set = send(&fixture, &calls::set_default_cache(&residual("chosen")?))?;
    let chosen = send(&fixture, &calls::get_default_cache())?;
    // Then the second read names the cache that was set.
    assert_eq!(initial, (0_i32, b"fixture\0".to_vec()));
    assert_eq!(set.0, 0_i32);
    assert_eq!(chosen, (0_i32, b"chosen\0".to_vec()));
    Ok(())
}

/// A store needs an initialized cache; only an existing cache is destroyed.
#[test]
fn store_and_destroy_need_a_cache() -> Result<(), Box<dyn Error>> {
    // Given a generated cache that has no default principal yet.
    let fixture = Fixture::default();
    let alice = Principal::new("R", 1, vec!["alice".to_owned()]);
    let web = ticket(&alice, "R", "web");
    let (_, generated) = send(&fixture, &calls::gen_new())?;
    let name = residual(from_utf8(
        generated.strip_suffix(&[0]).ok_or("NUL")?,
    )?)?;
    let absent = residual("absent")?;
    // When it is stored into before and after it is initialized, and an
    // absent cache is stored into and destroyed.
    let early = send(&fixture, &calls::store(&name, &web)?)?;
    let initialized = send(&fixture, &calls::initialize(&name, &alice)?)?;
    let stored = send(&fixture, &calls::store(&name, &web)?)?;
    let missing = send(&fixture, &calls::store(&absent, &web)?)?;
    let destroyed = send(&fixture, &calls::destroy(&absent))?;
    // Then only the initialized cache takes the ticket and nothing absent
    // is destroyed.
    assert_eq!(
        (early.0, initialized.0, stored.0, missing.0, destroyed.0),
        (NO_CACHE, 0_i32, 0_i32, NO_CACHE, NO_CACHE)
    );
    Ok(())
}

/// `REMOVE_CRED` removes exactly the tickets whose server has the realm and
/// the components asked for.
#[test]
fn remove_takes_the_tickets_of_one_server() -> Result<(), Box<dyn Error>> {
    // Given tickets for HTTP/web@R, HTTP/other@R and HTTP/web@S.
    let fixture = Fixture::default();
    let alice = Principal::new("R", 1, vec!["alice".to_owned()]);
    let name = residual("tickets")?;
    let web = ticket(&alice, "R", "web");
    assert_eq!(send(&fixture, &calls::initialize(&name, &alice)?)?.0, 0_i32);
    for credential in [
        &web,
        &ticket(&alice, "R", "other"),
        &ticket(&alice, "S", "web"),
    ] {
        assert_eq!(send(&fixture, &calls::store(&name, credential)?)?.0, 0_i32);
    }
    let (_, before) = send(&fixture, &calls::get_cred_uuid_list(&name))?;
    // When HTTP/web@R is removed twice, and from an absent cache, and an
    // unknown credential UUID is read.
    let removed = remove(&fixture, "tickets", web.server())?;
    let (_, after) = send(&fixture, &calls::get_cred_uuid_list(&name))?;
    let again = remove(&fixture, "tickets", web.server())?;
    let absent = remove(&fixture, "absent", web.server())?;
    let unknown = send(
        &fixture,
        &calls::get_cred_by_uuid(&name, Uuid::new([0xee; 16])),
    )?;
    // Then the first removal took exactly that ticket, and the others found
    // nothing.
    assert_eq!(removed.0, 0_i32);
    assert_eq!(Some(after.as_slice()), before.get(16..));
    assert_eq!(before.len(), 48);
    assert_eq!(
        (again.0, absent.0, unknown.0),
        (NOT_FOUND, NO_CACHE, NOT_FOUND)
    );
    Ok(())
}
