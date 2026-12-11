//! The requests that carry principals and session keys are marshalled in one block
//! of exactly their length: a reservation that is missing, short or long, or an
//! encoded length that is wrong, lets a write outgrow the block, and the growth
//! copies the key bytes written so far into an allocation that is freed unerased.

use core::error::Error;

use zeroize::Zeroizing;

use super::{Request, Residual, calls};
use crate::ccache::{CCache, Credential, CredentialTimes, EncryptionKey, HostAddress, Principal};

/// A principal of `realm` with the given name components.
fn principal(realm: &str, components: &[&str]) -> Principal {
    Principal::new(
        realm,
        1,
        components.iter().map(|part| (*part).to_owned()).collect(),
    )
}

/// A credential whose key and ticket lengths follow `tag`, so that no two have one length.
fn credential(tag: u8, key_len: usize, ticket_len: usize) -> Credential {
    Credential::new(
        principal("TEST.RSKRB5", &["alice"]),
        principal("TEST.RSKRB5", &["krbtgt", "TEST.RSKRB5"]),
        EncryptionKey::new(18, vec![tag; key_len]),
        CredentialTimes::default(),
        [0x40, 0, 0, 0],
        Zeroizing::new(vec![tag; ticket_len]),
    )
    .with_addresses(vec![HostAddress::new(2, vec![10, 0, 0, tag])])
}

/// The block of `request` was never grown: its capacity is that of one allocation of its length.
fn assert_exact(request: &Request, what: &str) {
    assert_eq!(
        request.bytes.capacity(),
        Vec::<u8>::with_capacity(request.bytes.len()).capacity(),
        "the request of {what} was grown"
    );
}

/// `INITIALIZE` reserves the encoded principal before it writes the first byte of it,
/// also behind a cache name longer than the principal (an amortised reservation
/// would double the block there).
#[test]
fn initialize_reserves_the_encoded_principal() -> Result<(), Box<dyn Error>> {
    let long = "x".repeat(300);
    for name in ["0", long.as_str()] {
        let name = Residual::new(name).ok_or("a bad residual")?;
        for components in [&["alice"][..], &["host", "kdc", "example"][..]] {
            let call = calls::initialize(&name, &principal("TEST.RSKRB5", components))?;
            assert_exact(call.request(), "initialize");
        }
    }
    Ok(())
}

/// `STORE` reserves the encoded credential before it writes the first byte of it.
#[test]
fn store_reserves_the_encoded_credential() -> Result<(), Box<dyn Error>> {
    let name = Residual::new("0:1").ok_or("a bad residual")?;
    for (tag, key_len, ticket_len) in [(1, 32, 24), (2, 16, 1), (3, 32, 300)] {
        let call = calls::store(&name, &credential(tag, key_len, ticket_len))?;
        assert_exact(call.request(), "store");
    }
    Ok(())
}

/// `REPLACE` reserves the whole cache (the principal, and each credential and its
/// length) before it writes the first byte of it.
#[test]
fn replace_reserves_the_encoded_cache() -> Result<(), Box<dyn Error>> {
    let name = Residual::new("0:1").ok_or("a bad residual")?;
    let mut empty = CCache::new(principal("TEST.RSKRB5", &["alice"]));
    assert_exact(calls::replace(&name, &empty)?.request(), "an empty cache");
    empty.credentials_mut().push(credential(1, 32, 24));
    assert_exact(calls::replace(&name, &empty)?.request(), "one credential");
    empty.credentials_mut().push(credential(2, 16, 1));
    empty.credentials_mut().push(credential(3, 32, 300));
    assert_exact(
        calls::replace(&name, &empty)?.request(),
        "three credentials",
    );
    Ok(())
}
