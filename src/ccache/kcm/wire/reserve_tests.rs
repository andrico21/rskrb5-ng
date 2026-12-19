//! Requests that carry session keys are marshalled in one block of their length.
//!
//! A reservation that is missing, short or long, or an encoded length that is wrong,
//! lets a write outgrow the block, and the growth copies the key bytes written so
//! far into an allocation that is freed unerased.
//!
//! The list of credentials a reply carries reserves no more than its payload can hold.

use core::{cell::Cell, error::Error};

use zeroize::Zeroizing;

use super::{Opcode, Reply, Request, Residual, calls, decode};
use crate::ccache::{CCache, Credential, CredentialTimes, EncryptionKey, HostAddress, Principal};

std::thread_local! {
    /// Largest credential-list capacity reserved on this test thread.
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

/// Record the capacity of the credential vector that was just allocated.
pub(super) fn record(capacity: usize) {
    LARGEST.with(|largest| largest.set(largest.get().max(capacity)));
}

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

/// The block of `frame` was never grown.
fn assert_frame_exact(frame: &Zeroizing<Vec<u8>>) {
    assert_eq!(
        frame.capacity(),
        Vec::<u8>::with_capacity(frame.len()).capacity(),
        "the frame was grown"
    );
}

/// `INITIALIZE` reserves the encoded principal before it writes the first byte of it,
/// also behind a cache name longer than the principal (an amortised reservation
/// would double the block there).
#[test]
fn initialize_reserves_the_encoded_principal() -> Result<(), Box<dyn Error>> {
    let long = "x".repeat(300);
    for text in ["0", long.as_str()] {
        let name = Residual::new(text).ok_or("a bad residual")?;
        for components in [&["alice"][..], &["host", "kdc", "example"][..]] {
            let call = calls::initialize(&name, &principal("TEST.RSKRB5", components))?;
            assert_exact(call.request(), "initialize");
        }
    }
    Ok(())
}

/// `STORE` reserves the encoded credential before it writes the first byte of it,
/// also behind a cache name longer than the credential's fixed parts (an amortised
/// reservation would double the block there).
#[test]
fn store_reserves_the_encoded_credential() -> Result<(), Box<dyn Error>> {
    let long = "x".repeat(300);
    for text in ["0:1", long.as_str()] {
        let name = Residual::new(text).ok_or("a bad residual")?;
        for (tag, key_len, ticket_len) in [(1, 32, 24), (2, 16, 1), (3, 32, 300)] {
            let call = calls::store(&name, &credential(tag, key_len, ticket_len))?;
            assert_exact(call.request(), "store");
        }
    }
    Ok(())
}

/// `REPLACE` reserves the whole cache (the principal, and each credential and its
/// length) before it writes the first byte of it, also behind a long cache name.
#[test]
fn replace_reserves_the_encoded_cache() -> Result<(), Box<dyn Error>> {
    let long = "x".repeat(300);
    for text in ["0:1", long.as_str()] {
        let name = Residual::new(text).ok_or("a bad residual")?;
        let mut cache = CCache::new(principal("TEST.RSKRB5", &["alice"]));
        assert_exact(calls::replace(&name, &cache)?.request(), "an empty cache");
        cache.credentials_mut().push(credential(1, 32, 24));
        assert_exact(calls::replace(&name, &cache)?.request(), "one credential");
        cache.credentials_mut().push(credential(2, 16, 1));
        cache.credentials_mut().push(credential(3, 32, 300));
        assert_exact(
            calls::replace(&name, &cache)?.request(),
            "three credentials",
        );
    }
    Ok(())
}

/// A request that carries only a name is one block of its header and the name.
#[test]
fn a_named_request_is_one_exact_block() -> Result<(), Box<dyn Error>> {
    let name = Residual::new("0:1").ok_or("a bad residual")?;
    assert_exact(calls::destroy(&name).request(), "destroy");
    Ok(())
}

/// The frame of a request that carries a session key is built in one block of its length.
#[test]
fn a_frame_is_one_exact_block() -> Result<(), Box<dyn Error>> {
    let name = Residual::new("0:1").ok_or("a bad residual")?;
    let call = calls::store(&name, &credential(1, 32, 24))?;
    assert_frame_exact(&call.request().frame()?);
    Ok(())
}

/// The credential list of `reply` is refused, and the capacity it reserved for the list was
/// `reserved`.
fn assert_reserved(reply: &Reply, reserved: usize, what: &str) {
    LARGEST.with(|largest| largest.set(0));
    assert!(decode::credentials(reply).is_err(), "{what}");
    assert_eq!(LARGEST.with(Cell::get), reserved, "{what}");
}

/// A credential list reserves one entry for each four bytes of payload after its count, and
/// nothing when the count is larger than that: a peer's count never sizes the block by itself.
///
/// Each row is the count, the bytes after the count, and the capacity reserved. The entries are
/// zero bytes, so the list is refused after the reservation, which is all that is observed.
#[test]
fn a_credential_list_reserves_no_more_than_the_payload_can_hold() -> Result<(), Box<dyn Error>> {
    for (count, tail, reserved) in [
        (2_u32, 8_usize, 2_usize),
        (2, 9, 2),
        (2, 7, 0),
        (3, 10, 0),
        (3, 12, 3),
        (u32::MAX, 10, 0),
    ] {
        let mut body = vec![0_u8; 4];
        body.extend_from_slice(&count.to_be_bytes());
        body.resize(body.len().saturating_add(tail), 0);
        let reply = Reply::from_frame(Opcode::GetCredList, 0, Zeroizing::new(body))?;
        assert_reserved(&reply, reserved, &format!("count {count} tail {tail}"));
    }
    Ok(())
}
