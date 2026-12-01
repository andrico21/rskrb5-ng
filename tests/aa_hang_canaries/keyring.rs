//! `Kernel::read` and `Kernel::describe` against the real kernel keyring.
#![cfg(all(feature = "ccache-keyring", target_os = "linux"))]

use std::io::{self, Write as _};

use rskrb5_ng::{
    ccache::{
        Credential, CredentialTimes, EncryptionKey, Principal, file_store,
        keyring::{Fault, KernelError},
        stores::CacheVersion,
    },
    error::Ccache as Error,
};
use zeroize::Zeroizing;

use super::bounded::bounded;
use crate::context::TestError;

/// A principal of `EXAMPLE.COM`.
fn principal(name: &str) -> Principal {
    Principal::new("EXAMPLE.COM", 1, vec![name.to_owned()])
}

/// What the canary reads back: the credential count and the names listed.
type Observed = (usize, Vec<String>);

/// Store a credential in a kernel keyring cache, read it back and list the caches.
fn round_trip() -> Result<Observed, Error> {
    let collection =
        file_store::collection("KEYRING:process:rskrb5ng-hang-canary", CacheVersion::V4)?;
    let cache = collection.primary()?;
    cache.initialize(&principal("alice"))?;
    let mut times = CredentialTimes::default();
    times.end_time = u32::MAX;
    cache.store(Credential::new(
        principal("alice"),
        principal("krbtgt"),
        EncryptionKey::new(18, vec![7; 32]),
        times,
        [0; 4],
        Zeroizing::new(b"tgt".to_vec()),
    ))?;
    let credentials = cache.load()?.credentials().len();
    let names = collection.caches()?.map(|item| item.name()).collect();
    cache.destroy()?;
    Ok((credentials, names))
}

/// A cache is read back whole and listed by its description.
///
/// Both calls grow a buffer until the kernel's answer fits; a loop that did not
/// stop at a fit would ask for ever. A kernel that refuses the key calls
/// (a sandbox) skips the test, as `tests/ccache_keyring` does.
#[test]
fn a_kernel_keyring_cache_is_read_and_listed() -> Result<(), TestError> {
    match bounded("the keyring round trip", round_trip)? {
        Ok((credentials, names)) => {
            assert_eq!(credentials, 1);
            assert_eq!(names.len(), 1, "{names:?}");
        }
        Err(Error::Keyring(Fault::Kernel {
            error: KernelError::Unavailable | KernelError::PermissionDenied,
            operation,
        })) => writeln!(io::stderr(), "keyring: SKIP the canary: {operation}")?,
        Err(other) => return Err(other.into()),
    }
    Ok(())
}
