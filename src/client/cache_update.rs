//! In-memory credential-cache replacement and the locked file write-back.

use std::{io, path::Path};

use super::{Error, Tokio, ccache_principal};
use crate::{
    ccache::{self, stores::CacheVersion},
    error,
    file_name::{
        SecretBytes,
        locked::{self, Change},
    },
};

/// Convert all credentials before replacing any destination state.
///
/// # Errors
/// Returns [`Error::TimeOverflow`] for unrepresentable session times.
pub(super) fn update(kerberos: &Tokio, cache: &mut ccache::CCache) -> Result<(), Error> {
    let credentials = kerberos.ccache_credentials()?;
    let client = ccache_principal(&kerberos.client);
    *cache.default_principal_mut() = client.clone();
    drop(cache.remove_entries_for_client(&client));
    for credential in credentials {
        drop(cache.upsert_credential(credential));
    }
    Ok(())
}

/// What stopped a locked write-back: the storage layer or the credential conversion.
enum Failure {
    /// The cache file could not be locked, read, parsed or written.
    Storage(error::Ccache),
    /// The client's session state does not fit the cache format.
    Client(Error),
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Storage(error.into())
    }
}

impl From<error::Ccache> for Failure {
    fn from(error: error::Ccache) -> Self {
        Self::Storage(error)
    }
}

/// Update the cache file at `path` under its exclusive lock, creating it when absent.
///
/// The current contents are read, merged with the client's credentials and
/// published while the lock is held, so a credential another writer stored in
/// the meantime is kept.
///
/// # Errors
/// Returns [`Error::CCache`] for lock, read, parse and write failures and
/// [`Error::TimeOverflow`] for unrepresentable session times; an absent file
/// created for the update is removed again on failure.
pub(super) fn update_file(kerberos: &Tokio, path: &Path) -> Result<(), Error> {
    locked::rewrite(path, |current| {
        let mut cache = if let Some(bytes) = current {
            ccache::CCache::parse(bytes)?
        } else {
            let mut created = ccache::CCache::new(ccache_principal(&kerberos.client));
            created.set_version(CacheVersion::from_libdefaults(
                &kerberos.config.libdefaults,
            )?);
            created
        };
        update(kerberos, &mut cache).map_err(Failure::Client)?;
        Ok::<_, Failure>((Change::Write(SecretBytes::new(cache.to_bytes()?)), ()))
    })
    .map_err(|failure| match failure {
        Failure::Storage(error) => Error::CCache(error),
        Failure::Client(error) => error,
    })
}
