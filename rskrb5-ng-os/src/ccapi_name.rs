//! The default CCAPI cache name `API:` accepts.

use rskrb5_ng::error::Ccache;

/// The default cache name of CCAPI, when it is a CCAPI cache name.
///
/// CCAPI names its caches bare (on current macOS a UUID). When the session's
/// default cache name comes from the environment or the configuration
/// (`KRB5CCNAME=FILE:...`, `default_ccache_name = KCM:...`) CCAPI's default-name
/// call answers that name, which names no CCAPI cache: MIT 1.22.2 asks the
/// `com.apple.GSSCred` service for the primary cache instead
/// (`cc_api_macos.c:151-158`, `get_primary_name`).
///
/// # Errors
///
/// [`Ccache::CacheNotFound`] naming `name` when it has a cache type prefix.
pub(crate) fn bare(name: String) -> Result<String, Ccache> {
    if name.contains(':') {
        Err(Ccache::CacheNotFound { name })
    } else {
        Ok(name)
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use rskrb5_ng::error::Ccache;

    use super::bare;

    /// A default name that carries a cache type is not a CCAPI cache name.
    #[test]
    fn typed_default_names_are_refused() -> Result<(), &'static str> {
        // Given default names from the environment or the configuration.
        let typed = [
            "FILE:/tmp/krb5cc_501",
            "KCM:501",
            "API:0A1B2C3D-E29E-4000-8000-000000000001",
        ];
        // When each is checked.
        for name in typed {
            let refusal = bare(name.to_owned())
                .err()
                .ok_or("a typed default name was accepted")?;
            // Then it is a missing cache that names it.
            assert!(
                matches!(&refusal, Ccache::CacheNotFound { name: found } if found == name),
                "{name}: {refusal:?}"
            );
        }
        Ok(())
    }

    /// A UUID, the name CCAPI gives its own caches, passes unchanged.
    #[test]
    fn a_bare_ccapi_name_passes() -> Result<(), Ccache> {
        // Given a CCAPI cache name.
        let uuid = "0A1B2C3D-E29E-4000-8000-000000000001";
        // When it is checked.
        let name = bare(uuid.to_owned())?;
        // Then it is returned as it is.
        assert_eq!(name, uuid);
        Ok(())
    }
}
