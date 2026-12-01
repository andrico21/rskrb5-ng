//! On a target without Unix domain sockets the built-in `KCM` store still
//! answers to its cache type and refuses every operation for the platform.
#![cfg(windows)]

/// The `KCM` store of a Windows build.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;

    use rskrb5_ng::{
        ccache::{kcm::Store, stores::CredentialStore as _},
        error::Ccache,
    };

    /// The store is the `KCM` cache type and names Windows in its refusal.
    #[test]
    fn the_kcm_store_is_kcm_and_unsupported_on_windows() -> Result<(), Box<dyn Error>> {
        // Given the built-in KCM store of this build.
        let store = Store::default();
        // When its cache type is read and a cache is resolved.
        let refused = store.resolve("session").err().ok_or("resolved")?;
        // Then it is `KCM` and the refusal names the platform.
        assert_eq!(store.cache_type(), "KCM");
        assert!(
            matches!(
                refused,
                Ccache::UnsupportedPlatform {
                    cache_type: "KCM",
                    platform: "windows"
                }
            ),
            "{refused}"
        );
        Ok(())
    }
}
