//! A `DIR` listing survives a cache file that vanishes between `readdir` and `stat`.

/// The per-entry decision of the collection listing.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;
    use std::{fs, io};

    use super::super::is_regular_file;
    use crate::ccache::Error as CcacheError;

    /// An entry removed after `readdir` is skipped, not an error of the whole listing.
    #[test]
    fn a_vanished_entry_is_not_a_cache() -> Result<(), Box<dyn Error>> {
        let vanished = fs::metadata(concat!(env!("CARGO_MANIFEST_DIR"), "/no-such-entry"));
        assert!(!is_regular_file(vanished)?);
        Ok(())
    }

    /// A regular file is a cache; a directory is not; other read errors still fail.
    #[test]
    fn regular_files_are_caches_and_other_failures_propagate() -> Result<(), Box<dyn Error>> {
        assert!(is_regular_file(fs::metadata(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/Cargo.toml"
        )))?);
        assert!(!is_regular_file(fs::metadata(env!("CARGO_MANIFEST_DIR")))?);
        let denied = is_regular_file(Err(io::ErrorKind::PermissionDenied.into()));
        assert!(matches!(denied, Err(CcacheError::Io(_))));
        Ok(())
    }
}
