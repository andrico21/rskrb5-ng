//! A locked file is kept only while its path still names it ([`super::lock_current`]).

/// What [`super::lock_current`] answers for the path of a file it was given.
#[cfg(test)]
#[cfg(unix)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;
    use std::{
        env,
        fs::{self, File},
        io,
        os::unix::fs::PermissionsExt as _,
        path::{Path, PathBuf},
    };

    use super::super::lock_current;

    /// A fresh fixture directory.
    fn fixture() -> Result<PathBuf, Box<dyn Error>> {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random)?;
        let path = env::temp_dir().join(format!(
            "locked-current-{:032x}",
            u128::from_be_bytes(random)
        ));
        fs::create_dir_all(&path)?;
        Ok(path)
    }

    /// An owner-only regular file `name` in `directory`.
    fn private_file(directory: &Path, name: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = directory.join(name);
        fs::write(&path, b"contents")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(path)
    }

    /// The path of the locked file keeps it, in either lock mode.
    #[test]
    fn the_file_a_path_names_is_kept() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let path = private_file(&directory, "keytab")?;
        for exclusive in [false, true] {
            let kept = lock_current(&path, File::open(&path)?, exclusive)?;
            assert!(kept.is_some(), "exclusive {exclusive}");
        }
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A path that names another file, or no file, means the locked file was replaced or
    /// removed: the caller opens again, so it is no error.
    #[test]
    fn a_path_that_names_another_file_or_none_is_a_change() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let locked = private_file(&directory, "locked")?;
        let other = private_file(&directory, "other")?;
        let removed = directory.join("removed");
        for (name, path) in [("another file", &other), ("no file", &removed)] {
            let kept = lock_current(path, File::open(&locked)?, false)?;
            assert!(kept.is_none(), "a path naming {name}");
        }
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A path whose status cannot be read for another reason than absence is the error of
    /// the read, not a change: here a path beneath a file.
    #[test]
    fn a_path_that_cannot_be_read_is_an_error() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let locked = private_file(&directory, "locked")?;
        let beneath = locked.join("child");
        let refused = lock_current(&beneath, File::open(&locked)?, false);
        assert!(
            matches!(&refused, Err(error) if error.kind() == io::ErrorKind::NotADirectory),
            "{refused:?}"
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }
}
