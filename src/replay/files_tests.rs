//! The ownership and identity checks of an opened replay cache file ([`super::check_private`]).

/// The file an open descriptor holds against the file its path names.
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
        path::{Path, PathBuf},
    };

    use super::super::check_private;
    #[cfg(target_os = "linux")]
    use super::super::{FileSystem as _, OsFileSystem};

    /// A fresh fixture directory.
    fn fixture() -> Result<PathBuf, Box<dyn Error>> {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random)?;
        let path = env::temp_dir().join(format!(
            "replay-private-{:032x}",
            u128::from_be_bytes(random)
        ));
        fs::create_dir_all(&path)?;
        Ok(path)
    }

    /// A regular file `name` in `directory`.
    fn regular_file(directory: &Path, name: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = directory.join(name);
        fs::write(&path, b"cache")?;
        Ok(path)
    }

    /// The kind of the refusal of `check_private`.
    fn refusal(file: &File, path: &Path) -> Option<io::ErrorKind> {
        check_private(file, path).err().map(|error| error.kind())
    }

    /// The regular file that the path names and the descriptor holds is accepted.
    #[test]
    fn the_file_a_path_names_is_private() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let path = regular_file(&directory, "cache")?;
        assert_eq!(refusal(&File::open(&path)?, &path), None);
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A path that names another file of the same file system than the descriptor holds means
    /// the file was replaced while it was opened.
    #[test]
    fn a_replaced_file_is_refused() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let opened = regular_file(&directory, "opened")?;
        let replacement = regular_file(&directory, "replacement")?;
        assert_eq!(
            refusal(&File::open(&opened)?, &replacement),
            Some(io::ErrorKind::InvalidInput)
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A sync that the kernel refuses is reported, not swallowed: a character device has
    /// nothing to synchronise and answers `EINVAL`.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_refused_sync_is_reported() -> Result<(), Box<dyn Error>> {
        let mut device = OsFileSystem.open_locked(Path::new("/dev/null"), false)?;
        assert_eq!(
            device.sync().err().map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        Ok(())
    }
}
