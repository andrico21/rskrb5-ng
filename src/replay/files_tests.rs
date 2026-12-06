//! The ownership and identity checks of an opened replay cache file ([`super::check_private`]).

use core::cell::Cell;
use std::path::Path;

std::thread_local! {
    /// What a test runs just before a private open creates the file (the window of a race with
    /// a symlink that appears at the name).
    pub(super) static BEFORE_CREATE: Cell<Option<fn(&Path)>> = const { Cell::new(None) };
}

/// Run the hook of the current thread, if any.
pub(super) fn before_create(path: &Path) {
    if let Some(hook) = BEFORE_CREATE.get() {
        hook(path);
    }
}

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
        os::unix::fs::symlink,
        path::{Path, PathBuf},
    };

    use super::super::{FileSystem as _, OsFileSystem, check_private};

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

    /// A private open of a symlink to a file that does not exist refuses it and creates nothing
    /// (MIT `rc_dfl.c:open_file` opens with `O_NOFOLLOW`).
    #[test]
    fn a_private_open_does_not_create_the_target_of_a_dangling_symlink()
    -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let missing = directory.join("missing");
        let link = directory.join("link");
        symlink(&missing, &link)?;
        let refusal = OsFileSystem
            .open_locked(&link, true)
            .err()
            .map(|error| error.kind());
        assert_eq!(refusal, Some(io::ErrorKind::InvalidInput));
        assert!(
            !missing.exists(),
            "the refused open created the symlink target"
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// The hook of the racing test: a symlink appears at the name, as an attacker's would,
    /// pointing at a file that does not exist.
    fn link_to_missing(path: &Path) {
        let _ignored = symlink(path.with_file_name("missing"), path);
    }

    /// A symlink that wins the race for the name is refused by the create itself.
    ///
    /// The target is never created through it (MIT `rc_dfl.c:open_file` opens with
    /// `O_NOFOLLOW`). The race cannot be driven deterministically on every OS, so the hook places
    /// the symlink at the one moment that matters: after the open found nothing there.
    #[test]
    fn a_private_open_never_creates_through_a_racing_symlink() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let name = directory.join("cache");
        let missing = directory.join("missing");
        super::BEFORE_CREATE.set(Some(link_to_missing));
        let refusal = OsFileSystem
            .open_locked(&name, true)
            .err()
            .map(|error| error.kind());
        super::BEFORE_CREATE.set(None);
        assert!(
            !missing.exists(),
            "the open created the target of a symlink that appeared at the name"
        );
        assert_eq!(refusal, Some(io::ErrorKind::InvalidInput));
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// The hook of the losing create: another process creates the cache file at the name.
    fn create_regular(path: &Path) {
        let _ignored = fs::write(path, b"");
    }

    /// A file that another process creates after the open found nothing there is opened, not
    /// refused: the create fails with `AlreadyExists` and one more plain open takes the file.
    #[test]
    fn a_private_open_takes_the_file_another_process_created() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let name = directory.join("cache");
        super::BEFORE_CREATE.set(Some(create_regular));
        let opened = OsFileSystem.open_locked(&name, true);
        super::BEFORE_CREATE.set(None);
        assert!(opened.is_ok(), "the private open refused a regular file");
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A create that fails for another reason than a taken name reports that error: a missing
    /// directory is `NotFound`, not the refusal of a symlink.
    #[test]
    fn a_private_open_in_a_missing_directory_reports_the_io_error() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let refusal = OsFileSystem
            .open_locked(&directory.join("absent").join("cache"), true)
            .err()
            .map(|error| error.kind());
        assert_eq!(refusal, Some(io::ErrorKind::NotFound));
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A private open of an absent name creates a private regular file.
    #[test]
    fn a_private_open_creates_an_absent_file_with_mode_0600() -> Result<(), Box<dyn Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = fixture()?;
        let name = directory.join("cache");
        drop(OsFileSystem.open_locked(&name, true)?);
        assert_eq!(fs::metadata(&name)?.permissions().mode() & 0o777, 0o600);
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
