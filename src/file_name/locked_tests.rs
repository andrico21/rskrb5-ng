//! Locked rewrites serialize the creation of an absent file (supervisor
//! validation Y4-02).

/// Creation serialization of [`super::rewrite`].
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::{cell::Cell, error::Error};
    #[cfg(windows)]
    use std::fs::Metadata;
    #[cfg(windows)]
    use std::path::Path;
    use std::{
        env,
        fs::{self, File, TryLockError},
        io::{self, Write as _},
        path::PathBuf,
    };

    #[cfg(windows)]
    use super::super::same_file;
    use super::super::{Change, create_private, open_for_rewrite_with, rewrite};
    use crate::file_name::SecretBytes;

    /// A fresh fixture directory.
    fn fixture() -> Result<PathBuf, Box<dyn Error>> {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random)?;
        let path = env::temp_dir().join(format!(
            "locked-creation-{:032x}",
            u128::from_be_bytes(random)
        ));
        fs::create_dir_all(&path)?;
        Ok(path)
    }

    /// After the first writer observes that the file is absent, a second
    /// writer finds the file and cannot lock it, so it cannot observe absence
    /// and publish over the first writer's update.
    #[test]
    fn a_second_writer_cannot_observe_absence_during_a_first_write() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let path = directory.join("keytab");
        let second_writer_blocked = rewrite(&path, |current| -> io::Result<_> {
            assert!(current.is_none(), "the first writer observes absence");
            let second = File::open(&path)?;
            let blocked = matches!(second.try_lock(), Err(TryLockError::WouldBlock));
            Ok((Change::Write(SecretBytes::new(b"first".to_vec())), blocked))
        })?;
        assert!(second_writer_blocked);
        assert_eq!(fs::read(&path)?, b"first");
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// The three stamps `same_file` compares on Windows.
    #[cfg(windows)]
    #[derive(Clone, Copy)]
    struct Stamps {
        /// The file size in bytes.
        size: usize,
        /// The creation time, in seconds after the Unix epoch.
        created: u64,
        /// The last write time, in seconds after the Unix epoch.
        written: u64,
    }

    /// The metadata of a new file in `directory` that has exactly `stamps`.
    #[cfg(windows)]
    fn stamped(directory: &Path, name: &str, stamps: Stamps) -> Result<Metadata, Box<dyn Error>> {
        use core::time::Duration;
        use std::{fs::FileTimes, os::windows::fs::FileTimesExt as _, time::UNIX_EPOCH};

        let path = directory.join(name);
        let file = File::create(&path)?;
        file.set_len(u64::try_from(stamps.size)?)?;
        let at = |seconds: u64| {
            UNIX_EPOCH
                .checked_add(Duration::from_secs(seconds))
                .ok_or("a stamp beyond the system time range")
        };
        file.set_times(
            FileTimes::new()
                .set_created(at(stamps.created)?)
                .set_modified(at(stamps.written)?),
        )?;
        drop(file);
        Ok(fs::metadata(&path)?)
    }

    /// Windows has no file index in `std`, so two records are one file only
    /// when creation time, write time and size all agree.
    #[cfg(windows)]
    #[test]
    fn a_file_is_the_same_only_when_every_stamp_agrees() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let base = Stamps {
            size: 3,
            created: 1_700_000_000,
            written: 1_700_000_500,
        };
        let original = stamped(&directory, "original", base)?;
        let copy = stamped(&directory, "copy", base)?;
        let rewritten = stamped(
            &directory,
            "rewritten",
            Stamps {
                written: 1_700_000_900,
                ..base
            },
        )?;
        let recreated = stamped(
            &directory,
            "recreated",
            Stamps {
                created: 1_700_000_100,
                ..base
            },
        )?;
        let grown = stamped(&directory, "grown", Stamps { size: 4, ..base })?;
        assert!(same_file(&original, &copy), "equal stamps");
        assert!(!same_file(&original, &rewritten), "another write time");
        assert!(!same_file(&original, &recreated), "another creation time");
        assert!(!same_file(&original, &grown), "another size");
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A creation that loses the race to another writer retries and opens the
    /// winner's file instead of returning the `AlreadyExists` error.
    #[test]
    fn a_lost_creation_race_opens_the_winners_file() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let path = directory.join("keytab");
        let creations = Cell::new(0_usize);
        let (file, created) = open_for_rewrite_with(&path, |target| {
            creations.set(creations.get() + 1);
            create_private(target)?.write_all(b"winner")?;
            Err(io::Error::from(io::ErrorKind::AlreadyExists))
        })?;
        assert!(!created, "the file is the winner's, not this call's");
        assert_eq!(creations.get(), 1, "the retry opens, it does not create");
        assert_eq!(file.metadata()?.len(), 6, "the winner's contents");
        drop(file);
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A first write that fails leaves no file behind.
    #[test]
    fn a_failed_first_write_leaves_no_file() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let path = directory.join("keytab");
        let result = rewrite(&path, |_current| -> io::Result<(Change, ())> {
            Err(io::Error::other("refused"))
        });
        assert_eq!(
            result.err().map(|error| error.to_string()).as_deref(),
            Some("refused")
        );
        assert!(!path.try_exists()?);
        fs::remove_dir_all(directory)?;
        Ok(())
    }
}
