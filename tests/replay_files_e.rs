//! The operating-system replay file refuses a symlinked private file on
//! Windows, where it has no owner check (MIT `rc_dfl.c` opens with
//! `O_NOFOLLOW`).
#![cfg(all(windows, feature = "messages"))]

/// `OsFileSystem::open_locked` of a Windows build.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;
    use std::{env, fs, io, os::windows::fs::symlink_file, process};

    use rskrb5_ng::replay::{FileSystem as _, OsFileSystem};

    /// A private open takes the regular file and refuses a symlink to it; a
    /// shared open follows the symlink.
    #[test]
    fn a_private_replay_file_may_not_be_a_symlink() -> Result<(), Box<dyn Error>> {
        // Given a regular file and a symlink to it in a fresh directory.
        let directory = env::temp_dir().join(format!("rskrb5-replay-e-{}", process::id()));
        fs::create_dir_all(&directory)?;
        let regular = directory.join("regular.rcache2");
        let link = directory.join("link.rcache2");
        fs::write(&regular, b"")?;
        symlink_file(&regular, &link)?;
        // When each is opened as a private and as a shared file.
        let files = OsFileSystem::default();
        let private_regular = files.open_locked(&regular, true).map(drop);
        let private_link = files.open_locked(&link, true).map(drop);
        let shared_link = files.open_locked(&link, false).map(drop);
        fs::remove_dir_all(&directory)?;
        // Then only the private symlink is refused, as invalid input.
        private_regular?;
        shared_link?;
        assert_eq!(
            private_link.err().map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        Ok(())
    }
}
