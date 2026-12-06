//! The operating-system [`FileSystem`]: a regular file under `File::lock`.

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::{
    fs::{File, OpenOptions, symlink_metadata},
    io::{self, Read as _, Seek as _, SeekFrom, Write as _},
    path::Path,
};

use super::{FileSystem, OpenFile, OsFileSystem};

/// The identity checks of an opened cache file.
#[cfg(test)]
#[path = "files_tests.rs"]
mod identity_tests;

/// An open cache file; dropping it closes the descriptor and releases the lock.
struct LockedFile {
    /// The file, exclusively locked.
    file: File,
}

impl FileSystem for OsFileSystem {
    #[inline]
    fn open_locked(&self, path: &Path, private_file: bool) -> io::Result<Box<dyn OpenFile>> {
        let file = if private_file {
            let file = open_private(path)?;
            check_private(&file, path)?;
            file
        } else {
            let mut options = OpenOptions::new();
            let _: &mut OpenOptions = options.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)]
            let _: &mut OpenOptions = options.mode(0o600);
            options.open(path)?
        };
        file.lock()?;
        Ok(Box::new(LockedFile { file }))
    }
}

/// Open the `dfl` cache file `path` without ever passing `O_CREAT` to an open that may follow a
/// symlink, so a link that appears at the name cannot make this process create its target.
///
/// MIT opens with `O_NOFOLLOW` (`rc_dfl.c:open_file`), which refuses a link atomically; this is
/// the same guarantee with the standard library only: a plain open of an existing name, else a
/// `create_new` (`O_CREAT | O_EXCL`, which fails on any symlink, dangling or not), else one more
/// plain open when another process created the name in between. A name that is still absent
/// after that is a dangling symlink. A symlink to an existing file is opened here and refused by
/// [`check_private`] afterwards.
///
/// # Errors
///
/// Returns `InvalidInput` for a symlink at the name and the I/O errors of the opens.
fn open_private(path: &Path) -> io::Result<File> {
    if names_symlink(path) {
        return Err(not_regular());
    }
    let mut plain = OpenOptions::new();
    let _: &mut OpenOptions = plain.read(true).write(true);
    match plain.open(path) {
        Err(absent) if absent.kind() == io::ErrorKind::NotFound => {}
        opened => return opened,
    }
    #[cfg(test)]
    identity_tests::before_create(path);
    let mut create = OpenOptions::new();
    let _: &mut OpenOptions = create.read(true).write(true).create_new(true);
    #[cfg(unix)]
    let _: &mut OpenOptions = create.mode(0o600);
    match create.open(path) {
        Err(existing) if existing.kind() == io::ErrorKind::AlreadyExists => {
            plain.open(path).map_err(|absent| {
                if absent.kind() == io::ErrorKind::NotFound {
                    not_regular()
                } else {
                    absent
                }
            })
        }
        created => created,
    }
}

/// Whether `path` names a symlink.
///
/// MIT's `O_NOFOLLOW` open (`rc_dfl.c:open_file`) refuses a symlink without opening its target.
/// This check refuses a symlink that is already there before its target is opened at all (a
/// device or a FIFO, say); one that appears after it is refused by [`open_private`]'s create and
/// by [`check_private`].
fn names_symlink(path: &Path) -> bool {
    symlink_metadata(path).is_ok_and(|named| named.file_type().is_symlink())
}

/// The refusal of a cache file that is a symlink or not a regular file.
fn not_regular() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "the replay cache file is a symlink or not a regular file",
    )
}

/// MIT `dfl` safety (`rc_dfl.c:open_file`): the opened file is the regular
/// file at `path` (not a symlink swapped in after the open) and its owner is
/// the effective user.
///
/// # Errors
///
/// Returns `InvalidInput` for a symlink or a replaced file, `PermissionDenied`
/// for a foreign owner, and the I/O errors of the queries.
#[cfg(unix)]
fn check_private(file: &File, path: &Path) -> io::Result<()> {
    let opened = file.metadata()?;
    let named = symlink_metadata(path)?;
    if named.file_type().is_symlink() || !opened.is_file() {
        return Err(not_regular());
    }
    if named.dev() != opened.dev() || named.ino() != opened.ino() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the replay cache file was replaced while it was opened",
        ));
    }
    let owner = super::dfl::effective_uid()
        .map_err(|_unavailable| io::Error::other("the effective user id is unavailable"))?;
    if opened.uid() != owner {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the replay cache file is not owned by the effective user",
        ));
    }
    Ok(())
}

/// Windows has no owner check here; a symlink is still refused.
///
/// # Errors
///
/// Returns `InvalidInput` for a symlink and the I/O errors of the queries.
#[cfg(not(unix))]
fn check_private(file: &File, path: &Path) -> io::Result<()> {
    if symlink_metadata(path)?.file_type().is_symlink() || !file.metadata()?.is_file() {
        return Err(not_regular());
    }
    Ok(())
}

impl OpenFile for LockedFile {
    #[inline]
    fn size(&mut self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
    }

    #[inline]
    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let _position: u64 = self.file.seek(SeekFrom::Start(offset))?;
        let mut filled = 0_usize;
        while let Some(rest) = buffer.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            let count = self.file.read(rest)?;
            if count == 0 {
                break;
            }
            filled = filled.saturating_add(count);
        }
        Ok(filled)
    }

    #[inline]
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let _position: u64 = self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(data)
    }

    #[inline]
    fn sync(&mut self) -> io::Result<()> {
        self.file.sync_data()
    }
}
