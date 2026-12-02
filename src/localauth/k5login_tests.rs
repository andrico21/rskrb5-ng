//! The check after the open of a `.k5login` file ([`super::open_unchanged`]).

/// The file that is opened against the file that was inspected.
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
        env, fs,
        path::{Path, PathBuf},
    };

    use super::super::{Fault, open_unchanged};

    /// A fresh fixture directory.
    fn fixture() -> Result<PathBuf, Box<dyn Error>> {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random)?;
        let path = env::temp_dir().join(format!(
            "k5login-changed-{:032x}",
            u128::from_be_bytes(random)
        ));
        fs::create_dir_all(&path)?;
        Ok(path)
    }

    /// A regular file `name` in `directory`.
    fn regular_file(directory: &Path, name: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = directory.join(name);
        fs::write(&path, b"alice@EXAMPLE.COM\n")?;
        Ok(path)
    }

    /// The refusal of opening `opened` after `inspected` was inspected.
    fn refusal(opened: &Path, inspected: &Path) -> Result<Option<Fault>, Box<dyn Error>> {
        let before = fs::symlink_metadata(inspected)?;
        Ok(open_unchanged(opened, &before).err())
    }

    /// The file that was inspected is the one that is opened.
    #[test]
    fn the_inspected_file_is_opened() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let path = regular_file(&directory, ".k5login")?;
        assert_eq!(refusal(&path, &path)?, None);
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// Another regular file of the same file system, or a directory, in the place of the file
    /// that was inspected is a change, not a file to read.
    #[test]
    fn another_file_in_the_place_of_the_inspected_one_is_a_change() -> Result<(), Box<dyn Error>> {
        let directory = fixture()?;
        let inspected = regular_file(&directory, "inspected")?;
        let replacement = regular_file(&directory, "replacement")?;
        assert_eq!(
            refusal(&replacement, &inspected)?,
            Some(Fault::Changed),
            "another regular file"
        );
        assert_eq!(
            refusal(&directory, &directory)?,
            Some(Fault::Changed),
            "a directory"
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }
}
