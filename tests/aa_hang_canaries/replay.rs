//! The operating-system replay cache file: `read_at` at the end of the file.

use std::{env, fs, io, process};

use rskrb5_ng::replay::{FileSystem as _, OsFileSystem};

use super::bounded::bounded;
use crate::context::{Context as _, TestError};

/// A read reports the bytes the file has and then, at its end, zero.
#[test]
fn read_at_stops_at_the_end_of_the_file() -> Result<(), TestError> {
    let directory = env::temp_dir().join(format!("rskrb5-hang-replay-{}", process::id()));
    fs::create_dir_all(&directory)?;
    let path = directory.join("cache");
    let outcome = bounded("read_at", move || {
        // Given a locked file holding three bytes.
        let mut file = OsFileSystem::default().open_locked(&path, false)?;
        file.write_at(0, b"abc")?;
        // When more is asked than it has, Then three bytes come back.
        let mut buffer = [0_u8; 8];
        let count = file.read_at(0, &mut buffer)?;
        // And the read at the end of the file returns nothing instead of waiting for more.
        let mut rest = [0_u8; 4];
        let at_end = file.read_at(3, &mut rest)?;
        Ok::<_, io::Error>((count, buffer, at_end))
    })?;
    let (count, buffer, at_end) = outcome.context("the reads")?;
    assert_eq!(count, 3);
    assert_eq!(buffer.get(..3).context("three bytes")?, b"abc");
    assert_eq!(at_end, 0);
    fs::remove_dir_all(&directory)?;
    Ok(())
}
