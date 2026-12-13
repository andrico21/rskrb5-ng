//! The bound of a key file read; the staging of its bytes is tested with the reader in
//! `staging_tests.rs`.

use core::error::Error;
use std::{fs, path::Path};

use super::read;
use crate::error::Pkinit as PkinitError;
#[cfg(unix)]
use crate::staging::tests::pipe::Fed;

/// A file is read whole up to the limit, and one byte more is `TooLarge`.
#[test]
fn a_file_is_read_up_to_the_limit() -> Result<(), Box<dyn Error>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pkinit/fixtures/client.key");
    let size = usize::try_from(fs::metadata(&path)?.len())?;
    let below = size.checked_sub(1).ok_or("an empty fixture")?;
    let bytes = read(&path, size.saturating_mul(10))?;
    assert_eq!(bytes.len(), size);
    assert_eq!(
        bytes.capacity(),
        Vec::<u8>::with_capacity(size).capacity(),
        "the buffer is sized from the file, not from the limit"
    );
    assert_eq!(read(&path, size)?.len(), size);
    assert!(matches!(
        read(&path, below),
        Err(PkinitError::TooLarge {
            structure: "file",
            limit
        }) if limit == below
    ));
    Ok(())
}

/// A key file far over the limit is read up to one byte past it and no further.
///
/// The file is a pipe (a source of no size) of 256 times the limit: the reader takes exactly
/// `limit + 1` bytes of it and leaves the rest. A reader that drained the source would leave none.
#[cfg(unix)]
#[test]
fn a_key_file_longer_than_the_limit_is_not_drained() -> Result<(), Box<dyn Error>> {
    let limit = 4096_usize;
    let total = 256 * limit;
    let fed = Fed::new(vec![0x7E; total])?;
    let error = read(fed.path(), limit)
        .err()
        .ok_or("the long file was accepted")?;
    assert!(matches!(
        error,
        PkinitError::TooLarge {
            structure: "file",
            limit: bound
        } if bound == limit
    ));
    assert_eq!(
        fed.left()?,
        u64::try_from(total - limit - 1)?,
        "the source was read past the bound"
    );
    Ok(())
}
