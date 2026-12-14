//! The bound of a key file read, and the call site of the zeroizing reader (the size it passes
//! and the erasure of the blocks it outgrows); the reader itself is tested in `staging_tests.rs`.

use core::error::Error;
use std::{
    env, fs,
    path::Path,
    process,
    time::{SystemTime, UNIX_EPOCH},
};

use super::read;
#[cfg(unix)]
use crate::staging::tests::{
    assert_every_block_is_wiped,
    pipe::{BEYOND_ANY_PIPE, Fed},
};
use crate::{
    error::Pkinit as PkinitError,
    staging::tests::{key, outgrown},
};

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

/// A key file of more than one 4 KiB chunk is staged in one block of its own size.
///
/// The size the file reports is what sizes the block: without it the first chunk fills a block
/// of 4 KiB and the next read replaces it. A file under one chunk (the fixture key) cannot tell
/// the two apart.
#[test]
fn a_key_file_over_one_chunk_is_staged_in_one_block() -> Result<(), Box<dyn Error>> {
    let size = 5_000;
    let path = env::temp_dir().join(format!(
        "rskrb5-pkinit-key-{}-{}",
        process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    let text = key(size);
    fs::write(&path, &text)?;
    drop(outgrown());
    let staged = read(&path, 100_000);
    let replaced = outgrown();
    fs::remove_file(&path)?;
    let bytes = staged?;
    assert_eq!(bytes.as_slice(), text.as_slice());
    assert_eq!(bytes.capacity(), Vec::<u8>::with_capacity(size).capacity());
    assert!(
        replaced.is_empty(),
        "a block was replaced although the file reports its size"
    );
    Ok(())
}

/// A key file that reports no size is staged through `room`: every block the read outgrows
/// holds a prefix of the key and was wiped before it was freed.
///
/// The key is a pipe of more than any size a pipe reports ([`BEYOND_ANY_PIPE`]), so the read
/// outgrows blocks on every OS. A read that grew its block by plain reallocation would free
/// unerased copies of the private key and replace no block.
#[cfg(unix)]
#[test]
fn a_key_file_without_a_size_erases_every_block_it_outgrows() -> Result<(), Box<dyn Error>> {
    let text = key(BEYOND_ANY_PIPE + 1_000);
    let fed = Fed::new(text.clone())?;
    drop(outgrown());
    let bytes = read(fed.path(), 1 << 20)?;
    assert_eq!(fed.left()?, 0, "the read left bytes in the pipe");
    assert_eq!(bytes.as_slice(), text.as_slice());
    assert_every_block_is_wiped("pkinit::config::read");
    Ok(())
}
