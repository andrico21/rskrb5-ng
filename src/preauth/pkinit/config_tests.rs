//! Erasure of the blocks a key file read outgrows, and the bound of the read.

use core::error::Error;
use std::{fs, io, path::Path};

use super::{read, stage};
use crate::{error::Pkinit as PkinitError, staging::tests::outgrown};

/// A source that answers every read with at most `step` bytes, as a pipe does.
struct Steps<'bytes> {
    /// What is left to read.
    rest: &'bytes [u8],
    /// The most bytes one read returns.
    step: usize,
    /// An error the next read returns instead of bytes, once.
    fault: Option<io::ErrorKind>,
}

impl<'bytes> Steps<'bytes> {
    /// A source of `rest` that answers every read with at most `step` bytes.
    const fn new(rest: &'bytes [u8], step: usize) -> Self {
        Self {
            rest,
            step,
            fault: None,
        }
    }
}

impl io::Read for Steps<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(kind) = self.fault.take() {
            return Err(kind.into());
        }
        let count = self.step.min(buf.len()).min(self.rest.len());
        let (now, later) = self.rest.split_at(count);
        let (head, _tail) = buf.split_at_mut(count);
        head.copy_from_slice(now);
        self.rest = later;
        Ok(count)
    }
}

/// Key text: no two blocks of it are alike.
fn key(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| u8::try_from(index & 0xFF).unwrap_or(0))
        .collect()
}

/// A source that reports no size grows the buffer through `staging::room`: every
/// block that held key bytes is wiped and holds a prefix of the key.
#[test]
fn a_source_without_a_size_erases_every_block_it_outgrows() -> Result<(), Box<dyn Error>> {
    let text = key(10_000);
    for step in [1_000, 3_000, 10_000] {
        drop(outgrown());
        let bytes = stage(Steps::new(&text, step), 0)?;
        assert_eq!(bytes.as_slice(), text.as_slice());
        let replaced = outgrown();
        assert!(
            !replaced.is_empty(),
            "the buffer grew without replacing a block (reads of {step})"
        );
        for (before, wiped) in &replaced {
            assert!(wiped, "a replaced block was not wiped (reads of {step})");
            assert_eq!(Some(before.as_slice()), text.get(..before.len()));
        }
    }
    Ok(())
}

/// The room asked for a read is its length: a block with one byte too little
/// room is replaced and wiped, a block with exactly the room stays.
#[test]
fn a_read_asks_for_the_room_of_its_bytes() -> Result<(), Box<dyn Error>> {
    let text = key(6_000);
    drop(outgrown());
    let short = stage(Steps::new(&text, 3_000), 5_999)?;
    assert_eq!(short.as_slice(), text.as_slice());
    assert_eq!(
        outgrown(),
        [(text.get(..3_000).ok_or("short key")?.to_vec(), true)]
    );

    let exact = stage(Steps::new(&text, 3_000), 6_000)?;
    assert_eq!(exact.as_slice(), text.as_slice());
    assert!(outgrown().is_empty(), "the room was enough");
    Ok(())
}

/// An interrupted read is repeated, and any other error is the result.
#[test]
fn an_interrupted_read_is_repeated_and_another_error_ends_the_read() -> Result<(), Box<dyn Error>> {
    let text = key(100);
    let mut interrupted = Steps::new(&text, 40);
    interrupted.fault = Some(io::ErrorKind::Interrupted);
    assert_eq!(stage(interrupted, 0)?.as_slice(), text.as_slice());

    let mut broken = Steps::new(&text, 40);
    broken.fault = Some(io::ErrorKind::PermissionDenied);
    let error = stage(broken, 0).err().ok_or("the read succeeded")?;
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    Ok(())
}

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
