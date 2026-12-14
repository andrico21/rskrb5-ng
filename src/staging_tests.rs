//! The observer of the blocks [`super::room`] replaced and of the joins `concat` made, and the
//! tests of `room`, `try_room`, `concat`, `read`, `read_file` and `presize`, of an allocator
//! refusal, and of the load sites that stage through them (`Keytab::load`, `CCache::load`, the
//! locked read), with the `pipe::Fed` helper and the erasure assertion that the pkinit key-read
//! tests share.

#[cfg(feature = "spnego")]
use core::mem;
use core::{cell::RefCell, error::Error};
use std::{fs, io, path::Path};

use zeroize::Zeroizing;

#[cfg(feature = "spnego")]
use super::concat;
use super::{presize, read, read_file, room, try_room};

/// What a replaced block held, and whether every byte was zero after the wipe.
pub(crate) type Replaced = (Vec<u8>, bool);

std::thread_local! {
    /// One event per block `room` replaced on this test thread.
    static EVENTS: RefCell<Vec<Replaced>> = const { RefCell::new(Vec::new()) };
}

#[cfg(feature = "spnego")]
std::thread_local! {
    /// The length of every block `concat` joined on this test thread.
    static JOINS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

/// Record a replaced block: its bytes before the wipe, and the block after it.
pub(super) fn observe(before: Vec<u8>, wiped: &[u8]) {
    EVENTS.with_borrow_mut(|events| events.push((before, wiped.iter().all(|byte| *byte == 0))));
}

/// Record a join: the length of the one block `concat` built.
#[cfg(feature = "spnego")]
pub(super) fn observe_join(total: usize) {
    JOINS.with_borrow_mut(|joins| joins.push(total));
}

/// The lengths of the blocks `concat` joined since the last call: one entry per
/// call, so a call site that joins with a plain `[..].concat()` leaves none.
#[cfg(feature = "spnego")]
pub(crate) fn joins() -> Vec<usize> {
    JOINS.with_borrow_mut(mem::take)
}

/// The replaced blocks that held bytes since the last call; the empty first
/// block of a buffer is not one of them.
pub(crate) fn outgrown() -> Vec<Replaced> {
    EVENTS.with_borrow_mut(|events| {
        events
            .drain(..)
            .filter(|event| !event.0.is_empty())
            .collect()
    })
}

/// The blocks the read outgrew: there are some, and each was wiped before it was freed.
///
/// `site` names the reader under test, for the message of a failure.
#[cfg(unix)]
pub(crate) fn assert_every_block_is_wiped(site: &str) {
    let replaced = outgrown();
    assert!(
        !replaced.is_empty(),
        "{site}: the buffer grew without replacing a block through staging::room"
    );
    for (_, wiped) in &replaced {
        assert!(wiped, "{site}: a replaced block was not wiped");
    }
}

/// A block whose spare room is exactly the room asked for stays; one byte less
/// replaces it, wipes it and keeps the live bytes.
#[test]
fn a_block_is_replaced_only_when_the_room_is_short() -> Result<(), Box<dyn Error>> {
    let spare = usize::try_from(6_u32)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(4 + spare));
    bytes.extend_from_slice(&[0x7E; 4]);
    drop(outgrown());

    room(&mut bytes, spare);
    assert!(outgrown().is_empty(), "the spare room was enough");
    assert_eq!(bytes.capacity(), 10);

    room(&mut bytes, spare + 1);
    assert_eq!(outgrown(), [(vec![0x7E; 4], true)]);
    assert_eq!(bytes.as_slice(), [0x7E; 4]);
    assert!(bytes.capacity() >= 11);
    Ok(())
}

/// The replacement at least doubles the live length, and holds the extra room.
#[test]
fn the_replacement_holds_the_room_and_doubles() -> Result<(), Box<dyn Error>> {
    let live = usize::try_from(8_u32)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(live));
    bytes.extend_from_slice(&[1; 8]);
    room(&mut bytes, 1);
    assert!(bytes.capacity() >= 2 * live, "doubles the live length");

    let mut wide = Zeroizing::new(Vec::with_capacity(live));
    wide.extend_from_slice(&[1; 8]);
    room(&mut wide, 100);
    assert!(wide.capacity() >= live + 100, "holds the room asked for");
    Ok(())
}

/// The join is one block of exactly the summed length, in a zeroizing owner,
/// and it never goes through `room`, so no earlier block is replaced.
#[cfg(feature = "spnego")]
#[test]
fn the_join_is_one_exact_zeroizing_block() -> Result<(), Box<dyn Error>> {
    let owner: fn(&[&[u8]]) -> Zeroizing<Vec<u8>> = concat;
    drop(outgrown());
    drop(joins());
    let cases: [&[&[u8]]; 4] = [&[], &[b""], &[b"ab", b"", b"cde"], &[&[0x7E; 40], &[1; 24]]];
    for parts in cases {
        let total = parts
            .iter()
            .map(|part| part.len())
            .try_fold(0_usize, usize::checked_add)
            .ok_or("the lengths overflow")?;
        let joined = owner(parts);
        assert_eq!(joined.as_slice(), parts.concat());
        assert_eq!(joined.capacity(), total, "the block is sized once");
        assert_eq!(joins(), [total], "one join of the summed length");
    }
    assert!(
        outgrown().is_empty(),
        "nothing is replaced and copied again"
    );
    Ok(())
}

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
pub(crate) fn key(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| u8::try_from(index & 0xFF).unwrap_or(0))
        .collect()
}

/// A source that reports no size grows the buffer through `room`: every block that held
/// secret bytes is wiped and holds a prefix of them.
#[test]
fn a_source_without_a_size_erases_every_block_it_outgrows() -> Result<(), Box<dyn Error>> {
    let text = key(10_000);
    for step in [1_000, 3_000, 10_000] {
        drop(outgrown());
        let bytes = read(Steps::new(&text, step), (0, u64::MAX))?;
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
    let short = read(Steps::new(&text, 3_000), (5_999, u64::MAX))?;
    assert_eq!(short.as_slice(), text.as_slice());
    assert_eq!(
        outgrown(),
        [(text.get(..3_000).ok_or("short key")?.to_vec(), true)]
    );

    let exact = read(Steps::new(&text, 3_000), (6_000, u64::MAX))?;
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
    assert_eq!(
        read(interrupted, (0, u64::MAX))?.as_slice(),
        text.as_slice()
    );

    let mut broken = Steps::new(&text, 40);
    broken.fault = Some(io::ErrorKind::PermissionDenied);
    let error = read(broken, (0, u64::MAX))
        .err()
        .ok_or("the read succeeded")?;
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    Ok(())
}

/// A source ten times the bound is read up to the bound and not further: what is left of
/// it stays in the source (a bad path must not be drained into memory).
#[test]
fn a_source_longer_than_the_bound_is_not_drained() -> Result<(), Box<dyn Error>> {
    let bound = 4097_u64;
    let total = key(10 * usize::try_from(bound)?);
    for step in [1_000, 3_000, 4_096] {
        let mut steps = Steps::new(&total, step);
        let bytes = read(&mut steps, (0, bound))?;
        assert_eq!(
            bytes.as_slice(),
            total.get(..usize::try_from(bound)?).ok_or("short")?
        );
        assert_eq!(
            steps.rest.len(),
            total.len() - usize::try_from(bound)?,
            "the source was read past the bound (reads of {step})"
        );
    }
    Ok(())
}

/// The reservation follows the size the source reports and never exceeds the bound.
#[test]
fn a_huge_size_is_capped_to_the_bound() {
    assert_eq!(presize(1 << 40, 4097), 4097);
    assert_eq!(presize(5, 4097), 5);
    assert_eq!(presize(4097, 4097), 4097);
    assert_eq!(presize(4098, 4097), 4097);
}

/// The reader reserves what `presize` says: a source of 50 bytes that reports 10,000 under a
/// bound of 100 is staged in a block of 100.
#[test]
fn the_reader_reserves_no_more_than_the_bound() -> Result<(), Box<dyn Error>> {
    let text = key(50);
    let bytes = read(Steps::new(&text, 50), (10_000, 100))?;
    assert_eq!(bytes.as_slice(), text.as_slice());
    assert_eq!(bytes.capacity(), Vec::<u8>::with_capacity(100).capacity());
    Ok(())
}

/// A size that cannot be reserved is an error, never an abort of the process.
#[cfg(target_pointer_width = "64")]
#[test]
fn a_size_too_large_to_reserve_is_an_error() -> Result<(), Box<dyn Error>> {
    let source: &[u8] = b"key";
    let error = read(source, (1_u64 << 62_u32, u64::MAX))
        .err()
        .ok_or("the reservation succeeded")?;
    assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
    Ok(())
}

/// A growth that cannot be reserved is an error, and the block and its bytes are left as they were.
///
/// The room asked for overflows the capacity of a `Vec`, so no allocation is attempted.
#[test]
fn a_growth_that_cannot_be_reserved_is_an_error() -> Result<(), Box<dyn Error>> {
    let mut bytes = Zeroizing::new(vec![0x7E_u8; 8]);
    assert!(try_room(&mut bytes, usize::MAX).is_err());
    assert_eq!(bytes.as_slice(), [0x7E; 8]);
    Ok(())
}

/// A growth the allocator refuses is an error of kind `OutOfMemory`, as with `std::fs::read`, and
/// never an abort of the process.
///
/// The child process runs under an address-space limit and loads a keytab from a pipe that yields
/// 1 GiB, finite and never held in memory by the feeder: the reservation of the first block
/// succeeds, a later growth cannot, and the peak of the child stays under the limit.
#[cfg(target_os = "linux")]
#[test]
fn a_growth_the_allocator_refuses_is_an_error_not_an_abort() -> Result<(), Box<dyn Error>> {
    use std::{env, process::Command};

    use self::pipe::Fed;
    use crate::{error::Keytab as KeytabError, keytab::Keytab};

    /// Marks the child process.
    const CHILD: &str = "RSKRB5_STAGING_REFUSED_CHILD";
    /// The libtest name of this test.
    const TEST: &str = "staging::tests::a_growth_the_allocator_refuses_is_an_error_not_an_abort";
    /// The address-space limit of the child, in KiB: 600 MB.
    const LIMIT_KIB: u32 = 600_000;
    /// What the pipe yields: more than the limit.
    const PAYLOAD: u64 = 1 << 30;

    if env::var_os(CHILD).is_some() {
        let fed = Fed::zeros(PAYLOAD)?;
        let error = Keytab::load(fed.path())
            .err()
            .ok_or("the load of a pipe beyond the limit succeeded")?;
        let KeytabError::Io(source) = error else {
            return Err(format!("not an I/O error: {error:?}").into());
        };
        assert_eq!(source.kind(), io::ErrorKind::OutOfMemory);
        return Ok(());
    }
    let output = Command::new("sh")
        .args([
            "-c",
            &format!("ulimit -v {LIMIT_KIB} || exit 3; exec \"$0\" \"$@\""),
        ])
        .arg(env::current_exe()?)
        .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "the child under the limit did not pass ({}):\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// An open file is read whole, in a block of exactly its size: nothing is replaced.
#[test]
fn an_open_file_is_read_whole_in_one_block() -> Result<(), Box<dyn Error>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let expected = fs::read(&path)?;
    drop(outgrown());
    let bytes = read_file(&fs::File::open(&path)?)?;
    assert_eq!(bytes.as_slice(), expected.as_slice());
    assert_eq!(
        bytes.capacity(),
        Vec::<u8>::with_capacity(expected.len()).capacity()
    );
    assert!(outgrown().is_empty(), "the size was known");
    Ok(())
}

// The 4 KiB chunk the reads pass through is a `Zeroizing` array, so its last read is wiped
// when the call returns. No safe test can observe that wipe: the array is a local of `read`
// and reading it after the call is undefined behaviour. The wrapper is accepted as unobserved
// (the mutant that makes it a plain `[0_u8; CHUNK]`).

/// Reads of a credential file whose size the file system does not report.
#[cfg(target_os = "linux")]
mod sizeless {
    use core::error::Error;
    use std::{fs, path::Path};

    use super::{assert_every_block_is_wiped, outgrown};
    use crate::{ccache::CCache, file_name::locked::read_shared, keytab::Keytab};

    /// A procfs file: a regular file of reported size 0 that holds several blocks of text.
    const SIZELESS: &str = "/proc/self/smaps";

    /// The fixture is what the tests need: a regular file that reports no size and holds more
    /// than one 4 KiB read.
    #[test]
    fn the_sizeless_fixture_holds_more_than_one_read() -> Result<(), Box<dyn Error>> {
        assert_eq!(fs::metadata(SIZELESS)?.len(), 0);
        assert!(fs::read(SIZELESS)?.len() > 2 * 4096);
        Ok(())
    }

    /// `Keytab::load` reads a size-less file through `staging::room`.
    #[test]
    fn the_keytab_load_wipes_every_block_it_outgrows() -> Result<(), Box<dyn Error>> {
        drop(outgrown());
        drop(
            Keytab::load(SIZELESS)
                .err()
                .ok_or("procfs text is no keytab")?,
        );
        assert_every_block_is_wiped("Keytab::load");
        Ok(())
    }

    /// `CCache::load` reads a size-less file through `staging::room`.
    #[test]
    fn the_ccache_load_wipes_every_block_it_outgrows() -> Result<(), Box<dyn Error>> {
        drop(outgrown());
        drop(
            CCache::load(SIZELESS)
                .err()
                .ok_or("procfs text is no cache")?,
        );
        assert_every_block_is_wiped("CCache::load");
        Ok(())
    }

    /// The locked read of the stores reads a size-less file through `staging::room`.
    #[test]
    fn the_locked_read_wipes_every_block_it_outgrows() -> Result<(), Box<dyn Error>> {
        drop(outgrown());
        let bytes = read_shared(Path::new(SIZELESS))?.ok_or("the file is absent")?;
        assert!(bytes.len() > 2 * 4096);
        assert_every_block_is_wiped("locked::read_all");
        Ok(())
    }
}

/// A pipe that a feeder thread fills and closes: a source that reports no size and ends.
///
/// Its read end is named by `/dev/fd/N`, the way a process substitution names a keytab, so no
/// file is created and no environment variable is read.
#[cfg(unix)]
pub(crate) mod pipe {
    use core::error::Error;
    use std::{
        io::{self, PipeReader, Read as _, Write as _},
        os::fd::AsRawFd as _,
        path::{Path, PathBuf},
        thread::{self, JoinHandle},
    };

    /// A payload longer than this is longer than any size a pipe reports.
    ///
    /// `fstat` of a pipe reports 0 on Linux and the number of buffered bytes on macOS, and a
    /// pipe buffers at most 64 KiB (16 KiB on macOS until it grows). A load of a longer payload
    /// is therefore never presized to the whole payload, whatever the OS reports: it outgrows
    /// its block, and the feeder blocks until the load drains the pipe.
    pub(crate) const BEYOND_ANY_PIPE: usize = 4 * 0x1_0000;

    /// A pipe and the thread that writes into it.
    pub(crate) struct Fed {
        /// The read end the test keeps open, so that its `/dev/fd/N` name stays valid.
        reader: PipeReader,
        /// The name of the read end.
        path: PathBuf,
        /// The feeder: it writes the payload, then closes the write end.
        writer: JoinHandle<io::Result<()>>,
    }

    impl Fed {
        /// Make a pipe and start writing `payload` into it.
        ///
        /// A `Fed` that is dropped unread closes the read end, so the feeder fails with a broken
        /// pipe and ends: no step waits on a feeder that nobody drains.
        pub(crate) fn new(payload: Vec<u8>) -> Result<Self, Box<dyn Error>> {
            let (reader, mut sink) = io::pipe()?;
            let path = PathBuf::from(format!("/dev/fd/{}", reader.as_raw_fd()));
            let writer = thread::spawn(move || sink.write_all(&payload));
            Ok(Self {
                reader,
                path,
                writer,
            })
        }

        /// Make a pipe and start writing `count` zero bytes into it, never more than `count`: a
        /// source that is long and finite, without a payload held in memory.
        #[cfg(target_os = "linux")]
        pub(crate) fn zeros(count: u64) -> Result<Self, Box<dyn Error>> {
            let (reader, mut sink) = io::pipe()?;
            let path = PathBuf::from(format!("/dev/fd/{}", reader.as_raw_fd()));
            let writer = thread::spawn(move || {
                io::copy(&mut io::repeat(0).take(count), &mut sink).map(drop)
            });
            Ok(Self {
                reader,
                path,
                writer,
            })
        }

        /// The name of the read end.
        pub(crate) fn path(&self) -> &Path {
            &self.path
        }

        /// The number of bytes the readers left in the pipe, after the feeder has written all of
        /// the payload (the pipe is drained here so that a long payload can finish).
        pub(crate) fn left(mut self) -> Result<u64, Box<dyn Error>> {
            let count = io::copy(&mut self.reader, &mut io::sink())?;
            self.writer
                .join()
                .map_err(|_panic| "the feeder panicked")??;
            Ok(count)
        }
    }
}

/// A keytab or a cache that is fed through a pipe still loads: `Keytab::load` and
/// `CCache::load` do not refuse a source that is not a regular file. MIT 1.22.2 does not load
/// such a source (`kt_file.c:490-492`, `cc_file.c:129-141, 211`), so this is a leniency.
///
/// Each payload is longer than any size a pipe reports ([`BEYOND_ANY_PIPE`]), so the load
/// outgrows blocks on every OS, whatever `fstat` says of the pipe.
#[cfg(unix)]
mod fed {
    use core::error::Error;

    use zeroize::Zeroizing;

    use super::{
        assert_every_block_is_wiped, outgrown,
        pipe::{BEYOND_ANY_PIPE, Fed},
    };
    use crate::{
        ccache::{CCache, Credential, CredentialTimes, EncryptionKey, Principal},
        keytab::{EncryptionKey as KeytabKey, Entry, Keytab, Principal as KeytabPrincipal},
    };

    /// Entries of the fed keytab: enough for a payload beyond [`BEYOND_ANY_PIPE`].
    const KEYTAB_ENTRIES: u32 = 4_000;

    /// Credentials of the fed cache: enough for a payload beyond [`BEYOND_ANY_PIPE`].
    const CACHE_CREDENTIALS: u32 = 800;

    /// A keytab fed through a pipe loads, and the load wipes every block it outgrows.
    #[test]
    fn a_fed_keytab_still_loads() -> Result<(), Box<dyn Error>> {
        let mut keytab = Keytab::new();
        for index in 0..KEYTAB_ENTRIES {
            keytab.entries_mut().push(Entry::new(
                KeytabPrincipal::new("TEST.RSKRB5", 1, [format!("svc{index}")]),
                0,
                1,
                KeytabKey::new(18, vec![0x7E; 32]),
                0,
            ));
        }
        let bytes = keytab.to_bytes()?;
        assert!(bytes.len() > BEYOND_ANY_PIPE);
        let fed = Fed::new(bytes.clone())?;
        drop(outgrown());
        let loaded = Keytab::load(fed.path())?;
        assert_eq!(fed.left()?, 0, "the load left bytes in the pipe");
        assert_eq!(loaded.to_bytes()?, bytes);
        assert_every_block_is_wiped("Keytab::load of a pipe");
        Ok(())
    }

    /// A cache fed through a pipe loads, and the load wipes every block it outgrows.
    #[test]
    fn a_fed_ccache_still_loads() -> Result<(), Box<dyn Error>> {
        let principal = |parts: &[&str]| {
            Principal::new(
                "TEST.RSKRB5",
                1,
                parts.iter().map(|part| (*part).to_owned()).collect(),
            )
        };
        let mut cache = CCache::new(principal(&["alice"]));
        for index in 0..CACHE_CREDENTIALS {
            drop(cache.upsert_credential(Credential::new(
                principal(&["alice"]),
                principal(&["svc", &format!("host{index}")]),
                EncryptionKey::new(18, vec![0x7E; 32]),
                CredentialTimes::default(),
                [0x40, 0, 0, 0],
                Zeroizing::new(vec![0xA5; 300]),
            )));
        }
        let bytes = cache.to_bytes()?;
        assert!(bytes.len() > BEYOND_ANY_PIPE);
        let fed = Fed::new(bytes.clone())?;
        drop(outgrown());
        let loaded = CCache::load(fed.path())?;
        assert_eq!(fed.left()?, 0, "the load left bytes in the pipe");
        assert_eq!(loaded.to_bytes()?, bytes);
        assert_every_block_is_wiped("CCache::load of a pipe");
        Ok(())
    }
}
