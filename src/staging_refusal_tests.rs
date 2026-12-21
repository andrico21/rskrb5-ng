//! A growth the allocator refuses, and the abort of `room`, in child processes.
//!
//! Each child is this test binary run again, so the file reads the environment and the path of
//! the running binary: it is a test-only file for the ambient-read guard. Both tests run their
//! child through `sh` with the core limit at 0 (`ulimit -c 0`), the refusal also under an
//! address-space limit (`ulimit -v`). The limit of the refusal and a core file in the working
//! directory are Linux's, so no other target compiles it. The refusal child reads its own core
//! limit back from `/proc/self/limits` and fails unless the soft limit is 0.
//! The abort child also runs in a directory of its own, where it writes a marker before it aborts,
//! and the test fails unless the marker is the only entry there afterwards: the core limit is the
//! child's and the directory is the witness. A core pattern that names a pipe handler, say, writes
//! the dump elsewhere, and there the directory cannot show it.

#![cfg(target_os = "linux")]

use core::error::Error;
use std::{env, fs, io, process::Command};

use super::tests::pipe::Fed;
use crate::{error::Keytab as KeytabError, keytab::Keytab};

/// Marks the child process.
const CHILD: &str = "RSKRB5_STAGING_REFUSED_CHILD";

/// The libtest name of the test that runs the child.
const TEST: &str = "staging::refusal::a_growth_the_allocator_refuses_is_an_error_not_an_abort";

/// The address-space limits of the child, in KiB.
///
/// Which growth a limit refuses depends on the address space the child already uses (its binary,
/// its arenas, its thread stacks), and a growth needs several times the size of the live block.
/// The child therefore runs under limits in different parts of the range: whichever growth is
/// refused, the result is an error and never an abort.
const LIMITS_KIB: [u32; 2] = [450_000, 700_000];

/// The stack size of the threads of the child, in bytes.
///
/// It is the default of the standard library, and the child gets it whatever `RUST_MIN_STACK` the
/// parent has: a stack of another size would move the address space the limit is measured against.
const CHILD_STACK: &str = "2097152";

/// What the pipe yields: more than the limit.
const PAYLOAD: u64 = 1 << 30;

/// A growth the allocator refuses is an error of kind `OutOfMemory`, as with `std::fs::read`, and
/// never an abort of the process.
///
/// The child process runs under an address-space limit and loads a keytab from a pipe that yields
/// 1 GiB, finite and never held in memory by the feeder: the reservation of the first block
/// succeeds, a later growth cannot, and the peak of the child stays under the limit. The child
/// runs once for each of [`LIMITS_KIB`].
#[test]
fn a_growth_the_allocator_refuses_is_an_error_not_an_abort() -> Result<(), Box<dyn Error>> {
    if env::var_os(CHILD).is_some() {
        let limits = fs::read_to_string("/proc/self/limits")?;
        let row = limits
            .lines()
            .find(|line| line.starts_with("Max core file size"))
            .ok_or("no core file size row")?;
        assert_eq!(row.split_whitespace().nth(4), Some("0"), "{row}");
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
    for limit in LIMITS_KIB {
        let output = Command::new("sh")
            .args([
                "-c",
                &format!("ulimit -c 0 || exit 3; ulimit -v {limit} || exit 3; exec \"$0\" \"$@\""),
            ])
            .arg(env::current_exe()?)
            .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .env("RUST_MIN_STACK", CHILD_STACK)
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "the child under the limit of {limit} KiB did not pass ({}):\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

/// `room`, the writer path, aborts when the allocator refuses the room: it does not return having
/// made none.
#[cfg(all(
    target_pointer_width = "64",
    any(feature = "serde", feature = "spnego")
))]
mod room_abort {
    use core::error::Error;
    use std::{
        env,
        ffi::OsString,
        fs,
        os::unix::process::ExitStatusExt as _,
        path::{Path, PathBuf},
        process::Command,
    };

    use zeroize::Zeroizing;

    use crate::staging::room;

    /// Marks the child process.
    const CHILD: &str = "RSKRB5_STAGING_ROOM_CHILD";

    /// The libtest name of the test that runs the child.
    const TEST: &str = "staging::refusal::room_abort::room_aborts_when_the_allocator_refuses";

    /// The signal of an abort.
    const SIGABRT: i32 = 6;

    /// The room the child asks for: with the 8 live bytes it makes `isize::MAX`, the largest
    /// layout Rust accepts and no allocator gives. Nothing is allocated, and the child ends at
    /// once.
    const ROOM: usize = isize::MAX.unsigned_abs() - 8;

    /// The size the allocator error handler reports: the capacity of the block that was asked for.
    const WANTED: &str = "9223372036854775807";

    /// The file the child writes into its working directory before it calls `room`.
    const WITNESS: &str = "witness";

    /// A fresh, empty directory, removed with whatever the child left in it when it is dropped, so
    /// also when an assertion fails.
    struct EmptyDirectory(PathBuf);

    impl EmptyDirectory {
        /// Create the directory under the temporary directory, with a random name.
        fn new() -> Result<Self, Box<dyn Error>> {
            let mut random = [0_u8; 16];
            getrandom::fill(&mut random)?;
            let path = env::temp_dir().join(format!(
                "rskrb5-room-abort-{:032x}",
                u128::from_be_bytes(random)
            ));
            fs::create_dir_all(&path)?;
            Ok(Self(path))
        }

        /// The directory.
        fn path(&self) -> &Path {
            &self.0
        }
    }

    // Drop audit: removes the directory of this test, with what the child left in it, by the
    // synchronous `remove_dir_all` on the test's own thread; an error is ignored because nothing
    // can act on it while an assertion failure unwinds.
    impl Drop for EmptyDirectory {
        fn drop(&mut self) {
            let _removed = fs::remove_dir_all(&self.0);
        }
    }

    /// `room` ends the process by an abort, and the handler reports the size that was refused.
    ///
    /// The child asks for more room than any allocator gives. A `room` that swallowed the refusal
    /// would return and the child would exit with success; one that reported another layout would
    /// name another size. The text of the handler is the standard library's, so only the size is
    /// asserted. The child runs with the core limit at 0 and in a directory of its own, where it
    /// writes [`WITNESS`] before it calls `room`; the test fails unless that file is the only entry
    /// of the directory when the child has ended. The marker shows that the child ran in the
    /// directory, so a child that ran elsewhere cannot pass, and any other entry is a failure
    /// whatever its name: with a core file pattern and the limit at 0 no core file is written, and
    /// with a pattern that names a pipe handler the handler writes elsewhere, so there the
    /// directory cannot show a dump. The exit status is not asked whether a core was dumped,
    /// because the kernel reports one for a pipe handler whatever the limit.
    #[test]
    fn room_aborts_when_the_allocator_refuses() -> Result<(), Box<dyn Error>> {
        if env::var_os(CHILD).is_some() {
            fs::write(WITNESS, b"")?;
            let mut bytes = Zeroizing::new(vec![0x7E_u8; 8]);
            room(&mut bytes, ROOM);
            return Ok(());
        }
        let directory = EmptyDirectory::new()?;
        let output = Command::new("sh")
            .args(["-c", "ulimit -c 0 || exit 3; exec \"$0\" \"$@\""])
            .arg(env::current_exe()?)
            .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .current_dir(directory.path())
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.signal(),
            Some(SIGABRT),
            "room did not abort ({}):\n{stderr}",
            output.status
        );
        let entries: Vec<_> = fs::read_dir(directory.path())?
            .map(|entry| entry.map(|found| found.file_name()))
            .collect::<Result<_, _>>()?;
        assert_eq!(
            entries,
            [OsString::from(WITNESS)],
            "the directory of the abort child holds more or less than its witness: {} ({})",
            directory.path().display(),
            output.status
        );
        assert!(stderr.contains(WANTED), "{stderr}");
        Ok(())
    }
}
