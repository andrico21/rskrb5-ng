//! A growth the allocator refuses, and the abort of `room`, in child processes.
//!
//! Each child is this test binary run again, so the file reads the environment and the path of
//! the running binary: it is a test-only file for the ambient-read guard. Both tests run their
//! child through `sh` (`ulimit -v` for the refusal, `ulimit -c 0` for the abort, so that the abort
//! leaves no core file), which is Linux's, so no other target compiles it.

#![cfg(target_os = "linux")]

use core::error::Error;
use std::{env, io, process::Command};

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
                &format!("ulimit -v {limit} || exit 3; exec \"$0\" \"$@\""),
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
    use std::{env, os::unix::process::ExitStatusExt as _, process::Command};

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

    /// `room` ends the process by an abort, and the handler reports the size that was refused.
    ///
    /// The child asks for more room than any allocator gives. A `room` that swallowed the refusal
    /// would return and the child would exit with success; one that reported another layout would
    /// name another size. The text of the handler is the standard library's, so only the size is
    /// asserted. The child runs with the core limit at 0, so the abort leaves no core file where
    /// core dumps are enabled.
    #[test]
    fn room_aborts_when_the_allocator_refuses() -> Result<(), Box<dyn Error>> {
        if env::var_os(CHILD).is_some() {
            let mut bytes = Zeroizing::new(vec![0x7E_u8; 8]);
            room(&mut bytes, ROOM);
            return Ok(());
        }
        let output = Command::new("sh")
            .args(["-c", "ulimit -c 0 || exit 3; exec \"$0\" \"$@\""])
            .arg(env::current_exe()?)
            .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.signal(),
            Some(SIGABRT),
            "room did not abort ({}):\n{stderr}",
            output.status
        );
        assert!(
            !output.status.core_dumped(),
            "the abort child dumped core ({}):\n{stderr}",
            output.status
        );
        assert!(stderr.contains(WANTED), "{stderr}");
        Ok(())
    }
}
