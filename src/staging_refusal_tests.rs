//! A growth the allocator refuses, in a child process under an address-space limit.
//!
//! The child is this test binary run again through `sh`, so the file reads the environment
//! and the path of the running binary: it is a test-only file for the ambient-read guard.
//! `ulimit -v` is Linux's, so no other target compiles it.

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
