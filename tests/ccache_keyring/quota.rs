//! Admission to the user's key quota.
//!
//! The kernel charges every key to the user (`/proc/sys/kernel/keys/maxkeys`, 200 for an
//! unprivileged user) and frees the keys of an exited process only a moment later, so two
//! runs of this binary at once, or one right after another, can exhaust the quota, and a
//! run that fails for that reason says nothing about the code. A run therefore takes an
//! advisory lock that one run at a time holds, and waits, within a bound, until the user's
//! key usage leaves room for a run. The wait is for the kernel to reclaim the keys of
//! earlier runs; no assertion depends on it.

use core::time::Duration;
use std::{
    env,
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Write as _},
    thread,
    time::Instant,
};

use crate::support::{TestError, uid};

/// The keys one run holds at its peak (130 to 140, `/proc/key-users` sampled every 2 ms
/// during a run), with room to spare.
const HEADROOM: u64 = 150;

/// How long a run waits for the lock and for the quota before it goes on anyway: a test
/// that then fails on the quota reports it as it is.
const BOUND: Duration = Duration::from_secs(60);

/// How long to wait before looking again.
const PAUSE: Duration = Duration::from_millis(10);

/// The keys the kernel charges to `uid` and the limit, from `/proc/key-users`
/// (`uid: usage nkeys/nikeys qnkeys/maxkeys qnbytes/maxbytes`).
fn charged(uid: u32) -> Option<(u64, u64)> {
    let users = fs::read_to_string("/proc/key-users").ok()?;
    let owner = format!("{uid}:");
    let line = users
        .lines()
        .find(|line| line.split_whitespace().next() == Some(owner.as_str()))?;
    let (used, limit) = line.split_whitespace().nth(3)?.split_once('/')?;
    Some((used.parse().ok()?, limit.parse().ok()?))
}

/// Take the lock of the one run at a time, then wait for the quota to have room. The lock
/// is held until the returned file is dropped or the process ends.
///
/// # Errors
///
/// The user id, and a failed write of a notice.
pub(crate) fn admit() -> Result<Option<File>, TestError> {
    let started = Instant::now();
    let path = env::temp_dir().join("rskrb5-ng-keyring-tests.lock");
    let lock = match OpenOptions::new().create(true).append(true).open(&path) {
        Ok(lock) => lock,
        Err(error) => {
            writeln!(
                io::stderr(),
                "keyring: no admission lock {}: {error}",
                path.display()
            )?;
            return Ok(None);
        }
    };
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(TryLockError::WouldBlock) if started.elapsed() < BOUND => thread::sleep(PAUSE),
            Err(TryLockError::WouldBlock) => {
                writeln!(
                    io::stderr(),
                    "keyring: the lock of {} stays taken",
                    path.display()
                )?;
                return Ok(None);
            }
            Err(TryLockError::Error(error)) => {
                writeln!(
                    io::stderr(),
                    "keyring: cannot lock {}: {error}",
                    path.display()
                )?;
                return Ok(None);
            }
        }
    }
    let user = uid()?;
    while let Some((used, limit)) = charged(user)
        && used.saturating_add(HEADROOM) > limit
        && started.elapsed() < BOUND
    {
        thread::sleep(PAUSE);
    }
    Ok(Some(lock))
}
