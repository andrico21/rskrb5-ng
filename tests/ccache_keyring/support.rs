//! Probing the kernel keyring, required mode and shared helpers.

use core::{error, ops::Deref};
use std::{
    env,
    fs::{self, File},
    io::{self, Write as _},
    process,
    sync::OnceLock,
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use rskrb5_ng::{
    ccache::{
        Credential, CredentialTimes, EncryptionKey, Principal, file_store,
        keyring::{Fault, KernelError},
        stores::{CacheHandle, CacheVersion},
    },
    error::Ccache as Error,
};
use zeroize::Zeroizing;

use crate::quota::admit;

/// Error type of the `Result`-returning tests.
pub(crate) type TestError = Box<dyn error::Error>;

/// The environment variable that turns an unusable keyring into a failure.
const REQUIRED: &str = "RSKRB5_KEYRING_REQUIRED";

/// The environment variable that makes the namespace child do something; a child is this
/// binary started again by a test, which already holds the admission of the run.
pub(crate) const CHILD: &str = "RSKRB5_KEYRING_CHILD";

/// The lock of the run, held until the process ends ([`crate::quota`]).
static ADMISSION: OnceLock<Option<File>> = OnceLock::new();

/// Whether an unavailable keyring must fail the test instead of skipping it:
/// the hosted `ccache-keyring` job runs on a VM where keyctl works.
pub(crate) fn required() -> bool {
    env::var(REQUIRED).as_deref() == Ok("1")
}

/// Resolve a `KEYRING:` name through the built-in dispatch.
pub(crate) fn open(name: &str) -> Result<Box<dyn CacheHandle>, Error> {
    file_store::resolve(&format!("KEYRING:{name}"), CacheVersion::V4)
}

/// What the one probe of the kernel keyring found.
enum Probe {
    /// The keyring works.
    Usable,
    /// The kernel filters the key calls: `operation` was refused with `error`.
    Filtered {
        /// The refused call.
        operation: &'static str,
        /// The kernel's refusal.
        error: KernelError,
    },
    /// Any other failure, with its message.
    Failed(String),
}

/// The probe, made once by the first test that asks.
///
/// A probe per test would open a process keyring, a collection and its primary key for
/// each test thread, and the user's key quota (200 keys) is shared by all the tests and by
/// every other run of this binary.
static PROBE: OnceLock<Probe> = OnceLock::new();

/// Get the run admitted to the user's key quota, then open a cache to see whether the
/// kernel keyring answers.
fn probe() -> Probe {
    if env::var_os(CHILD).is_none() {
        match admit() {
            Ok(lock) => drop(ADMISSION.set(lock)),
            Err(error) => return Probe::Failed(error.to_string()),
        }
    }
    match open(&format!("process:probe{}", process::id())) {
        Ok(_) => Probe::Usable,
        Err(Error::Keyring(Fault::Kernel {
            error: error @ (KernelError::Unavailable | KernelError::PermissionDenied),
            operation,
        })) => Probe::Filtered { operation, error },
        Err(other) => Probe::Failed(other.to_string()),
    }
}

/// Whether the kernel keyring works here. When it does not (a sandbox that
/// filters keyctl answers `ENOSYS` or `EPERM`), the test prints why it skips,
/// or fails in required mode.
///
/// # Errors
///
/// In required mode, the typed failure; any error other than the kernel's
/// refusal; a failed write of the skip notice.
pub(crate) fn available(test: &str) -> Result<bool, TestError> {
    match PROBE.get_or_init(probe) {
        Probe::Usable => Ok(true),
        Probe::Filtered { operation, error } if !required() => {
            writeln!(io::stderr(), "keyring: SKIP {test}: {operation}: {error}")?;
            Ok(false)
        }
        Probe::Filtered { operation, error } => Err(format!("{operation}: {error}").into()),
        Probe::Failed(message) => Err(message.clone().into()),
    }
}

/// A cache that its test created, destroyed when the guard goes out of scope, by a panic
/// too, so that a test leaves none of its keys in the user's quota.
pub(crate) struct Scratch(Box<dyn CacheHandle>);

impl Scratch {
    /// Guard `cache`.
    pub(crate) fn new(cache: Box<dyn CacheHandle>) -> Self {
        Self(cache)
    }
}

impl Deref for Scratch {
    type Target = dyn CacheHandle;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        match self.0.destroy() {
            // A cache that expired by itself, before or while it is destroyed, is gone.
            Ok(())
            | Err(
                Error::CacheNotFound { name: _ }
                | Error::Keyring(Fault::Kernel {
                    error: KernelError::KeyExpired,
                    operation: _,
                }),
            ) => {}
            Err(error) => assert!(thread::panicking(), "destroying {}: {error}", self.0.name()),
        }
    }
}

/// The real user id of this process.
pub(crate) fn uid() -> Result<u32, TestError> {
    let status = fs::read_to_string("/proc/self/status")?;
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .ok_or("no Uid line in /proc/self/status")?;
    Ok(line
        .split_whitespace()
        .next()
        .ok_or("empty Uid line")?
        .parse()?)
}

/// A principal `name@EXAMPLE.COM`.
pub(crate) fn principal(name: &str) -> Principal {
    Principal::new(
        "EXAMPLE.COM",
        1,
        name.split('/').map(str::to_owned).collect(),
    )
}

/// A credential of `alice` for `server` with a `ticket` of the given bytes.
pub(crate) fn credential(server: &str, ticket: Vec<u8>) -> Credential {
    let mut times = CredentialTimes::default();
    times.end_time = now().saturating_add(36_000);
    Credential::new(
        principal("alice"),
        principal(server),
        EncryptionKey::new(18, vec![7; 32]),
        times,
        [0; 4],
        Zeroizing::new(ticket),
    )
}

/// The current time in seconds.
fn now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX)
        })
}
