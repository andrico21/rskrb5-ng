//! Read-only LSA calls.
//!
//! They query the runner's own logon session, so they run in every Windows
//! test job.

use core::ffi::c_void;

use rskrb5_ng::ccache::Principal;

use super::{REALM, credential};
use crate::{
    error::Platform,
    lsa_wire::CacheInfo,
    windows::{Lsa as _, lsa::System},
};

// The kernel32 process functions of `processthreadsapi.h`: the pseudo handle
// of this process and its open-handle count.
#[expect(unsafe_code, reason = "the kernel32 FFI declarations")]
#[link(name = "kernel32")]
unsafe extern "system" {
    safe fn GetCurrentProcess() -> *mut c_void;
    fn GetProcessHandleCount(process: *mut c_void, count: *mut u32) -> i32;
}

/// The number of handles this process holds.
fn handles() -> Result<u32, &'static str> {
    let mut count = 0_u32;
    // SAFETY: the pseudo handle of this process is always valid and `count`
    // is a valid, writable `DWORD`.
    #[expect(unsafe_code, reason = "FFI call")]
    let done = unsafe { GetProcessHandleCount(GetCurrentProcess(), &raw mut count) };
    if done == 0 {
        Err("GetProcessHandleCount")
    } else {
        Ok(count)
    }
}

/// A cache-only retrieval of a ticket the session does not hold is the
/// LSA's failure, not an empty answer.
#[test]
fn an_absent_ticket_is_an_lsa_failure() -> Result<(), Platform> {
    // Given the identity of a ticket for a server no one asked for.
    let mut absent = credential(&[1; 32], 1000);
    absent.set_server(Principal::new(
        REALM,
        2,
        vec!["HTTP".to_owned(), "absent.rskrb5-ng.test".to_owned()],
    ));
    // When the session's cache is listed and its LSA is asked for the ticket
    // from its cache only.
    let _listed: Vec<CacheInfo> = System.entries()?;
    let retrieved = System.retrieve(&CacheInfo::of(&absent));
    // Then the call reports the Kerberos package's failure status.
    assert!(
        matches!(
            retrieved,
            Err(Platform::Lsa {
                status: _,
                sub_status: _
            })
        ),
        "{retrieved:?}"
    );
    Ok(())
}

/// Every call releases its LSA connection: many calls leave the process's
/// handle count where it was.
#[test]
fn lsa_calls_release_their_connections() -> Result<(), Platform> {
    // Given the handle count of this process.
    let before = handles().map_err(|_count| Platform::Lsa {
        status: 0,
        sub_status: 0,
    })?;
    // When the session's cache is listed 256 times.
    for _ in 0..256_u32 {
        let _entries: Vec<CacheInfo> = System.entries()?;
    }
    let after = handles().map_err(|_count| Platform::Lsa {
        status: 0,
        sub_status: 0,
    })?;
    // Then fewer than 128 handles were added (other test threads open a few;
    // a leaked connection per call adds 256).
    assert!(after < before.saturating_add(128), "{before} -> {after}");
    Ok(())
}
