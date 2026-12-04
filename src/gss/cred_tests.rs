//! The ccache entry to ticket session mapping ([`super::session_of`], [`super::live`]).

use core::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use super::{live, session_of, time_of};
use crate::ccache::{Credential, CredentialTimes, EncryptionKey, Principal};

/// An entry of a cache with `times`.
fn entry(times: CredentialTimes) -> Credential {
    Credential::new(
        Principal::new("EXAMPLE.COM", 1, vec!["alice".to_owned()]),
        Principal::new(
            "EXAMPLE.COM",
            2,
            vec!["krbtgt".to_owned(), "EXAMPLE.COM".to_owned()],
        ),
        EncryptionKey::new(18, vec![0; 32]),
        times,
        [0; 4],
        Zeroizing::new(vec![1, 2, 3]),
    )
}

/// An entry with no start time starts at its authentication time, as MIT reads a cache.
#[test]
fn an_entry_without_a_start_time_starts_at_its_auth_time() {
    let mut times = CredentialTimes {
        auth_time: 1_000,
        end_time: 9_000,
        ..Default::default()
    };
    assert_eq!(session_of(&entry(times)).start_time(), time_of(1_000));
    times.start_time = 2_000;
    assert_eq!(session_of(&entry(times)).start_time(), time_of(2_000));
}

/// An entry with no renew-till time is not renewable.
#[test]
fn an_entry_without_a_renew_till_time_is_not_renewable() {
    let mut times = CredentialTimes {
        auth_time: 1_000,
        end_time: 9_000,
        ..Default::default()
    };
    assert_eq!(session_of(&entry(times)).renew_till(), None);
    times.renew_till = 20_000;
    assert_eq!(
        session_of(&entry(times)).renew_till(),
        Some(time_of(20_000))
    );
}

/// The instant `seconds` after the epoch.
fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .unwrap_or(UNIX_EPOCH)
}

/// An entry is live before its end time and not at or after it.
#[test]
fn an_entry_is_live_only_before_its_end_time() {
    let ending = CredentialTimes {
        end_time: 9_000,
        ..Default::default()
    };
    assert!(
        live(&entry(ending), at(8_999)),
        "live a second before its end"
    );
    assert!(!live(&entry(ending), at(9_000)), "live at its end time");
    assert!(!live(&entry(ending), at(9_001)), "live after its end");
}
