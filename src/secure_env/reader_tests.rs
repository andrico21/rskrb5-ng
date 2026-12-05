//! Injected-decision tests of the replay-cache, Windows and PKINIT readers.
//!
//! Each test re-executes this test binary, filtered to itself, with the
//! variable set on the child process (see the parent module); the decision is
//! injected per thread, so the reader runs its real code on its real input.

use core::error::Error;
use std::ffi::OsStr;

use super::tests::{in_child, run_child, with_decision};
use crate::secure_env::Decision;

/// `KRB5RCACHENAME`: the default replay cache name ignores it when restricted.
#[test]
fn krb5rcachename_is_ignored_when_restricted() -> Result<(), Box<dyn Error>> {
    use crate::{config::Config, replay::RcacheName};
    let test =
        "secure_env::decision_tests::reader_tests::krb5rcachename_is_ignored_when_restricted";
    if in_child(test) {
        let config = Config::new();
        let name = |decision| with_decision(decision, || RcacheName::default_for(&config));
        assert_eq!(name(Decision::Restricted)?, RcacheName::Dfl);
        assert_eq!(
            name(Decision::Unrestricted)?,
            RcacheName::File2 {
                path: "/hostile/rcache".into()
            }
        );
        return Ok(());
    }
    run_child(
        test,
        &[("KRB5RCACHENAME", OsStr::new("file2:/hostile/rcache"))],
    )
}

/// `KRB5RCACHETYPE`: the default replay cache name ignores it when restricted.
#[test]
fn krb5rcachetype_is_ignored_when_restricted() -> Result<(), Box<dyn Error>> {
    use crate::{config::Config, replay::RcacheName};
    let test =
        "secure_env::decision_tests::reader_tests::krb5rcachetype_is_ignored_when_restricted";
    if in_child(test) {
        let config = Config::new();
        let name = |decision| with_decision(decision, || RcacheName::default_for(&config));
        assert_eq!(name(Decision::Restricted)?, RcacheName::Dfl);
        assert_eq!(name(Decision::Unrestricted)?, RcacheName::None);
        return Ok(());
    }
    run_child(test, &[("KRB5RCACHETYPE", OsStr::new("none"))])
}

/// `KRB5RCACHEDIR`: the `dfl:` replay cache file ignores it when restricted.
#[cfg(feature = "messages")]
#[test]
fn krb5rcachedir_is_ignored_when_restricted() -> Result<(), Box<dyn Error>> {
    use std::path::{Path, PathBuf};

    use crate::{error::Replay as ReplayError, replay::File2ReplayStore};
    let test = "secure_env::decision_tests::reader_tests::krb5rcachedir_is_ignored_when_restricted";
    if in_child(test) {
        let directory = |decision| -> Result<Option<PathBuf>, ReplayError> {
            let store = with_decision(decision, File2ReplayStore::dfl)?;
            Ok(store.path().parent().map(Path::to_path_buf))
        };
        #[cfg(unix)]
        assert_eq!(
            directory(Decision::Restricted)?,
            Some(PathBuf::from("/var/tmp"))
        );
        #[cfg(not(unix))]
        assert!(matches!(
            directory(Decision::Restricted),
            Err(ReplayError::IdentityUnavailable)
        ));
        assert_eq!(
            directory(Decision::Unrestricted)?,
            Some(PathBuf::from("/hostile/rcache"))
        );
        return Ok(());
    }
    run_child(test, &[("KRB5RCACHEDIR", OsStr::new("/hostile/rcache"))])
}

/// `LOCALAPPDATA`: off Unix the `dfl:` replay cache file ignores it when restricted.
#[cfg(all(feature = "messages", not(unix)))]
#[test]
fn localappdata_is_ignored_when_restricted() -> Result<(), Box<dyn Error>> {
    use std::path::{Path, PathBuf};

    use crate::{error::Replay as ReplayError, replay::File2ReplayStore};
    let test = "secure_env::decision_tests::reader_tests::localappdata_is_ignored_when_restricted";
    if in_child(test) {
        assert!(matches!(
            with_decision(Decision::Restricted, File2ReplayStore::dfl),
            Err(ReplayError::IdentityUnavailable)
        ));
        let store = with_decision(Decision::Unrestricted, File2ReplayStore::dfl)?;
        assert_eq!(
            store.path().parent().map(Path::to_path_buf),
            Some(PathBuf::from("/hostile/appdata"))
        );
        return Ok(());
    }
    run_child(test, &[("LOCALAPPDATA", OsStr::new("/hostile/appdata"))])
}

/// The variable an `ENV:` PKINIT location names is not read when restricted.
#[cfg(feature = "pkinit")]
#[test]
fn pkinit_env_location_is_ignored_when_restricted() -> Result<(), Box<dyn Error>> {
    use crate::{config::Config, error::Pkinit as PkinitError, preauth::pkinit::KdcTrust};
    const VARIABLE: &str = "RSKRB5_SECURE_ENV_PKINIT_ANCHORS";
    let test =
        "secure_env::decision_tests::reader_tests::pkinit_env_location_is_ignored_when_restricted";
    if in_child(test) {
        let config = Config::parse(&format!(
            "[realms]\n R.TEST = {{\n pkinit_anchors = ENV:{VARIABLE}\n }}\n"
        ))?;
        // The refusal names what the read found: nothing, or a value that is no location.
        let found =
            |decision| match with_decision(decision, || KdcTrust::from_config(&config, "R.TEST"))
                .err()
            {
                Some(PkinitError::UnsupportedLocation {
                    relation: "pkinit_anchors",
                    location,
                }) => Ok(location),
                other => Err(format!("unexpected result: {other:?}")),
            };
        assert_eq!(found(Decision::Restricted)?, "ENV (unset or unreadable)");
        assert_eq!(
            found(Decision::Unrestricted)?,
            "ENV (not a FILE or DIR location)"
        );
        return Ok(());
    }
    run_child(test, &[(VARIABLE, OsStr::new("FILE:"))])
}
