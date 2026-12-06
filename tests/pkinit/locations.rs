//! The `pkinit_*` file locations at their bounds.
//!
//! The file size, the directory listing, the identity count, `ENV:` references,
//! the PEM block size and the CRLs as loaded (MIT `pkinit_identity.c`; todo 29
//! mutation triage, lane B).

use std::{env, ffi::OsStr, fs, path::PathBuf, process};

use der::pem::{self, LineEnding};
use rskrb5_ng::{
    Config,
    error::Pkinit,
    preauth::pkinit::{ConfiguredIdentities, Identity, KdcTrust, MAX_CRL_BYTES},
};

use crate::{
    child_env,
    kdc::{CA_EC, CLIENT_KEY, CLIENT_PEM, TestError},
};

/// The realm.
const REALM: &str = "TEST.RSKRB5";

/// A profile with `lines` in the realm.
fn config(lines: &str) -> Result<Config, TestError> {
    Ok(Config::parse(&format!(
        "[libdefaults]\n default_realm = {REALM}\n[realms]\n {REALM} = {{\n kdc = 127.0.0.1:1\n{lines}\n }}\n"
    ))?)
}

/// A scratch directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    /// A fresh directory named after the process and `name`.
    fn new(name: &str) -> Result<Self, TestError> {
        let path = env::temp_dir().join(format!("rskrb5-pkinit-{}-{name}", process::id()));
        drop(fs::remove_dir_all(&path));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    /// The path of `name` inside, as text.
    fn file(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }

    /// The directory itself, as text.
    fn text(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

/// A combined certificate-and-key file larger than one PEM block may be is one file: only its blocks
/// are bounded.
#[test]
fn a_combined_identity_file_is_bounded_by_its_blocks() -> Result<(), TestError> {
    let scratch = Scratch::new("combined-identity")?;
    let path = scratch.file("client-and-key.pem");
    let mut text = vec![b' '; 20 * 1024];
    text.extend_from_slice(CLIENT_PEM);
    text.extend_from_slice(CLIENT_KEY);
    fs::write(&path, &text)?;
    let identity = Identity::from_files(path.as_ref(), None)?;
    assert_eq!(identity.certificates().len(), 1);
    Ok(())
}

/// An anchor file of exactly `MAX_CRL_BYTES` is read; one byte more is not.
#[test]
fn anchor_files_are_bounded() -> Result<(), TestError> {
    let scratch = Scratch::new("file-bound")?;
    let path = scratch.file("anchors.pem");
    let mut text = CA_EC.to_vec();
    text.resize(MAX_CRL_BYTES, b' ');
    fs::write(&path, &text)?;
    let profile = config(&format!(" pkinit_anchors = FILE:{path}"))?;
    assert_eq!(KdcTrust::from_config(&profile, REALM)?.anchors().len(), 1);
    text.push(b' ');
    fs::write(&path, &text)?;
    let result = KdcTrust::from_config(&profile, REALM);
    assert!(
        matches!(
            result,
            Err(Pkinit::TooLarge {
                structure: "file",
                limit: _
            })
        ),
        "{result:?}"
    );
    Ok(())
}

/// A `DIR:` anchor location contributes its regular files, at most 1,024.
#[test]
fn anchor_directories_list_regular_files_up_to_the_bound() -> Result<(), TestError> {
    let scratch = Scratch::new("directory-bound")?;
    for index in 0_u16..1024 {
        fs::write(scratch.file(&format!("{index:04}.pem")), CA_EC)?;
    }
    fs::create_dir_all(scratch.file("zz.pem"))?;
    let profile = config(&format!(" pkinit_anchors = DIR:{}", scratch.text()))?;
    assert_eq!(
        KdcTrust::from_config(&profile, REALM)?.anchors().len(),
        1024
    );
    fs::write(scratch.file("1024.pem"), CA_EC)?;
    let result = KdcTrust::from_config(&profile, REALM);
    assert!(
        matches!(
            result,
            Err(Pkinit::TooMany {
                structure: "directory",
                limit: 1024
            })
        ),
        "{result:?}"
    );
    Ok(())
}

/// The certificates of one relation, over all its files, are at most 1,024.
#[test]
fn anchors_are_bounded_over_all_their_files() -> Result<(), TestError> {
    let scratch = Scratch::new("anchors-total")?;
    fs::write(scratch.file("a.pem"), CA_EC.repeat(512))?;
    fs::write(scratch.file("b.pem"), CA_EC.repeat(512))?;
    let profile = config(&format!(" pkinit_anchors = DIR:{}", scratch.text()))?;
    assert_eq!(
        KdcTrust::from_config(&profile, REALM)?.anchors().len(),
        1024
    );
    fs::write(scratch.file("b.pem"), CA_EC.repeat(513))?;
    let result = KdcTrust::from_config(&profile, REALM);
    assert!(
        matches!(
            result,
            Err(Pkinit::TooMany {
                structure: "pkinit_anchors",
                limit: 1024
            })
        ),
        "{result:?}"
    );
    Ok(())
}

/// An anchor directory is a trust store: more than 64 files are read.
#[test]
fn an_anchor_directory_of_more_than_64_files_loads() -> Result<(), TestError> {
    let scratch = Scratch::new("directory-trust-store")?;
    for index in 0_u8..100 {
        fs::write(scratch.file(&format!("{index:03}.pem")), CA_EC)?;
    }
    let profile = config(&format!(" pkinit_anchors = DIR:{}", scratch.text()))?;
    assert_eq!(KdcTrust::from_config(&profile, REALM)?.anchors().len(), 100);
    Ok(())
}

/// A `DIR:` identity location may hold `MAX_IDENTITIES` (20) pairs, not more.
#[test]
fn identity_directories_are_bounded() -> Result<(), TestError> {
    let scratch = Scratch::new("identity-bound")?;
    for index in 0_u8..20 {
        fs::write(scratch.file(&format!("{index:02}.crt")), CLIENT_PEM)?;
        fs::write(scratch.file(&format!("{index:02}.key")), CLIENT_KEY)?;
    }
    let profile = config(&format!(" pkinit_identities = DIR:{}", scratch.text()))?;
    assert_eq!(
        ConfiguredIdentities::from_config(&profile, REALM)?
            .files()
            .len(),
        20
    );
    fs::write(scratch.file("20.crt"), CLIENT_PEM)?;
    fs::write(scratch.file("20.key"), CLIENT_KEY)?;
    let result = ConfiguredIdentities::from_config(&profile, REALM);
    assert!(
        matches!(
            result,
            Err(Pkinit::TooMany {
                structure: "pkinit_identities",
                limit: 20
            })
        ),
        "{:?}",
        result.err()
    );
    Ok(())
}

/// The libtest path of [`env_locations_need_a_path`].
const ENV_TEST: &str = "locations::env_locations_need_a_path";

/// An `ENV:` reference resolves to the `FILE:` or `DIR:` location the
/// variable names; an empty path is refused.
#[test]
fn env_locations_need_a_path() -> Result<(), TestError> {
    if !child_env::in_child(ENV_TEST) {
        let scratch = Scratch::new("env-locations")?;
        let file = scratch.file("anchor.pem");
        fs::write(&file, CA_EC)?;
        let directory = Scratch::new("env-directory")?;
        fs::write(directory.file("anchor.pem"), CA_EC)?;
        let file_location = format!("FILE:{file}");
        let directory_location = format!("DIR:{}", directory.text());
        child_env::run_in_child(
            ENV_TEST,
            &[
                ("RSKRB5_LANE_B_FILE", Some(OsStr::new(&file_location))),
                ("RSKRB5_LANE_B_DIR", Some(OsStr::new(&directory_location))),
                ("RSKRB5_LANE_B_FILE_EMPTY", Some(OsStr::new("FILE:"))),
                ("RSKRB5_LANE_B_DIR_EMPTY", Some(OsStr::new("DIR:"))),
            ],
        );
        return Ok(());
    }
    for variable in ["RSKRB5_LANE_B_FILE", "RSKRB5_LANE_B_DIR"] {
        let profile = config(&format!(" pkinit_anchors = ENV:{variable}"))?;
        assert_eq!(
            KdcTrust::from_config(&profile, REALM)?.anchors().len(),
            1,
            "{variable}"
        );
    }
    for variable in ["RSKRB5_LANE_B_FILE_EMPTY", "RSKRB5_LANE_B_DIR_EMPTY"] {
        let profile = config(&format!(" pkinit_anchors = ENV:{variable}"))?;
        let result = KdcTrust::from_config(&profile, REALM);
        assert!(
            matches!(
                result,
                Err(Pkinit::UnsupportedLocation {
                    relation: "pkinit_anchors",
                    location: _
                })
            ),
            "{variable}: {result:?}"
        );
    }
    Ok(())
}

/// A PEM block of exactly `MAX_CERTIFICATE_BYTES` reaches the certificate
/// parser; one byte more is refused by its size.
#[test]
fn pem_blocks_are_bounded() -> Result<(), TestError> {
    let pem = |size: usize| pem::encode_string("CERTIFICATE", LineEnding::LF, &vec![0; size]);
    let at_bound = KdcTrust::from_pem(pem(0x4000)?.as_bytes());
    assert!(
        matches!(
            at_bound,
            Err(Pkinit::Malformed {
                structure: "certificate",
                reason: _
            })
        ),
        "{at_bound:?}"
    );
    let over = KdcTrust::from_pem(pem(0x4001)?.as_bytes());
    assert!(
        matches!(
            over,
            Err(Pkinit::TooLarge {
                structure: "PEM block",
                limit: 0x4000
            })
        ),
        "{over:?}"
    );
    Ok(())
}
