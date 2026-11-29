//! The rules a credential applies to names, stores, lifetimes and targets.
//!
//! An acceptor credential names only a principal its keytab holds; an
//! initiator credential only its own client; the `verify` store key needs a
//! password and an initiator; a target needs components; an expired service
//! ticket is never used; a credential's lifetime is its TGT's.

use core::time::Duration;
use std::{
    env, fs, process,
    time::{SystemTime, UNIX_EPOCH},
};

use rskrb5_ng::{
    client::principal::Principal,
    error::Gss,
    gss::{
        CredStore, Credential, CredentialUsage, InitStep, Initiator, InitiatorOptions, Name,
        NameType,
    },
};

use super::{
    context::{Context as _, TestError},
    support::{HOST, cache, cached, keytab, target, tgt, ticket_for},
};

/// The host-based name `HTTP@<host>`.
fn hostbased(host: &str) -> Result<Name, TestError> {
    Ok(Name::import(
        format!("HTTP@{host}").as_bytes(),
        NameType::HostbasedService,
    )?)
}

/// POSIX seconds of `at`.
fn seconds(at: SystemTime) -> Result<u32, TestError> {
    Ok(u32::try_from(at.duration_since(UNIX_EPOCH)?.as_secs())?)
}

/// An acceptor credential takes a name its keytab holds and refuses another
/// host; an initiator credential takes its own client and refuses another.
#[test]
fn credential_names_must_fit_the_credential() -> Result<(), TestError> {
    let acceptor = Credential::from_keytab(keytab(&[HOST]));
    let named = acceptor.with_name(hostbased(HOST)?)?;
    assert!(
        named
            .inquire()
            .name()
            .context("a name")?
            .compare(&hostbased(HOST)?)
    );
    assert!(matches!(
        Credential::from_keytab(keytab(&[HOST])).with_name(hostbased("other.example.com")?),
        Err(Gss::NoCredential(_))
    ));
    let initiator = Credential::from_ccache(cache(vec![cached(&ticket_for(HOST, &[])?)?]))?;
    let alice = Name::import(b"alice@EXAMPLE.COM", NameType::Principal)?;
    assert!(initiator.with_name(alice)?.inquire().name().is_some());
    let other = Credential::from_ccache(cache(vec![cached(&ticket_for(HOST, &[])?)?]))?;
    assert!(matches!(
        other.with_name(Name::import(b"bob@EXAMPLE.COM", NameType::Principal)?),
        Err(Gss::NoCredential(_))
    ));
    Ok(())
}

/// The `verify` store key is refused without a password and for an acceptor
/// credential, even when the cache and the keytab it needs are named.
#[test]
fn verify_keys_need_a_password_and_an_initiator() -> Result<(), TestError> {
    let directory = env::temp_dir().join(format!(
        "gss-verify-{}-{}",
        process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    fs::create_dir_all(&directory)?;
    let keytab_path = directory.join("service.keytab");
    keytab(&[HOST]).save(&keytab_path)?;
    let cache_path = directory.join("client.ccache");
    cache(vec![cached(&ticket_for(HOST, &[])?)?]).save(&cache_path)?;
    let keytab_name = format!("FILE:{}", keytab_path.display());
    let without_password = CredStore::new()
        .with("ccache", &format!("FILE:{}", cache_path.display()))?
        .with("keytab", &keytab_name)?
        .with("verify", "")?;
    let initiating =
        Credential::acquire_cred_from(None, CredentialUsage::Initiate, &without_password);
    assert!(
        matches!(initiating, Err(Gss::NoCredential(_))),
        "{initiating:?}"
    );
    let accepting = CredStore::new()
        .with("password", "correct horse")?
        .with("keytab", &keytab_name)?
        .with("verify", "")?;
    let result = Credential::acquire_cred_from(None, CredentialUsage::Accept, &accepting);
    assert!(matches!(result, Err(Gss::NoCredential(_))), "{result:?}");
    fs::remove_dir_all(&directory)?;
    Ok(())
}

/// A target without components (and not a certificate) is a bad name.
#[test]
fn targets_need_components() -> Result<(), TestError> {
    let credential = Credential::from_ccache(cache(vec![cached(&ticket_for(HOST, &[])?)?]))?;
    let empty = Name::from_principal(&Principal::new("EXAMPLE.COM", 1, Vec::<String>::new()));
    let mut initiator = Initiator::new(empty, InitiatorOptions::new());
    assert!(matches!(
        initiator.init_sec_context(&credential, None),
        Err(Gss::BadName(_))
    ));
    Ok(())
}

/// An expired service ticket in the cache is never used for a target.
#[test]
fn expired_service_tickets_are_not_used() -> Result<(), TestError> {
    let mut entry = cached(&ticket_for(HOST, &[])?)?;
    let past = seconds(
        SystemTime::now()
            .checked_sub(Duration::from_secs(600))
            .context("ten minutes ago")?,
    )?;
    entry.times_mut().end_time = past;
    let credential = Credential::from_ccache(cache(vec![entry]))?;
    let mut initiator = Initiator::new(target(HOST)?, InitiatorOptions::new());
    let result = initiator.init_sec_context(&credential, None);
    assert!(
        !matches!(result, Ok(InitStep::Continue(_) | InitStep::Complete(_))),
        "an expired ticket made a token"
    );
    Ok(())
}

/// A credential's lifetime is its TGT's, wherever the TGT sits in the cache.
#[test]
fn credential_lifetime_is_the_tgts() -> Result<(), TestError> {
    let mut service = cached(&ticket_for(HOST, &[])?)?;
    let sooner = seconds(
        SystemTime::now()
            .checked_add(Duration::from_secs(1200))
            .context("in twenty minutes")?,
    )?;
    service.times_mut().end_time = sooner;
    let tgt = tgt(&[])?;
    let tgt_end = tgt.times().end_time;
    assert_ne!(tgt_end, sooner);
    let credential = Credential::from_ccache(cache(vec![service, tgt]))?;
    let expires = credential.inquire().expires().context("an expiry")?;
    assert_eq!(seconds(expires)?, tgt_end);
    Ok(())
}

/// `gss_acquire_cred` for an acceptor with a desired name takes it only when
/// the default keytab holds a key for it.
#[cfg(feature = "tokio")]
#[test]
fn default_acceptor_names_must_be_in_the_keytab() -> Result<(), TestError> {
    use rskrb5_ng::config::Config;

    use crate::env::{in_child, run_in_child};

    const TEST_PATH: &str = "tests::credential_rules::default_acceptor_names_must_be_in_the_keytab";
    if !in_child(TEST_PATH) {
        run_in_child(TEST_PATH, &[("KRB5_KTNAME", None)]);
        return Ok(());
    }
    let directory = env::temp_dir().join(format!(
        "gss-default-keytab-{}-{}",
        process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    fs::create_dir_all(&directory)?;
    let keytab_path = directory.join("service.keytab");
    keytab(&[HOST]).save(&keytab_path)?;
    let config = Config::parse(&format!(
        "[libdefaults]\n default_keytab_name = FILE:{}\n",
        keytab_path.display()
    ))?;
    let named =
        Credential::acquire_cred(Some(&hostbased(HOST)?), CredentialUsage::Accept, &config)?;
    assert!(
        named
            .inquire()
            .name()
            .context("a name")?
            .compare(&hostbased(HOST)?)
    );
    assert!(matches!(
        Credential::acquire_cred(
            Some(&hostbased("other.example.com")?),
            CredentialUsage::Accept,
            &config
        ),
        Err(Gss::NoCredential(_))
    ));
    fs::remove_dir_all(&directory)?;
    Ok(())
}
