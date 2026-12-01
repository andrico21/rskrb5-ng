//! A named GSS acceptor credential needs a keytab key for the name, matched as MIT's
//! `krb5_sname_match` does.

use rskrb5_ng::{
    gss::{Credential, Name, NameType},
    keytab::{self, EncryptionKey, Keytab},
};

use super::TestError;

/// A keytab holding one key for `realm` and the principal `components`.
fn held(realm: &str, name_type: i32, components: &[&str]) -> Keytab {
    let mut keytab = Keytab::new();
    keytab.entries_mut().push(keytab::Entry::new(
        keytab::Principal::new(
            realm,
            name_type,
            components.iter().map(|part| (*part).to_owned()),
        ),
        0,
        1,
        EncryptionKey::new(18, vec![0x42; 32]),
        1,
    ));
    keytab
}

/// Whether a credential over `keytab` can be named `name`.
fn names(keytab: Keytab, name: Name) -> bool {
    Credential::from_keytab(keytab).with_name(name).is_ok()
}

/// A principal name needs a key of the same realm and the same components.
#[test]
fn a_principal_name_needs_the_same_realm_and_components() -> Result<(), TestError> {
    let alice = || Name::import(b"alice@EXAMPLE.COM", NameType::Principal);
    assert!(names(held("EXAMPLE.COM", 1, &["alice"]), alice()?));
    assert!(!names(held("EXAMPLE.COM", 1, &["bob"]), alice()?));
    assert!(!names(held("OTHER.COM", 1, &["alice"]), alice()?));
    Ok(())
}

/// A host-based name needs a key of its service, and of its host.
#[test]
fn a_host_based_name_needs_the_service_and_the_host() -> Result<(), TestError> {
    let web = || Name::import(b"HTTP@www.example.com", NameType::HostbasedService);
    assert!(names(
        held("EXAMPLE.COM", 3, &["HTTP", "www.example.com"]),
        web()?
    ));
    assert!(!names(
        held("EXAMPLE.COM", 3, &["HTTP", "other.example.com"]),
        web()?
    ));
    assert!(!names(
        held("EXAMPLE.COM", 3, &["ftp", "www.example.com"]),
        web()?
    ));
    Ok(())
}
