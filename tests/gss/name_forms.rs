//! The principal kinds, quoting, predicates and limits of names.
//!
//! MIT's parser gives `krbtgt/<realm>` two-component names `NT_SRV_INST`, the
//! anonymous principal `NT_WELLKNOWN` and everything else `NT_PRINCIPAL`; the
//! display quotes the separators and the control characters MIT quotes; a
//! string user id is decimal digits only; a name is at most 4096 bytes.

use rskrb5_ng::{
    client::principal::Principal,
    error::Gss,
    gss::{Name, NameType},
};

use super::context::{Context as _, TestError};

/// The longest text name.
const MAX_NAME_LEN: usize = 0x1000;

/// The Kerberos name type `name` imported as a principal name gets.
fn kind_of(name: &str) -> Result<i32, Gss> {
    Ok(Name::import(name.as_bytes(), NameType::Principal)?
        .principal()
        .name_type)
}

/// Only a two-component name whose first component is `krbtgt` is a service
/// instance, and only the anonymous principal in the anonymous realm is
/// well known.
#[test]
fn principal_kinds_follow_mit_parsing() -> Result<(), TestError> {
    for (name, kind) in [
        ("krbtgt/EXAMPLE.COM@EXAMPLE.COM", 2_i32),
        ("krbtgt@EXAMPLE.COM", 1_i32),
        ("krbtgt/EXAMPLE.COM/extra@EXAMPLE.COM", 1_i32),
        ("host/krbtgt@EXAMPLE.COM", 1_i32),
        ("WELLKNOWN/ANONYMOUS@WELLKNOWN:ANONYMOUS", 11_i32),
        ("WELLKNOWN/ANONYMOUS@EXAMPLE.COM", 1_i32),
        ("WELLKNOWN/OTHER@WELLKNOWN:ANONYMOUS", 1_i32),
        ("alice@EXAMPLE.COM", 1_i32),
    ] {
        assert_eq!(kind_of(name)?, kind, "{name}");
    }
    Ok(())
}

/// A name is anonymous only with both the anonymous components and the
/// anonymous realm; a user is neither anonymous nor host-based.
#[test]
fn anonymous_needs_components_and_realm() -> Result<(), TestError> {
    for (name, anonymous) in [
        ("WELLKNOWN/ANONYMOUS@WELLKNOWN:ANONYMOUS", true),
        ("WELLKNOWN/ANONYMOUS@EXAMPLE.COM", false),
        ("alice@WELLKNOWN:ANONYMOUS", false),
        ("alice@EXAMPLE.COM", false),
    ] {
        let imported = Name::import(name.as_bytes(), NameType::Principal)?;
        assert_eq!(imported.is_anonymous(), anonymous, "{name}");
        assert!(!imported.is_hostbased(), "{name}");
    }
    let service = Name::import(b"HTTP@www.example.com", NameType::HostbasedService)?;
    assert!(service.is_hostbased());
    assert!(!service.is_anonymous());
    Ok(())
}

/// The display quotes a newline, a backspace and a NUL in a component as
/// MIT's `krb5_unparse_name` does.
#[test]
fn display_quotes_control_characters() {
    assert_eq!(
        Name::from_principal(&Principal::new(
            "EXAMPLE.COM",
            1,
            ["a\nb", "c\u{8}d", "e\0f"],
        ))
        .display()
        .0,
        "a\\nb/c\\bd/e\\0f@EXAMPLE.COM"
    );
}

/// A string user id is decimal digits: a sign is refused before the
/// resolver is asked.
#[test]
fn string_uids_are_digits_only() -> Result<(), TestError> {
    let resolve = |uid: u32| (uid == 5).then(|| "alice@EXAMPLE.COM".to_owned());
    assert!(
        Name::import_uid(b"5", NameType::StringUid, resolve)?
            .compare(&Name::import(b"alice@EXAMPLE.COM", NameType::Principal)?)
    );
    for refused in [&b"+5"[..], b"", b"5a"] {
        assert!(
            matches!(
                Name::import_uid(refused, NameType::StringUid, resolve),
                Err(Gss::BadName(_))
            ),
            "{refused:?}"
        );
    }
    Ok(())
}

/// A text name of 4096 bytes imports, one of 4097 is `NameTooLong`.
#[test]
fn text_names_are_at_most_4096_bytes() -> Result<(), TestError> {
    let at_bound = format!("{}@R", "a".repeat(MAX_NAME_LEN.saturating_sub(2)));
    let imported = Name::import(at_bound.as_bytes(), NameType::Principal)?;
    assert_eq!(imported.principal().realm, "R");
    let over = format!("{}@R", "a".repeat(MAX_NAME_LEN.saturating_sub(1)));
    assert!(matches!(
        Name::import(over.as_bytes(), NameType::Principal),
        Err(Gss::NameTooLong { maximum: MAX_NAME_LEN, actual }) if actual == MAX_NAME_LEN.saturating_add(1)
    ));
    Ok(())
}

/// A composite exported name keeps its attribute blob unread; an ordinary
/// name has none.
#[test]
fn composite_names_keep_their_attribute_blob() -> Result<(), TestError> {
    let plain = Name::import(b"alice@EXAMPLE.COM", NameType::Principal)?;
    assert_eq!(plain.composite_attributes(), None);
    let mut composite = plain.export()?;
    *composite.get_mut(1).context("the token type")? = 0x02;
    composite.extend_from_slice(&2_u32.to_be_bytes());
    composite.extend_from_slice(&[0xab, 0xcd]);
    let name = Name::import(&composite, NameType::CompositeExport)?;
    assert_eq!(name.composite_attributes(), Some(&[0xab, 0xcd][..]));
    Ok(())
}
