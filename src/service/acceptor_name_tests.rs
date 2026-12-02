//! The matching rule of an acceptor name on rules the GSS name constructors
//! never build.
//!
//! A host-based name that also names a realm is one: a transferred
//! credential can carry it.

use super::AcceptorName;

/// The components of the host-based name `HTTP@www.example.com`.
fn web() -> Vec<String> {
    vec!["HTTP".to_owned(), "www.example.com".to_owned()]
}

/// The host-based rule of [`web`] for `realm` (empty: any realm).
fn rule(realm: &str) -> AcceptorName {
    AcceptorName::new(realm.to_owned(), web(), true, false)
}

/// A host-based rule with a realm takes only tickets of that realm; one with
/// no realm takes a ticket of any realm.
#[test]
fn a_host_based_rule_with_a_realm_takes_only_that_realm() {
    assert!(
        rule("EXAMPLE.COM").matches("EXAMPLE.COM", &web()),
        "the rule's realm"
    );
    assert!(
        !rule("EXAMPLE.COM").matches("OTHER.COM", &web()),
        "another realm"
    );
    assert!(
        rule("").matches("OTHER.COM", &web()),
        "no realm in the rule"
    );
}
