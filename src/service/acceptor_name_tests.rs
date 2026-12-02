//! The matching rule of an acceptor name on rules the GSS name constructors
//! never build: a host-based name that also names a realm (a transferred
//! credential can carry one).

use super::AcceptorName;

/// `parts` as owned components.
fn components(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_owned()).collect()
}

/// A host-based rule with a realm takes only tickets of that realm; one with
/// no realm takes a ticket of any realm.
#[test]
fn a_host_based_rule_with_a_realm_takes_only_that_realm() {
    let web = components(&["HTTP", "www.example.com"]);
    let bound = AcceptorName::new("EXAMPLE.COM".to_owned(), web.clone(), true, false);
    let open = AcceptorName::new(String::new(), web.clone(), true, false);
    assert!(bound.matches("EXAMPLE.COM", &web), "the rule's realm");
    assert!(!bound.matches("OTHER.COM", &web), "another realm");
    assert!(open.matches("OTHER.COM", &web), "no realm in the rule");
}
