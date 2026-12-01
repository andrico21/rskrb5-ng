//! The principal text forms of CCAPI against MIT 1.22.2 `krb5_parse_name`.

use rskrb5_ng::ccache::Principal;

use crate::principal_text::parse;

/// An unescaped `/` or `@` inside the realm is malformed, as MIT 1.22.2
/// `allocate_princ` (`src/lib/krb5/krb/parse.c`) refuses it; escaped, both
/// are realm text.
#[test]
fn separators_inside_the_realm_must_be_escaped() {
    // Given realms with a bare and an escaped `/` and `@`.
    // When they are parsed.
    // Then the bare ones are refused and the escaped ones kept.
    assert_eq!(parse("a@R/x"), None);
    assert_eq!(parse("a@R@S"), None);
    assert_eq!(
        parse("a@R\\/x\\@S"),
        Some(Principal::new("R/x@S", 1, vec!["a".to_owned()]))
    );
}
