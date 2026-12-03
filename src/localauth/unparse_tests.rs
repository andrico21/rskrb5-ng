//! MIT principal-name quoting ([`super::quote`]).

use super::quote;

/// An at sign is backslash-escaped only when the caller asks for it (a name with its realm).
#[test]
fn an_at_sign_is_escaped_only_when_asked() {
    let mut plain = String::new();
    quote("a@b", false, &mut plain);
    assert_eq!(plain, "a@b");
    let mut escaped = String::new();
    quote("a@b", true, &mut escaped);
    assert_eq!(escaped, "a\\@b");
}
