//! MIT principal-name quoting ([`super::quote`]).

use super::quote;

/// `text` quoted, with the at sign escaped or not.
fn quoted(text: &str, escape_at: bool) -> String {
    let mut out = String::new();
    quote(text, escape_at, &mut out);
    out
}

/// An at sign is backslash-escaped only when the caller asks for it (a name with its realm).
#[test]
fn an_at_sign_is_escaped_only_when_asked() {
    assert_eq!(quoted("a@b", false), "a@b");
    assert_eq!(quoted("a@b", true), "a\\@b");
}
