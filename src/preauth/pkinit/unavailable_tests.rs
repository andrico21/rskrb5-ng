//! Without the leaf the operations no public flow reaches still report `Unavailable`.

use super::ops::{self, Rules};
use crate::error::Pkinit as Error;

/// Selecting a candidate with rules is unavailable, never an index.
#[test]
fn rule_selection_is_unavailable_without_the_leaf() {
    let outcome = ops::select_rules(&Rules, &[]);
    assert!(matches!(outcome, Err(Error::Unavailable)), "{outcome:?}");
}

/// Parsing revocation lists is unavailable, never an empty list.
#[test]
fn crl_parsing_is_unavailable_without_the_leaf() {
    let outcome = ops::pem_crls(b"");
    assert!(matches!(outcome, Err(Error::Unavailable)), "{outcome:?}");
}
