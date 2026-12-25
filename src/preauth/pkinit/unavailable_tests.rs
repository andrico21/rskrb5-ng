//! Without the leaf the operations no public flow reaches still report `Unavailable`.

use super::{
    exchange::verify_anonymous,
    ops::{self, Rules},
};
use crate::{error::Pkinit as Error, keytab::EncryptionKey};

/// A key for the reply and the session of an anonymous reply.
fn key() -> EncryptionKey {
    EncryptionKey::new(18, vec![7_u8; 32])
}

/// Selecting a candidate with rules is unavailable, never an index.
#[test]
fn rule_selection_is_unavailable_without_the_leaf() {
    assert!(
        matches!(ops::select_rules(&Rules, &[]), Err(Error::Unavailable)),
        "a candidate was selected without the leaf"
    );
}

/// Parsing revocation lists is unavailable, never an empty list.
#[test]
fn crl_parsing_is_unavailable_without_the_leaf() {
    assert!(
        matches!(ops::pem_crls(b""), Err(Error::Unavailable)),
        "revocation lists were parsed without the leaf"
    );
}

/// Nothing can vouch for an anonymous reply: the check reports the missing leaf for any
/// key-exchange value instead of accepting the reply.
#[test]
fn anonymous_reply_check_is_unavailable_without_the_leaf() {
    assert!(
        matches!(
            verify_anonymous(Some(&[1_u8, 2][..]), &key(), &key()),
            Err(Error::Unavailable)
        ),
        "an anonymous reply was accepted without the leaf"
    );
    assert!(
        matches!(
            verify_anonymous(None, &key(), &key()),
            Err(Error::Anonymous { reason: _ })
        ),
        "a reply without PA-PKINIT-KX was not refused as such without the leaf"
    );
}
