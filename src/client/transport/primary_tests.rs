//! The watch of a login's answers ([`super::Watch`]).

use std::sync::PoisonError;

use super::{ANSWERED, Watch, record_answer};

/// A watch owns an entry of `ANSWERED` only while it lives: dropping it removes the entry.
#[test]
fn a_watch_removes_its_entry_when_dropped() {
    let watch = Watch::start();
    let key = watch.0;
    record_answer(Some(key), "kdc.example.com", 88);
    assert_eq!(watch.heard(), [("kdc.example.com".to_owned(), 88)]);
    drop(watch);
    let held = ANSWERED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains_key(&key);
    assert!(!held, "the entry of a finished login stays in ANSWERED");
}
