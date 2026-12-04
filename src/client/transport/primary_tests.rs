//! The watch of a login's answers ([`super::Watch`]).

use std::sync::PoisonError;

use super::{ANSWERED, Watch, record_answer};

/// What a watch hears of one answer, and whether `ANSWERED` still holds its entry once the watch is
/// dropped.
fn heard_then_held_after_drop() -> (Vec<(String, u16)>, bool) {
    let watch = Watch::start();
    let key = watch.0;
    record_answer(Some(key), "kdc.example.com", 88);
    let heard = watch.heard();
    drop(watch);
    let held = ANSWERED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains_key(&key);
    (heard, held)
}

/// A watch owns an entry of `ANSWERED` only while it lives: dropping it removes the entry.
#[test]
fn a_watch_removes_its_entry_when_dropped() {
    assert_eq!(
        heard_then_held_after_drop(),
        (vec![("kdc.example.com".to_owned(), 88)], false),
        "the watch hears its answer, and the entry of a finished login must leave ANSWERED"
    );
}
