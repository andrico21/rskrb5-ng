//! `Guard::emit`: the byte cap of one event is applied at a character boundary.

use rskrb5_ng::trace::{Event, ExchangeKind, Guard, Identity, Options, capture::Memory};

use super::bounded::bounded;
use crate::context::TestError;

/// An event longer than its cap is cut to it, and the cut falls on a character.
///
/// The cut walks back from the cap to the nearest boundary; a walk that does not
/// stop at one never ends.
#[test]
fn an_event_is_cut_at_its_byte_cap() -> Result<(), TestError> {
    let lines = bounded("emit", || {
        let sink = Memory::new();
        let guard = Guard::new(
            sink.clone(),
            Options::new()
                .with_identities(true)
                .with_max_event_bytes(96),
        );
        // Given an identity of two-byte characters, so that the cap falls inside one.
        let long = "\u{e9}".repeat(200);
        guard.emit(&Event::ExchangeStarted {
            kind: ExchangeKind::Initial,
            client: Identity::new(&long),
            service: Identity::new("svc"),
        });
        sink.lines()
    })?;
    let [line] = lines.as_slice() else {
        return Err(format!("one line, got {lines:?}").into());
    };
    assert!(line.starts_with("exchange-started "), "{line}");
    assert!(line.len() <= 96, "{}", line.len());
    assert!(line.len() >= 95, "{}", line.len());
    Ok(())
}
