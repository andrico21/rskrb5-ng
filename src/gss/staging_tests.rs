//! The observer and the tests of [`super::room`], the one growth path of the staging buffers.

use core::{cell::RefCell, error::Error};

use zeroize::Zeroizing;

use super::room;

/// What a replaced block held, and whether every byte was zero after the wipe.
pub(crate) type Replaced = (Vec<u8>, bool);

std::thread_local! {
    /// One event per block `room` replaced on this test thread.
    static EVENTS: RefCell<Vec<Replaced>> = const { RefCell::new(Vec::new()) };
}

/// Record a replaced block: its bytes before the wipe, and the block after it.
pub(super) fn observe(before: Vec<u8>, wiped: &[u8]) {
    EVENTS.with_borrow_mut(|events| events.push((before, wiped.iter().all(|byte| *byte == 0))));
}

/// The replaced blocks that held bytes since the last call; the empty first
/// block of a buffer is not one of them.
pub(crate) fn outgrown() -> Vec<Replaced> {
    EVENTS.with_borrow_mut(|events| {
        events
            .drain(..)
            .filter(|event| !event.0.is_empty())
            .collect()
    })
}

/// A block whose spare room is exactly the room asked for stays; one byte less
/// replaces it, wipes it and keeps the live bytes.
#[test]
fn a_block_is_replaced_only_when_the_room_is_short() -> Result<(), Box<dyn Error>> {
    let spare = usize::try_from(6_u32)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(4 + spare));
    bytes.extend_from_slice(&[0x7E; 4]);
    drop(outgrown());

    room(&mut bytes, spare);
    assert!(outgrown().is_empty(), "the spare room was enough");
    assert_eq!(bytes.capacity(), 10);

    room(&mut bytes, spare + 1);
    assert_eq!(outgrown(), [(vec![0x7E; 4], true)]);
    assert_eq!(bytes.as_slice(), [0x7E; 4]);
    assert!(bytes.capacity() >= 11);
    Ok(())
}

/// The replacement at least doubles the live length, and holds the extra room.
#[test]
fn the_replacement_holds_the_room_and_doubles() -> Result<(), Box<dyn Error>> {
    let live = usize::try_from(8_u32)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(live));
    bytes.extend_from_slice(&[1; 8]);
    room(&mut bytes, 1);
    assert!(bytes.capacity() >= 2 * live, "doubles the live length");

    let mut wide = Zeroizing::new(Vec::with_capacity(live));
    wide.extend_from_slice(&[1; 8]);
    room(&mut wide, 100);
    assert!(wide.capacity() >= live + 100, "holds the room asked for");
    Ok(())
}
