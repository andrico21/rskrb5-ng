//! Sequence numbers, including MIT's tolerance for Heimdal's unsigned encodings.

use rskrb5_ng::{
    error::AuthMessage as Error,
    messages::{AuthContext, MessagePolicy},
};

use super::support::{acceptor, initiator};
use crate::context::TestError;

/// The time of every message.
const NOW: u64 = 1_893_553_447;

/// The policy: sequence numbers on, time checking off so that only the numbers decide.
fn sequenced() -> MessagePolicy {
    MessagePolicy::new()
        .checking_time(false)
        .checking_sequence(true)
}

/// Pins that messages in order are accepted with their numbers and the counters advance.
#[test]
fn messages_in_order_are_accepted() -> Result<(), TestError> {
    let mut sender = initiator(sequenced(), NOW)?.with_sequence(7, 0);
    let mut receiver = acceptor(sequenced(), NOW)?.with_sequence(0, 7);

    for (expected, private) in [(7_u32, true), (8, false), (9, true)] {
        let wire = if private {
            sender.mk_priv(b"p")?
        } else {
            sender.mk_safe(b"s")?
        };
        let delivered = if private {
            receiver.rd_priv(&wire)?
        } else {
            receiver.rd_safe(&wire)?
        };
        assert_eq!(delivered.sequence(), Some(expected));
    }
    assert_eq!(sender.local_sequence(), 10);
    assert_eq!(receiver.remote_sequence(), 10);
    Ok(())
}

/// Pins that a repeated, skipped or out-of-order number is refused with both numbers named.
#[test]
fn a_wrong_number_is_refused() -> Result<(), TestError> {
    let mut sender = initiator(sequenced(), NOW)?.with_sequence(0, 0);
    let mut receiver = acceptor(sequenced(), NOW)?.with_sequence(0, 0);
    let first = sender.mk_priv(b"0")?;
    let second = sender.mk_priv(b"1")?;
    let third = sender.mk_priv(b"2")?;

    assert!(matches!(
        receiver.rd_priv(&second),
        Err(Error::BadSequence {
            expected: 0,
            received: 1
        })
    ));
    drop(receiver.rd_priv(&first)?);
    assert!(matches!(
        receiver.rd_priv(&first),
        Err(Error::BadSequence {
            expected: 1,
            received: 0
        })
    ));
    assert!(matches!(
        receiver.rd_priv(&third),
        Err(Error::BadSequence {
            expected: 1,
            received: 2
        })
    ));
    drop(receiver.rd_priv(&second)?);
    Ok(())
}

/// Pins that with sequence checking on a message without a number is refused.
#[test]
fn a_missing_number_is_refused() -> Result<(), TestError> {
    let mut sender = initiator(MessagePolicy::new().checking_time(false), NOW)?;
    let wire = sender.mk_priv(b"unnumbered")?;
    let mut receiver = acceptor(sequenced(), NOW)?;

    assert!(matches!(
        receiver.rd_priv(&wire),
        Err(Error::MissingSequence)
    ));
    Ok(())
}

/// Pins MIT's Heimdal tolerance (`privsafe.c:225-304`): a counter of 0x80 sent as 0xFFFFFF80 is accepted once.
#[test]
fn heimdal_unsigned_encodings_are_accepted_like_mit() -> Result<(), TestError> {
    let mut sender = initiator(sequenced(), NOW)?.with_sequence(0xFFFF_FF80, 0);
    let mut receiver = acceptor(sequenced(), NOW)?.with_sequence(0, 0x80);

    let wire = sender.mk_priv(b"heimdal")?;

    assert_eq!(receiver.rd_priv(&wire)?.sequence(), Some(0xFFFF_FF80));
    assert_eq!(receiver.remote_sequence(), 0x81);
    Ok(())
}

/// What the receiver has learned about its peer before the cases start.
#[derive(Clone, Copy)]
enum Learned {
    /// A new context: neither flag set.
    Nothing,
    /// A counter of 0x80 arrived as 0x80: the peer sends signed numbers.
    Signed,
    /// A counter of 0x80 arrived as 0xFFFFFF80: the peer is Heimdal 0.5.2.
    Heimdal,
}

/// One receiver and the numbers delivered to it in order.
struct Case {
    /// What the receiver knows before the first number.
    learned: Learned,
    /// The number the receiver expects first.
    expected: u32,
    /// Each delivered number and whether the receiver accepts it.
    steps: &'static [(u32, bool)],
    /// The number the receiver expects after the last step.
    remote_after: u32,
}

/// Deliver `received` to `receiver`: whether it is accepted.
fn delivered(receiver: &mut AuthContext, received: u32) -> Result<bool, TestError> {
    let mut sender = initiator(sequenced(), NOW)?.with_sequence(received, 0);
    let wire = sender.mk_priv(b"n")?;
    match receiver.rd_priv(&wire) {
        Ok(_) => Ok(true),
        Err(Error::BadSequence { received: seen, .. }) if seen == received => Ok(false),
        Err(other) => Err(other.into()),
    }
}

/// A receiver that has learned `learned` and now expects `expected`.
fn receiver_for(learned: Learned, expected: u32) -> Result<AuthContext, TestError> {
    let mut receiver = acceptor(sequenced(), NOW)?.with_sequence(0, 0x80);
    match learned {
        Learned::Nothing => {}
        Learned::Signed => assert!(delivered(&mut receiver, 0x80)?),
        Learned::Heimdal => assert!(delivered(&mut receiver, 0xFFFF_FF80)?),
    }
    Ok(receiver.with_sequence(0, expected))
}

/// Pins MIT's `k5_privsafe_check_seqnum`: exact numbers, the three Heimdal unsigned forms
/// (accepted only when every bit of the form matches), what each side learns, and the
/// start-of-conversation counters 0x100, 0x10000 and 0x1000000.
#[test]
fn acceptance_follows_mit_for_every_form_of_the_number() -> Result<(), TestError> {
    const CASES: &[Case] = &[
        // Plain numbers.
        Case {
            learned: Learned::Nothing,
            expected: 5,
            steps: &[(5, true), (6, true), (8, false), (7, true)],
            remote_after: 8,
        },
        Case {
            learned: Learned::Nothing,
            expected: 5,
            steps: &[(6, false), (4, false)],
            remote_after: 5,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0xFFFF_FFFF,
            steps: &[(0xFFFF_FFFF, true)],
            remote_after: 0,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0xFF81_2345,
            steps: &[(0xFF81_2345, true)],
            remote_after: 0xFF81_2346,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0xFF81_2345,
            steps: &[(0xFF81_2346, false)],
            remote_after: 0xFF81_2345,
        },
        // A high number that is not the expected one, with no Heimdal form behind it.
        Case {
            learned: Learned::Nothing,
            expected: 5,
            steps: &[(0xFF80_0005, false)],
            remote_after: 5,
        },
        // The Heimdal forms of 24-bit, 16-bit and 8-bit counters.
        Case {
            learned: Learned::Nothing,
            expected: 0x81_2345,
            steps: &[(0xFF81_2345, true)],
            remote_after: 0x81_2346,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0x9234,
            steps: &[(0xFFFF_9234, true)],
            remote_after: 0x9235,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0x91,
            steps: &[(0xFFFF_FF91, true)],
            remote_after: 0x92,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0x80,
            steps: &[(0xFFFF_FF80, true)],
            remote_after: 0x81,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0xFF,
            steps: &[(0xFFFF_FFFF, true)],
            remote_after: 0x100,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0xFFFF,
            steps: &[(0xFFFF_FFFF, true)],
            remote_after: 0x1_0000,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0xFF_FFFF,
            steps: &[(0xFFFF_FFFF, true)],
            remote_after: 0x100_0000,
        },
        // Numbers that match the form only in part.
        Case {
            learned: Learned::Nothing,
            expected: 0x81_2345,
            steps: &[(0xFF81_2346, false)],
            remote_after: 0x81_2345,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0x9234,
            steps: &[
                (0xFFFF_9235, false),
                (0xFF80_9234, false),
                (0xFF80_0001, false),
            ],
            remote_after: 0x9234,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0x1234,
            steps: &[(0xFF80_1234, false)],
            remote_after: 0x1234,
        },
        Case {
            learned: Learned::Nothing,
            expected: 5,
            steps: &[
                (0xFFFF_9235, false),
                (0xFFFF_FF85, false),
                (0xFFFF_FF05, false),
            ],
            remote_after: 5,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0x91,
            steps: &[(0xFFFF_FF92, false), (0xFF80_0091, false)],
            remote_after: 0x91,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0x11,
            steps: &[(0xFF80_0011, false)],
            remote_after: 0x11,
        },
        // A peer that sends signed numbers is never given the Heimdal reading.
        Case {
            learned: Learned::Nothing,
            expected: 0x80,
            steps: &[(0x80, true), (0xFFFF_FF81, false), (0x81, true)],
            remote_after: 0x82,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0xBB,
            steps: &[(0xBB, true), (0xFFFF_FFBC, false), (0xBC, true)],
            remote_after: 0xBD,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0x8123,
            steps: &[(0x8123, true), (0xFFFF_8124, false), (0x8124, true)],
            remote_after: 0x8125,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0x81_2345,
            steps: &[(0x81_2345, true), (0xFF81_2346, false), (0x81_2346, true)],
            remote_after: 0x81_2347,
        },
        // A counter below those ranges teaches nothing, so the Heimdal form is still read.
        Case {
            learned: Learned::Nothing,
            expected: 0x7F,
            steps: &[(0x7F, true), (0xFFFF_FF80, true)],
            remote_after: 0x81,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0x7FFF,
            steps: &[(0x7FFF, true), (0xFFFF_8000, true)],
            remote_after: 0x8001,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0x7F_FFFF,
            steps: &[(0x7F_FFFF, true), (0xFF80_0000, true)],
            remote_after: 0x80_0001,
        },
        Case {
            learned: Learned::Signed,
            expected: 7,
            steps: &[(7, true), (8, true), (0x10, false)],
            remote_after: 9,
        },
        Case {
            learned: Learned::Signed,
            expected: 0x81,
            steps: &[(0xFFFF_FF81, false)],
            remote_after: 0x81,
        },
        Case {
            learned: Learned::Signed,
            expected: 0xFF81_2345,
            steps: &[(0xFF81_2345, true), (0xFF81_2347, false)],
            remote_after: 0xFF81_2346,
        },
        // A peer known to be Heimdal: high numbers must equal the expected one.
        Case {
            learned: Learned::Heimdal,
            expected: 0xFF81_2345,
            steps: &[(0xFF81_2345, true), (0xFF81_2346, true)],
            remote_after: 0xFF81_2347,
        },
        Case {
            learned: Learned::Heimdal,
            expected: 0xFF81_2345,
            steps: &[(0xFF81_2346, false)],
            remote_after: 0xFF81_2345,
        },
        Case {
            learned: Learned::Heimdal,
            expected: 0x81_2345,
            steps: &[(0xFF81_2345, true)],
            remote_after: 0x81_2346,
        },
        // The start of a conversation that began at zero.
        Case {
            learned: Learned::Nothing,
            expected: 0,
            steps: &[(0x100, true)],
            remote_after: 0x101,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0,
            steps: &[(0x1_0000, true)],
            remote_after: 0x1_0001,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0,
            steps: &[(0x100_0000, true)],
            remote_after: 0x100_0001,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0,
            steps: &[
                (0x101, false),
                (0x2_0000, false),
                (1, false),
                (0xFF00_0000, false),
            ],
            remote_after: 0,
        },
        Case {
            learned: Learned::Nothing,
            expected: 0,
            steps: &[(0, true)],
            remote_after: 1,
        },
        Case {
            learned: Learned::Nothing,
            expected: 5,
            steps: &[(0x100, false), (0x1_0000, false), (0x100_0000, false)],
            remote_after: 5,
        },
        Case {
            learned: Learned::Heimdal,
            expected: 0,
            steps: &[(0x100, false), (0x1_0000, false), (0, true)],
            remote_after: 1,
        },
    ];

    for (index, case) in CASES.iter().enumerate() {
        let mut receiver = receiver_for(case.learned, case.expected)?;
        for &(received, accepted) in case.steps {
            assert_eq!(
                delivered(&mut receiver, received)?,
                accepted,
                "case {index}: expected {:#x}, received {received:#x}",
                case.expected,
            );
        }
        assert_eq!(
            receiver.remote_sequence(),
            case.remote_after,
            "case {index}"
        );
    }
    Ok(())
}
