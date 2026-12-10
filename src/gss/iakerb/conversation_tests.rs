//! The initiator's own record: MIT's hop bound and the default byte bounds.
//!
//! The initiator builds its [`Conversation`] with [`Conversation::with_defaults`];
//! no policy reaches it, and `Token::encode` and `Token::decode` refuse a token
//! at the same 256 KiB first, so only a test of the record itself can see that
//! the three bounds are there.

use super::{Error, RelayPolicy, conversation::Conversation};

/// The 27th own token is refused with MIT's `IAKERB_MAX_HOPS` of 26, and the
/// refusal counts nothing.
#[test]
fn the_initiator_record_refuses_the_27th_round() -> Result<(), Error> {
    let mut record = Conversation::with_defaults();
    for _ in 0_u8..26 {
        drop(record.produce(vec![0])?);
    }
    for _ in 0_u8..2 {
        assert!(matches!(
            record.produce(vec![0]),
            Err(Error::RoundLimit { maximum: 26 })
        ));
    }
    assert_eq!(record.transcript().len(), 26);
    Ok(())
}

/// A token of the message bound is taken, one byte more is refused, whether it
/// is checked alone or appended to the transcript (which records nothing).
#[test]
fn the_initiator_record_refuses_a_token_over_the_message_bound() -> Result<(), Error> {
    let mut record = Conversation::with_defaults();
    record.check_size(0x4_0000)?;
    let refused = |outcome: Result<(), Error>| {
        matches!(
            outcome,
            Err(Error::TokenTooLarge {
                maximum: 0x4_0000,
                actual: 0x4_0001
            })
        )
    };
    assert!(refused(record.check_size(0x4_0001)));
    assert!(refused(record.append(&vec![0; 0x4_0001])));
    assert_eq!(record.transcript(), Vec::<u8>::new());
    Ok(())
}

/// Four tokens of the message bound fill the 1 MiB transcript; one byte more
/// is refused and recorded nowhere.
#[test]
fn the_initiator_record_refuses_a_transcript_over_its_bound() -> Result<(), Error> {
    let mut record = Conversation::with_defaults();
    for _ in 0_u8..4 {
        record.append(&vec![0; RelayPolicy::DEFAULT_MAX_MESSAGE_BYTES])?;
    }
    assert_eq!(record.transcript().len(), 0x10_0000);
    assert!(matches!(
        record.append(&[0]),
        Err(Error::TranscriptTooLarge { maximum: 0x10_0000 })
    ));
    assert_eq!(record.transcript().len(), 0x10_0000);
    Ok(())
}
