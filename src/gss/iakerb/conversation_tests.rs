//! The initiator's own record: MIT's hop bound and the default byte bounds.
//!
//! Each test takes the [`Conversation`] out of an initiator built by
//! [`Context::initiator`], the record its steps append to, so a record built
//! from other bounds fails it. Two bounds are not reachable through the steps:
//! the 27th round needs the most both exchanges can send (16 AS requests and
//! 11 TGS requests) and `Token::encode` and `Token::decode` refuse a token at
//! the same 256 KiB before the record can. The transcript bound is also driven
//! through the steps, in `tests/gss_iakerb/initiator_bounds.rs`.

use core::error::Error as StdError;

use super::{Config, Context, Error, RelayPolicy, Role, conversation::Conversation};
use crate::gss::{InitiatorOptions, Name, NameType};

/// What a test of the record fails with.
type TestError = Box<dyn StdError + Send + Sync>;

/// A fresh initiator context for `HTTP@www.example.com`.
fn initiator() -> Result<Context, TestError> {
    let config = Config::parse("[libdefaults]\n default_realm = EXAMPLE.COM\n")?;
    let target = Name::import(b"HTTP@www.example.com", NameType::HostbasedService)?;
    Ok(Context::initiator(
        &config,
        target,
        InitiatorOptions::new(),
    )?)
}

/// The record `context` appends to.
fn record_of(context: &mut Context) -> Result<&mut Conversation, TestError> {
    match &mut context.role {
        Role::Initiator(state) => Ok(state.record()),
        Role::Acceptor(_) => Err("an initiator holds the record".into()),
    }
}

/// The 27th own token is refused with MIT's `IAKERB_MAX_HOPS` of 26, and the
/// refusal counts nothing.
#[test]
fn the_initiator_record_refuses_the_27th_round() -> Result<(), TestError> {
    let mut context = initiator()?;
    let record = record_of(&mut context)?;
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
fn the_initiator_record_refuses_a_token_over_the_message_bound() -> Result<(), TestError> {
    let mut context = initiator()?;
    let record = record_of(&mut context)?;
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
fn the_initiator_record_refuses_a_transcript_over_its_bound() -> Result<(), TestError> {
    let mut context = initiator()?;
    let record = record_of(&mut context)?;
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
