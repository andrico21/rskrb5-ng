//! What an established context records and enforces: the flags the acceptor
//! takes from the initiator's checksum, the random 30-bit initial sequence
//! numbers, the security strength of the context key, the key of a context
//! without an acceptor subkey, the remaining lifetime and the token bounds.

use core::time::Duration;

use rskrb5_ng::{
    crypto::CryptoPolicy,
    error::Gss,
    gss::{Acceptor, AcceptorOptions, ContextFlags, EstablishedContext, IovBuffer, IovKind},
    service::Validator,
};

use super::{
    context::{Context as _, TestError},
    support::{
        AES128_SHA1, AES256_SHA384, DES3, RC4, establish, establish_with, keytab, legacy_policy,
        sequenced,
    },
};

/// The longest per-message token.
const MAX_TOKEN_LEN: usize = 0x100_0000;

/// The longest context-establishment token.
const MAX_CONTEXT_TOKEN_LEN: usize = 0x4_0000;

/// The sequence number of the first Wrap token `end` sends.
fn first_sequence(end: &mut EstablishedContext) -> Result<u64, TestError> {
    let token = end.wrap(b"x", false)?;
    let bytes = token.get(8..16).context("a Wrap token header")?;
    Ok(u64::from_be_bytes(<[u8; 8]>::try_from(bytes)?))
}

/// The requested flags reach the acceptor's context.
///
/// Every flag the initiator's checksum carries and the acceptor takes over
/// (`init_sec_context.c:546-550`, `accept_sec_context.c:413-416`):
/// confidentiality, integrity, mutual authentication, replay and sequence
/// detection, identify and extended errors.
#[test]
fn requested_flags_reach_the_acceptor() -> Result<(), TestError> {
    let requested = sequenced() | ContextFlags::IDENTIFY | ContextFlags::EXTENDED_ERROR;
    let ends = establish(requested)?;
    for flag in [
        ContextFlags::CONF,
        ContextFlags::INTEG,
        ContextFlags::MUTUAL,
        ContextFlags::REPLAY,
        ContextFlags::SEQUENCE,
        ContextFlags::IDENTIFY,
        ContextFlags::EXTENDED_ERROR,
    ] {
        assert!(ends.acceptor.inquire().flags().contains(flag), "{flag:?}");
    }
    Ok(())
}

/// Both ends start at a random sequence number below 2^30, as MIT and gokrb5
/// choose it: the numbers of eight contexts are all below 2^30 and not all
/// equal.
#[test]
fn initial_sequence_numbers_are_random_30_bit_values() -> Result<(), TestError> {
    let mut seen = Vec::new();
    for _ in 0_u8..8 {
        let mut ends = establish(sequenced())?;
        for end in [&mut ends.initiator, &mut ends.acceptor] {
            let number = first_sequence(end)?;
            assert!(number < 1_u64 << 30_u32, "{number:#x}");
            seen.push(number);
        }
    }
    let first = seen.first().copied().context("eight numbers")?;
    assert!(seen.iter().any(|number| *number != first), "{seen:x?}");
    Ok(())
}

/// The security strength of a context follows its key's enctype: 256 for
/// AES256, 128 for AES128, 112 for DES3 and 64 for RC4.
#[test]
fn security_strength_follows_the_key_enctype() -> Result<(), TestError> {
    let default = CryptoPolicy::default();
    let legacy = legacy_policy()?;
    for (etype, policy, ssf) in [
        (AES256_SHA384, &default, 256),
        (AES128_SHA1, &default, 128),
        (DES3, &legacy, 112),
        (RC4, &legacy, 64),
    ] {
        let ends = establish_with(etype, sequenced(), policy)?;
        assert_eq!(ends.initiator.inquire().ssf(), ssf, "etype {etype}");
        assert_eq!(ends.acceptor.inquire().ssf(), ssf, "etype {etype}");
    }
    Ok(())
}

/// A context without mutual authentication has no acceptor subkey: tokens
/// in both directions use the initiator's subkey and verify.
#[test]
fn contexts_without_an_acceptor_subkey_exchange_tokens() -> Result<(), TestError> {
    let mut ends = establish(ContextFlags::CONF | ContextFlags::INTEG)?;
    assert!(
        !ends
            .acceptor
            .inquire()
            .flags()
            .contains(ContextFlags::MUTUAL)
    );
    for confidential in [true, false] {
        let token = ends.initiator.wrap(b"to the acceptor", confidential)?;
        assert_eq!(ends.acceptor.unwrap(&token)?.message(), b"to the acceptor");
        let back = ends.acceptor.wrap(b"to the initiator", confidential)?;
        assert_eq!(ends.initiator.unwrap(&back)?.message(), b"to the initiator");
    }
    let mic = ends.acceptor.get_mic(b"signed")?;
    ends.initiator.verify_mic(b"signed", &mic)?;
    let mut buffers = vec![
        IovBuffer::empty(IovKind::Header),
        IovBuffer::new(IovKind::Data, b"iov".to_vec()),
        IovBuffer::empty(IovKind::Trailer),
    ];
    assert!(ends.initiator.wrap_iov(&mut buffers, true)?);
    assert!(ends.acceptor.unwrap_iov(&mut buffers)?);
    Ok(())
}

/// A fresh context lives about as long as its ticket, an hour.
#[test]
fn context_time_is_the_remaining_ticket_lifetime() -> Result<(), TestError> {
    let ends = establish(sequenced())?;
    for end in [&ends.initiator, &ends.acceptor] {
        let left = end.context_time();
        assert!(left > Duration::from_mins(50), "{left:?}");
        assert!(left <= Duration::from_mins(61), "{left:?}");
    }
    Ok(())
}

/// A received per-message token of 16 MiB is parsed (and refused as
/// defective), one byte more is `TokenTooLarge`, for Wrap and MIC tokens.
#[test]
fn per_message_tokens_are_bounded_at_16_mib() -> Result<(), TestError> {
    let mut ends = establish(sequenced())?;
    let at_bound = vec![0; MAX_TOKEN_LEN];
    let over = vec![0; MAX_TOKEN_LEN.saturating_add(1)];
    assert!(!matches!(
        ends.acceptor.unwrap(&at_bound),
        Err(Gss::TokenTooLarge {
            maximum: _,
            actual: _
        }) | Ok(_)
    ));
    assert!(!matches!(
        ends.acceptor.verify_mic(b"message", &at_bound),
        Err(Gss::TokenTooLarge {
            maximum: _,
            actual: _
        }) | Ok(())
    ));
    for result in [
        ends.acceptor.unwrap(&over).map(drop),
        ends.acceptor.verify_mic(b"message", &over),
    ] {
        assert!(matches!(
            result,
            Err(Gss::TokenTooLarge { maximum: MAX_TOKEN_LEN, actual })
                if actual == MAX_TOKEN_LEN.saturating_add(1)
        ));
    }
    Ok(())
}

/// An acceptor parses a first token of 256 KiB (and refuses it as
/// defective) and refuses one byte more as `TokenTooLarge`.
#[test]
fn context_tokens_are_bounded_at_256_kib() {
    let keys = keytab();
    let mut acceptor = Acceptor::from_validator(Validator::new(&keys), AcceptorOptions::new());
    let at_bound = vec![0; MAX_CONTEXT_TOKEN_LEN];
    assert!(!matches!(
        acceptor.accept_sec_context(&at_bound),
        Err(Gss::TokenTooLarge {
            maximum: _,
            actual: _
        }) | Ok(_)
    ));
    let over = vec![0; MAX_CONTEXT_TOKEN_LEN.saturating_add(1)];
    assert!(matches!(
        acceptor.accept_sec_context(&over),
        Err(Gss::TokenTooLarge { maximum: MAX_CONTEXT_TOKEN_LEN, actual })
            if actual == MAX_CONTEXT_TOKEN_LEN.saturating_add(1)
    ));
}
