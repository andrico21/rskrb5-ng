//! What a transferred context keeps, checked by opening its blob.
//!
//! The test holds the transfer key, so it can open a blob under the RFC 8009
//! profile and usage of the format (`aes256-cts-hmac-sha384-192`, usage
//! "GSX1") and seal an edited one: an expired context, trailing payload
//! bytes and a blob of another format are refused or behave as their
//! contents say. The name types of both names and the replay window survive
//! the transfer.

use core::{iter, time::Duration};
use std::time::UNIX_EPOCH;

use rskrb5_ng::{
    crypto::{AesSha2Etype, CryptoPolicy},
    error::Gss,
    gss::{
        Acceptor, AcceptorOptions, ContextFlags, CredStore, Credential, CredentialUsage,
        EstablishedContext, InitStep, Initiator, InitiatorOptions, MemoryTransferLedger, Name,
        NameType, TransferBlob, TransferKey,
    },
};

use super::{
    context::{Context as _, TestError},
    support::{
        AES128_SHA1, AES256_SHA1, DES3, credential, establish, establish_with, keytab,
        legacy_policy, sequenced, target,
    },
};

/// The transfer key of every blob here.
const KEY: [u8; 32] = [0x42; 32];

/// The key usage of the blob encryption, "GSX1".
const USAGE: u32 = 0x4753_5831;

/// The clear header: magic, version, kind, transfer id, export time.
const HEADER: usize = 30;

/// The longest blob.
const MAX_BLOB: usize = 0x10_0000;

/// The blob's clear header and its decrypted payload.
fn open_blob(blob: &TransferBlob) -> Result<(Vec<u8>, Vec<u8>), TestError> {
    let (header, ciphertext) = blob
        .as_bytes()
        .split_at_checked(HEADER)
        .context("a blob header")?;
    let plain = AesSha2Etype::Aes256.decrypt_message(&KEY, ciphertext, USAGE)?;
    let payload = plain.get(HEADER..).context("a sealed header")?;
    Ok((header.to_vec(), payload.to_vec()))
}

/// A blob of `header` and `payload`, sealed as the format seals it.
fn seal_blob(header: &[u8], payload: &[u8]) -> Result<TransferBlob, TestError> {
    let plain = [header, payload].concat();
    let sealed =
        AesSha2Etype::Aes256.encrypt_message_with_confounder(&KEY, &plain, USAGE, &[7; 16])?;
    Ok(TransferBlob::from_bytes(
        [header, sealed.as_slice()].concat(),
    ))
}

/// Import `blob` into a fresh ledger.
fn import(blob: &TransferBlob) -> Result<EstablishedContext, Gss> {
    EstablishedContext::import(
        blob,
        &TransferKey::new(KEY),
        &mut MemoryTransferLedger::new(),
    )
}

/// The payload of `context` with its expiry moved two hours back: the
/// expiry is the 8-byte POSIX seconds and 4-byte nanoseconds written after
/// the replay window.
fn expired_payload(context: EstablishedContext) -> Result<(Vec<u8>, Vec<u8>), TestError> {
    let expires = context.inquire().expires();
    let since = expires.duration_since(UNIX_EPOCH)?;
    let field = [
        since.as_secs().to_be_bytes().as_slice(),
        &since.subsec_nanos().to_be_bytes(),
    ]
    .concat();
    let (header, mut payload) = open_blob(&context.export(&TransferKey::new(KEY))?)?;
    let at = payload
        .windows(field.len())
        .position(|window| window == field)
        .context("the expiry in the payload")?;
    let earlier = since
        .saturating_sub(Duration::from_hours(2))
        .as_secs()
        .to_be_bytes();
    payload
        .get_mut(at..at.saturating_add(8))
        .context("the expiry seconds")?
        .copy_from_slice(&earlier);
    Ok((header, payload))
}

/// An imported context whose expiry has passed refuses per-message tokens
/// with `ContextExpired`, for an RFC 4121 and for a legacy DES3 context.
#[test]
fn expired_contexts_refuse_tokens() -> Result<(), TestError> {
    for etype_policy in [None, Some(legacy_policy()?)] {
        let ends = match &etype_policy {
            None => establish(sequenced())?,
            Some(policy) => establish_with(DES3, sequenced(), policy)?,
        };
        let (header, payload) = expired_payload(ends.initiator)?;
        // An imported context takes the default policy; the expiry is
        // checked before the legacy key's policy.
        let mut expired = import(&seal_blob(&header, &payload)?)?;
        assert!(matches!(
            expired.wrap(b"late", true),
            Err(Gss::ContextExpired)
        ));
        assert!(matches!(expired.get_mic(b"late"), Err(Gss::ContextExpired)));
    }
    Ok(())
}

/// A payload with a trailing byte is malformed.
#[test]
fn trailing_payload_bytes_are_refused() -> Result<(), TestError> {
    let ends = establish(sequenced())?;
    let (header, payload) = open_blob(&ends.initiator.export(&TransferKey::new(KEY))?)?;
    let _intact: EstablishedContext = import(&seal_blob(&header, &payload)?)?;
    let longer = [payload.as_slice(), &[0]].concat();
    assert!(matches!(
        import(&seal_blob(&header, &longer)?),
        Err(Gss::TransferRejected(_))
    ));
    Ok(())
}

/// A blob of exactly 1 MiB is read (and refused for its format), one byte
/// more is `TokenTooLarge`; a blob whose magic differs is refused even when
/// its version, kind and sealed header are consistent.
#[test]
fn blob_size_and_magic_are_checked() -> Result<(), TestError> {
    assert!(matches!(
        import(&TransferBlob::from_bytes(vec![0; MAX_BLOB])),
        Err(Gss::TransferRejected(_))
    ));
    assert!(matches!(
        import(&TransferBlob::from_bytes(vec![0; MAX_BLOB.saturating_add(1)])),
        Err(Gss::TokenTooLarge { maximum: MAX_BLOB, actual }) if actual == MAX_BLOB.saturating_add(1)
    ));
    let ends = establish(sequenced())?;
    let (mut header, payload) = open_blob(&ends.initiator.export(&TransferKey::new(KEY))?)?;
    header
        .get_mut(..4)
        .context("the magic")?
        .copy_from_slice(b"GSSY");
    assert!(matches!(
        import(&seal_blob(&header, &payload)?),
        Err(Gss::TransferRejected(_))
    ));
    Ok(())
}

/// Both names of a context keep their name type through a transfer.
#[test]
fn transferred_names_keep_their_type() -> Result<(), TestError> {
    let ends = establish(sequenced())?;
    let before = ends.initiator.inquire();
    let mut ledger = MemoryTransferLedger::new();
    let blob = ends.initiator.export(&TransferKey::new(KEY))?;
    let after = EstablishedContext::import(&blob, &TransferKey::new(KEY), &mut ledger)?.inquire();
    for (old, new) in [
        (before.source(), after.source()),
        (before.target(), after.target()),
    ] {
        assert_eq!(old.name_type(), new.name_type());
        assert_eq!(old, new);
    }
    Ok(())
}

/// A credential named by a host-based service name keeps the host-based kind
/// and name type through a transfer.
#[test]
fn hostbased_names_survive_a_credential_transfer() -> Result<(), TestError> {
    let name = Name::import(b"HTTP@www.example.com", NameType::HostbasedService)?;
    let credential = Credential::from_keytab(keytab()).with_name(name)?;
    let blob = credential.export(&TransferKey::new(KEY))?;
    let imported = Credential::import(
        &blob,
        &TransferKey::new(KEY),
        &mut MemoryTransferLedger::new(),
    )?;
    let inquiry = imported.inquire();
    let kept = inquiry.name().context("a name")?;
    assert!(kept.is_hostbased());
    assert_eq!(kept.name_type(), NameType::HostbasedService);
    Ok(())
}

/// The replay and sequence window survives a transfer: the next token is
/// admitted, a replayed one is refused as a duplicate and a gap is refused.
#[test]
fn transferred_windows_keep_their_state() -> Result<(), TestError> {
    let mut ends = establish(sequenced())?;
    let tokens = iter::repeat_with(|| ends.initiator.wrap(b"numbered", false))
        .take(4)
        .collect::<Result<Vec<_>, _>>()?;
    let [first, second, third, fourth] = tokens.as_slice() else {
        return Err("four tokens".into());
    };
    assert_eq!(ends.acceptor.unwrap(first)?.message(), b"numbered");
    assert_eq!(ends.acceptor.unwrap(second)?.message(), b"numbered");
    let mut acceptor = import(&ends.acceptor.export(&TransferKey::new(KEY))?)?;
    assert!(matches!(acceptor.unwrap(fourth), Err(Gss::GapToken(_))));
    assert_eq!(acceptor.unwrap(third)?.message(), b"numbered");
    assert!(matches!(
        acceptor.unwrap(second),
        Err(Gss::DuplicateToken(_))
    ));
    Ok(())
}

/// A context that detects replays but not sequence (MIT `g_seqstate` without
/// `do_sequence`) refuses replays, admits a late token 64 behind the next
/// expected number and refuses one 65 behind as old.
#[test]
fn replay_windows_reach_64_tokens_back() -> Result<(), TestError> {
    let flags = ContextFlags::MUTUAL | ContextFlags::REPLAY | ContextFlags::INTEG;
    let mut ends = establish_with(AES128_SHA1, flags, &CryptoPolicy::default())?;
    let tokens = iter::repeat_with(|| ends.initiator.get_mic(b"m"))
        .take(66)
        .collect::<Result<Vec<_>, _>>()?;
    let at = |index: usize| tokens.get(index).context("a numbered token");
    // After token 65 the next expected is 66: token 2 is 64 behind, token 1
    // is 65 behind.
    ends.acceptor.verify_mic(b"m", at(65)?)?;
    ends.acceptor.verify_mic(b"m", at(2)?)?;
    assert!(matches!(
        ends.acceptor.verify_mic(b"m", at(2)?),
        Err(Gss::DuplicateToken(_))
    ));
    assert!(matches!(
        ends.acceptor.verify_mic(b"m", at(1)?),
        Err(Gss::OldToken(_))
    ));
    assert!(matches!(
        ends.acceptor.verify_mic(b"m", at(65)?),
        Err(Gss::DuplicateToken(_))
    ));
    Ok(())
}

/// Without replay detection the window follows the sequence switch.
///
/// A sequenced context refuses a token after a gap, and a context with
/// neither switch admits every token, 65 behind and twice.
#[test]
fn windows_without_replay_detection_follow_the_sequence_switch() -> Result<(), TestError> {
    let sequence_only = ContextFlags::MUTUAL | ContextFlags::SEQUENCE | ContextFlags::INTEG;
    let mut sequenced_ends = establish_with(AES128_SHA1, sequence_only, &CryptoPolicy::default())?;
    let first = sequenced_ends.initiator.get_mic(b"m")?;
    let second = sequenced_ends.initiator.get_mic(b"m")?;
    assert!(matches!(
        sequenced_ends.acceptor.verify_mic(b"m", &second),
        Err(Gss::GapToken(_))
    ));
    sequenced_ends.acceptor.verify_mic(b"m", &first)?;
    let neither = ContextFlags::MUTUAL | ContextFlags::INTEG;
    let mut open_ends = establish_with(AES128_SHA1, neither, &CryptoPolicy::default())?;
    let tokens = iter::repeat_with(|| open_ends.initiator.get_mic(b"m"))
        .take(66)
        .collect::<Result<Vec<_>, _>>()?;
    let at = |index: usize| tokens.get(index).context("a numbered token");
    open_ends.acceptor.verify_mic(b"m", at(65)?)?;
    open_ends.acceptor.verify_mic(b"m", at(0)?)?;
    open_ends.acceptor.verify_mic(b"m", at(0)?)?;
    Ok(())
}

/// A credential named by a certificate keeps the certificate through a
/// transfer.
#[test]
fn certificate_names_survive_a_credential_transfer() -> Result<(), TestError> {
    let certificate = [0x30, 0x03, 0x02, 0x01, 0x05];
    let name = Name::import(&certificate, NameType::X509Cert)?;
    let store = CredStore::new().with("password", "correct horse")?;
    let credential = Credential::acquire_cred_from(Some(&name), CredentialUsage::Initiate, &store)?;
    let blob = credential.export(&TransferKey::new(KEY))?;
    let imported = Credential::import(
        &blob,
        &TransferKey::new(KEY),
        &mut MemoryTransferLedger::new(),
    )?;
    let inquiry = imported.inquire();
    let kept = inquiry.name().context("a name")?;
    assert_eq!(kept.certificate(), Some(&certificate[..]));
    assert_eq!(kept.name_type(), NameType::X509Cert);
    Ok(())
}

/// FU-GSS-P18: a nameless acceptor credential that can also initiate composes no proxy credential.
///
/// The accept fails, as MIT's accept fails when `kg_compose_deleg_cred` refuses a nameless
/// impersonator (`accept_sec_context.c:944-956`, `s4u_gss_glue.c:226-231`). Only an import makes
/// such a credential: the test seals an exported nameless acceptor credential again with the
/// usage code of `GSS_C_BOTH`.
#[test]
fn a_nameless_both_credential_composes_no_proxy_credential() -> Result<(), TestError> {
    let blob = Credential::from_keytab(keytab()).export(&TransferKey::new(KEY))?;
    let (header, mut payload) = open_blob(&blob)?;
    // The payload starts with the absent name and the usage code: 2 accept, 3 both.
    assert_eq!(payload.get(..2), Some([0, 2].as_slice()));
    *payload.get_mut(1).context("a usage code")? = 3;
    let both = Credential::import(
        &seal_blob(&header, &payload)?,
        &TransferKey::new(KEY),
        &mut MemoryTransferLedger::new(),
    )?;
    let inquiry = both.inquire();
    assert_eq!(inquiry.usage(), CredentialUsage::Both);
    assert!(inquiry.name().is_none());
    let client = credential(AES256_SHA1)?;
    let mut init = Initiator::new(target()?, InitiatorOptions::new());
    let InitStep::Continue(token) = init.init_sec_context(&client, None)? else {
        return Err("a mutual initiator waits".into());
    };
    let accepted = Acceptor::new(&both, AcceptorOptions::new())?.accept_sec_context(&token);
    assert!(
        matches!(accepted, Err(Gss::NoCredential(_))),
        "{accepted:?}"
    );
    Ok(())
}

/// FU-GSS-P19: a nameless credential that can also initiate fails a DCE-style accept too.
///
/// MIT composes the proxy credential on the first leg of a DCE-style context as well, with no DCE
/// condition (`accept_sec_context.c:944-957`), so the nameless impersonator fails it there too.
#[test]
fn a_nameless_both_credential_refuses_a_dce_style_accept() -> Result<(), TestError> {
    let blob = Credential::from_keytab(keytab()).export(&TransferKey::new(KEY))?;
    let (header, mut payload) = open_blob(&blob)?;
    *payload.get_mut(1).context("a usage code")? = 3;
    let both = Credential::import(
        &seal_blob(&header, &payload)?,
        &TransferKey::new(KEY),
        &mut MemoryTransferLedger::new(),
    )?;
    assert!(both.inquire().name().is_none());
    let client = credential(AES256_SHA1)?;
    let mut init = Initiator::new(
        target()?,
        InitiatorOptions::new().with_flags(sequenced() | ContextFlags::DCE_STYLE),
    );
    let InitStep::Continue(token) = init.init_sec_context(&client, None)? else {
        return Err("a DCE-style initiator waits".into());
    };
    let accepted = Acceptor::new(&both, AcceptorOptions::new())?.accept_sec_context(&token);
    assert!(
        matches!(accepted, Err(Gss::NoCredential(_))),
        "{accepted:?}"
    );
    Ok(())
}
