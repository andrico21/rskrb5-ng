//! The wire format of legacy tokens, checked byte by byte.
//!
//! The RFC 2743 framing of RFC 1964 and RFC 4757 tokens (DER definite
//! lengths: the short form below 128, the long form with one to four length
//! octets), the encrypted sequence field (`kg_make_seq_num`,
//! `util_seqnum.c:30-52`: the sequence number and four direction bytes, zero
//! from the initiator and 0xff from the acceptor, encrypted under the
//! checksum as IV; for RC4 with the key `HMAC-MD5(HMAC-MD5(K, 0), cksum)`),
//! and the checks a received token passes before its checksum.

use core::iter;

use hmac::{Hmac, KeyInit as _, Mac as _};
use md5::Md5;
use rc4::{Rc4, StreamCipher as _};
use rskrb5_ng::{
    crypto::Des3CbcSha1KdEtype,
    error::{Gss, Policy, RejectedFeature},
};

use super::{
    context::{Context as _, TestError},
    support::{DES3, Pair, RC4, establish_with, legacy_policy, sequenced},
};

/// The krb5 mechanism OID in a framed token.
const KRB5_OID: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
];

/// The per-message bound of the mechanism.
const MAX_TOKEN_LEN: usize = 0x100_0000;

/// An opted-in legacy context of `etype`.
fn legacy(etype: i32) -> Result<Pair, TestError> {
    establish_with(etype, sequenced(), &legacy_policy()?)
}

/// The body of a framed token: the bytes after the tag, length and OID.
fn body(token: &[u8]) -> Result<&[u8], TestError> {
    let at = token
        .windows(KRB5_OID.len())
        .position(|window| window == KRB5_OID)
        .context("the krb5 OID")?;
    token
        .get(at.saturating_add(KRB5_OID.len())..)
        .context("a body")
}

/// `inner` (OID and body) framed with the length octets `length`.
fn reframe(length: &[u8], inner: &[u8]) -> Vec<u8> {
    [&[0x60_u8][..], length, inner].concat()
}

/// HMAC-MD5 of `data` under `key`.
fn hmac_md5(key: &[u8], data: &[u8]) -> Result<Vec<u8>, TestError> {
    let mut mac = <Hmac<Md5>>::new_from_slice(key)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// The plaintext sequence field of a token of an `etype` context with `key`:
/// the sequence bytes and the four direction bytes.
fn sequence_field(etype: i32, key: &[u8], token: &[u8]) -> Result<Vec<u8>, TestError> {
    let body = body(token)?;
    let field = body.get(8..16).context("a sequence field")?;
    let iv = body.get(16..24).context("a checksum")?;
    if etype == RC4 {
        let stream = hmac_md5(&hmac_md5(key, &0_u32.to_le_bytes())?, iv)?;
        let mut cipher = Rc4::new_from_slice(&stream)?;
        let mut plain = field.to_vec();
        cipher.apply_keystream(&mut plain);
        Ok(plain)
    } else {
        let mut plain = Des3CbcSha1KdEtype::decrypt_data(key, field)?;
        plain
            .iter_mut()
            .zip(iv)
            .for_each(|(byte, mask)| *byte ^= mask);
        Ok(plain)
    }
}

/// The sequence field of each end carries its direction, zero bytes from the
/// initiator and 0xff bytes from the acceptor, and consecutive numbers.
#[test]
fn sequence_fields_carry_number_and_direction() -> Result<(), TestError> {
    for etype in [DES3, RC4] {
        let mut ends = legacy(etype)?;
        for (initiator, direction) in [(true, 0x00_u8), (false, 0xff)] {
            let end = if initiator {
                &mut ends.initiator
            } else {
                &mut ends.acceptor
            };
            let key = end.session_key().value().to_vec();
            let first = sequence_field(etype, &key, &end.get_mic(b"one")?)?;
            let second = sequence_field(etype, &key, &end.wrap(b"two", true)?)?;
            for field in [&first, &second] {
                assert_eq!(field.get(4..8), Some(&[direction; 4][..]), "etype {etype}");
            }
            let number = |field: &[u8]| -> Result<u32, TestError> {
                let bytes = <[u8; 4]>::try_from(field.get(..4).context("a number")?)?;
                Ok(if etype == RC4 {
                    u32::from_be_bytes(bytes)
                } else {
                    u32::from_le_bytes(bytes)
                })
            };
            assert_eq!(
                number(&second)?,
                number(&first)?.wrapping_add(1),
                "etype {etype}"
            );
        }
    }
    Ok(())
}

/// Tokens are framed with the shortest DER length: one octet below 128, then
/// 0x81 and 0x82 with the length octets; such tokens of every size unwrap.
#[test]
fn legacy_tokens_use_minimal_der_lengths() -> Result<(), TestError> {
    // An RC4 Wrap token's framed content is 11 + 33 + message bytes.
    for (size, length) in [
        (1_usize, vec![45_u8]),
        (83, vec![127]),
        (84, vec![0x81, 0x80]),
        (211, vec![0x81, 0xff]),
        (212, vec![0x82, 0x01, 0x00]),
        (400, vec![0x82, 0x01, 0xbc]),
    ] {
        let mut ends = legacy(RC4)?;
        let message = vec![0x33; size];
        let token = ends.initiator.wrap(&message, true)?;
        assert_eq!(
            token.get(1..1_usize.saturating_add(length.len())),
            Some(length.as_slice()),
            "size {size}"
        );
        assert_eq!(ends.acceptor.unwrap(&token)?.message(), message.as_slice());
    }
    let mut ends = legacy(DES3)?;
    let message = vec![0x44; 300];
    let token = ends.initiator.wrap(&message, false)?;
    assert_eq!(ends.acceptor.unwrap(&token)?.message(), message.as_slice());
    Ok(())
}

/// A received token may use any long form with one to four length octets;
/// five or more length octets, the indefinite form 0x80 and a short form
/// claiming 128 bytes are refused.
#[test]
fn legacy_framing_accepts_up_to_four_length_octets() -> Result<(), TestError> {
    let mut ends = legacy(RC4)?;
    let mut fresh = || -> Result<Vec<u8>, TestError> {
        let token = ends.initiator.get_mic(b"framed")?;
        Ok(token.get(2..).context("an inner MIC")?.to_vec())
    };
    let tokens = iter::repeat_with(&mut fresh)
        .take(9)
        .collect::<Result<Vec<_>, _>>()?;
    let inner = |index: usize| tokens.get(index).context("a token");
    let len = u8::try_from(inner(0)?.len())?;
    for (index, length) in [
        (0, vec![0x81, len]),
        (1, vec![0x82, 0, len]),
        (2, vec![0x83, 0, 0, len]),
        (3, vec![0x84, 0, 0, 0, len]),
    ] {
        ends.acceptor
            .verify_mic(b"framed", &reframe(&length, inner(index)?))
            .context(&format!("{length:x?}"))?;
    }
    for (index, length) in [
        (4, vec![0x85, 0, 0, 0, 0, len]),
        (5, vec![0x88, 0, 0, 0, 0, 0, 0, 0, len]),
    ] {
        assert!(
            matches!(
                ends.acceptor
                    .verify_mic(b"framed", &reframe(&length, inner(index)?)),
                Err(Gss::DefectiveToken(_))
            ),
            "{length:x?}"
        );
    }
    // A content of exactly 128 bytes under the short form 0x80: the body
    // names single DES, which a token that got past the framing would report.
    let mut single_des = KRB5_OID.to_vec();
    single_des.extend_from_slice(&[0x01, 0x01, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]);
    single_des.resize(128, 0);
    assert!(matches!(
        ends.acceptor
            .verify_mic(b"framed", &reframe(&[0x80], &single_des)),
        Err(Gss::DefectiveToken(_))
    ));
    assert!(matches!(
        ends.acceptor
            .verify_mic(b"framed", &reframe(&[0x81, 0x80], &single_des)),
        Err(Gss::Policy(Policy::RejectedFeature {
            feature: RejectedFeature::SingleDes,
            reason: _,
        }))
    ));
    Ok(())
}

/// A body of 16 bytes reaches the algorithm checks (single DES is a policy
/// refusal), a body of 15 is too short; a single-DES `SEAL_ALG` is refused
/// even with a DES3 `SGN_ALG`.
#[test]
fn legacy_headers_are_checked_in_order() -> Result<(), TestError> {
    let mut ends = legacy(DES3)?;
    let framed = |body: &[u8]| {
        let inner = [KRB5_OID.as_slice(), body].concat();
        reframe(&[u8::try_from(inner.len()).unwrap_or_default()], &inner)
    };
    let mut sixteen = vec![0x01, 0x01, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff];
    sixteen.resize(16, 0);
    assert!(matches!(
        ends.acceptor.verify_mic(b"m", &framed(&sixteen)),
        Err(Gss::Policy(Policy::RejectedFeature {
            feature: RejectedFeature::SingleDes,
            reason: _,
        }))
    ));
    assert!(matches!(
        ends.acceptor
            .verify_mic(b"m", &framed(sixteen.get(..15).unwrap_or_default())),
        Err(Gss::DefectiveToken(_))
    ));
    let mut des_seal = vec![0x02, 0x01, 0x04, 0x00, 0x00, 0x00, 0xff, 0xff];
    des_seal.resize(48, 0);
    assert!(matches!(
        ends.acceptor.unwrap(&framed(&des_seal)),
        Err(Gss::Policy(Policy::RejectedFeature {
            feature: RejectedFeature::SingleDes,
            reason: _,
        }))
    ));
    Ok(())
}

/// A token whose filler or checksum was changed is refused: a changed filler
/// as defective, two checksum bytes changed by the same bit as a bad
/// signature; a 16 MiB token reaches the framing check.
#[test]
fn legacy_checksums_and_fillers_are_compared_whole() -> Result<(), TestError> {
    let mut ends = legacy(DES3)?;
    let token = ends.initiator.get_mic(b"compared")?;
    let at = token.len().saturating_sub(body(&token)?.len());
    let flipped = |offsets: &[usize]| {
        let mut copy = token.clone();
        for offset in offsets {
            if let Some(byte) = copy.get_mut(at.saturating_add(*offset)) {
                *byte ^= 0x01;
            }
        }
        copy
    };
    assert!(matches!(
        ends.acceptor.verify_mic(b"compared", &flipped(&[7])),
        Err(Gss::DefectiveToken(_))
    ));
    // Checksum bytes 12 and 13 lie after the 8 bytes that are the IV of the
    // sequence field, so only the comparison sees them.
    assert!(matches!(
        ends.acceptor.verify_mic(b"compared", &flipped(&[28, 29])),
        Err(Gss::BadSignature)
    ));
    ends.acceptor.verify_mic(b"compared", &token)?;
    assert!(matches!(
        ends.acceptor
            .verify_mic(b"compared", &vec![0; MAX_TOKEN_LEN]),
        Err(Gss::DefectiveToken(_))
    ));
    Ok(())
}

/// A MIC token that names an algorithm the context does not use is refused
/// as defective before its checksum is compared: the context's own sealing
/// algorithm (a MIC seals nothing) with the right signing algorithm, and
/// another signing algorithm with the right sealing field.
#[test]
fn legacy_algorithm_fields_name_the_contexts_algorithms() -> Result<(), TestError> {
    let mut ends = legacy(DES3)?;
    let token = ends.initiator.get_mic(b"named")?;
    let at = token.len().saturating_sub(body(&token)?.len());
    let edited = |offset: usize, field: [u8; 2]| {
        let mut copy = token.clone();
        let start = at.saturating_add(offset);
        if let Some(slot) = copy.get_mut(start..start.saturating_add(2)) {
            slot.copy_from_slice(&field);
        }
        copy
    };
    // SEAL_ALG 0x0002 (DES3) at body offset 4, SGN_ALG 0x0011 (RC4) at 2.
    assert!(matches!(
        ends.acceptor.verify_mic(b"named", &edited(4, [0x02, 0x00])),
        Err(Gss::DefectiveToken(_))
    ));
    assert!(matches!(
        ends.acceptor.verify_mic(b"named", &edited(2, [0x11, 0x00])),
        Err(Gss::DefectiveToken(_))
    ));
    ends.acceptor.verify_mic(b"named", &token)?;
    Ok(())
}
