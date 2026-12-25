//! Known-answer and negative tests of the PKINIT operations.
//!
//! Vectors: RFC 8636 section 8 as MIT 1.22.2 `pkinit_kdf_test.c:41-71`
//! carries them; OpenSSL 3.5.5 key agreements and CMS from
//! `tests/pkinit/fixtures/generate.sh` (independent of this crate).

use core::{error::Error as StdError, fmt::Write as _, slice, str, time::Duration};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use ::cms::{content_info::ContentInfo, signed_data::SignedData};
use der::{
    Decode as _, Encode,
    asn1::{Any, BitString, Uint as DerUint},
    oid::ObjectIdentifier,
    pem,
};
use rasn::der::{decode as rasn_der_decode, encode as rasn_der_encode};
use rasn_kerberos::{EncryptedData, EncryptionKey as KeyBlock};
use x509_cert::{Certificate, crl::CertificateList};

use super::{
    KEY_USAGE_PA_PKINIT_KX, MAX_CERTIFICATES, MAX_MESSAGE_BYTES,
    chain::{self, Parsed},
    cms, dh,
    exchange::{self, ReplyInput, RequestInput},
    kdf, keys,
};
use crate::{
    client::principal::Principal,
    crypto::{prf, selection},
    error::Pkinit as Error,
    keytab::EncryptionKey,
    preauth::pkinit::{CertificatePolicy, DhGroup, EkuChecking, KdcTrust},
};

/// A boxed test failure.
type TestError = Box<dyn StdError>;

/// A fixture file.
macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../../tests/pkinit/fixtures/", $name))
    };
}

/// The time of the checks: 2026-11-21, inside every fixture's validity but
/// the expired one's.
fn now() -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_hours(498_672))
        .unwrap_or(UNIX_EPOCH)
}

/// The DER certificate of a PEM fixture.
fn certificate(pem: &[u8]) -> Result<Certificate, TestError> {
    let der = keys::pem_certificates(pem, MAX_CERTIFICATES)?
        .into_iter()
        .next()
        .ok_or("no certificate")?;
    Ok(Certificate::from_der(&der)?)
}

/// Parsed anchors of PEM fixtures.
fn loaded(pems: &[&[u8]]) -> Result<Vec<Parsed>, TestError> {
    let mut out = Vec::new();
    for pem in pems {
        for der in keys::pem_certificates(pem, MAX_CERTIFICATES)? {
            out.push(chain::parse(&der)?);
        }
    }
    Ok(out)
}

/// The closed validity period of a certificate.
#[path = "validity_tests.rs"]
mod validity;

/// The path search tries every issuer candidate.
#[path = "path_tests.rs"]
mod path;

/// Which CRLs may stand for an issuer.
#[path = "crl_tests.rs"]
mod crl;

/// A byte after the one DER value of an internal decoder refuses the message.
#[path = "suffix_tests.rs"]
mod suffix;

/// Bytes of a hex fixture.
fn hex(text: &[u8]) -> Result<Vec<u8>, TestError> {
    let digits = str::from_utf8(text)?.trim();
    (0..digits.len())
        .step_by(2)
        .map(|start| {
            let pair = digits
                .get(start..start.saturating_add(2))
                .ok_or("odd hex")?;
            Ok(u8::from_str_radix(pair, 16)?)
        })
        .collect()
}

/// The RFC 8636 KDF reproduces MIT's `pkinit_kdf_test.c` vectors.
#[test]
fn rfc8636_kdf_vectors() -> Result<(), TestError> {
    // Given MIT's RFC 8636 inputs: a 256-byte zero secret, lha@SU.SE and
    // krbtgt/SU.SE@SU.SE (NT-PRINCIPAL), 10 bytes of 0xaa and 9 of 0xbb.
    let secret = [0_u8; 256];
    let client = Principal::new("SU.SE".to_owned(), 1, vec!["lha".to_owned()]);
    let server = Principal::new(
        "SU.SE".to_owned(),
        1,
        vec!["krbtgt".to_owned(), "SU.SE".to_owned()],
    );
    let vectors: [(kdf::Kdf, i32, &str); 3] = [
        (
            kdf::Kdf::Sha1,
            18,
            "e6ab38c9413e035bb079201ed0b6b73d8d49a814a737c04ee6649614206f73ad",
        ),
        (
            kdf::Kdf::Sha256,
            18,
            "77ef4e48c420ae3fec75109d7981697eed5d295c90c62564f7bfd101fa9bc1d5",
        ),
        (
            kdf::Kdf::Sha512,
            16,
            "d3c78a79d65213efe9a826f75dfb01f72362fb16fb01dad6",
        ),
    ];
    for (algorithm, etype, expected) in vectors {
        // When the KDF runs, then it yields the published key.
        let key = kdf::derive(
            algorithm,
            &kdf::Inputs {
                secret: &secret,
                etype,
                client: &client,
                server: &server,
                as_req: &[0xaa; 10],
                pk_as_rep: &[0xbb; 9],
            },
        )?;
        assert_eq!(
            key.value().as_ref(),
            hex(expected.as_bytes())?.as_slice(),
            "{algorithm:?}"
        );
    }
    Ok(())
}

/// RFC 4556 octetstring2key concatenates counted SHA-1 blocks.
#[test]
fn octetstring2key_concatenates_counted_sha1_blocks() -> Result<(), TestError> {
    // RFC 4556 section 3.2.3.1: SHA-1(0x00 || Z) || SHA-1(0x01 || Z) ...
    use sha1::{Digest as _, Sha1};
    let secret = b"pkinit shared secret";
    let mut expected = Sha1::new()
        .chain_update([0_u8])
        .chain_update(secret)
        .finalize()
        .to_vec();
    expected.extend_from_slice(
        &Sha1::new()
            .chain_update([1_u8])
            .chain_update(secret)
            .finalize(),
    );
    expected.truncate(32);
    let key = kdf::octetstring2key(secret, 18)?;
    assert_eq!(key.value().as_ref(), expected.as_slice());
    Ok(())
}

/// The MODP 2048 agreement matches the OpenSSL-derived secret.
#[test]
fn modp_2048_agreement_matches_openssl() -> Result<(), TestError> {
    // Given OpenSSL's modp_2048 private exponent of side a and public value of side b.
    let private = hex(fixture!("dh-a.priv.hex"))?;
    let mut padded = vec![0_u8; 256];
    let start = 256_usize.checked_sub(private.len()).ok_or("long key")?;
    padded
        .get_mut(start..)
        .ok_or("pad")?
        .copy_from_slice(&private);
    let public = hex(fixture!("dh-b.pub.hex"))?;
    let integer = DerUint::new(&public)?;
    let encoded = Encode::to_der(&integer)?;
    // When this client agrees, then the secret is OpenSSL's, padded to 256 bytes.
    let shared = dh::agree(DhGroup::Modp2048, &padded, &encoded)?;
    assert_eq!(shared.as_slice(), fixture!("dh-shared.bin").as_slice());
    Ok(())
}

/// The P-256 agreement matches the OpenSSL-derived secret.
#[test]
fn p256_agreement_matches_openssl() -> Result<(), TestError> {
    let private = hex(fixture!("ec-a.priv.hex"))?;
    let shared = dh::agree(DhGroup::P256, &private, &hex(fixture!("ec-b.pub.hex"))?)?;
    assert_eq!(shared.as_slice(), fixture!("ec-shared.bin").as_slice());
    Ok(())
}

/// Invalid DH and EC public values are refused before agreement.
#[test]
fn invalid_public_values_are_refused() -> Result<(), TestError> {
    let (ephemeral, _) = dh::generate(DhGroup::Modp2048)?;
    let p_minus_two = {
        let mut bytes = super::primes::MODP_2048.to_vec();
        if let Some(last) = bytes.last_mut() {
            *last = last.wrapping_sub(2);
        }
        bytes
    };
    let encode =
        |bytes: &[u8]| -> Result<Vec<u8>, TestError> { Ok(Encode::to_der(&DerUint::new(bytes)?)?) };
    // 1, p-1 and p-2 (outside the prime-order subgroup), and a non-INTEGER.
    let mut p_minus_one = super::primes::MODP_2048.to_vec();
    if let Some(last) = p_minus_one.last_mut() {
        *last = last.wrapping_sub(1);
    }
    for value in [
        encode(&[1])?,
        encode(&p_minus_one)?,
        encode(&p_minus_two)?,
        vec![0x04, 0x01, 0x00],
    ] {
        assert!(matches!(
            dh::agree(DhGroup::Modp2048, &ephemeral, &value),
            Err(Error::PublicValue)
        ));
    }
    let (curve, _) = dh::generate(DhGroup::P256)?;
    let mut off_curve = hex(fixture!("ec-b.pub.hex"))?;
    if let Some(last) = off_curve.last_mut() {
        *last ^= 1;
    }
    for value in [vec![0x00], off_curve] {
        assert!(matches!(
            dh::agree(DhGroup::P256, &curve, &value),
            Err(Error::PublicValue)
        ));
    }
    Ok(())
}

/// The RSA bound counts the bits of the modulus, not its bytes.
///
/// A key of 2,041 to 2,047 bits is refused like a shorter one, and a key of `MIN_RSA_BITS` bits
/// reaches the signature check. A modulus or a public exponent the `rsa` crate refuses (an even
/// modulus or one of fewer than 1,024 or more than 8,192 bits; an exponent that is even, below 2
/// or above 2^33 - 1) is no RSA key to the verifier.
#[test]
fn rsa_keys_are_bounded_by_the_bits_of_the_modulus() -> Result<(), TestError> {
    use rsa::pkcs8::EncodePublicKey as _;

    // A modulus of exactly `bits` bits: the top bit and the bottom bit set (odd, as the `rsa`
    // crate requires); a junk signature, so that a key past the bound fails as a signature.
    let rsa_spki =
        |bits: usize, exponent: u64| -> Result<spki::SubjectPublicKeyInfoOwned, TestError> {
            let mut modulus = vec![0_u8; bits.div_ceil(8)];
            if let Some(first) = modulus.first_mut() {
                *first = 1 << bits.saturating_sub(1).checked_rem(8).unwrap_or(0);
            }
            if let Some(last) = modulus.last_mut() {
                *last |= 1;
            }
            let key = rsa::PublicKey::new_unchecked(
                rsa::BoxedUint::from_be_slice_vartime(&modulus),
                rsa::BoxedUint::from(exponent),
            );
            let der = key.to_public_key_der()?;
            Ok(spki::SubjectPublicKeyInfoOwned::from_der(der.as_bytes())?)
        };
    let f4 = 0x0001_0001;
    for (bits, exponent, expected) in [
        (1_023, f4, "unsupported"),
        (1_024, f4, "certificate"),
        (2_040, f4, "certificate"),
        (2_041, f4, "certificate"),
        (2_047, f4, "certificate"),
        (super::MIN_RSA_BITS, f4, "signature"),
        (2_049, f4, "signature"),
        (8_192, f4, "signature"),
        (8_193, f4, "unsupported"),
        (super::MIN_RSA_BITS, 1, "unsupported"),
        (super::MIN_RSA_BITS, 3, "signature"),
        (super::MIN_RSA_BITS, 4, "unsupported"),
        (super::MIN_RSA_BITS, 0x0001_FFFF_FFFF, "signature"),
        (super::MIN_RSA_BITS, 0x0002_0000_0001, "unsupported"),
        (1_023, 4, "unsupported"),
        (2_047, 4, "unsupported"),
    ] {
        let result = keys::verify(
            &rsa_spki(bits, exponent)?,
            (keys::Kind::Rsa, keys::Hash::Sha256),
            b"message",
            &[1_u8; 256],
            "CMS",
        );
        let got = match result {
            Err(Error::Certificate { reason: _ }) => "certificate",
            Err(Error::Signature { what: "CMS" }) => "signature",
            Err(Error::UnsupportedAlgorithm { algorithm: _ }) => "unsupported",
            other => return Err(format!("{bits} bits, e {exponent}: unexpected {other:?}").into()),
        };
        assert_eq!((bits, exponent, got), (bits, exponent, expected));
    }
    // An even modulus: `new_unchecked` panics on one, so the low bit of an odd modulus of
    // `MIN_RSA_BITS` bits is cleared in its encoding, in the byte before the exponent 65,537.
    let odd = rsa_spki(super::MIN_RSA_BITS, f4)?.to_der()?;
    let exponent_at = odd
        .len()
        .checked_sub(5)
        .ok_or("key shorter than its exponent")?;
    assert_eq!(
        odd.get(exponent_at..),
        Some(&[0x02_u8, 0x03, 0x01, 0x00, 0x01][..])
    );
    let mut even = odd.clone();
    let last = exponent_at.checked_sub(1).ok_or("no modulus byte")?;
    *even.get_mut(last).ok_or("no modulus byte")? &= 0xFE;
    for (der, odd_modulus) in [(odd, true), (even, false)] {
        let result = keys::verify(
            &spki::SubjectPublicKeyInfoOwned::from_der(&der)?,
            (keys::Kind::Rsa, keys::Hash::Sha256),
            b"message",
            &[1_u8; 256],
            "CMS",
        );
        let refused_as_no_key = matches!(result, Err(Error::UnsupportedAlgorithm { algorithm: _ }));
        let failed_as_signature = matches!(result, Err(Error::Signature { what: "CMS" }));
        assert_eq!(
            (odd_modulus, refused_as_no_key, failed_as_signature),
            (odd_modulus, !odd_modulus, odd_modulus),
            "{result:?}"
        );
    }
    Ok(())
}

/// A key verifies only under the SPKI algorithm of its scheme.
///
/// RSA verifies under `rsaEncryption` with NULL parameters, EC under `id-ecPublicKey`. A key its
/// owner restricted to another use (RSA to `id-RSASSA-PSS` or `id-RSAES-OAEP` (RFC 4055 section
/// 1.2), EC to `id-ecDH` or `id-ecMQV` (RFC 5480 section 2.1.2)) does not verify a real
/// certificate signature it otherwise verifies. The parameters are the key's own, absent, or the
/// other scheme's (an EC curve OID under `rsaEncryption`, NULL under `id-ecPublicKey`): an
/// `rsaEncryption` key whose parameters are not NULL does not verify (FU-DOC-P189).
#[test]
fn spki_algorithms_that_restrict_a_key_do_not_verify() -> Result<(), TestError> {
    let parameters = |pem: &[u8]| -> Result<_, TestError> {
        Ok(certificate(pem)?
            .tbs_certificate()
            .subject_public_key_info()
            .algorithm
            .parameters
            .clone())
    };
    let mut outcomes = Vec::new();
    for (subject_pem, issuer_pem, other_pem, oids) in [
        (
            fixture!("kdc-rsachain.pem").as_slice(),
            fixture!("ca-rsa.pem").as_slice(),
            fixture!("ca-ec.pem").as_slice(),
            [
                "1.2.840.113549.1.1.1",
                "1.2.840.113549.1.1.10",
                "1.2.840.113549.1.1.7",
            ],
        ),
        (
            fixture!("kdc.pem").as_slice(),
            fixture!("ca-ec.pem").as_slice(),
            fixture!("ca-rsa.pem").as_slice(),
            ["1.2.840.10045.2.1", "1.3.132.1.12", "1.3.132.1.13"],
        ),
    ] {
        let subject = certificate(subject_pem)?;
        let issuer = certificate(issuer_pem)?;
        let tbs = subject.tbs_certificate().to_der()?;
        let signature = subject.signature().as_bytes().ok_or("unused bits")?;
        let algorithm = keys::signature_algorithm(&subject.signature_algorithm().oid)?;
        let original = issuer.tbs_certificate().subject_public_key_info();
        let choices = [
            ("own", parameters(issuer_pem)?),
            ("absent", None),
            ("other", parameters(other_pem)?),
        ];
        for oid in oids {
            for (which, chosen) in &choices {
                let mut spki = original.clone();
                spki.algorithm.oid = ObjectIdentifier::new(oid)?;
                spki.algorithm.parameters.clone_from(chosen);
                let got = match keys::verify(&spki, algorithm, &tbs, signature, "certificate") {
                    Ok(()) => "verified",
                    Err(Error::UnsupportedAlgorithm { algorithm: _ }) => "unsupported",
                    other => return Err(format!("{oid} {which}: {other:?}").into()),
                };
                outcomes.push((oid, *which, got));
            }
        }
    }
    assert_eq!(
        outcomes,
        [
            ("1.2.840.113549.1.1.1", "own", "verified"),
            ("1.2.840.113549.1.1.1", "absent", "unsupported"),
            ("1.2.840.113549.1.1.1", "other", "unsupported"),
            ("1.2.840.113549.1.1.10", "own", "unsupported"),
            ("1.2.840.113549.1.1.10", "absent", "unsupported"),
            ("1.2.840.113549.1.1.10", "other", "unsupported"),
            ("1.2.840.113549.1.1.7", "own", "unsupported"),
            ("1.2.840.113549.1.1.7", "absent", "unsupported"),
            ("1.2.840.113549.1.1.7", "other", "unsupported"),
            ("1.2.840.10045.2.1", "own", "verified"),
            ("1.2.840.10045.2.1", "absent", "unsupported"),
            ("1.2.840.10045.2.1", "other", "unsupported"),
            ("1.3.132.1.12", "own", "unsupported"),
            ("1.3.132.1.12", "absent", "unsupported"),
            ("1.3.132.1.12", "other", "unsupported"),
            ("1.3.132.1.13", "own", "unsupported"),
            ("1.3.132.1.13", "absent", "unsupported"),
            ("1.3.132.1.13", "other", "unsupported"),
        ]
    );
    Ok(())
}

/// An EC signer key whose point does not decode fails as a signature, like a signature that
/// does not verify; the same signature verifies under the certificate's own point.
#[test]
fn ec_points_that_do_not_decode_fail_as_signatures() -> Result<(), TestError> {
    let certificate = certificate(fixture!("client.pem"))?;
    let signer = keys::software_signer(fixture!("client.key"), None)?;
    let signature = signer
        .sign(b"message")
        .map_err(|_failed| "the software signer failed")?;
    let own = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .clone();
    let check = |spki: &spki::SubjectPublicKeyInfoOwned| {
        keys::verify(
            spki,
            (keys::Kind::Ecdsa, keys::Hash::Sha256),
            b"message",
            &signature,
            "CMS",
        )
    };
    check(&own)?;
    let point = own.subject_public_key.raw_bytes().to_vec();
    let mut off_curve = point.clone();
    if let Some(last) = off_curve.last_mut() {
        *last ^= 1;
    }
    for bytes in [
        off_curve,
        point.get(..1).unwrap_or_default().to_vec(),
        Vec::new(),
    ] {
        let mut spki = own.clone();
        spki.subject_public_key = BitString::from_bytes(&bytes)?;
        assert!(matches!(
            check(&spki),
            Err(Error::Signature { what: "CMS" })
        ));
    }
    Ok(())
}

/// A `SignedData` above `MAX_MESSAGE_BYTES` is refused as too large before it is parsed; one of
/// exactly that size is parsed, and refused as no `ContentInfo`.
#[test]
fn cms_refuses_only_what_exceeds_the_size_bound() -> Result<(), TestError> {
    // Given a context and messages of the bound and one byte more.
    let trust = KdcTrust::new(Vec::new());
    let policy = CertificatePolicy::default();
    let context = cms::Context {
        trust: &trust,
        policy: &policy,
        now: now(),
    };
    let verify = |length: usize| cms::verify(&vec![0_u8; length], cms::DH_KEY_DATA, &context).err();
    // When each is verified, then only the larger one is too large.
    let larger =
        verify(MAX_MESSAGE_BYTES.saturating_add(1)).ok_or("the larger message verified")?;
    let at_the_bound = verify(MAX_MESSAGE_BYTES).ok_or("the message of the bound verified")?;
    assert!(
        matches!(
            larger,
            Error::TooLarge {
                structure: "CMS SignedData",
                limit: MAX_MESSAGE_BYTES
            }
        ),
        "{larger:?}"
    );
    assert!(
        matches!(
            at_the_bound,
            Error::Malformed {
                structure: _,
                reason: _
            }
        ),
        "{at_the_bound:?}"
    );
    Ok(())
}

/// The `Debug` output of the exchange inputs shows their sizes and public fields, never the
/// request body, the freshness token, the reply or the request bytes.
#[test]
fn exchange_inputs_debug_as_sizes_not_bytes() -> Result<(), TestError> {
    // Given inputs with recognisable contents.
    let client = Principal::new("EXAMPLE.TEST", 1, ["alice"]);
    let server = Principal::new("EXAMPLE.TEST", 2, ["krbtgt", "EXAMPLE.TEST"]);
    let body: &[u8] = b"request-body";
    let freshness: &[u8] = b"fresh";
    let request = RequestInput {
        client: &client,
        body,
        nonce: 7,
        time: (UNIX_EPOCH, 5),
        freshness: Some(freshness),
    };
    let pk_as_rep: &[u8] = b"pk-as-rep";
    let sent: &[u8] = b"as-req-bytes";
    let reply = ReplyInput {
        pk_as_rep,
        request: sent,
        client: &client,
        server: &server,
        etype: 18,
        now: UNIX_EPOCH,
    };
    // When each is formatted.
    let (mut request_text, mut reply_text) = (String::new(), String::new());
    request_text.write_fmt(format_args!("{request:?}"))?;
    reply_text.write_fmt(format_args!("{reply:?}"))?;
    // Then each shows its sizes, and no bytes.
    assert!(request_text.contains("RequestInput"), "{request_text}");
    assert!(request_text.contains("body_bytes: 12"), "{request_text}");
    assert!(request_text.contains("nonce: 7"), "{request_text}");
    assert!(
        request_text.contains("freshness_bytes: Some(5)"),
        "{request_text}"
    );
    assert!(
        !request_text.contains(&format!("{body:?}")),
        "{request_text}"
    );
    assert!(
        !request_text.contains(&format!("{freshness:?}")),
        "{request_text}"
    );
    assert!(reply_text.contains("ReplyInput"), "{reply_text}");
    assert!(reply_text.contains("pk_as_rep_bytes: 9"), "{reply_text}");
    assert!(reply_text.contains("request_bytes: 12"), "{reply_text}");
    assert!(reply_text.contains("etype: 18"), "{reply_text}");
    assert!(
        !reply_text.contains(&format!("{pk_as_rep:?}")),
        "{reply_text}"
    );
    assert!(!reply_text.contains(&format!("{sent:?}")), "{reply_text}");
    Ok(())
}

/// OpenSSL CMS `SignedData` verifies; tampered or truncated data is refused.
#[test]
fn openssl_cms_signed_data_verifies() -> Result<(), TestError> {
    // Given OpenSSL's `cms -sign` of id-pkinit-DHKeyData by the KDC key.
    let trust = KdcTrust::new(keys::pem_certificates(
        fixture!("ca-ec.pem"),
        MAX_CERTIFICATES,
    )?);
    let policy = CertificatePolicy::default();
    let context = cms::Context {
        trust: &trust,
        policy: &policy,
        now: now(),
    };
    // When it is verified, then the content and the signer come back.
    let verified = cms::verify(fixture!("cms-dhkeydata.der"), cms::DH_KEY_DATA, &context)?;
    assert_eq!(
        verified.content.as_slice(),
        fixture!("dhkeydata.der").as_slice()
    );
    chain::kdc_identity(&verified.signer, "TEST.RSKRB5", &policy)?;
    // And a tampered or truncated message, another content type or an
    // untrusted anchor fail.
    let original = fixture!("cms-dhkeydata.der");
    let mut tampered = original.to_vec();
    let position = tampered
        .windows(5)
        .position(|window| window == b"fixtu")
        .ok_or("content")?;
    if let Some(byte) = tampered.get_mut(position) {
        *byte ^= 1;
    }
    assert!(matches!(
        cms::verify(&tampered, cms::DH_KEY_DATA, &context),
        Err(Error::Signature { what: _ })
    ));
    let truncated = original.get(..64).ok_or("prefix")?;
    assert!(matches!(
        cms::verify(truncated, cms::DH_KEY_DATA, &context),
        Err(Error::Malformed {
            structure: _,
            reason: _
        })
    ));
    assert!(matches!(
        cms::verify(original, cms::AUTH_DATA, &context),
        Err(Error::Malformed {
            structure: _,
            reason: _
        })
    ));
    // A content-type attribute that names another type than the encapsulated content is
    // refused as a signature, after the encapsulated type matched.
    let mut info = ContentInfo::from_der(original)?;
    let mut signed: SignedData = info.content.decode_as()?;
    signed.encap_content_info.econtent_type = cms::AUTH_DATA;
    info.content = Any::encode_from(&signed)?;
    assert!(matches!(
        cms::verify(&info.to_der()?, cms::AUTH_DATA, &context),
        Err(Error::Signature {
            what: "CMS message digest"
        })
    ));
    let other = KdcTrust::new(keys::pem_certificates(
        fixture!("ca-other.pem"),
        MAX_CERTIFICATES,
    )?);
    let untrusted = cms::Context {
        trust: &other,
        policy: &policy,
        now: now(),
    };
    assert!(matches!(
        cms::verify(original, cms::DH_KEY_DATA, &untrusted),
        Err(Error::Certificate { reason: _ })
    ));
    Ok(())
}

/// Validate the KDC certificate `pem` against `anchors` and `crls`.
fn validate(
    pem: &[u8],
    anchors: &[&[u8]],
    crls: &[CertificateList],
    require_crl: bool,
) -> Result<(), Error> {
    let leaf = certificate(pem).map_err(|_detail| Error::Malformed {
        structure: "fixture",
        reason: "unreadable",
    })?;
    let roots = loaded(anchors).map_err(|_detail| Error::Malformed {
        structure: "fixture",
        reason: "unreadable",
    })?;
    chain::validate(&leaf, (&[], &roots, crls), require_crl, now())
}

/// Chain validation refuses expired, untrusted and revoked certificates.
#[test]
fn chain_validation_rules() -> Result<(), TestError> {
    let crl = CertificateList::from_der(&pem::decode_vec(fixture!("crl-ec.pem"))?.1)?;
    let ca: &[u8] = fixture!("ca-ec.pem");
    // Valid chains: EC under the EC root, EC under the RSA-3072 root.
    validate(fixture!("kdc.pem"), &[ca], &[], false)?;
    validate(
        fixture!("kdc-rsachain.pem"),
        &[fixture!("ca-rsa.pem")],
        &[],
        false,
    )?;
    validate(fixture!("kdc.pem"), &[ca], slice::from_ref(&crl), true)?;
    // Expired, untrusted, revoked, and unknown revocation status.
    assert!(matches!(
        validate(fixture!("kdc-expired.pem"), &[ca], &[], false),
        Err(Error::Certificate { reason: _ })
    ));
    assert!(matches!(
        validate(fixture!("kdc-untrusted.pem"), &[ca], &[], false),
        Err(Error::Certificate { reason: _ })
    ));
    assert!(matches!(
        validate(fixture!("kdc-revoked.pem"), &[ca], &[crl], false),
        Err(Error::Revoked)
    ));
    assert!(matches!(
        validate(fixture!("kdc.pem"), &[ca], &[], true),
        Err(Error::RevocationUnknown)
    ));
    Ok(())
}

/// The KDC certificate needs the EKU, the TGS name or a configured hostname.
#[test]
fn kdc_identity_rules() -> Result<(), TestError> {
    let realm = "TEST.RSKRB5";
    let strict = CertificatePolicy::default();
    // QA scenario: no KDC EKU under pkinit_eku_checking = kpKDC is refused,
    // also though the SAN names the TGS.
    let no_eku = certificate(fixture!("kdc-noeku.pem"))?;
    assert!(matches!(
        chain::kdc_identity(&no_eku, realm, &strict),
        Err(Error::KeyPurpose)
    ));
    chain::kdc_identity(
        &no_eku,
        realm,
        &strict.clone().with_eku_checking(EkuChecking::None),
    )?;
    // serverAuth with a dNSName needs both kpServerAuth and the hostname.
    let server = certificate(fixture!("kdc-serverauth.pem"))?;
    assert!(matches!(
        chain::kdc_identity(&server, realm, &strict),
        Err(Error::KdcName { realm: _ })
    ));
    let hosts = strict
        .clone()
        .with_kdc_hostnames(vec!["KDC.test.rskrb5".to_owned()]);
    assert!(matches!(
        chain::kdc_identity(&server, realm, &hosts),
        Err(Error::KeyPurpose)
    ));
    chain::kdc_identity(
        &server,
        realm,
        &hosts.with_eku_checking(EkuChecking::KpServerAuth),
    )?;
    // Another realm's TGS.
    assert!(matches!(
        chain::kdc_identity(&certificate(fixture!("kdc-wrongsan.pem"))?, realm, &strict),
        Err(Error::KdcName { realm: _ })
    ));
    Ok(())
}

/// SEC1 and PKCS#8 software keys load only with their own certificate.
#[test]
fn software_identities_and_outgoing_requests() -> Result<(), TestError> {
    // SEC1 and PKCS#8 keys load; a key that is not the certificate's is refused.
    let certificates = keys::pem_certificates(fixture!("client.pem"), MAX_CERTIFICATES)?;
    for key in [
        fixture!("client.key").as_slice(),
        fixture!("client-pkcs8.key"),
    ] {
        drop(keys::software_signer(key, certificates.first())?);
    }
    let p384 = keys::pem_certificates(fixture!("client-p384.pem"), MAX_CERTIFICATES)?;
    drop(keys::software_signer(
        fixture!("client-p384-pkcs8.key"),
        p384.first(),
    )?);
    assert!(matches!(
        keys::software_signer(fixture!("kdc.key"), certificates.first()),
        Err(Error::Identity { reason: _ })
    ));
    // Only a DER PA-PK-AS-REQ is admitted outgoing.
    assert!(matches!(
        super::outgoing(&[0x47; 32]),
        Err(Error::Malformed {
            structure: _,
            reason: _
        })
    ));
    Ok(())
}

/// `PA-PKINIT-KX` as DER: `EncryptedData` of `etype` holding `cipher`.
fn sealed_kx(etype: i32, cipher: Vec<u8>) -> Result<Vec<u8>, TestError> {
    Ok(rasn_der_encode(&EncryptedData {
        etype,
        kvno: None,
        cipher: cipher.into(),
    })?)
}

/// `PA-PKINIT-KX` sealing `plaintext` in the enctype 18 `reply` key.
fn kx_of(reply: &EncryptionKey, plaintext: &[u8]) -> Result<Vec<u8>, TestError> {
    let aes256 = selection::enctype(18)?.ok_or("enctype 18")?;
    let cipher = aes256.encrypt_message_with_confounder(
        reply.value(),
        plaintext,
        KEY_USAGE_PA_PKINIT_KX,
        &[7; 16],
    )?;
    sealed_kx(18_i32, cipher)
}

/// `PA-PKINIT-KX` carrying a KDC key of `etype` and `value`, sealed in `reply`.
fn kx_key(reply: &EncryptionKey, etype: i32, value: &[u8]) -> Result<Vec<u8>, TestError> {
    let key = rasn_der_encode(&KeyBlock {
        r#type: etype,
        value: value.to_vec().into(),
    })?;
    kx_of(reply, &key)
}

/// The anonymous key exchange must match the reply session key.
///
/// One row per cause of `exchange::verify_anonymous`, and the one exchange it accepts.
#[test]
fn anonymous_key_exchange_must_match_the_session_key() -> Result<(), TestError> {
    let aes256 = selection::enctype(18)?.ok_or("enctype 18")?;
    let reply = EncryptionKey::new(18, vec![0x31; 32]);
    let kdc_value = [0x41_u8; 32];
    let exchanged = EncryptionKey::new(
        18,
        prf::krb_fx_cf2(
            &prf::CfInput::new(prf::Key::new(aes256, &kdc_value), b"PKINIT"),
            &prf::CfInput::new(prf::Key::new(aes256, reply.value()), b"KEYEXCHANGE"),
        )?
        .to_vec(),
    );
    let good = kx_key(&reply, 18_i32, &kdc_value)?;
    let short_reply = EncryptionKey::new(18, vec![0x31; 16]);
    let (des, des3_raw, unknown) = (
        EncryptionKey::new(1, vec![0x31; 8]),
        EncryptionKey::new(24, vec![0x31; 16]),
        EncryptionKey::new(99, vec![0x31; 32]),
    );
    let (other, other_etype) = (
        EncryptionKey::new(18, vec![0x32; 32]),
        EncryptionKey::new(17, exchanged.value().to_vec()),
    );
    let not_der = Encode::to_der(&DerUint::new(&[0])?)?;
    let good_cipher = rasn_der_decode::<EncryptedData>(&good)?.cipher.to_vec();
    let rows: [(Option<&[u8]>, &EncryptionKey, &EncryptionKey, &str); 15] = [
        (None, &reply, &exchanged, "anonymous"),
        (Some(&not_der), &reply, &exchanged, "anonymous"),
        (
            Some(&sealed_kx(17_i32, good_cipher)?),
            &reply,
            &exchanged,
            "anonymous",
        ),
        (
            Some(&sealed_kx(18_i32, vec![0; 32])?),
            &reply,
            &exchanged,
            "anonymous",
        ),
        (
            Some(&sealed_kx(18_i32, vec![0; 32])?),
            &short_reply,
            &exchanged,
            "anonymous",
        ),
        (
            Some(&kx_of(&reply, b"no key")?),
            &reply,
            &exchanged,
            "anonymous",
        ),
        (Some(&good), &reply, &other, "anonymous"),
        (Some(&good), &reply, &other_etype, "anonymous"),
        (Some(&good), &des, &exchanged, "crypto"),
        (Some(&good), &des3_raw, &exchanged, "crypto"),
        (Some(&good), &unknown, &exchanged, "unsupported"),
        (
            Some(&kx_key(&reply, 5_i32, &[0x41; 24])?),
            &reply,
            &exchanged,
            "crypto",
        ),
        (
            Some(&kx_key(&reply, 99_i32, &kdc_value)?),
            &reply,
            &exchanged,
            "unsupported",
        ),
        (
            Some(&kx_key(&reply, 18_i32, &[0x41; 16])?),
            &reply,
            &exchanged,
            "crypto",
        ),
        (Some(&good), &reply, &exchanged, "ok"),
    ];
    for (index, (value, reply_key, session_key, expected)) in rows.into_iter().enumerate() {
        let got = match exchange::verify_anonymous(value, reply_key, session_key) {
            Ok(()) => "ok",
            Err(Error::Anonymous { reason: _ }) => "anonymous",
            Err(Error::Crypto(_)) => "crypto",
            Err(Error::UnsupportedAlgorithm { algorithm: _ }) => "unsupported",
            Err(unexpected) => return Err(format!("row {index}: {unexpected:?}").into()),
        };
        assert_eq!((index, got), (index, expected));
    }
    Ok(())
}

/// Files of key material are read into zeroizing owners from the first read.
#[test]
fn pem_files_are_read_into_zeroizing_owners() -> Result<(), TestError> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pkinit/fixtures/client.key");
    let bytes: zeroize::Zeroizing<Vec<u8>> = super::config::read(&path, 4096)?;
    assert_eq!(bytes.as_slice(), fixture!("client.key"));
    Ok(())
}
