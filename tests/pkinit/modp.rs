//! Key agreement values (RFC 4556 section 3.2.3.1, RFC 3526 group 14, RFC 5349).
//!
//! The client's MODP `DomainParameters` and public value, the range check of
//! the KDC's value and the client's P-521 key draw (todo 29 mutation triage,
//! lane B).

use der::{
    Decode as _,
    asn1::{ObjectIdentifier, Uint},
};
use rskrb5_ng::{
    client::{
        principal::Principal,
        stepwise::{InitCreds, InitCredsOptions},
    },
    error::{Client as ClientError, Pkinit},
    preauth::pkinit::{CertificatePolicy, DhGroup, Exchange, Identity, KdcTrust},
};

use crate::{
    kdc::{
        Behaviour, CA_EC, CLIENT_KEY, CLIENT_NOT_TRUSTED, CLIENT_PEM, Kdc, ModpValue, TestError,
    },
    scenarios::{client, pkinit_error, request, run},
};

/// A MODP 2048 login against a KDC that answers with `value`.
fn login(value: ModpValue) -> Result<(Result<Principal, ClientError>, Kdc), TestError> {
    let exchange = Exchange::new(
        Identity::from_pem(CLIENT_PEM, CLIENT_KEY)?,
        KdcTrust::from_pem(CA_EC)?,
        CertificatePolicy::default().with_group(DhGroup::Modp2048),
    );
    let mut engine = InitCreds::with_pkinit(client(), exchange, InitCredsOptions::new(request()));
    let mut kdc = Kdc::new(Behaviour::Modp(value), true);
    let outcome = run(&mut engine, &mut kdc)?;
    Ok((outcome, kdc))
}

/// `value` shifted right by one bit.
fn halved(value: &[u8]) -> Vec<u8> {
    let mut carry = 0_u8;
    let mut out: Vec<u8> = value
        .iter()
        .map(|byte| {
            let shifted = (byte >> 1_u32) | carry;
            carry = (byte & 1) << 7_u32;
            shifted
        })
        .collect();
    if out.first() == Some(&0) {
        let _: u8 = out.remove(0);
    }
    out
}

/// With the generator as the KDC's value the exchange completes, and the
/// client sent the group's `p`, `g = 2` and `q = (p - 1) / 2` as minimal
/// INTEGERs, then its own value.
#[test]
fn modp_exchange_sends_the_group() -> Result<(), TestError> {
    let (outcome, kdc) = login(ModpValue::Generator)?;
    assert!(outcome.is_ok(), "{outcome:?}");
    let pack = kdc.auth_packs().first().ok_or("an AuthPack")?;
    let spki_der = pack.client_public_value.as_ref().ok_or("a client value")?;
    let spki = spki::SubjectPublicKeyInfoOwned::from_der(spki_der.as_bytes())?;
    let domain: Vec<Uint> = spki
        .algorithm
        .parameters
        .as_ref()
        .ok_or("DomainParameters")?
        .decode_as()?;
    let [prime, generator, order] = domain.as_slice() else {
        return Err(format!("{} DomainParameters", domain.len()).into());
    };
    let modulus = prime.as_bytes();
    assert_eq!(modulus.len(), 256, "a 2048-bit prime");
    assert_eq!(modulus.get(..8), Some(&[0xff; 8][..]), "RFC 3526 high bits");
    assert_eq!(
        modulus.get(248..),
        Some(&[0xff; 8][..]),
        "RFC 3526 low bits"
    );
    assert_eq!(generator.as_bytes(), [2], "g");
    assert_eq!(order.as_bytes(), halved(modulus), "q");
    let public = Uint::from_der(spki.subject_public_key.raw_bytes())?;
    assert!(
        public.as_bytes().len() <= 256 && public.as_bytes() > &[1][..],
        "y"
    );
    Ok(())
}

/// A KDC value outside `[2, p - 2]` (`p + 2`, which is 2 modulo `p`), or
/// longer than the prime, is refused.
#[test]
fn modp_kdc_values_outside_the_range_are_refused() -> Result<(), TestError> {
    for value in [ModpValue::PrimePlusTwo, ModpValue::Wide] {
        let (outcome, _) = login(value)?;
        assert!(
            matches!(pkinit_error(&outcome), Some(Pkinit::PublicValue)),
            "{value:?}: {outcome:?}"
        );
    }
    Ok(())
}

/// Twenty P-521 requests each carry a fresh uncompressed secp521r1 point.
///
/// The client's scalar draw keeps only the top bit the 521-bit order allows,
/// so a draw is practically never refused and the key is never missing.
#[test]
fn p521_requests_carry_fresh_points() -> Result<(), TestError> {
    let secp521r1 = ObjectIdentifier::new("1.3.132.0.35")?;
    let mut points: Vec<Vec<u8>> = Vec::new();
    for _ in 0_u8..20 {
        let exchange = Exchange::new(
            Identity::from_pem(CLIENT_PEM, CLIENT_KEY)?,
            KdcTrust::from_pem(CA_EC)?,
            CertificatePolicy::default().with_group(DhGroup::P521),
        );
        let mut engine =
            InitCreds::with_pkinit(client(), exchange, InitCredsOptions::new(request()));
        let mut kdc = Kdc::new(Behaviour::Refused, true);
        let outcome = run(&mut engine, &mut kdc)?;
        assert!(
            matches!(&outcome, Err(ClientError::Kdc(error)) if error.error_code() == CLIENT_NOT_TRUSTED),
            "{outcome:?}"
        );
        let pack = kdc.auth_packs().first().ok_or("an AuthPack")?;
        let spki_der = pack.client_public_value.as_ref().ok_or("a client value")?;
        let spki = spki::SubjectPublicKeyInfoOwned::from_der(spki_der.as_bytes())?;
        let curve: ObjectIdentifier = spki
            .algorithm
            .parameters
            .as_ref()
            .ok_or("the curve")?
            .decode_as()?;
        assert_eq!(curve, secp521r1, "the named curve");
        let point = spki.subject_public_key.raw_bytes();
        assert_eq!(point.len(), 133, "1 + 2 * 66 octets");
        assert_eq!(point.first(), Some(&4), "uncompressed");
        assert!(
            !points.iter().any(|seen| seen.as_slice() == point),
            "a fresh point"
        );
        points.push(point.to_vec());
    }
    Ok(())
}
