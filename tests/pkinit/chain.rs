//! KDC certificate path validation (RFC 5280 section 6 as MIT 1.22.2's
//! OpenSSL backend applies it): signatures, CA constraints, path length, key
//! usage, issuer names, validity, the signature budget, the certificate-set
//! bounds and the CRLs, against the fixtures of `fixtures/chain/generate.sh`
//! (todo 29 mutation triage, lane B).

use rskrb5_ng::{
    client::{
        principal::Principal,
        stepwise::{InitCreds, InitCredsOptions},
    },
    error::{Client as ClientError, Pkinit},
    preauth::pkinit::{CertificatePolicy, DhGroup, Exchange, Identity, KdcTrust},
};

use crate::{
    kdc::{Behaviour, CLIENT_KEY, CLIENT_PEM, Kdc, TestError},
    scenarios::{client, pkinit_error, request, run},
};

/// A chain fixture.
macro_rules! chain {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/chain/", $name))
    };
}

/// The root every scenario trusts.
const ROOT: &[u8] = chain!("ca-chain.pem");

/// A KDC that signs with `name.pem` and `name.key`.
macro_rules! signer {
    ($name:literal) => {
        Behaviour::Signer(
            include_bytes!(concat!("fixtures/chain/", $name, ".pem")),
            include_bytes!(concat!("fixtures/chain/", $name, ".key")),
        )
    };
}

/// The DER certificates of a PEM text.
fn certificates(pem: &[u8]) -> Result<Vec<Vec<u8>>, TestError> {
    Ok(KdcTrust::from_pem(pem)?.anchors().to_vec())
}

/// The root as the only anchor, with `intermediates` and `crls` (PEM).
fn trust(intermediates: &[&[u8]], crls: &[&[u8]]) -> Result<KdcTrust, TestError> {
    trust_under(ROOT, intermediates, crls)
}

/// `root` as the only anchor, with `intermediates` and `crls` (PEM).
fn trust_under(
    root: &[u8],
    intermediates: &[&[u8]],
    crls: &[&[u8]],
) -> Result<KdcTrust, TestError> {
    let mut pool = Vec::new();
    for pem in intermediates {
        pool.extend(certificates(pem)?);
    }
    let mut lists = Vec::new();
    for pem in crls {
        let (_, der) = der::pem::decode_vec(pem)?;
        lists.push(der);
    }
    Ok(KdcTrust::from_pem(root)?
        .with_intermediates(pool)
        .with_crls(lists))
}

/// A certificate login against a KDC that behaves as `behaviour`.
fn login(
    behaviour: Behaviour,
    trust: KdcTrust,
) -> Result<Result<Principal, ClientError>, TestError> {
    let exchange = Exchange::new(
        Identity::from_pem(CLIENT_PEM, CLIENT_KEY)?,
        trust,
        CertificatePolicy::default().with_group(DhGroup::P256),
    );
    let mut engine = InitCreds::with_pkinit(client(), exchange, InitCredsOptions::new(request()));
    run(&mut engine, &mut Kdc::new(behaviour, true))
}

/// Whether the outcome is the refusal of the KDC's certificate path.
fn no_path(outcome: &Result<Principal, ClientError>) -> bool {
    matches!(
        pkinit_error(outcome),
        Some(Pkinit::Certificate { reason: _ })
    )
}

/// A path through a `pathlen:0` intermediate, a KDC directly under the root
/// with the most certificates the bound allows, and a CRL that only claims
/// the root's name are accepted.
#[test]
fn valid_paths_are_accepted() -> Result<(), TestError> {
    let junk: Vec<&[u8]> = vec![chain!("inter.pem"); 62];
    let cases = [
        (
            "intermediate",
            signer!("kdc-inter"),
            trust(&[chain!("inter.pem")], &[])?,
        ),
        ("64 certificates", signer!("kdc-root"), trust(&junk, &[])?),
        (
            "forged CRL",
            signer!("kdc-root"),
            trust(&[], &[chain!("crl-forged.pem")])?,
        ),
        (
            "signer named by its key identifier",
            Behaviour::SignerByKeyId(
                chain!("kdc-root.pem"),
                chain!("kdc-root.key"),
            ),
            trust(&[], &[])?,
        ),
        (
            "an earlier certificate of the same issuer",
            Behaviour::SignerWithDecoy(
                chain!("kdc-root.pem"),
                chain!("kdc-root.key"),
                chain!("inter.pem"),
            ),
            trust(&[], &[])?,
        ),
        (
            "RSA-2048 root",
            signer!("kdc-rsa2048"),
            trust_under(chain!("ca-rsa2048.pem"), &[], &[])?,
        ),
        (
            "P-384 root",
            signer!("kdc-p384"),
            trust_under(chain!("ca-p384.pem"), &[], &[])?,
        ),
    ];
    for (name, behaviour, trusted) in cases {
        let outcome = login(behaviour, trusted)?;
        assert!(outcome.is_ok(), "{name}: {outcome:?}");
    }
    Ok(())
}

/// Paths that break a signature, a CA constraint, the path length, the key
/// usage, the issuer name or the validity period are refused.
#[test]
fn broken_paths_are_refused() -> Result<(), TestError> {
    let cases = [
        (
            "not a CA",
            signer!("kdc-noca"),
            trust(&[chain!("noca.pem")], &[])?,
        ),
        (
            "no keyCertSign",
            signer!("kdc-nosign"),
            trust(&[chain!("nosign.pem")], &[])?,
        ),
        (
            "path length",
            signer!("kdc-deep"),
            trust(&[chain!("top.pem"), chain!("mid.pem")], &[])?,
        ),
        (
            "forged root signature",
            signer!("kdc-forged"),
            trust(&[], &[])?,
        ),
        (
            "intermediate with the issuer's name and another key",
            signer!("kdc-inter"),
            trust(&[chain!("inter-impostor.pem")], &[])?,
        ),
        (
            "signed by the root's key under another name",
            signer!("kdc-misnamed"),
            trust(&[ROOT], &[])?,
        ),
        ("not yet valid", signer!("kdc-future"), trust(&[], &[])?),
        (
            "signature budget",
            signer!("kdc-dup"),
            trust(&[chain!("budget.pem")], &[])?,
        ),
    ];
    for (name, behaviour, trusted) in cases {
        let outcome = login(behaviour, trusted)?;
        assert!(no_path(&outcome), "{name}: {outcome:?}");
    }
    Ok(())
}

/// The certificate set is bounded before the path search: 64 received and
/// pool certificates pass the set bound and fail the search bound (with the
/// anchor), 65 fail the set bound.
#[test]
fn certificate_set_bounds() -> Result<(), TestError> {
    let at_bound: Vec<&[u8]> = vec![chain!("inter.pem"); 63];
    let outcome = login(signer!("kdc-root"), trust(&at_bound, &[])?)?;
    assert!(no_path(&outcome), "{outcome:?}");
    let over: Vec<&[u8]> = vec![chain!("inter.pem"); 64];
    let outcome = login(signer!("kdc-root"), trust(&over, &[])?)?;
    assert!(
        matches!(
            pkinit_error(&outcome),
            Some(Pkinit::TooLarge {
                structure: "certificate set",
                limit: 64
            })
        ),
        "{outcome:?}"
    );
    Ok(())
}

/// A configured CRL revokes the KDC; a stale one leaves its status unknown.
#[test]
fn crls_revoke_or_leave_the_status_unknown() -> Result<(), TestError> {
    let revoked = login(signer!("kdc-root"), trust(&[], &[chain!("crl-root.pem")])?)?;
    assert!(
        matches!(pkinit_error(&revoked), Some(Pkinit::Revoked)),
        "{revoked:?}"
    );
    let stale = login(signer!("kdc-root"), trust(&[], &[chain!("crl-stale.pem")])?)?;
    assert!(
        matches!(pkinit_error(&stale), Some(Pkinit::RevocationUnknown)),
        "{stale:?}"
    );
    Ok(())
}

/// A KDC SAN must name `krbtgt/REALM@REALM`: the right realm with another
/// second component is refused.
#[test]
fn kdc_san_needs_both_realm_and_components() -> Result<(), TestError> {
    let outcome = login(signer!("kdc-badcomp"), trust(&[], &[])?)?;
    assert!(
        matches!(pkinit_error(&outcome), Some(Pkinit::KdcName { realm: _ })),
        "{outcome:?}"
    );
    Ok(())
}

/// A KDC certificate on a curve other than P-256 and P-384 is an
/// unsupported algorithm, not a bad signature.
#[test]
fn unsupported_curve_is_named() -> Result<(), TestError> {
    let behaviour = Behaviour::Signer(chain!("kdc-p521.pem"), chain!("kdc-root.key"));
    let outcome = login(behaviour, trust(&[], &[])?)?;
    assert!(
        matches!(
            pkinit_error(&outcome),
            Some(Pkinit::UnsupportedAlgorithm { algorithm: _ })
        ),
        "{outcome:?}"
    );
    Ok(())
}

/// A PA-PK-AS-REP of exactly `MAX_MESSAGE_BYTES` reaches the decoder; one
/// byte more is refused by its size.
#[test]
fn kdc_reply_size_is_bounded() -> Result<(), TestError> {
    let exact = login(Behaviour::ReplyBytes(0x0001_0000), trust(&[], &[])?)?;
    assert!(
        matches!(
            pkinit_error(&exact),
            Some(Pkinit::Malformed {
                structure: "PA-PK-AS-REP",
                reason: _
            })
        ),
        "{exact:?}"
    );
    let over = login(Behaviour::ReplyBytes(0x0001_0001), trust(&[], &[])?)?;
    assert!(
        matches!(
            pkinit_error(&over),
            Some(Pkinit::TooLarge {
                structure: "PA-PK-AS-REP",
                limit: 0x0001_0000
            })
        ),
        "{over:?}"
    );
    Ok(())
}

/// The redacted `Debug` of an identity and of a trust differs with their
/// contents; a certificate exchange is not anonymous.
#[test]
fn debug_and_anonymity_follow_the_contents() -> Result<(), TestError> {
    let p256 = Identity::from_pem(CLIENT_PEM, CLIENT_KEY)?;
    let p384 = Identity::from_pem(
        include_bytes!("fixtures/client-p384.pem"),
        include_bytes!("fixtures/client-p384-pkcs8.key"),
    )?;
    assert_ne!(format!("{p256:?}"), format!("{p384:?}"));
    let anchors = KdcTrust::from_pem(ROOT)?;
    let with_crl = KdcTrust::from_pem(ROOT)?.with_crls(vec![vec![0x30]]);
    assert_ne!(format!("{anchors:?}"), format!("{with_crl:?}"));
    let exchange = Exchange::new(p256, anchors, CertificatePolicy::default());
    assert!(!exchange.is_anonymous());
    let anonymous = Exchange::anonymous(KdcTrust::from_pem(ROOT)?, CertificatePolicy::default());
    assert!(anonymous.is_anonymous());
    Ok(())
}
