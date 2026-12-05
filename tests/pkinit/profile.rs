//! The `pkinit_*` relations: their typed values, the refused selectors, the
//! 2048-bit floor, and the behaviour without the leaf.

use core::error::Error;

use rskrb5_ng::{
    Config,
    config::ConfigDiagnostic,
    error::Pkinit,
    preauth::pkinit::{
        CertificatePolicy, ConfiguredIdentities, DhGroup, EkuChecking, Identity, KdcTrust,
    },
};

/// A boxed test failure.
type TestError = Box<dyn Error>;

/// The realm.
const REALM: &str = "TEST.RSKRB5";

/// A profile with `lines` in the realm.
fn config(lines: &str) -> Result<Config, TestError> {
    Ok(Config::parse(&format!(
        "[libdefaults]\n default_realm = {REALM}\n[realms]\n {REALM} = {{\n kdc = 127.0.0.1:1\n{lines}\n }}\n"
    ))?)
}

/// The path of a fixture.
fn fixture(name: &str) -> String {
    format!(
        "{}/tests/pkinit/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// `pkinit_dh_min_bits` maps like MIT's, with a 2048-bit floor.
#[test]
fn dh_min_bits_maps_like_mit_with_a_2048_floor() -> Result<(), TestError> {
    // Given MIT's parse_dh_min_bits values, when each is mapped, then the
    // group matches MIT's and 1024 or fewer bits are refused.
    for (value, group) in [
        ("2048", DhGroup::Modp2048),
        ("1536", DhGroup::Modp2048),
        ("3072", DhGroup::Modp4096),
        ("4096", DhGroup::Modp4096),
        ("P-256", DhGroup::P256),
        ("p-384", DhGroup::P384),
        ("P-521", DhGroup::P521),
    ] {
        assert_eq!(DhGroup::from_min_bits(value)?, group, "{value}");
    }
    assert!(matches!(
        DhGroup::from_min_bits("1024"),
        Err(Pkinit::DhGroupTooSmall { bits: 1024 })
    ));
    assert!(matches!(
        DhGroup::from_min_bits("8192"),
        Err(Pkinit::InvalidDhGroup { value: _ })
    ));
    Ok(())
}

/// The realm `pkinit_*` relations shape the certificate policy.
#[test]
fn realm_relations_shape_the_certificate_policy() -> Result<(), TestError> {
    // Given the client-side pkinit relations of a realm.
    let profile = config(
        " pkinit_eku_checking = kpServerAuth\n pkinit_kdc_hostname = kdc.test.rskrb5\n pkinit_require_crl_checking = true\n pkinit_dh_min_bits = P-384",
    )?;
    // When the policy is read, then every relation takes effect.
    let policy = CertificatePolicy::from_config(&profile, REALM)?;
    assert_eq!(policy.eku_checking(), EkuChecking::KpServerAuth, "eku");
    assert_eq!(policy.kdc_hostnames(), ["kdc.test.rskrb5"], "hostnames");
    assert!(policy.crl_checking(), "crl");
    assert_eq!(policy.group(), DhGroup::P384, "group");
    // And no diagnostic remains but the leaf's own `FeatureUnavailable`
    // (none with the leaf).
    assert!(
        profile
            .diagnostics()
            .iter()
            .all(|item| !cfg!(feature = "pkinit")
                && matches!(
                    item,
                    ConfigDiagnostic::FeatureUnavailable { relation, feature: "pkinit" }
                        if relation.starts_with("pkinit_")
                )),
        "{:?}",
        profile.diagnostics()
    );
    Ok(())
}

/// Refused identity locations are typed errors.
#[test]
fn refused_identity_locations_are_typed_errors() -> Result<(), TestError> {
    for location in ["PKCS11:module_name=/usr/lib/p11.so", "PKCS12:/tmp/user.p12"] {
        let profile = config(&format!(" pkinit_identities = {location}"))?;
        assert!(
            matches!(
                ConfiguredIdentities::from_config(&profile, REALM),
                Err(Pkinit::UnsupportedLocation {
                    relation: "pkinit_identities",
                    location: _
                })
            ),
            "{location}"
        );
    }
    Ok(())
}

/// Without the leaf a configured `pkinit_cert_match` rule is reported as
/// unavailable and refused, never skipped.
#[cfg(not(feature = "pkinit"))]
#[test]
fn certificate_rules_are_unavailable_without_the_leaf() -> Result<(), TestError> {
    // Given identities and a pkinit_cert_match rule in a build without the leaf.
    let profile = config(&format!(
        " pkinit_identities = FILE:{}\n pkinit_cert_match = <EKU>pkinit",
        fixture("client.pem")
    ))?;
    // Then the relation is reported as unavailable and reading the identities fails typed.
    assert!(
        profile.diagnostics().iter().any(|item| matches!(
            item,
            ConfigDiagnostic::FeatureUnavailable {
                relation: "pkinit_cert_match",
                feature: "pkinit"
            }
        )),
        "{:?}",
        profile.diagnostics()
    );
    assert!(matches!(
        ConfiguredIdentities::from_config(&profile, REALM),
        Err(Pkinit::Unavailable)
    ));
    Ok(())
}

/// A rule whose keyword is unknown is refused when the profile is read.
#[test]
fn certificate_rules_with_an_unknown_keyword_are_refused_by_the_profile() -> Result<(), TestError> {
    // Given a profile whose rule starts with a keyword, then it parses.
    let valid = config(" pkinit_cert_match = <EKU>pkinit")?;
    assert_eq!(valid.realms.len(), 1, "the realm with its rule");
    // And MIT 1.22.2 knows the `&&` and `||` prefixes only: `+` and `-` start no rule.
    for rule in ["<ISSUERS>x", "+<EKU>pkinit", "-<EKU>pkinit", "<DNS>x"] {
        let profile = config(&format!(" pkinit_cert_match = {rule}"));
        assert!(profile.is_err(), "{rule}: {profile:?}");
    }
    Ok(())
}

/// FILE identities pair a certificate with its key.
#[test]
fn file_identities_pair_certificate_and_key() -> Result<(), TestError> {
    let certificate = fixture("client.pem");
    let key = fixture("client.key");
    let profile = config(&format!(
        " pkinit_identities = FILE:{certificate},{key}\n pkinit_identities = FILE:{certificate}"
    ))?;
    let identities = ConfiguredIdentities::from_config(&profile, REALM)?;
    assert_eq!(identities.files().len(), 2, "both locations");
    assert_eq!(
        identities
            .files()
            .first()
            .and_then(|(_, path)| path.clone()),
        Some(key.into()),
        "the key path after the comma"
    );
    Ok(())
}

/// A realm without anchors is a typed error.
#[test]
fn missing_anchors_are_a_typed_error() -> Result<(), TestError> {
    let profile = config(" pkinit_eku_checking = kpKDC")?;
    assert!(matches!(
        KdcTrust::from_config(&profile, REALM),
        Err(Pkinit::NoAnchors { realm: _ })
    ));
    Ok(())
}

/// A PEM bundle of anchors holds at most 1,024 certificates; an identity file keeps the bound of
/// 64.
#[cfg(feature = "pkinit")]
#[test]
fn pem_documents_are_bounded_by_what_they_hold() -> Result<(), TestError> {
    use std::fs;

    let ca = fs::read(fixture("ca-ec.pem"))?;
    assert_eq!(KdcTrust::from_pem(&ca.repeat(1024))?.anchors().len(), 1024);
    let bundle = KdcTrust::from_pem(&ca.repeat(1025));
    assert!(
        matches!(
            bundle,
            Err(Pkinit::TooMany {
                structure: "PEM document",
                limit: 1024
            })
        ),
        "{bundle:?}"
    );
    let client = fs::read(fixture("client.pem"))?;
    let key = fs::read(fixture("client.key"))?;
    let identity = Identity::from_pem(&client.repeat(65), &key);
    assert!(
        matches!(
            identity,
            Err(Pkinit::TooMany {
                structure: "PEM document",
                limit: 64
            })
        ),
        "{identity:?}"
    );
    Ok(())
}

/// Anchors, pool certificates and CRLs load from files.
#[cfg(feature = "pkinit")]
#[test]
fn anchors_pool_and_crls_load_from_files() -> Result<(), TestError> {
    use std::fs;

    use der::pem::decode_vec;

    let profile = config(&format!(
        " pkinit_anchors = FILE:{}\n pkinit_pool = FILE:{}\n pkinit_revoke = FILE:{}",
        fixture("ca-ec.pem"),
        fixture("ca-rsa.pem"),
        fixture("crl-ec.pem")
    ))?;
    let trust = KdcTrust::from_config(&profile, REALM)?;
    assert_eq!(trust.anchors().len(), 1, "anchors");
    assert_eq!(trust.intermediates().len(), 1, "pool");
    let (_, crl) = decode_vec(&fs::read(fixture("crl-ec.pem"))?)?;
    assert_eq!(trust.crls(), [crl], "the CRL's DER");
    let identity = Identity::from_files(
        fixture("client.pem").as_ref(),
        Some(fixture("client-pkcs8.key").as_ref()),
    )?;
    assert_eq!(identity.certificates().len(), 1, "chain");
    let mismatched = Identity::from_files(
        fixture("kdc.pem").as_ref(),
        Some(fixture("client.key").as_ref()),
    );
    assert!(
        matches!(mismatched, Err(Pkinit::Identity { reason: _ })),
        "{mismatched:?}"
    );
    Ok(())
}

/// Without the leaf every PKINIT operation is unavailable.
#[cfg(not(feature = "pkinit"))]
#[test]
fn without_the_leaf_every_operation_is_unavailable() -> Result<(), TestError> {
    // Given a build without the leaf and a realm that configures anchors.
    let profile = config(&format!(" pkinit_anchors = FILE:{}", fixture("ca-ec.pem")))?;
    // Then the relation is reported as unavailable and loading fails typed.
    assert!(
        profile.diagnostics().iter().any(|item| matches!(
            item,
            ConfigDiagnostic::FeatureUnavailable {
                relation: "pkinit_anchors",
                feature: "pkinit"
            }
        )),
        "{:?}",
        profile.diagnostics()
    );
    assert!(matches!(
        KdcTrust::from_config(&profile, REALM),
        Err(Pkinit::Unavailable)
    ));
    assert!(matches!(
        Identity::from_pem(b"", b""),
        Err(Pkinit::Unavailable)
    ));
    Ok(())
}

/// Without the realm relations the policy is MIT's default: kpKDC, the
/// default group, no KDC hostnames and no CRL requirement; `none`, `kpKDC`
/// and an explicit `false` map like MIT's.
#[test]
fn absent_relations_give_the_default_certificate_policy() -> Result<(), TestError> {
    // Given a realm without any pkinit relation.
    let policy = CertificatePolicy::from_config(&config("")?, REALM)?;
    // When the policy is read, then every default applies.
    assert_eq!(policy.eku_checking(), EkuChecking::KpKdc, "eku");
    assert_eq!(policy.group(), DhGroup::default(), "group");
    assert!(policy.kdc_hostnames().is_empty(), "hostnames");
    assert!(!policy.crl_checking(), "crl");
    // And the other EKU settings and an explicit `false` map like MIT's.
    for (value, eku) in [("none", EkuChecking::None), ("kpKDC", EkuChecking::KpKdc)] {
        let named = CertificatePolicy::from_config(
            &config(&format!(
                " pkinit_eku_checking = {value}\n pkinit_require_crl_checking = false"
            ))?,
            REALM,
        )?;
        assert_eq!(named.eku_checking(), eku, "{value}");
        assert!(!named.crl_checking(), "{value}: crl");
    }
    Ok(())
}

/// The software signer's signatures verify under the certificate's key, for
/// P-256 and P-384 identities.
#[cfg(feature = "pkinit")]
#[test]
fn software_signatures_verify() -> Result<(), TestError> {
    use std::fs;

    use der::Decode as _;
    use p256::ecdsa::{
        Signature as P256Signature, VerifyingKey as P256Key, signature::Verifier as _,
    };
    use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384Key};
    use x509_cert::Certificate;

    let message = b"an AuthPack";
    for (certificate, key) in [
        ("client.pem", "client.key"),
        ("client-p384.pem", "client-p384-pkcs8.key"),
    ] {
        let identity =
            Identity::from_pem(&fs::read(fixture(certificate))?, &fs::read(fixture(key))?)?;
        let signature = identity
            .signer()
            .sign(message)
            .map_err(|error| -> TestError { error })?;
        let parsed = Certificate::from_der(identity.certificate())?;
        let point = parsed
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes();
        if point.len() == 65 {
            P256Key::from_sec1_bytes(point)?
                .verify(message, &P256Signature::from_der(&signature)?)?;
        } else {
            P384Key::from_sec1_bytes(point)?
                .verify(message, &P384Signature::from_der(&signature)?)?;
        }
    }
    Ok(())
}

/// The outcomes of an outgoing PA-PK-AS-REQ of exactly `MAX_MESSAGE_BYTES`
/// and of one byte more, each checked not to reach the KDC.
fn outgoing_outcomes() -> Vec<Option<&'static str>> {
    use std::time::UNIX_EPOCH;

    use rasn_kerberos::PaData;
    use rskrb5_ng::{
        client::{self, KdcTransport, build_tgt_as_req, options::AsReq, principal::Principal},
        error::Client as ClientError,
        keytab::EncryptionKey,
        preauth::pkinit::{MAX_MESSAGE_BYTES, PA_PK_AS_REQ},
    };

    /// Counts the requests that reach it and answers none.
    struct Counting(usize);
    impl KdcTransport for Counting {
        fn send(&mut self, _realm: &str, _request: &[u8]) -> Result<Vec<u8>, ClientError> {
            self.0 = self.0.saturating_add(1);
            Err(ClientError::Transport("admitted request".to_owned()))
        }
    }

    let mut outcomes = Vec::new();
    for length in [MAX_MESSAGE_BYTES, MAX_MESSAGE_BYTES + 1] {
        let mut transport = Counting(0);
        let result = build_tgt_as_req(
            Principal::user(REALM, "pkinituser"),
            AsReq::new(UNIX_EPOCH, 7).with_padata(vec![PaData {
                r#type: PA_PK_AS_REQ,
                value: vec![0x30; length].into(),
            }]),
        )
        .and_then(|request| {
            client::exchange_as_req(
                &mut transport,
                &request,
                &EncryptionKey::new(18, vec![0; 32]),
            )
        });
        assert_eq!(transport.0, 0, "{length}: {result:?}");
        outcomes.push(match result {
            Err(ClientError::Pkinit(Pkinit::Malformed {
                structure,
                reason: _,
            })) => Some(structure),
            Err(ClientError::Pkinit(Pkinit::TooLarge {
                structure,
                limit: _,
            })) => Some(if structure == "PA-PK-AS-REQ" {
                "too large"
            } else {
                structure
            }),
            Err(ClientError::Pkinit(Pkinit::Unavailable)) => Some("unavailable"),
            _ => None,
        });
    }
    outcomes
}

/// An outgoing PA-PK-AS-REQ is admitted only through the leaf.
///
/// With it, a value of exactly `MAX_MESSAGE_BYTES` reaches the decoder and
/// one byte more is refused by its size; without it, every value is
/// unavailable. Nothing reaches the KDC.
#[test]
fn outgoing_pk_as_req_is_bounded_and_needs_the_leaf() {
    assert_eq!(
        outgoing_outcomes(),
        if cfg!(feature = "pkinit") {
            [Some("PA-PK-AS-REQ"), Some("too large")]
        } else {
            [Some("unavailable"), Some("unavailable")]
        }
    );
}
