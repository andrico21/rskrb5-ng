//! `pkinit_cert_match` at its bounds.
//!
//! Rule and pattern sizes, the rule and candidate counts, group and range
//! syntax, the rules' identity, and which SAN entries are UPNs (todo 29 mutation
//! triage, lane B).

use rskrb5_ng::{
    error::Pkinit,
    preauth::pkinit::matching::{CertificateRules, MAX_MATCH_BYTES},
};

use crate::matching::{TestError, select_certificate};

/// A rule of exactly `MAX_RULE_BYTES` (2048) whose patterns are of exactly
/// `MAX_PATTERN_BYTES` (512) compiles; one byte more does not. `MAX_RULES`
/// (32) rules compile and keep their texts.
#[test]
fn rule_bounds_are_inclusive() -> Result<(), TestError> {
    let pattern = |length: usize| "a".repeat(length);
    let rule = format!(
        "<SUBJECT>{}<ISSUER>{}<SAN>{}<SUBJECT>{}",
        pattern(512),
        pattern(512),
        pattern(512),
        pattern(481)
    );
    assert_eq!(rule.len(), 2048);
    assert!(
        CertificateRules::parse(&[rule.as_str()]).is_ok(),
        "at the bound"
    );
    let longer = format!("{rule}a");
    assert!(
        matches!(
            CertificateRules::parse(&[longer.as_str()]),
            Err(Pkinit::CertificateRule { rule: _, reason: _ })
        ),
        "over the bound"
    );
    let rules = CertificateRules::parse(&["<EKU>pkinit"; 32])?;
    assert_eq!(rules.sources(), ["<EKU>pkinit"; 32]);
    assert_eq!(MAX_MATCH_BYTES, 0x0010_0000);
    Ok(())
}

/// Two rule sets are equal when their texts are; groups and ranges compile.
#[test]
fn rules_compare_by_text_and_accept_groups_and_ranges() -> Result<(), TestError> {
    let parse = |rule: &str| CertificateRules::parse(&[rule]);
    assert_eq!(parse("<EKU>pkinit")?, parse("<EKU>pkinit")?);
    assert_ne!(parse("<EKU>pkinit")?, parse("<EKU>clientAuth")?);
    assert!(parse("<SUBJECT>(ab)+[a-z]").is_ok(), "a group and a range");
    Ok(())
}

/// `MAX_CANDIDATES` (20) certificates are matched; 21 are refused unread.
#[test]
fn candidate_count_is_bounded() -> Result<(), TestError> {
    let ambiguous = select_certificate(&["user"; 20], &["<SUBJECT>."])?;
    assert!(
        matches!(
            ambiguous,
            Err(Pkinit::AmbiguousCertificates { candidates: _ })
        ),
        "{ambiguous:?}"
    );
    let over = select_certificate(&["user"; 21], &["<SUBJECT>."])?;
    assert!(
        matches!(
            over,
            Err(Pkinit::TooLarge {
                structure: "pkinit_identities",
                limit: 20
            })
        ),
        "{over:?}"
    );
    Ok(())
}

/// Only an MS UPN other name is a UPN: the bytes of the `id-pkinit-san`
/// other name never match as a name without a realm.
#[test]
fn only_upn_other_names_are_upns() -> Result<(), TestError> {
    let outcome = select_certificate(&["user"], &["<SAN>^[^@]*$"])?;
    assert!(
        matches!(
            outcome,
            Err(Pkinit::NoMatchingCertificate { candidates: _ })
        ),
        "{outcome:?}"
    );
    Ok(())
}
