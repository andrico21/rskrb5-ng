//! Malformed, hostile and over-bound rules and inputs: each is refused, none
//! takes unbounded time or space.

#![cfg(feature = "localauth")]

use rskrb5_ng::{
    ccache::Principal,
    error::LocalAuth,
    localauth::{
        AuthToLocalRule, LocalNameMapper, MAX_LOCAL_NAME_BYTES, MAX_MATCHES, MAX_PATTERN_BYTES,
        MAX_REPLACEMENT_BYTES, MAX_RULE_BYTES, MAX_RULES, MAX_SELECTION_BYTES, MAX_SUBSTITUTIONS,
        principal_to_local_name,
    },
};

use crate::support::{TestError, config, principal};

/// A mapper whose only rule is `rule`.
fn only(rule: &str) -> Result<LocalNameMapper, TestError> {
    Ok(LocalNameMapper::new(Some("R".to_owned()))
        .with_rules(vec![AuthToLocalRule::parse(rule)?])?)
}

/// The translation of `text` by the single rule `rule`.
fn apply(rule: &str, text: &str) -> Result<Result<String, LocalAuth>, TestError> {
    Ok(principal_to_local_name(&only(rule)?, &principal(text)))
}

/// Syntax errors are refused when the rule is parsed (MIT finds them when the
/// rule is first evaluated, `KRB5_CONFIG_BADFORMAT`).
#[test]
fn malformed_rules_are_refused_at_parse_time() {
    for rule in [
        "RULE:[x:$1]",
        "RULE:[1:$1",
        "RULE:[1$1]",
        "RULE:[2:$3]",
        "RULE:[1:$]",
        "RULE:[1:$x]",
        "RULE:[1:$-1]",
        "RULE:[-1:$1]",
        "RULE:(abc",
        "RULE:s/a/b",
        "RULE:s/a",
        "RULE:s/a/b/ x",
        "RULE:s/a/b/ ",
        "RULE:x/a/b/",
        "DEFAULT:x",
        "default",
        "",
    ] {
        assert!(
            matches!(
                AuthToLocalRule::parse(rule),
                Err(LocalAuth::MalformedRule { reason: _ }
                    | LocalAuth::UnsupportedRuleType { kind: _ })
            ),
            "{rule:?} must be refused"
        );
    }
}

/// A pattern the regex compiler refuses is refused when the rule is parsed.
///
/// MIT treats it as "rule does not apply". Back-references and look-around do
/// not exist in the linear-time engine, groups cannot nest deeply and a
/// pattern that expands past the compiled-size limit does not compile.
#[test]
fn patterns_the_engine_cannot_run_are_refused() -> Result<(), TestError> {
    let deep = format!("RULE:s/{}a{}/x/", "(".repeat(40), ")".repeat(40));
    for rule in [
        "RULE:(a(b)",
        r"RULE:s/(a)\1/x/",
        "RULE:s/(?=a)b/x/",
        "RULE:s/(?<=a)b/x/",
        "RULE:s/[/x/",
        "RULE:s/a{1000}{1000}{1000}/x/",
        "RULE:s/((a{100}){100}){100}/x/",
        deep.as_str(),
    ] {
        assert!(
            matches!(
                AuthToLocalRule::parse(rule),
                Err(LocalAuth::InvalidRegex { message: _ })
            ),
            "{rule:?} must be refused"
        );
    }
    drop(AuthToLocalRule::parse("RULE:s/(a|b)+c?/x/")?);
    Ok(())
}

/// Every size bound refuses at parse time, and the bound itself still parses.
#[test]
fn size_bounds_refuse_and_the_bound_itself_parses() -> Result<(), TestError> {
    let parses = |text: String| AuthToLocalRule::parse(&text).is_ok();
    let limit = |text: String| {
        matches!(
            AuthToLocalRule::parse(&text),
            Err(LocalAuth::LimitExceeded { what: _, limit: _ })
        )
    };
    let over = |bound: usize| bound.saturating_add(1);
    assert!(parses(format!("RULE:({})", "a".repeat(MAX_PATTERN_BYTES))));
    assert!(limit(format!(
        "RULE:({})",
        "a".repeat(over(MAX_PATTERN_BYTES))
    )));
    assert!(limit(format!(
        "RULE:s/{}/x/",
        "a".repeat(over(MAX_PATTERN_BYTES))
    )));
    assert!(parses(format!(
        "RULE:s/a/{}/",
        "b".repeat(MAX_REPLACEMENT_BYTES)
    )));
    assert!(limit(format!(
        "RULE:s/a/{}/",
        "b".repeat(over(MAX_REPLACEMENT_BYTES))
    )));
    assert!(parses(format!(
        "RULE:{}",
        "s/a/b/".repeat(MAX_SUBSTITUTIONS)
    )));
    assert!(limit(format!(
        "RULE:{}",
        "s/a/b/".repeat(over(MAX_SUBSTITUTIONS))
    )));
    assert!(limit(format!("RULE:{}", " ".repeat(MAX_RULE_BYTES))));
    drop(AuthToLocalRule::parse(&format!(
        "RULE:({})",
        "a".repeat(MAX_PATTERN_BYTES)
    ))?);
    Ok(())
}

/// More than `MAX_RULES` rules do not make a mapper.
#[test]
fn rule_count_is_bounded() -> Result<(), TestError> {
    let rules = |count: usize| vec![AuthToLocalRule::default_rule(); count];
    drop(LocalNameMapper::new(None).with_rules(rules(MAX_RULES))?);
    assert!(matches!(
        LocalNameMapper::new(None).with_rules(rules(MAX_RULES.saturating_add(1))),
        Err(LocalAuth::LimitExceeded { what: _, limit: _ })
    ));
    Ok(())
}

/// A pattern that backtracks exponentially in other engines finishes: the
/// match is linear in the selection string.
#[test]
fn catastrophic_patterns_run_in_linear_time() -> Result<(), TestError> {
    let subject = format!("{}b@R", "a".repeat(900));
    assert!(matches!(
        apply("RULE:(a*a*a*a*a*a*a*c)", &subject)?,
        Err(LocalAuth::NoTranslation)
    ));
    assert_eq!(apply("RULE:s/(a+)+b/x/", &subject)??, "x");
    Ok(())
}

/// A substitution that matches the empty string neither loops (MIT's
/// `do_replacement` does) nor grows past the bound: the replacement count is
/// capped and the result is refused.
#[test]
fn empty_matches_terminate() -> Result<(), TestError> {
    assert_eq!(apply("RULE:s/x*/-/g", "abc@R")??, "-a-b-c-");
    let long = principal(&format!("{}@R", "a".repeat(MAX_MATCHES)));
    assert!(matches!(
        principal_to_local_name(&only("RULE:s/x*/-/g")?, &long),
        Err(LocalAuth::LimitExceeded { what: _, limit: _ })
    ));
    Ok(())
}

/// The selection string is bounded; a longer one is refused, not truncated.
#[test]
fn selection_string_is_bounded() -> Result<(), TestError> {
    let at_limit = principal(&format!("{}@R", "a".repeat(MAX_SELECTION_BYTES)));
    let over = principal(&format!(
        "{}@R",
        "a".repeat(MAX_SELECTION_BYTES.saturating_add(1))
    ));
    let mapper = only("RULE:[1:$1]s/a+/u/")?;
    assert_eq!(principal_to_local_name(&mapper, &at_limit)?, "u");
    assert!(matches!(
        principal_to_local_name(&mapper, &over),
        Err(LocalAuth::LimitExceeded { what: _, limit: _ })
    ));
    Ok(())
}

/// A translation that is not a usable account name is refused, never returned.
#[test]
fn unusable_translations_are_refused() -> Result<(), TestError> {
    let invalid = |result: Result<String, LocalAuth>| {
        matches!(result, Err(LocalAuth::InvalidLocalName { reason: _ }))
    };
    assert!(invalid(principal_to_local_name(
        &only("RULE:s/.*//")?,
        &principal("a@R")
    )));
    let long = format!("RULE:s/^/{}/", "x".repeat(MAX_LOCAL_NAME_BYTES));
    assert!(invalid(principal_to_local_name(
        &only(&long)?,
        &principal("a@R")
    )));
    let nul = Principal::new("R", 1, vec!["a\0b".to_owned()]);
    let default = LocalNameMapper::new(Some("R".to_owned()));
    assert!(invalid(principal_to_local_name(&default, &nul)));
    Ok(())
}

/// FU-CFG-P07, FU-CFG-P08: a selection string that holds a NUL byte is `InvalidLocalName`.
///
/// The `DEFAULT` rule gives the same for such a name.
///
/// The NUL is at its first, a middle or its last byte, also when an edit would remove it or the
/// pattern does not match; a NUL in a component the selection does not use changes nothing. MIT
/// matches and edits the C string, which ends at the NUL (`localauth_rule.c:99-100,264`).
#[test]
fn a_selection_string_with_a_nul_never_matches() -> Result<(), TestError> {
    let one = |name: &str, realm: &str| Principal::new(realm, 1, vec![name.to_owned()]);
    for (rule, principal) in [
        ("RULE:[1:$1]", one("\0bob", "R")),
        ("RULE:[1:$1]", one("b\0ob", "R")),
        ("RULE:[1:$1]", one("bob\0", "R")),
        (r"RULE:[1:$1]s/\x00//g", one("b\0ob", "R")),
        (r"RULE:[1:$1](.*)s/\x00.*//", one("bob\0x", "R")),
        ("RULE:[1:$1@$0](bob@R.*)s/@.*//", one("bob", "R\0X")),
        ("RULE:[1:$1](^x)", one("b\0ob", "R")),
    ] {
        let result = principal_to_local_name(&only(rule)?, &principal);
        assert!(
            matches!(result, Err(LocalAuth::InvalidLocalName { reason: _ })),
            "{rule} {principal:?}: {result:?}"
        );
    }
    let host = Principal::new("R", 1, vec!["bob".to_owned(), "x\0y".to_owned()]);
    assert_eq!(
        principal_to_local_name(&only("RULE:[2:$1]")?, &host)?,
        "bob"
    );
    Ok(())
}

/// FU-CFG-P08: a NUL byte in a selection string never lets a later rule map the principal.
///
/// This holds whether the rule's pattern matches or not.
///
/// A rule that forms no selection string (another component count) still passes the principal
/// on, and a later rule maps a principal without a NUL.
#[test]
fn a_selection_string_with_a_nul_stops_the_rules() -> Result<(), TestError> {
    let rules = |first: &str| -> Result<LocalNameMapper, TestError> {
        Ok(LocalNameMapper::new(Some("R".to_owned())).with_rules(vec![
            AuthToLocalRule::parse(first)?,
            AuthToLocalRule::parse("RULE:[1:$0]s/.*/guest/")?,
        ])?)
    };
    let nul = Principal::new("R", 1, vec!["b\0ob".to_owned()]);
    for first in ["RULE:[1:$1]", "RULE:[1:$1](^x)", "RULE:[1:$1](.*)s/\\x00//"] {
        let result = principal_to_local_name(&rules(first)?, &nul);
        assert!(
            matches!(result, Err(LocalAuth::InvalidLocalName { reason: _ })),
            "{first}: {result:?}"
        );
    }
    assert_eq!(
        principal_to_local_name(&rules("RULE:[2:$1]")?, &nul)?,
        "guest"
    );
    assert_eq!(
        principal_to_local_name(&rules("RULE:[1:$1](^x)")?, &principal("bob@R"))?,
        "guest"
    );
    Ok(())
}

/// FU-LAU-P10: the refusal of a selection string that holds a NUL byte has its own reason.
///
/// A rule whose selection string holds a NUL translates nothing, so its reason differs from the
/// one of a translation whose result holds a NUL, by a `RULE` edit or by the `DEFAULT` rule.
#[test]
fn a_nul_selection_and_a_nul_translation_have_different_reasons() -> Result<(), TestError> {
    let reason = |result: Result<String, LocalAuth>| match result {
        Err(LocalAuth::InvalidLocalName { reason }) => Ok(reason),
        other => Err(format!("{other:?}")),
    };
    let nul = Principal::new("R", 1, vec!["b\0ob".to_owned()]);
    let selection = reason(principal_to_local_name(&only("RULE:[1:$1](^x)")?, &nul))?;
    let edited = reason(principal_to_local_name(
        &only("RULE:[1:$1]s/o/\0/")?,
        &principal("bob@R"),
    ))?;
    let default = reason(principal_to_local_name(
        &LocalNameMapper::new(Some("R".to_owned())),
        &nul,
    ))?;
    assert_eq!(edited, default);
    assert_ne!(selection, edited);
    Ok(())
}

/// A component that holds `@` makes the name without realm ambiguous: the
/// explicit mapping never matches it and the unselected rule refuses it.
#[test]
fn at_sign_in_a_component_is_ambiguous() -> Result<(), TestError> {
    let tricky = Principal::new("R", 1, vec!["alice@EVIL".to_owned()]);
    let named = LocalNameMapper::new(Some("R".to_owned())).with_name("alice@EVIL", "root");
    assert_ne!(
        principal_to_local_name(&named, &tricky).ok().as_deref(),
        Some("root")
    );
    assert!(matches!(
        principal_to_local_name(&only("RULE:")?, &tricky),
        Err(LocalAuth::NoTranslation)
    ));
    Ok(())
}

/// A malformed or over-numerous profile value is refused when the mapper is
/// built from the configuration, not when a principal first meets it.
#[test]
fn from_config_refuses_malformed_and_excess_rules() -> Result<(), TestError> {
    for value in ["RULE:[1:$1", "RULE:(abc", "RULE:s/a/b"] {
        let profile = config(&format!(" auth_to_local = {value}"))?;
        assert!(
            matches!(
                LocalNameMapper::from_config(&profile),
                Err(LocalAuth::MalformedRule { reason: _ })
            ),
            "{value}"
        );
    }
    let many = " auth_to_local = DEFAULT\n".repeat(MAX_RULES.saturating_add(1));
    assert!(matches!(
        LocalNameMapper::from_config(&config(&many)?),
        Err(LocalAuth::LimitExceeded { what: _, limit: _ })
    ));
    Ok(())
}

/// A rule of exactly `MAX_RULE_BYTES` parses; one byte more is refused before it is read.
#[test]
fn a_rule_of_the_largest_size_parses() -> Result<(), TestError> {
    let substitution = |replacement: usize| format!("s/a/{}/", "b".repeat(replacement));
    let mut text = String::from("RULE:");
    while text.len() + substitution(MAX_REPLACEMENT_BYTES).len() <= MAX_RULE_BYTES {
        text.push_str(&substitution(MAX_REPLACEMENT_BYTES));
    }
    let rest = MAX_RULE_BYTES - text.len();
    text.push_str(&substitution(rest - "s/a//".len()));
    assert_eq!(text.len(), MAX_RULE_BYTES);
    drop(AuthToLocalRule::parse(&text)?);
    text.push('x');
    assert!(matches!(
        AuthToLocalRule::parse(&text),
        Err(LocalAuth::LimitExceeded {
            what: "rule",
            limit: MAX_RULE_BYTES
        })
    ));
    Ok(())
}

/// Exactly `MAX_MATCHES` replacements are made; one more is refused.
#[test]
fn the_replacement_count_bound_is_inclusive() -> Result<(), TestError> {
    let mapper = only("RULE:[1:$1]s/a//g")?;
    let at_limit = principal(&format!("{}z@R", "a".repeat(MAX_MATCHES)));
    assert_eq!(principal_to_local_name(&mapper, &at_limit)?, "z");
    let over = principal(&format!("{}z@R", "a".repeat(MAX_MATCHES + 1)));
    assert!(matches!(
        principal_to_local_name(&mapper, &over),
        Err(LocalAuth::LimitExceeded {
            what: "replacements",
            limit: MAX_MATCHES
        })
    ));
    Ok(())
}

/// A substitution result of exactly `MAX_SELECTION_BYTES` passes the substitution bound (and is
/// then refused as an account name); one byte more is refused by the bound itself.
#[test]
fn the_substitution_result_bound_is_inclusive() -> Result<(), TestError> {
    let global = "RULE:[1:$1]s/x/yy/g";
    let single = "RULE:[1:$1]s/x/yy/";
    let filler = |count: usize| "b".repeat(count);
    let exact_global = format!("{}{}", filler(MAX_SELECTION_BYTES - 48), "x".repeat(24));
    let over_global = format!("{}{}", filler(MAX_SELECTION_BYTES - 47), "x".repeat(24));
    let exact_single = format!("x{}", filler(MAX_SELECTION_BYTES - 2));
    let over_single = format!("x{}", filler(MAX_SELECTION_BYTES - 1));
    for (rule, name, within) in [
        (global, exact_global, true),
        (global, over_global, false),
        (single, exact_single, true),
        (single, over_single, false),
    ] {
        let result = apply(rule, &format!("{name}@R"))?;
        if within {
            assert!(
                matches!(result, Err(LocalAuth::InvalidLocalName { reason: _ })),
                "{rule}: {result:?}"
            );
        } else {
            assert!(
                matches!(result, Err(LocalAuth::LimitExceeded { what: _, limit: _ })),
                "{rule}: {result:?}"
            );
        }
    }
    Ok(())
}
