//! Survivor-driven cookie jar tests (todo 29, the `http-client` leaf): jar
//! limits, eviction and refusal reasons.
#![cfg(feature = "http-client")]

use core::time::Duration;
use std::thread;

use http_types::Uri;
use pretty_assertions::assert_eq;
use rskrb5_ng::{
    error::HttpCookie as CookieError,
    http::{cookies::CookieStore, wire::CookieJar as _},
};

use super::context::{Context as _, TestError};

/// The jar limits: suffix list size, `Set-Cookie` size, and eviction at capacity.
#[test]
fn cookie_jar_limits_are_exact() -> Result<(), TestError> {
    // A valid list (one rule) padded with comment lines to exactly 1 MiB.
    let rules = "// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n";
    let rest = 0x0010_0000_usize.saturating_sub(rules.len());
    let odd = rest.checked_rem(4).unwrap_or(0);
    let first = if odd == 0 {
        String::new()
    } else {
        format!("//{}\n", "x".repeat(odd.saturating_add(1)))
    };
    let lines = rest.saturating_sub(first.len()).checked_div(4).unwrap_or(0);
    let list = format!("{rules}{first}{}", "//x\n".repeat(lines));
    assert_eq!(list.len(), 0x0010_0000);
    drop(CookieStore::new().with_public_suffix_list(&list)?);
    assert!(matches!(
        CookieStore::new().with_public_suffix_list(&format!("{list}\n")),
        Err(CookieError::SuffixList)
    ));
    let target: Uri = "https://www.example.com/".parse()?;
    let mut jar = CookieStore::new();
    let name = "n=";
    let fits = format!(
        "{name}{}",
        "v".repeat(CookieStore::MAX_SET_COOKIE_BYTES - name.len())
    );
    jar.store_set_cookie(&target, &fits)?;
    assert!(matches!(
        jar.store_set_cookie(&target, &format!("{fits}v")),
        Err(CookieError::TooLarge {
            limit: 4096,
            actual: 4097
        })
    ));
    assert!(!jar.is_empty(), "one cookie is held");
    assert_eq!(jar.len(), 1);
    assert!(format!("{jar:?}").contains("CookieStore"));
    Ok(())
}

/// A full jar refuses a new cookie and keeps the old ones.
#[test]
fn a_full_jar_keeps_what_it_holds() -> Result<(), TestError> {
    let target: Uri = "https://www.example.com/".parse()?;
    let mut jar = CookieStore::new().with_max_cookies(2);
    jar.store_set_cookie(&target, "a=1")?;
    jar.store_set_cookie(&target, "b=2")?;
    assert!(matches!(
        jar.store_set_cookie(&target, "c=3"),
        Err(CookieError::JarFull { limit: 2 })
    ));
    assert_eq!(jar.len(), 2);
    let header = jar.cookie_header(&target).context("cookies are sent")?;
    let sent = header.to_str()?;
    assert!(
        sent.contains("a=1") && sent.contains("b=2") && !sent.contains("c=3"),
        "{sent}"
    );
    Ok(())
}

/// An expired cookie is evicted when the jar is full, and only then (time is under test).
#[test]
fn expired_cookies_are_evicted_only_when_the_jar_is_full() -> Result<(), TestError> {
    let target: Uri = "https://www.example.com/".parse()?;
    let mut full = CookieStore::new().with_max_cookies(2);
    full.store_set_cookie(&target, "short=1; Max-Age=1")?;
    full.store_set_cookie(&target, "keep=2")?;
    let mut roomy = CookieStore::new().with_max_cookies(5);
    roomy.store_set_cookie(&target, "short=1; Max-Age=1")?;
    thread::sleep(Duration::from_millis(1100));
    // Full: the expired cookie makes room.
    full.store_set_cookie(&target, "new=3")?;
    assert_eq!(full.len(), 2);
    // Not full: nothing is evicted, so the expired cookie is still counted.
    roomy.store_set_cookie(&target, "other=4")?;
    assert_eq!(roomy.len(), 2);
    Ok(())
}

/// Two refusal reasons are distinct, non-empty texts.
#[test]
fn cookie_refusals_carry_distinct_reasons() -> Result<(), TestError> {
    let list = "// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n";
    let target: Uri = "https://www.example.com/".parse()?;
    let mut jar = CookieStore::new().with_public_suffix_list(list)?;
    let mut reasons = Vec::new();
    for value in ["a=1; Domain=com", "b=2; Domain=other.example"] {
        match jar.store_set_cookie(&target, value) {
            Err(CookieError::Rejected { reason }) => reasons.push(reason),
            other => return Err(format!("{value}: {other:?}").into()),
        }
    }
    assert!(reasons.iter().all(|reason| !reason.is_empty()));
    assert_ne!(reasons.first(), reasons.get(1));
    Ok(())
}
