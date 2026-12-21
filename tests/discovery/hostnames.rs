//! Hostname canonicalization (MIT-config-14, -34, -35, MIT-dns-4).

use core::net::Ipv6Addr;

use hickory_resolver::proto::rr::{
    Name, RData, RecordType,
    rdata::{A, AAAA, CNAME, PTR},
};
use rskrb5_ng::{
    client::transport::Tokio, config::Config, discovery::hostname::CanonicalizationPolicy,
};

use crate::{
    TestError,
    fixture::{Dns, Reply, cname, documentation, name, ptr},
};

/// A transport that asks `dns`.
fn via(dns: &Dns) -> Result<Tokio, TestError> {
    Ok(Tokio::new().with_dns_server(&dns.address().to_string())?)
}

/// The policy of a profile with the given `[libdefaults]` lines.
fn policy(lines: &str) -> Result<CanonicalizationPolicy, TestError> {
    Ok(CanonicalizationPolicy::from_config(&Config::parse(
        &format!("[libdefaults]\n{lines}\n"),
    )?))
}

/// A zone where `short` is a CNAME of `real.example.com`, whose address has a PTR name.
async fn zone() -> Result<Dns, TestError> {
    Dns::start([
        (
            "short.",
            RecordType::A,
            Reply::Owned(vec![
                ("short.", cname("real.example.com.")?),
                ("real.example.com.", documentation()),
            ]),
        ),
        (
            "real.example.com.",
            RecordType::A,
            Reply::Records(vec![documentation()]),
        ),
        (
            "7.2.0.192.in-addr.arpa.",
            RecordType::PTR,
            Reply::Records(vec![ptr("Ptr.Example.COM.")?]),
        ),
    ])
    .await
}

/// MIT-config-14: `true` is DNS only, `false` none, `fallback` none first and DNS second.
#[test]
fn the_three_modes_order_their_forms() -> Result<(), TestError> {
    for (value, forms) in [
        ("true", &[true][..]),
        ("false", &[false][..]),
        ("fallback", &[false, true][..]),
    ] {
        assert_eq!(
            policy(&format!("dns_canonicalize_hostname = {value}"))?.uses_dns(),
            forms,
            "{value}"
        );
    }
    Ok(())
}

/// MIT-config-34: `expand_without_dns` gives a one-label name the suffix when one is set (with DNS
/// only a name that no lookup answered gets it, see `a_failed_lookup_keeps_the_name`).
#[test]
fn qualify_shortname_adds_a_suffix_to_one_label_names() -> Result<(), TestError> {
    let set = policy("qualify_shortname = Example.ORG")?;
    assert_eq!(set.expand_without_dns("KDC"), "kdc.example.org");
    assert_eq!(set.expand_without_dns("kdc.other.net."), "kdc.other.net");
    for lines in ["qualify_shortname = \"\"", "rdns = true"] {
        assert_eq!(policy(lines)?.expand_without_dns("Kdc."), "kdc", "{lines}");
    }
    Ok(())
}

/// MIT-config-14, -35: DNS follows the CNAME, and `rdns` then takes the PTR name of the address.
#[tokio::test]
async fn dns_canonicalization_follows_the_name_and_then_the_address() -> Result<(), TestError> {
    // Given a zone with a CNAME and a PTR record.
    let dns = zone().await?;
    let transport = via(&dns)?;
    // When a short name is expanded with DNS, with and without `rdns`.
    let forward = policy("rdns = false")?
        .expand(&transport, "SHORT", true)
        .await?;
    let reverse = policy("rdns = true")?
        .expand(&transport, "SHORT", true)
        .await?;
    // Then the forward name is the CNAME target, and the reverse name replaces it.
    assert_eq!(forward, "real.example.com");
    assert_eq!(reverse, "ptr.example.com");
    Ok(())
}

/// An address literal is not looked up forward; `rdns` names it.
#[tokio::test]
async fn an_address_literal_is_named_only_by_the_reverse_lookup() -> Result<(), TestError> {
    let dns = zone().await?;
    let transport = via(&dns)?;
    let reverse = policy("rdns = true")?
        .expand(&transport, "192.0.2.7", true)
        .await?;
    let none = policy("rdns = false")?
        .expand(&transport, "192.0.2.7", true)
        .await?;
    assert_eq!(reverse, "ptr.example.com");
    assert_eq!(none, "192.0.2.7");
    assert!(
        dns.questions()?
            .iter()
            .all(|question| question.starts_with("PTR")),
        "{:?}",
        dns.questions()?
    );
    Ok(())
}

/// FU-DSC-P59: an IPv4-mapped IPv6 literal is named by the PTR record of the IPv4 address it maps.
///
/// `getnameinfo` of `glibc` reads `::ffff:192.0.2.7` as `192.0.2.7` and asks `in-addr.arpa` for it,
/// never `ip6.arpa` (measured on `glibc` 2.43 with a stub server in a private namespace), so the
/// answer that names the mapped literal is the one for the IPv4 address.
#[tokio::test]
async fn a_mapped_literal_is_named_by_the_reverse_lookup_of_the_address_it_maps()
-> Result<(), TestError> {
    let dns = zone().await?;
    let reverse = policy("rdns = true")?
        .expand(&via(&dns)?, "::ffff:192.0.2.7", true)
        .await?;
    assert_eq!(reverse, "ptr.example.com");
    let questions = dns.questions()?;
    assert!(
        !questions.is_empty()
            && questions
                .iter()
                .all(|question| question == "PTR 7.2.0.192.in-addr.arpa."),
        "{questions:?}"
    );
    Ok(())
}

/// FU-DSC-P62: an IPv4-compatible IPv6 literal is named by the PTR record of the IPv4 address it
/// embeds.
///
/// `_nss_dns_gethostbyaddr2_r` of `glibc` unmaps `::192.0.2.7` as it unmaps `::ffff:192.0.2.7`
/// before the PTR question and asks `in-addr.arpa` for it, never `ip6.arpa` (measured on `glibc`
/// 2.43 with a stub server in a private namespace), so the answer that names the compatible
/// literal is the one for the IPv4 address, in either spelling of the literal.
#[tokio::test]
async fn a_compatible_literal_is_named_by_the_reverse_lookup_of_the_address_it_embeds()
-> Result<(), TestError> {
    for literal in ["::192.0.2.7", "::c000:207"] {
        let dns = zone().await?;
        let reverse = policy("rdns = true")?
            .expand(&via(&dns)?, literal, true)
            .await?;
        assert_eq!(reverse, "ptr.example.com", "{literal}");
        let questions = dns.questions()?;
        assert!(
            !questions.is_empty()
                && questions
                    .iter()
                    .all(|question| question == "PTR 7.2.0.192.in-addr.arpa."),
            "{literal}: {questions:?}"
        );
    }
    Ok(())
}

/// FU-DSC-P62: every low word but 1 is unmapped, a mapped address whose low word is 1 included, and
/// `::` asks nothing.
///
/// `glibc` unmaps `::a.b.c.d` when its low 32 bits are other than 0.0.0.1 (`dns-host.c`, `tunnelled`
/// and `v6local`: `::0.0.0.1` is `::1`, which the unit test of `asked_address` covers, because the
/// machine's hosts file may list `::1`).
#[tokio::test]
async fn every_low_word_but_one_is_unmapped_and_the_unspecified_address_asks_nothing()
-> Result<(), TestError> {
    let dns = Dns::start([
        (
            "2.0.0.0.in-addr.arpa.",
            RecordType::PTR,
            Reply::Records(vec![ptr("two.example.com.")?]),
        ),
        (
            "1.0.0.0.in-addr.arpa.",
            RecordType::PTR,
            Reply::Records(vec![ptr("one.example.com.")?]),
        ),
    ])
    .await?;
    for (literal, expected, question) in [
        (
            "::0.0.0.2",
            "two.example.com",
            Some("PTR 2.0.0.0.in-addr.arpa."),
        ),
        ("::2", "two.example.com", Some("PTR 2.0.0.0.in-addr.arpa.")),
        (
            "::ffff:0.0.0.1",
            "one.example.com",
            Some("PTR 1.0.0.0.in-addr.arpa."),
        ),
        ("::", "::", None),
    ] {
        let before = dns.questions()?.len();
        let named = policy("rdns = true")?
            .expand(&via(&dns)?, literal, true)
            .await?;
        let asked = dns.questions()?.split_off(before);
        assert_eq!(named, expected, "{literal}");
        assert_eq!(
            asked.iter().map(String::as_str).collect::<Vec<_>>(),
            question.into_iter().collect::<Vec<_>>(),
            "{literal}"
        );
    }
    Ok(())
}

/// A host name of `labels` labels of the given lengths, joined by dots (no root dot).
fn host_of(lengths: &[usize]) -> String {
    lengths
        .iter()
        .map(|length| "b".repeat(*length))
        .collect::<Vec<_>>()
        .join(".")
}

/// A host name of labels of the given numbers of copies of the ideograph U+6F22, which is three
/// bytes of UTF-8 and a few wire bytes after IDNA, joined by dots (no root dot).
fn wide_host_of(counts: &[usize]) -> String {
    counts
        .iter()
        .map(|count| "\u{6f22}".repeat(*count))
        .collect::<Vec<_>>()
        .join(".")
}

/// The question that asks for `host`: its DNS name after IDNA, written fully qualified.
fn question_name(host: &str) -> Result<String, TestError> {
    Ok(format!(
        "{}.",
        Name::from_str_relaxed(host)?
            .to_ascii()
            .trim_end_matches('.')
    ))
}

/// FU-DSC-P65 and FU-DOC-P119: a host is looked up when its text, without a root dot, is at most
/// 253 bytes.
///
/// The bytes are those of the UTF-8 text of the host, not its characters and not the wire bytes of
/// its DNS name after IDNA. A DNS name of 255 wire bytes holds 253 bytes of ASCII text, and
/// `getaddrinfo` of `glibc` asks the 253-byte question whether or not the text ends in the root
/// dot (measured on `glibc` 2.43 with a stub server in a private namespace: 250 to 253 bytes,
/// with and without the dot, are asked; 254 bytes without the dot and a 254-byte name with it are
/// not). A non-ASCII host decides the bound: one of 254 bytes of text whose DNS name is under 255
/// wire bytes is a valid name and is not looked up, and the guard is the only thing that refuses
/// it (the resolver's name rule accepts it, where it refuses an ASCII host over the bound). The
/// host of `realm.rs` is bounded the same way.
#[tokio::test]
async fn a_host_of_the_longest_dns_name_is_looked_up_with_or_without_its_root_dot()
-> Result<(), TestError> {
    let longest = host_of(&[63, 63, 63, 61]);
    let one_over = host_of(&[63, 63, 63, 62]);
    assert_eq!((longest.len(), one_over.len()), (253, 254));
    // 83 ideographs and 4 dots are 253 bytes; one more byte is a label that ends in an `a`.
    let wide_longest = wide_host_of(&[17, 17, 17, 16, 16]);
    let wide_one_over = format!("{wide_longest}a");
    assert_eq!((wide_longest.len(), wide_one_over.len()), (253, 254));
    let wide_question = question_name(&wide_longest)?;
    for host in [&wide_longest, &wide_one_over] {
        // The question is the name and its root dot: its wire form is one byte longer.
        let wire_bytes = question_name(host)?.len() + 1;
        assert!(
            wire_bytes <= 255,
            "a valid DNS name: {wire_bytes} wire bytes"
        );
    }
    for (host, asked, question) in [
        (longest.clone(), true, format!("{longest}.")),
        (format!("{longest}."), true, format!("{longest}.")),
        (one_over.clone(), false, format!("{longest}.")),
        (format!("{one_over}."), false, format!("{longest}.")),
        (wide_longest.clone(), true, wide_question.clone()),
        (format!("{wide_longest}."), true, wide_question.clone()),
        (wide_one_over.clone(), false, wide_question.clone()),
        (format!("{wide_one_over}."), false, wide_question),
    ] {
        let dns = Dns::start([]).await?;
        let canonical = policy("rdns = false")?
            .expand(&via(&dns)?, &host, true)
            .await?;
        let questions = dns.questions()?;
        assert_eq!(!questions.is_empty(), asked, "{} bytes", host.len());
        assert!(
            questions
                .iter()
                .all(|asked_question| asked_question.ends_with(&format!(" {question}"))),
            "{} bytes: {questions:?}",
            host.len()
        );
        assert_eq!(canonical.len(), host.trim_end_matches('.').len());
    }
    Ok(())
}

/// A lookup that fails leaves the name as it was, and a name of more than 253 bytes is
/// not looked up at all.
#[tokio::test]
async fn a_failed_lookup_keeps_the_name() -> Result<(), TestError> {
    let dns = Dns::start([]).await?;
    let transport = via(&dns)?;
    let any = policy("rdns = true\nqualify_shortname = example.org")?;
    // A short name that DNS does not know counts as not canonicalized, so it is qualified:
    // MIT's `qualify_shortname` applies "because forward canonicalization failed".
    assert_eq!(
        any.expand(&transport, "Nowhere", true).await?,
        "nowhere.example.org"
    );
    let long = format!("{}.example", "a".repeat(300));
    let before = dns.questions()?.len();
    assert_eq!(any.expand(&transport, &long, true).await?, long);
    assert_eq!(dns.questions()?.len(), before);
    Ok(())
}

/// MIT-dns-4: `fallback` yields the plain name and then the DNS name, without duplicates.
#[tokio::test]
async fn fallback_candidates_are_distinct_and_ordered() -> Result<(), TestError> {
    let dns = zone().await?;
    let transport = via(&dns)?;
    let both = policy("dns_canonicalize_hostname = fallback\nrdns = false")?;
    assert_eq!(
        both.candidates(&transport, "short").await?,
        ["short", "real.example.com"]
    );
    assert_eq!(
        both.candidates(&transport, "real.example.com").await?,
        ["real.example.com"]
    );
    let never = policy("dns_canonicalize_hostname = false")?;
    assert_eq!(never.candidates(&transport, "short").await?, ["short"]);
    Ok(())
}

/// FU-DSC-P35: a host with an underscore label is looked up and follows its CNAME: the name
/// is formed by the relaxed rule, so the question is sent.
#[tokio::test]
async fn a_host_with_an_underscore_label_follows_its_cname() -> Result<(), TestError> {
    // Given a zone where `my_host.example.com` is a CNAME of `real.example.com`.
    let dns = Dns::start([(
        "my_host.example.com.",
        RecordType::A,
        Reply::Owned(vec![
            ("my_host.example.com.", cname("real.example.com.")?),
            ("real.example.com.", documentation()),
        ]),
    )])
    .await?;
    // When the host is expanded with DNS.
    let canonical = policy("rdns = false")?
        .expand(&via(&dns)?, "my_host.example.com", true)
        .await?;
    // Then the CNAME target is the canonical name.
    assert_eq!(canonical, "real.example.com");
    Ok(())
}

/// FU-DSC-P35: a host whose name not even the relaxed rule forms keeps its name and asks nothing.
#[tokio::test]
async fn a_host_that_forms_no_name_keeps_its_name_without_a_question() -> Result<(), TestError> {
    let dns = Dns::start([]).await?;
    let canonical = policy("rdns = false")?
        .expand(&via(&dns)?, "a..b.example.com", true)
        .await?;
    assert_eq!(canonical, "a..b.example.com");
    assert_eq!(dns.questions()?, Vec::<String>::new());
    Ok(())
}

/// FU-DSC-P51: the root name and the empty name are no host names, so a host that is the root dot
/// or empty is never looked up.
#[tokio::test]
async fn a_root_host_asks_no_question() -> Result<(), TestError> {
    for host in [".", ""] {
        let dns = Dns::start([]).await?;
        let canonical = policy("rdns = false")?
            .expand(&via(&dns)?, host, true)
            .await?;
        assert_eq!(canonical, "", "{host:?}");
        assert_eq!(dns.questions()?, Vec::<String>::new(), "{host:?}");
    }
    Ok(())
}

/// FU-DSC-P53, FU-DSC-P52: a host that holds a backslash forms no DNS name, so it is never looked
/// up and is qualified like any text that forms no name.
///
/// The forward lookup asked `kdc` for `kdc\`, `kdc\1` and `kdc\12` (the text without its cut-short
/// escape), where `glibc` refuses all three, and it answered with the address of `kdc`.
#[tokio::test]
async fn a_host_that_holds_a_backslash_is_never_looked_up() -> Result<(), TestError> {
    for host in ["kdc\\", "kdc\\1", "kdc\\12", "kdc\\\\"] {
        // Given a zone that holds `kdc`.
        let dns =
            Dns::start([("kdc.", RecordType::A, Reply::Records(vec![documentation()]))]).await?;
        // When the host is expanded with DNS.
        let canonical = policy("rdns = false\nqualify_shortname = corp.example")?
            .expand(&via(&dns)?, host, true)
            .await?;
        // Then nothing was asked, and the name is qualified as for a lookup that was never made.
        assert_eq!(dns.questions()?, Vec::<String>::new(), "{host}");
        assert_eq!(canonical, format!("{host}.corp.example"), "{host}");
    }
    Ok(())
}

/// The question name a double matches for `name`: the lower-case escaped text.
fn rule_name(name: &Name) -> &'static str {
    Box::leak(name.to_ascii().to_ascii_lowercase().into_boxed_str())
}

/// A zone where `short` is a CNAME of `canonical`, which has an address whose PTR name is
/// `reverse`.
async fn zone_named(canonical: &Name, reverse: &Name) -> Result<Dns, TestError> {
    Dns::start([
        (
            "short.",
            RecordType::A,
            Reply::Records(vec![RData::CNAME(CNAME(canonical.clone()))]),
        ),
        (
            rule_name(canonical),
            RecordType::A,
            Reply::Records(vec![documentation()]),
        ),
        (
            "7.2.0.192.in-addr.arpa.",
            RecordType::PTR,
            Reply::Records(vec![RData::PTR(PTR(reverse.clone()))]),
        ),
    ])
    .await
}

/// FU-DSC-P44: the name of a CNAME or PTR answer that is no host name does not name the host.
///
/// MIT takes the canonical name that `getaddrinfo` gives (`src/lib/krb5/os/sn2princ.c:107-108`) and
/// ignores a `getnameinfo` that fails (`:110-118`). `glibc` gives the name that was passed in when
/// the CNAME target is no host name (a byte other than a letter, a digit, a hyphen or an underscore,
/// or a leading hyphen), and `getnameinfo` fails for such a PTR name. The answer is DNS data: its
/// escaped text must not become the host of a service principal.
#[tokio::test]
async fn a_cname_or_ptr_name_that_is_no_host_name_keeps_the_host() -> Result<(), TestError> {
    for label in [
        b"a$b".as_slice(),
        b"a b",
        b"a:b",
        b"-lead",
        b"ex*mple",
        b"a\\b",
        "h\u{e9}st".as_bytes(),
    ] {
        let bad = Name::from_labels([label, b"example"])?;
        for rdns in ["false", "true"] {
            // Given a CNAME target and a PTR name that are both no host name.
            let dns = zone_named(&bad, &bad).await?;
            // When the host is expanded with DNS.
            let host = policy(&format!("rdns = {rdns}"))?
                .expand(&via(&dns)?, "short", true)
                .await?;
            // Then the host keeps its name.
            assert_eq!(host, "short", "{bad} rdns = {rdns}");
        }
        // And a PTR name that is no host name leaves the forward name.
        let dns = zone_named(&name("real.example.com.")?, &bad).await?;
        let host = policy("rdns = true")?
            .expand(&via(&dns)?, "short", true)
            .await?;
        assert_eq!(host, "real.example.com", "{bad} reverse");
    }
    Ok(())
}

/// FU-DSC-P64: a CNAME target and a PTR name whose second label starts with a hyphen are host
/// names, as for `glibc`; one whose first label does is none.
///
/// `res_hnok` of `glibc` refuses a leading hyphen in the first label only, so `getaddrinfo` gives
/// `a.-x.example` as the canonical name and `getnameinfo` names the address by it (measured on
/// `glibc` 2.43 with a stub server in a private namespace).
#[tokio::test]
async fn a_hyphen_led_label_after_the_first_is_a_host_name_in_a_cname_or_ptr_answer()
-> Result<(), TestError> {
    for (labels, expected) in [
        (
            vec![b"a".as_slice(), b"-x", b"example"],
            Some("a.-x.example"),
        ),
        (vec![b"a", b"-", b"example"], Some("a.-.example")),
        (vec![b"-x", b"example"], None),
    ] {
        let bad = Name::from_labels(labels)?;
        for rdns in ["false", "true"] {
            let dns = zone_named(&bad, &bad).await?;
            let host = policy(&format!("rdns = {rdns}"))?
                .expand(&via(&dns)?, "short", true)
                .await?;
            assert_eq!(host, expected.unwrap_or("short"), "{bad} rdns = {rdns}");
        }
        let dns = zone_named(&name("real.example.com.")?, &bad).await?;
        let host = policy("rdns = true")?
            .expand(&via(&dns)?, "short", true)
            .await?;
        assert_eq!(
            host,
            expected.unwrap_or("real.example.com"),
            "{bad} reverse"
        );
    }
    Ok(())
}

/// FU-DSC-P45: an answered lookup is not qualified by `qualify_shortname`.
///
/// MIT qualifies a one-label name only when `getaddrinfo` gave no name
/// (`src/lib/krb5/os/sn2princ.c:104-108,123`): not an answer whose name is no host name, and not an
/// address literal.
#[tokio::test]
async fn a_refused_answer_or_a_literal_is_not_qualified() -> Result<(), TestError> {
    let bad = Name::from_labels([b"a$b".as_slice(), b"example"])?;
    for rdns in ["false", "true"] {
        // Given a CNAME answer whose name is no host name, and a suffix to qualify with.
        let dns = zone_named(&bad, &bad).await?;
        // When the short host is expanded with DNS.
        let host = policy(&format!("rdns = {rdns}\nqualify_shortname = corp.example"))?
            .expand(&via(&dns)?, "short", true)
            .await?;
        // Then the host is not qualified.
        assert_eq!(host, "short", "refused answer, rdns = {rdns}");
    }
    // And an address literal is an answer under either `rdns`: `::1` only without it, because with it
    // the resolver names `::1` itself and the host no longer stays `::1`.
    let dns = Dns::start([]).await?;
    for (rdns, literal) in [("false", "::1"), ("false", "fe80::1"), ("true", "fe80::1")] {
        let host = policy(&format!("rdns = {rdns}\nqualify_shortname = corp.example"))?
            .expand(&via(&dns)?, literal, true)
            .await?;
        assert_eq!(host, literal, "literal {literal}, rdns = {rdns}");
    }
    Ok(())
}

/// FU-TST-P36: the first PTR record of the reverse answer decides the reverse name.
///
/// `getnameinfo` of `glibc` does the same: a first record that is no host name leaves the forward
/// name (a later valid record is not taken), and of several host names the first is taken, not the
/// last.
#[tokio::test]
async fn the_first_ptr_record_decides_the_reverse_name() -> Result<(), TestError> {
    let bad = Name::from_labels([b"a$b".as_slice(), b"example"])?;
    for (answers, expected) in [
        (vec![bad.clone(), name("ptr.example.")?], "real.example.com"),
        (vec![name("ptr.example.")?, bad.clone()], "ptr.example"),
        (
            vec![name("first.example.")?, name("second.example.")?],
            "first.example",
        ),
    ] {
        // Given a forward name and a reverse answer of several PTR records.
        let dns = Dns::start([
            (
                "short.",
                RecordType::A,
                Reply::Records(vec![RData::CNAME(CNAME(name("real.example.com.")?))]),
            ),
            (
                "real.example.com.",
                RecordType::A,
                Reply::Records(vec![documentation()]),
            ),
            (
                "7.2.0.192.in-addr.arpa.",
                RecordType::PTR,
                Reply::Records(
                    answers
                        .iter()
                        .map(|answer| RData::PTR(PTR(answer.clone())))
                        .collect(),
                ),
            ),
        ])
        .await?;
        // When the host is expanded with DNS and `rdns`.
        let host = policy("rdns = true")?
            .expand(&via(&dns)?, "short", true)
            .await?;
        // Then the first record decides.
        assert_eq!(host, expected, "{answers:?}");
    }
    Ok(())
}

/// FU-DOC-P128 (C30-U4-01): a name with several address records is named by the first address of
/// the resolver's answer, and the PTR question is about that address.
///
/// The answer of the resolver lists the AAAA records before the A records and keeps the order of
/// each set; `glibc` sorts the addresses by RFC 6724 and `getnameinfo` of MIT names the host by the
/// first sorted address (`sn2princ.c:104-112`), so the PTR question can be about another address
/// there (documented as a divergence in the rustdoc of `CanonicalizationPolicy::expand`). This pins
/// the choice made here: the first address of the answer, not the last and not the A set first.
#[tokio::test]
async fn a_name_with_several_addresses_is_named_by_the_first_of_the_answer() -> Result<(), TestError>
{
    let documentation_v6 = RData::AAAA(AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
    let dns = Dns::start([
        (
            "multi.example.",
            RecordType::A,
            Reply::Records(vec![
                RData::A(A::new(198, 51, 100, 7)),
                RData::A(A::new(192, 0, 2, 1)),
            ]),
        ),
        (
            "7.100.51.198.in-addr.arpa.",
            RecordType::PTR,
            Reply::Records(vec![ptr("first.example.")?]),
        ),
        (
            "1.2.0.192.in-addr.arpa.",
            RecordType::PTR,
            Reply::Records(vec![ptr("second.example.")?]),
        ),
        (
            "dual.example.",
            RecordType::A,
            Reply::Records(vec![RData::A(A::new(192, 0, 2, 1))]),
        ),
        (
            "dual.example.",
            RecordType::AAAA,
            Reply::Records(vec![documentation_v6]),
        ),
        (
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
            RecordType::PTR,
            Reply::Records(vec![ptr("v6.example.")?]),
        ),
    ])
    .await?;
    let transport = via(&dns)?;
    // Given several A records, the first of the answer names the host and is the address asked.
    let several = policy("rdns = true")?
        .expand(&transport, "multi.example", true)
        .await?;
    assert_eq!(several, "first.example");
    // And given an A and an AAAA record, the AAAA record comes first.
    let dual = policy("rdns = true")?
        .expand(&transport, "dual.example", true)
        .await?;
    assert_eq!(dual, "v6.example");
    let questions = dns.questions()?;
    let ptr_questions: Vec<&str> = questions
        .iter()
        .filter(|question| question.starts_with("PTR"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        ptr_questions,
        [
            "PTR 7.100.51.198.in-addr.arpa.",
            "PTR 1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
        ],
        "{questions:?}"
    );
    Ok(())
}

/// FU-DSC-P44 neighbours: a name that is a host name by the rule is still taken, in the forward and
/// in the reverse step: an underscore label, a punycode label, a trailing hyphen and upper case.
#[tokio::test]
async fn a_host_name_answer_is_still_the_canonical_name() -> Result<(), TestError> {
    for (answer, expected) in [
        ("my_host.example.", "my_host.example"),
        ("xn--hst-bma.example.", "xn--hst-bma.example"),
        ("Real-1.EXAMPLE.", "real-1.example"),
        ("a-.example.", "a-.example"),
    ] {
        let good = name(answer)?;
        let dns = zone_named(&good, &good).await?;
        let forward = policy("rdns = false")?
            .expand(&via(&dns)?, "short", true)
            .await?;
        assert_eq!(forward, expected, "{answer:?} forward");
        let reverse = policy("rdns = true")?
            .expand(&via(&dns)?, "short", true)
            .await?;
        assert_eq!(reverse, expected, "{answer:?} reverse");
    }
    Ok(())
}
