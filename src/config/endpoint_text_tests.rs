//! The verdicts of the one text rule of a server entry, on the neighbours of each predicate.

use super::{Entry, classify, parse_port};

/// A port is ASCII digits of a `u16`: no sign, no blank, no radix prefix.
#[test]
fn a_port_is_ascii_digits_of_a_u16() {
    for (text, port) in [
        ("0", Some(0)),
        ("749", Some(749)),
        ("65535", Some(0xFFFF)),
        ("65536", None),
        ("", None),
        ("+749", None),
        ("-1", None),
        (" 749", None),
        ("749 ", None),
        ("7a", None),
        ("0x10", None),
    ] {
        assert_eq!(parse_port(text), port, "{text:?}");
    }
}

/// A host, a host and a port, a bracketed host and a bare IPv6 address keep their parts.
#[test]
fn a_well_formed_entry_keeps_its_parts() {
    let host = |host, port| Entry::Host { host, port };
    let ipv6 = |text| Entry::Ipv6 { text };
    for (text, expected) in [
        ("host", host("host", None)),
        ("host.", host("host.", None)),
        ("192.0.2.7", host("192.0.2.7", None)),
        ("host:749", host("host", Some(749))),
        ("host:0", host("host", Some(0))),
        ("192.0.2.7:65535", host("192.0.2.7", Some(0xFFFF))),
        ("[host]", host("host", None)),
        ("[host]:749", host("host", Some(749))),
        ("[749]", host("749", None)),
        ("[::1]", host("::1", None)),
        ("[::1]:749", host("::1", Some(749))),
        ("[fe80::1%eth0]:749", host("fe80::1%eth0", Some(749))),
        ("::1", ipv6("::1")),
        ("::", ipv6("::")),
        ("2001:db8::1", ipv6("2001:db8::1")),
        ("fe80::1%eth0", ipv6("fe80::1%eth0")),
        ("fe80::1%lo", ipv6("fe80::1%lo")),
        ("1:2:3:4:5:6:7:8", ipv6("1:2:3:4:5:6:7:8")),
        ("::ffff:192.0.2.1", ipv6("::ffff:192.0.2.1")),
    ] {
        assert_eq!(classify(text), expected, "{text:?}");
    }
}

/// Every neighbour of a predicate names no server: a port, an empty part, a colon, a blank, a
/// bracket or an address that is not one.
#[test]
fn a_text_that_names_no_server_is_malformed() {
    for text in [
        "",
        " ",
        "749",
        "0",
        ":",
        ":749",
        "host:",
        "host::749",
        "host:+749",
        "host:-749",
        "host: 749",
        "host:749 ",
        "host:7a",
        "host:65536",
        "host:749:extra",
        "host:port:80",
        "a:b:80",
        "a:b:c",
        "http://adm.example/kpx",
        "http://adm.example:8080/kpx",
        "fe80::1%eth0:749",
        "fe80::1%a:b",
        ":::",
        "1:2:3:4:5:6:7:8:9",
        "host :749",
        "host\t:749",
        "host\x7f:749",
        "a b",
        "a\0b",
        "[",
        "[]",
        "[]:749",
        "[host",
        "[host]x",
        "[host]:",
        "[host]:+7",
        "[host]:749:1",
        "[a b]",
        "[a:b]",
        "[a:b]:749",
        "[a[b]",
        "[[::1]]",
        "[http://adm.example:8080/kpx]:749",
        "[::1]:70000",
    ] {
        assert_eq!(classify(text), Entry::Malformed, "{text:?}");
    }
}

/// A server is named `host:port`, an IPv6 host in brackets, and a bracketed host is not
/// bracketed twice.
#[cfg(feature = "tokio")]
#[test]
fn an_authority_brackets_an_ipv6_host() {
    for (host, expected) in [
        ("host", "host:749"),
        ("192.0.2.7", "192.0.2.7:749"),
        ("::1", "[::1]:749"),
        ("fe80::1%eth0", "[fe80::1%eth0]:749"),
        ("[::1]", "[::1]:749"),
    ] {
        assert_eq!(super::authority(host, 749), expected, "{host}");
    }
}
