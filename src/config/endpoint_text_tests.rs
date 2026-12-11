//! The verdicts of the one text rule of a server entry, on the neighbours of each predicate.

use super::{Entry, classify, parse_port};

/// A port is ASCII digits of a `u16`: no sign, no blank, no radix prefix.
#[test]
fn a_port_is_ascii_digits_of_a_u16() {
    for row in [("0", 0), ("749", 749), ("65535", 0xFFFF)] {
        assert_eq!(parse_port(row.0), Some(row.1), "{:?}", row.0);
    }
    for text in [
        "65536", "", "+749", "-1", " 749", "749 ", "7a", "0x10", "\u{663}",
    ] {
        assert_eq!(parse_port(text), None, "{text:?}");
    }
}

/// A host or an address, with or without a port, keeps its parts.
#[test]
fn a_well_formed_entry_keeps_its_parts() {
    for row in [
        ("host", "host"),
        ("host.", "host."),
        ("192.0.2.7", "192.0.2.7"),
        ("[host]", "host"),
        ("[749]", "749"),
        ("[::1]", "::1"),
        // White space at the edges is no part of the entry: ASCII padding and Unicode padding
        // (NBSP, U+3000) are removed, here and not by each reader (FU-DSC-P31).
        (" host\t", "host"),
        ("\u{a0}host\u{3000}", "host"),
        ("\u{2003}[host]\u{85}", "host"),
        // White space inside the brackets, after the name, is a character of the host: a text
        // written back as `host:port` keeps it where it is (FU-DSC-P39).
        ("[host\u{a0}]", "host\u{a0}"),
    ] {
        assert_eq!(
            classify(row.0),
            Entry::Host {
                host: row.1,
                port: None
            },
            "{:?}",
            row.0
        );
    }
    for row in [
        ("host:749", "host", 749),
        ("host:0", "host", 0),
        ("192.0.2.7:65535", "192.0.2.7", 0xFFFF),
        ("[host]:749", "host", 749),
        ("[::1]:749", "::1", 749),
        ("[fe80::1%eth0]:749", "fe80::1%eth0", 749),
        ("[fe80::1%1]:749", "fe80::1%1", 749),
        ("host:749 ", "host", 749),
        ("\u{a0}host:749\u{2028}", "host", 749),
        ("\u{3000}[::1]:749 ", "::1", 749),
    ] {
        assert_eq!(
            classify(row.0),
            Entry::Host {
                host: row.1,
                port: Some(row.2)
            },
            "{:?}",
            row.0
        );
    }
    for text in [
        "::1",
        "::",
        "2001:db8::1",
        "fe80::1%eth0",
        "fe80::1%lo",
        "fe80::1%1",
        "fe80::1%eth0.1",
        "fe80::1%\u{e9}th0",
        "1:2:3:4:5:6:7:8",
        "::ffff:192.0.2.1",
        "::ffff:1.2.3.4%eth0",
    ] {
        assert_eq!(classify(text), Entry::Ipv6 { text }, "{text:?}");
    }
    // The text of a bare address is the text without its padding.
    assert_eq!(
        classify("\u{a0}fe80::1%eth0\u{3000}"),
        Entry::Ipv6 {
            text: "fe80::1%eth0"
        }
    );
}

/// Every neighbour of a predicate names no server: a port, an empty part, a colon, a blank, a
/// bracket or an address that is not one.
#[test]
fn a_text_that_names_no_server_is_malformed() {
    for text in [
        "",
        " ",
        "\u{a0}",
        "\u{a0}:749",
        "749",
        "0",
        ":",
        ":749",
        "host:",
        "host::749",
        "host:+749",
        "host:-749",
        "host: 749",
        "host:7a",
        "host:65536",
        "host:749:extra",
        "host:port:80",
        "a:b:80",
        "a:b:c",
        "http:\x2f/adm.example/kpx",
        "http:\x2f/adm.example:8080/kpx",
        "fe80::1%eth0:749",
        "fe80::1%a:b",
        // An IPv6 zone is one non-empty name: no empty zone, no second `%`, no bracket, no colon
        // (FU-DSC-P29, FU-TST-P15).
        "::1%",
        "::1%%",
        "fe80::1%eth0%",
        "::1%a%b",
        "::1%a]b",
        "::1%a[b",
        "fe80::1%[x",
        "fe80::1%x]",
        "[::1%]",
        "[::1%]:749",
        "[::1%%]:749",
        // ... and no ASCII blank or control character (FU-TST-P20).
        "::1%a b",
        "::1%a\tb",
        "::1%a\u{1}b",
        "::1%a\x7fb",
        "[::1%a b]:749",
        "[::1%a\tb]",
        "[fe80::1%eth0%1]",
        ":::",
        "1:2:3:4:5:6:7:8:9",
        "host :749",
        "host\t:749",
        "host\x7f:749",
        "a b",
        "a\0b",
        "\u{5b}",
        "[]",
        "[]:749",
        "\u{5b}host",
        "[host]x",
        "[host]:",
        "[host]:+7",
        "[host]:749:1",
        "[a b]",
        "[a:b]",
        "[a:b]:749",
        "\u{5b}a\u{5b}b]",
        "[[::1]]",
        "[http:\x2f/adm.example:8080/kpx]:749",
        "[::1]:70000",
        // A bracketed host that starts with Unicode white space is padding, not a name: a reader
        // that writes the host back as text (the password-change fallback) would lose it
        // (FU-DSC-P39).
        "[\u{a0}host]",
        "[\u{a0}]",
        "[\u{3000}host]:749",
        "\u{2003}[\u{85}host]\u{a0}",
    ] {
        assert_eq!(classify(text), Entry::Malformed, "{text:?}");
    }
}

/// A server is named `host:port`, an IPv6 host in brackets, and a bracketed host is not
/// bracketed twice.
#[cfg(feature = "tokio")]
#[test]
fn an_authority_brackets_an_ipv6_host() {
    for row in [
        ("host", "host:749"),
        ("192.0.2.7", "192.0.2.7:749"),
        ("::1", "[::1]:749"),
        ("fe80::1%eth0", "[fe80::1%eth0]:749"),
        ("[::1]", "[::1]:749"),
    ] {
        assert_eq!(super::authority(row.0, 749), row.1, "{:?}", row.0);
    }
}
