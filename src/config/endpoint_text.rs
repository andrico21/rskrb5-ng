//! The text of one server entry: `host`, `host:port`, `[host]`, `[host]:port` or a bare IPv6
//! address.
//!
//! The `kdc`, `kpasswd_server`, `master_kdc`, `primary_kdc` and `admin_server` relations, the
//! server locator and the password-change fallback of `admin_server` read an entry through
//! [`classify`] and every port text through [`parse_port`], so one text is accepted or refused
//! alike by every consumer, white space at the edges included. This is the lowest layer that all
//! of them reach: the module has no feature gate.
//!
//! MIT `k5_parse_host_string` (`src/lib/krb5/krb/parse_host_string.c:69-124`) takes the port
//! with `strtoul`, which also accepts a sign and leading white space, and ends a host at the
//! first blank or colon. This crate takes ASCII digits only and refuses a host that holds a
//! blank, an ASCII control character or a colon that is not part of an IPv6 address, or that
//! starts with white space.
//!
//! [`classify`]: crate::config::endpoint_text::classify
//! [`parse_port`]: crate::config::endpoint_text::parse_port

use core::net::Ipv6Addr;

/// What the text of one server entry says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Entry<'text> {
    /// A host name or address, bracketed or not, and the port the entry names, if any.
    ///
    /// The host is never empty, holds no blank or ASCII control character and does not start with
    /// white space; it holds a `:` only as a bracketed IPv6 address does.
    Host {
        /// The host, without brackets.
        host: &'text str,
        /// The port the entry names, `None` when it names none.
        port: Option<u16>,
    },
    /// A bare IPv6 address: colons, no brackets, no port. The text may end in a `%zone` that
    /// names one scope.
    Ipv6 {
        /// The whole entry.
        text: &'text str,
    },
    /// Text that names no server.
    Malformed,
}

/// A port as every parser of a server entry reads it: ASCII digits of a `u16`.
///
/// Neither a sign nor a blank is part of a port (`str::parse::<u16>` alone takes a leading `+`).
pub(crate) fn parse_port(text: &str) -> Option<u16> {
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// `entry` without the white space at its edges: the characters `str::trim` removes, Unicode
/// white space included.
///
/// The profile removes only ASCII padding, so Unicode white space reaches every reader of an
/// entry. This is the one place that says which characters are padding: [`classify`] reads the
/// text through it, and a reader that names the entry in a message or a URL takes it from here.
pub(crate) fn trimmed(entry: &str) -> &str {
    entry.trim()
}

/// Classify the text of one server entry, without the white space at its edges ([`trimmed`]).
pub(crate) fn classify(entry: &str) -> Entry<'_> {
    let text = trimmed(entry);
    if is_ipv6_text(text) {
        return Entry::Ipv6 { text };
    }
    if let Some(rest) = text.strip_prefix('[') {
        return bracketed(rest);
    }
    if let Some((host, digits)) = text.rsplit_once(':') {
        return match parse_port(digits) {
            Some(port) if is_name(host) => Entry::Host {
                host,
                port: Some(port),
            },
            Some(_) | None => Entry::Malformed,
        };
    }
    // A number alone is a port without a host (MIT `locate_srv_conf_1`, `locate_kdc.c:318-321`).
    if is_name(text) && !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Entry::Host {
            host: text,
            port: None,
        };
    }
    Entry::Malformed
}

/// `host:port` as text, the host in brackets (`[host]:port`) when it holds a `:`.
///
/// This is the one form in which an error, a trace or an HTTP `Host` header names a server, so
/// that `[::1]:749` is not read as the address `::1:749`. A host that starts with `[` is
/// bracketed already.
#[cfg(feature = "tokio")]
pub(crate) fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The entry after its `[`: the host up to the first `]`, then nothing or `:` and a port.
fn bracketed(rest: &str) -> Entry<'_> {
    let Some((host, suffix)) = rest.split_once(']') else {
        return Entry::Malformed;
    };
    let named = match suffix.strip_prefix(':') {
        Some(text) => parse_port(text).map(Some),
        None if suffix.is_empty() => Some(None),
        None => None,
    };
    match named {
        Some(port) if (is_name(host) || is_ipv6_text(host)) && !host.contains('[') => {
            Entry::Host { host, port }
        }
        Some(_) | None => Entry::Malformed,
    }
}

/// Whether `host` is a host name: not empty, no ASCII blank or control character, no colon, and
/// not starting with white space.
///
/// A bracketed host can start with Unicode white space (`[\u{a0}host]`), which is padding: a
/// reader that writes the host back as `host:port` and reads that text again would read a
/// different host, as [`trimmed`] removes the padding at the edge of the text.
fn is_name(host: &str) -> bool {
    !host.is_empty()
        && !host.contains(':')
        && !host.bytes().any(is_blank_or_control)
        && !host.starts_with(char::is_whitespace)
}

/// Whether `text` is an IPv6 address, with an optional `%zone`.
///
/// A zone is one name, as `getaddrinfo` reads a scope: not empty, and with no further `%`,
/// `:`, `[`, `]`, blank or ASCII control character.
fn is_ipv6_text(text: &str) -> bool {
    let (address, zone) = match text.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (text, None),
    };
    address.parse::<Ipv6Addr>().is_ok() && zone.is_none_or(is_zone)
}

/// Whether `zone` is a zone name: not empty, no `%`, `:`, `[` or `]`, no ASCII blank or
/// control character.
fn is_zone(zone: &str) -> bool {
    !zone.is_empty()
        && !zone
            .bytes()
            .any(|byte| is_blank_or_control(byte) || matches!(byte, b'%' | b':' | b'[' | b']'))
}

/// Whether `byte` is the ASCII blank or an ASCII control character (tab, line feed and
/// carriage return included).
const fn is_blank_or_control(byte: u8) -> bool {
    byte == b' ' || byte.is_ascii_control()
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[path = "endpoint_text_tests.rs"]
mod tests;
