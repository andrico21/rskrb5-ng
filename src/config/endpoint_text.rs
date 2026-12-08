//! The text of one server entry: `host`, `host:port`, `[host]`, `[host]:port` or a bare IPv6
//! address.
//!
//! The `kdc`, `kpasswd_server`, `master_kdc`, `primary_kdc` and `admin_server` relations, the
//! server locator and the password-change fallback of `admin_server` read an entry through
//! [`classify`] and every port text through [`parse_port`], so one text is accepted or refused
//! alike by every consumer. This is the lowest layer that all of them reach: the module has no
//! feature gate.
//!
//! MIT `k5_parse_host_string` (`src/lib/krb5/krb/parse_host_string.c:68-120`) takes the port
//! with `strtoul`, which also accepts a sign and leading white space, and ends a host at the
//! first blank or colon. This crate takes ASCII digits only and refuses a host that holds a
//! blank, a control character or a colon that is not part of an IPv6 address.

use core::net::Ipv6Addr;

/// What the text of one server entry says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Entry<'text> {
    /// A host name or address, bracketed or not, and the port the entry names, if any.
    ///
    /// The host is never empty and holds no blank or control character; it holds a `:` only
    /// as an IPv6 address does.
    Host {
        /// The host, without brackets.
        host: &'text str,
        /// The port the entry names, `None` when it names none.
        port: Option<u16>,
    },
    /// A bare IPv6 address: colons, no brackets, no port. The text may end in a `%zone`.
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

/// Classify the text of one server entry, as it stands: the caller trims it first when its
/// source allows padding (`KdcEndpoint::configured_with_default_port` does).
pub(crate) fn classify(entry: &str) -> Entry<'_> {
    if is_ipv6_text(entry) {
        return Entry::Ipv6 { text: entry };
    }
    if let Some(rest) = entry.strip_prefix('[') {
        return bracketed(rest);
    }
    if let Some((host, port)) = entry.rsplit_once(':')
        && !host.ends_with(':')
        && !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
    {
        return match parse_port(port) {
            Some(port) if is_host(host) => Entry::Host {
                host,
                port: Some(port),
            },
            Some(_) | None => Entry::Malformed,
        };
    }
    // A number alone is a port without a host (MIT `locate_srv_conf_1`, `locate_kdc.c:318-321`).
    if !entry.contains(':') && is_host(entry) && !entry.bytes().all(|byte| byte.is_ascii_digit()) {
        return Entry::Host {
            host: entry,
            port: None,
        };
    }
    Entry::Malformed
}

/// `host:port` as text, with the host in brackets (`[host]:port`) when it holds a `:` and does
/// not start with `[`: the one form in which an error, a trace or an HTTP `Host` header names
/// a server, so that `[::1]:749` is not read as the address `::1:749`.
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
    let port = match suffix.strip_prefix(':') {
        Some(text) => parse_port(text).map(Some),
        None if suffix.is_empty() => Some(None),
        None => None,
    };
    match port {
        Some(port) if is_host(host) && !host.contains('[') => Entry::Host { host, port },
        Some(_) | None => Entry::Malformed,
    }
}

/// Whether `host` can name a server: not empty, no ASCII blank or control character, and a
/// colon only as part of an IPv6 address.
fn is_host(host: &str) -> bool {
    !host.is_empty()
        && !host.bytes().any(is_blank_or_control)
        && (!host.contains(':') || is_ipv6_text(host))
}

/// Whether `text` is an IPv6 address, with an optional `%zone` that holds no `:`, `[`, `]`,
/// blank or control character.
fn is_ipv6_text(text: &str) -> bool {
    let (address, zone) = text.split_once('%').unwrap_or((text, ""));
    address.parse::<Ipv6Addr>().is_ok()
        && !zone
            .bytes()
            .any(|byte| is_blank_or_control(byte) || matches!(byte, b':' | b'[' | b']'))
}

/// Whether `byte` is the ASCII blank or an ASCII control character (tab, line feed and
/// carriage return included).
fn is_blank_or_control(byte: u8) -> bool {
    byte == b' ' || byte.is_ascii_control()
}
