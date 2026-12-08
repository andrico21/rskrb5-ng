//! The text of a server entry: the one port rule of every parser of `host:port` text.
//!
//! The `kdc`, `kpasswd_server` and `admin_server` relations, the server locator, the
//! password-change fallback of `admin_server` and the URI record targets read a port through
//! [`parse_port`], so one text is a port for all of them or for none. This is the lowest layer
//! that all of them reach: the module has no feature gate.

/// A port as every parser of a server entry reads it: ASCII digits of a `u16`.
///
/// Neither a sign nor a blank is part of a port: `str::parse::<u16>` alone takes a leading `+`,
/// and MIT takes the port with `strtoul`, which also accepts a sign and leading white space
/// (`src/lib/krb5/krb/parse_host_string.c:106`).
pub(crate) fn parse_port(text: &str) -> Option<u16> {
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}
