//! Read-only lookups over a parsed configuration: realms, routes, endpoints and appdefaults.

use super::{Config, ConfigDiagnostic, Realm, restrictions, section_values};
use crate::error::Config as Error;

/// Lookup application text using MIT's four-level precedence.
pub(super) fn appdefault<'config>(
    this: &'config Config,
    app: &str,
    realm: &str,
    relation: &str,
) -> Option<&'config str> {
    this.applications.get(app, realm, relation)
}

/// Lookup a boolean without coercing malformed strings into false.
///
/// # Errors
/// Returns `InvalidBoolean` for a selected non-boolean application value.
pub(super) fn appdefault_boolean(
    this: &Config,
    app: &str,
    realm: &str,
    relation: &str,
) -> Result<Option<bool>, Error> {
    this.applications.boolean(app, realm, relation)
}

/// Return a declared route, preserving missing versus direct.
pub(super) fn capath<'config>(
    this: &'config Config,
    client: &str,
    server: &str,
) -> Option<&'config section_values::Route> {
    this.capaths.get(client)?.get(server)
}

/// Diagnostics for selected profile relations: unknown, unavailable or out-of-scope policy.
pub(super) fn diagnostics(this: &Config) -> &[ConfigDiagnostic] {
    &this.libdefaults.enctype_diagnostics
}

/// Resolve a host mapping, then the explicitly configured default realm.
pub(super) fn realm_for_host<'config>(this: &'config Config, host: &str) -> Option<&'config str> {
    this.resolve_realm(host).or_else(|| {
        (!this.libdefaults.default_realm.is_empty())
            .then_some(this.libdefaults.default_realm.as_str())
    })
}

/// Return the configured realm with this name.
pub(super) fn realm<'config>(this: &'config Config, realm: &str) -> Option<&'config Realm> {
    this.realms.iter().find(|entry| entry.name == realm)
}

/// Resolve a DNS name to a Kerberos realm using `[domain_realm]`.
pub(super) fn resolve_realm<'config>(
    this: &'config Config,
    dns_name: &str,
) -> Option<&'config str> {
    let folded = dns_name.trim_end_matches('.').to_ascii_lowercase();
    let domain_name = folded.as_str();
    if let Some(realm) = this.domain_realm.get(domain_name) {
        return Some(realm);
    }

    let parts: Vec<_> = domain_name.split('.').collect();
    for start in 1..parts.len() {
        let bare = parts.get(start..).unwrap_or_default().join(".");
        let dotted = format!(".{bare}");
        if let Some(realm) = this.domain_realm.get(&dotted) {
            return Some(realm);
        }
        if let Some(realm) = this.domain_realm.get(&bare) {
            return Some(realm);
        }
    }
    None
}

/// Return KDC hosts configured for a realm.
///
/// # Errors
/// Returns [`Error::NoRealm`] when the realm is not configured, and
/// [`Error::NoKdc`] when it lists no KDC.
pub(super) fn configured_kdcs<'config>(
    this: &'config Config,
    realm: &str,
) -> Result<&'config [String], Error> {
    restrictions::config(this)?;
    let realm_entry = this
        .realm(realm)
        .ok_or_else(|| Error::NoRealm(realm.to_owned()))?;
    if realm_entry.kdc.is_empty() {
        return Err(Error::NoKdc(realm.to_owned()));
    }
    Ok(&realm_entry.kdc)
}

/// Return password-change servers configured for a realm.
///
/// # Errors
/// Returns [`Error::NoRealm`] when the realm is not configured, and
/// [`Error::NoKpasswdServer`] when it lists no password-change server.
pub(super) fn configured_kpasswd_servers(this: &Config, realm: &str) -> Result<Vec<String>, Error> {
    restrictions::config(this)?;
    let realm_entry = this
        .realm(realm)
        .ok_or_else(|| Error::NoRealm(realm.to_owned()))?;
    let servers = effective_kpasswd_servers(realm_entry);
    if servers.is_empty() {
        return Err(Error::NoKpasswdServer(realm.to_owned()));
    }
    Ok(servers)
}

/// The password-change servers a realm stands for: its `kpasswd_server` relation or, when
/// it names none, its `admin_server` hosts on port 464.
pub(super) fn effective_kpasswd_servers(realm: &Realm) -> Vec<String> {
    if realm.kpasswd_server.is_empty() {
        admin_kpasswd_servers(realm)
    } else {
        realm.kpasswd_server.clone()
    }
}

/// The `admin_server` hosts of a realm on the password port: the servers a password
/// change falls back to when the realm names no `kpasswd_server` (MIT `locate_kpasswd`,
/// `src/lib/krb5/os/changepw.c:66-85`).
pub(super) fn admin_kpasswd_servers(realm: &Realm) -> Vec<String> {
    realm
        .admin_server
        .iter()
        .map(|admin| kpasswd_fallback(admin))
        .collect()
}

/// The kpasswd server an `admin_server` entry stands for when the realm names
/// no `kpasswd_server` (MIT `locate_kpasswd`, `src/lib/krb5/os/changepw.c:66-85`):
/// the same host on port 464.
///
/// Only the port is rewritten: the host text stays as written, an IPv6 zone
/// (`[fe80::1%eth0]:749`) included, as MIT keeps the host of the entry
/// (`changepw.c:76-84`). The host of a value that starts with `[` is the text up
/// to the first `]`; a value that holds more than one `:` (an IPv6 address)
/// is a bare host; otherwise the host is the text before the single `:`.
///
/// An entry whose port text is not empty and not `:` followed by ASCII digits of
/// a `u16` is malformed, and so is a `[` that never closes: it is returned
/// as written, never rewritten into a server nobody configured, so that the
/// endpoint parser (`KdcEndpoint::configured_with_default_port`) refuses it by
/// name where the servers are used.
///
/// An `https://` entry (MIT `parse_uri_if_https`, `locate_kdc.c:217-230`) stays
/// the complete KDC proxy URL, port and path included: the proxy forwards the
/// password change, and the proxy URL parser (`transport::proxy::Url::parse`)
/// validates it where the endpoint is used. MIT also rewrites a proxy entry's
/// port to 464 (`changepw.c:76-84`), which names an HTTPS origin nobody
/// configured; this keeps the configured origin instead.
fn kpasswd_fallback(admin: &str) -> String {
    if admin.starts_with("https://") {
        return admin.to_owned();
    }
    let (host, tail) = if let Some(rest) = admin.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return admin.to_owned();
        };
        (host, tail)
    } else if admin.matches(':').count() > 1 {
        (admin, "")
    } else {
        admin
            .find(':')
            .map_or((admin, ""), |colon| admin.split_at(colon))
    };
    if !tail.is_empty() && !tail.strip_prefix(':').is_some_and(is_port) {
        return admin.to_owned();
    }
    if host.contains(':') {
        format!("[{host}]:464")
    } else {
        format!("{host}:464")
    }
}

/// Whether `text` is a port as the endpoint parser reads it: ASCII digits of a `u16`.
fn is_port(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit()) && text.parse::<u16>().is_ok()
}
