//! DNS lookups of the discovery chain: names, URI and TXT answers, bounds.

use core::net::IpAddr;

use hickory_resolver::{
    TokioResolver,
    config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig},
    net::runtime,
    proto::{
        ProtoError,
        rr::{Name, RData, RecordType},
    },
};

use crate::{client::transport::KdcProtocol, discovery::uri, error::Client as Error};

/// The DNS record type code of URI records (RFC 7553); the resolver has no typed form.
const URI_TYPE: u16 = 256;

/// Build the DNS resolver using the explicitly selected server, if any.
///
/// # Errors
///
/// Returns [`Error::DnsResolverConfig`] when the override is invalid or the
/// resolver cannot be built.
pub(crate) fn dns_resolver(server: Option<(IpAddr, u16)>) -> Result<TokioResolver, Error> {
    dns_resolver_with_hosts(server, ResolveHosts::Auto)
}

/// [`dns_resolver`] with `use_hosts_file` as the use of the system hosts file.
///
/// The builder reads and parses the whole file, with no bound, unless `use_hosts_file` is
/// [`ResolveHosts::Never`].
///
/// # Errors
///
/// The errors of [`dns_resolver`].
pub(crate) fn dns_resolver_with_hosts(
    server: Option<(IpAddr, u16)>,
    use_hosts_file: ResolveHosts,
) -> Result<TokioResolver, Error> {
    if let Some((ip, port)) = server {
        let mut udp = ConnectionConfig::udp();
        udp.port = port;
        let mut tcp = ConnectionConfig::tcp();
        tcp.port = port;

        let mut config = ResolverConfig::default();
        config.name_servers = vec![NameServerConfig::new(ip, true, vec![udp, tcp])];

        let mut builder =
            TokioResolver::builder_with_config(config, runtime::TokioRuntimeProvider::default());
        builder.options_mut().use_hosts_file = use_hosts_file;
        return builder
            .build()
            .map_err(|source| Error::DnsResolverConfig(source.to_string()));
    }

    let mut builder = TokioResolver::builder_tokio()
        .map_err(|source| Error::DnsResolverConfig(source.to_string()))?;
    builder.options_mut().use_hosts_file = use_hosts_file;
    builder
        .build()
        .map_err(|source| Error::DnsResolverConfig(source.to_string()))
}

/// The label `<service>.[<protocol>.][<site>._sites.]<realm>.`, as MIT's
/// `make_lookup_name` builds it (`src/lib/krb5/os/dnssrv.c:48-78`), always fully
/// qualified so that the resolver adds no search domain.
///
/// A realm or a site that holds a backslash makes a text that forms no DNS name
/// ([`owner_name`]).
pub(crate) fn lookup_name(
    service: &str,
    label: Option<&str>,
    site: Option<&str>,
    realm: &str,
) -> String {
    let mut name = format!("{service}.");
    if let Some(transport) = label {
        name.push_str(transport);
        name.push('.');
    }
    if let Some(named) = site {
        name.push_str(named);
        name.push_str("._sites.");
    }
    name.push_str(realm);
    if !name.ends_with('.') {
        name.push('.');
    }
    name
}

/// The DNS name of `text` by the relaxed rule, the one rule that forms the owner name of
/// every discovery lookup and the host of a target.
///
/// The resolver's own conversion of a `&str` (`Name::from_utf8`) refuses an underscore
/// label that does not start the label (an Active Directory host or realm name such as
/// `MY_REALM.EXAMPLE`), so no question would be sent; MIT sends whatever text it was given
/// (`src/lib/krb5/os/dnssrv.c:56-77`, `dnsglue.c:93,161`).
///
/// # Errors
///
/// Returns the parse error of a name that even the relaxed rule refuses: an empty label, a
/// label longer than 63 bytes, a name longer than 255 wire bytes, a control character or white
/// space, an ASCII label that starts with a hyphen (a label with non-ASCII text is IDNA-encoded
/// first, so `-é` is formed as `xn----bga`), ASCII punctuation other than `-` and `_`, a colon,
/// and non-ASCII text that IDNA refuses. The rule refuses three more kinds of text: one that
/// holds a backslash (a host, realm or site name never has one), one that forms a name without a
/// label, which is no host, realm or site name (the root and the empty name), and one that forms
/// a label that holds a dot or starts with a star (`*.example`, `a.*.example`, a lone `*`, or the
/// ideographic full stop U+3002, which the IDNA mapping turns into a dot inside the label). The
/// caller keeps a refused name unasked.
///
/// For a URI or SRV target host MIT calls `getaddrinfo(host, port, ...)`
/// (`src/lib/krb5/os/sendto_kdc.c:845-858`), which sends no question for a name with such a
/// label, or for a first label that starts with a hyphen. A lone `*` is the one that differs:
/// glibc reads it as no host name and, with the port, answers the loopback addresses (again
/// with no question), so MIT connects to loopback where this crate refuses the name. The rule
/// is also stricter than `getaddrinfo` for four kinds of name that glibc asks (an EXECUTOR
/// decision: security beats leniency): a label that starts with a hyphen after the first
/// label, a backslash before a letter, an underscore, or a hyphen that does not start the
/// first label (`a\b.example` is asked as `ab.example`), the three-digit decimal escape of a
/// digit, a letter, an underscore or a hyphen (`a\065b.example` is asked as `aAb.example`:
/// glibc asks 64 of the 256 values, 63 at the start of the first label, where the hyphen is not
/// asked), and the root dot. For a realm, a site and the host of a TXT realm lookup MIT calls
/// `res_nsearch` (`src/lib/krb5/os/dnsglue.c:93,161`), which asks every name except one with an
/// empty label, a label over 63 bytes, a name over 253 bytes or a malformed escape (`\1`,
/// `\12`), so there every other refusal of the rule is this crate's stricter rule too: a
/// backslash that forms an escape, a control character, white space, ASCII punctuation, a
/// colon, a label that starts with a star or a hyphen (and so a lone `*`), and non-ASCII text
/// that IDNA refuses or maps to a dot.
///
/// A text without a backslash that ends in the root dot forms a fully qualified name, so a
/// caller that appends the dot needs no check of its own.
pub(crate) fn owner_name(text: &str) -> Result<Name, ProtoError> {
    if text.contains('\\') {
        return Err(ProtoError::from(
            "a backslash is no character of a host, realm or site name",
        ));
    }
    let name = Name::from_str_relaxed(text)?;
    if name
        .iter()
        .any(|label| label.first() == Some(&b'*') || label.contains(&b'.'))
    {
        return Err(ProtoError::from(
            "a label that holds a dot or starts with a star is no label of a host, realm or site name",
        ));
    }
    if name.num_labels() == 0 {
        return Err(ProtoError::from(
            "a name without a label is no host, realm or site name",
        ));
    }
    Ok(name)
}

/// The URI records of one name as `(priority, target)`, ordered by priority.
///
/// MIT collects `priority`, `weight` and the target text and orders by priority
/// alone, keeping the order of records with equal priority
/// (`src/lib/krb5/os/dnssrv.c:80-105,217-242`). `Ok(None)` means the name holds
/// no URI record: NXDOMAIN or an empty NOERROR answer.
///
/// # Errors
///
/// Returns [`Error::DnsSrvLookup`] when the lookup fails for another reason than
/// finding no record, or when `name` forms no DNS name ([`owner_name`]), in which case no
/// question is sent.
///
/// # Cancel safety
///
/// cancel-safe: a DNS lookup changes no state.
async fn uri_at(
    resolver: &TokioResolver,
    name: &str,
    realm: &str,
    protocol: KdcProtocol,
) -> Result<Option<Vec<(u16, Vec<u8>)>>, Error> {
    let owner = owner_name(name).map_err(|source| Error::DnsSrvLookup {
        realm: realm.to_owned(),
        protocol,
        message: format!("URI {name}: {source}"),
    })?;
    let lookup = match resolver.lookup(owner, RecordType::Unknown(URI_TYPE)).await {
        Ok(lookup) => lookup,
        Err(source) if source.is_no_records_found() => return Ok(None),
        Err(source) => {
            return Err(Error::DnsSrvLookup {
                realm: realm.to_owned(),
                protocol,
                message: format!("URI {name}: {source}"),
            });
        }
    };
    let mut records: Vec<(u16, Vec<u8>)> = lookup
        .answers()
        .iter()
        .filter_map(|record| {
            let RData::Unknown { code, rdata } = &record.data else {
                return None;
            };
            if u16::from(*code) != URI_TYPE {
                return None;
            }
            let (priority, target) = uri::split_rdata(&rdata.anything)?;
            Some((priority, target.to_vec()))
        })
        .collect();
    records.sort_by_key(|record| record.0);
    Ok(Some(records))
}

/// The URI records for `service` in `realm`: the site's first, then the generic name.
///
/// MIT asks `<service>.<site>._sites.<realm>` and, when that query yields
/// nothing, the name without the site (`src/lib/krb5/os/dnssrv.c:202-213`). A
/// site name that fails for any reason still falls back, since the fallback stays
/// within the same realm. A failure of the generic name is an error.
///
/// # Errors
///
/// Returns [`Error::DnsSrvLookup`] when the generic lookup fails for another
/// reason than finding no record.
///
/// # Cancel safety
///
/// cancel-safe: DNS lookups change no state.
pub(crate) async fn uri_records(
    resolver: &TokioResolver,
    (service, site, realm): (&str, Option<&str>, &str),
    protocol: KdcProtocol,
) -> Result<Vec<(u16, Vec<u8>)>, Error> {
    if let Some(named) = site {
        let name = lookup_name(service, None, Some(named), realm);
        if let Ok(Some(records)) = uri_at(resolver, &name, realm, protocol).await
            && !records.is_empty()
        {
            return Ok(records);
        }
    }
    let name = lookup_name(service, None, None, realm);
    Ok(uri_at(resolver, &name, realm, protocol)
        .await?
        .unwrap_or_default())
}

/// The realm of the first string of the first TXT record at `name`, or `None`.
///
/// MIT takes the first character-string of the first record and removes a
/// trailing dot (`src/lib/krb5/os/dnsglue.c:476-489`). The text is untrusted:
/// it is accepted only as a realm name ([`uri::realm_from_txt`]).
///
/// # Errors
///
/// Returns [`Error::DnsSrvLookup`] when the lookup fails for another reason than
/// finding no record, or when `name` forms no DNS name ([`owner_name`]; no
/// question is sent): a failing name never lets the lookup continue at its
/// parent, which would choose a realm by breaking a query.
///
/// # Cancel safety
///
/// cancel-safe: DNS lookups change no state.
pub(crate) async fn txt_realm(
    resolver: &TokioResolver,
    name: &str,
    realm: &str,
) -> Result<Option<String>, Error> {
    let owner = owner_name(name).map_err(|source| Error::DnsSrvLookup {
        realm: realm.to_owned(),
        protocol: KdcProtocol::Auto,
        message: format!("TXT {name}: {source}"),
    })?;
    let lookup = match resolver.txt_lookup(owner).await {
        Ok(lookup) => lookup,
        Err(source) if source.is_no_records_found() => return Ok(None),
        Err(source) => {
            return Err(Error::DnsSrvLookup {
                realm: realm.to_owned(),
                protocol: KdcProtocol::Auto,
                message: format!("TXT {name}: {source}"),
            });
        }
    };
    let Some(first) = lookup.answers().iter().find_map(|record| {
        if let RData::TXT(txt) = &record.data {
            txt.txt_data.first().map(|bytes| bytes.to_vec())
        } else {
            None
        }
    }) else {
        return Ok(None);
    };
    Ok(uri::realm_from_txt(&first))
}

/// The rule that forms the owner name of a lookup.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use hickory_resolver::proto::{ProtoError, rr::Name};

    use super::owner_name;

    /// The characters the generated texts are made of.
    ///
    /// Letters, digits, the dot, the backslash, the punctuation the rule treats apart, a
    /// non-ASCII letter, the three IDNA full stops that the resolver maps to a dot, white space
    /// and a character that is none of them.
    const TOKENS: [&str; 17] = [
        "a", ".", "\\", "0", "1", "7", "8", "9", "*", "-", "_", "\u{e9}", " ", "!", "\u{3002}",
        "\u{ff0e}", "\u{ff61}",
    ];

    /// Every text of one to four tokens.
    fn texts() -> Vec<String> {
        let mut all = Vec::new();
        let mut layer = vec![String::new()];
        for _length in 0_u8..4_u8 {
            layer = layer
                .iter()
                .flat_map(|prefix| TOKENS.iter().map(move |token| format!("{prefix}{token}")))
                .collect();
            all.extend(layer.iter().cloned());
        }
        all
    }

    /// FU-DSC-P52, FU-DSC-P55: three kinds of text change what the rule forms.
    ///
    /// A text that holds a backslash, a name without a label and a name with a label that starts
    /// with a star or holds a dot byte form no owner name; every other text forms the name that
    /// the resolver's relaxed rule forms (or none), as written and with the root dot appended.
    #[test]
    fn a_backslash_a_missing_label_a_star_or_a_dotted_label_is_refused_and_nothing_else_changes()
    -> Result<(), ProtoError> {
        // A host name that no rule of the list touches is still formed.
        assert_eq!(
            owner_name("kdc.example.com.")?.to_ascii(),
            "kdc.example.com."
        );
        for text in texts() {
            for candidate in [text.clone(), format!("{text}.")] {
                let relaxed = Name::from_str_relaxed(&candidate);
                let formed = owner_name(&candidate);
                if candidate.contains('\\')
                    || relaxed.as_ref().is_ok_and(|name| {
                        name.num_labels() == 0
                            || name
                                .iter()
                                .any(|label| label.first() == Some(&b'*') || label.contains(&b'.'))
                    })
                {
                    assert!(formed.is_err(), "{candidate:?}");
                } else {
                    assert_eq!(formed.ok(), relaxed.ok(), "{candidate:?}");
                }
            }
        }
        Ok(())
    }

    /// FU-DSC-P51: the root name and the empty name (which a resolver reads as the root) are no
    /// owner names.
    #[test]
    fn a_name_without_a_label_is_refused() {
        for text in ["", "."] {
            assert!(owner_name(text).is_err(), "{text:?}");
        }
    }

    /// FU-DSC-P52: a text without a backslash that ends in the root dot forms a fully qualified
    /// name, which is why the lookups that append the dot need no check of their own.
    #[test]
    fn a_rooted_text_without_a_backslash_forms_a_fully_qualified_name() -> Result<(), ProtoError> {
        assert!(owner_name("kdc.example.com.")?.is_fqdn());
        for text in texts() {
            let rooted = format!("{text}.");
            if let Ok(name) = owner_name(&rooted) {
                assert!(name.is_fqdn(), "{rooted:?}");
                assert!(
                    name.iter()
                        .all(|label| label.first() != Some(&b'*') && !label.contains(&b'.')),
                    "{rooted:?}"
                );
            }
        }
        Ok(())
    }
}
