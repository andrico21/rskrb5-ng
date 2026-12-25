//! DNS lookups of the discovery chain: names, URI and TXT answers, bounds.

use core::net::IpAddr;

use hickory_resolver::{
    TokioResolver,
    config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts},
    net::{NetError, runtime},
    proto::{
        ProtoError,
        rr::{Name, RData, RecordType},
    },
    system_conf,
};

use crate::{client::transport::KdcProtocol, discovery::uri, error::Client as Error};

/// The DNS record type code of URI records (RFC 7553); the resolver has no typed form.
const URI_TYPE: u16 = 256;

/// The most bytes of text of a host that is looked up, without its root dot.
///
/// A DNS name of 255 wire bytes holds 253 bytes of ASCII text, and the text of a host that ends in
/// the root dot is one byte longer. The bytes are those of the UTF-8 text of the host, not its
/// characters and not the wire bytes of its DNS name after IDNA: a host of 95 characters (90 CJK
/// characters and 5 dots) is 275 bytes of text, and is not looked up although its DNS name is
/// shorter than 255 wire bytes (215 for the host measured).
pub(crate) const MAX_HOST_BYTES: usize = 253;

/// The resolver of a TXT lookup: it reads no hosts file.
///
/// The table of the system hosts file answers address and PTR questions only (`hosts.rs`
/// `lookup_static_host` of `hickory-resolver` 0.26.3), never a TXT question, so no answer of this
/// resolver can come from it, and the whole file that its builder would read and parse is read
/// for nothing. Both realm lookups (`dns_default_realm`, `txt_for_host`) build it.
///
/// # Errors
///
/// The errors of [`dns_resolver_with_hosts`].
pub(crate) fn txt_resolver(server: Option<(IpAddr, u16)>) -> Result<TokioResolver, Error> {
    dns_resolver_with_hosts(server, ResolveHosts::Never)
}

/// The resolver of the discovery of servers (URI and SRV records and the targets they name): it
/// reads the system hosts file only with an explicit DNS server, and not on Windows.
///
/// The URI and SRV questions never consult the table. The targets are resolved through the
/// resolver (`lookup_ip`, which does consult it) only with an explicit server
/// (`srv_targets::resolve` is given `dns_server.is_some()`): with the system resolver the
/// targets are kept as endpoint hosts and looked up when contacted, so no address lookup can
/// happen through this resolver and no hosts file is read. With an explicit server the file is read
/// first, as [`crate::client::transport::Tokio::with_dns_server`] documents, except on Windows,
/// where the targets are resolved by DNS alone: the builder of `hickory-resolver` takes the path
/// of the file there from the `SystemRoot` variable and panics without it.
///
/// # Errors
///
/// The errors of [`dns_resolver_with_hosts`].
pub(crate) fn locate_resolver(server: Option<(IpAddr, u16)>) -> Result<TokioResolver, Error> {
    // `ResolveHosts::Auto` makes `ResolverBuilder::build` read the machine's hosts file
    // (`resolver.rs:565-567` of `hickory-resolver` 0.26.3), and on Windows the path comes from
    // `std::env::var_os("SystemRoot").expect(..)` (`hosts.rs:229-235`): a process whose
    // environment has no `SystemRoot` panics in the build, before `unwrap_or_default` could turn
    // an error into an empty table. `Never` builds the empty table and reads nothing. The crate
    // does not read the variable itself (the ambient-read gate), nor read the file with its own
    // reader here.
    let use_hosts_file = if server.is_some() && !cfg!(windows) {
        ResolveHosts::Auto
    } else {
        ResolveHosts::Never
    };
    dns_resolver_with_hosts(server, use_hosts_file)
}

/// Build the DNS resolver using the explicitly selected server, if any, with `use_hosts_file` as
/// the use of the system hosts file.
///
/// The builder reads and parses the whole file, with no bound, unless `use_hosts_file` is
/// [`ResolveHosts::Never`]: a block list of 5.5 MB costs about 300 MB of memory and, in a debug
/// build, over three seconds per build (measured in a private namespace). Every resolver of this
/// crate says what it needs: [`txt_resolver`], [`locate_resolver`] and the resolver of
/// `expand`, which reads the file itself, bounded. The read that [`locate_resolver`] keeps with
/// an explicit server (on Unix; on Windows it reads none) is a decision, not an oversight: the
/// target addresses of the records are looked up through the resolver, and the file answers
/// before DNS, as `getaddrinfo` does. The read is unbounded by decision of the owner (2026-12-20).
///
/// # Errors
///
/// Returns [`Error::DnsResolverConfig`] when the system resolver cannot be built (the system
/// resolver reads `/etc/resolv.conf` on Unix systems other than Apple's and Android, the System
/// Configuration store on Apple systems, the active network's link properties on Android, and on
/// Windows the adapters plus the computer's search list and domain, and cannot be built when that
/// configuration cannot be read, when the file lists no name server or the store has no list of
/// name servers or lists one that is no IP address, or when the last `search` or `domain` directive
/// of the file, a search domain of the store or the computer's search list or domain on Windows
/// holds a name that the resolver refuses as a DNS name). With an explicit `server` it never fails:
/// the resolver is built from the address and port (`ResolverBuilder::build` of `hickory-resolver`
/// 0.26.3 has a fallible step only with its `__tls` feature, which this crate does not enable), and
/// a value that is no address is refused earlier, by
/// [`crate::client::transport::Tokio::with_dns_server`].
pub(crate) fn dns_resolver_with_hosts(
    server: Option<(IpAddr, u16)>,
    use_hosts_file: ResolveHosts,
) -> Result<TokioResolver, Error> {
    #[cfg(test)]
    built::record(server.is_some(), use_hosts_file);
    let (config, mut options) = match server {
        Some((ip, port)) => {
            let mut udp = ConnectionConfig::udp();
            udp.port = port;
            let mut tcp = ConnectionConfig::tcp();
            tcp.port = port;

            let mut config = ResolverConfig::default();
            config.name_servers = vec![NameServerConfig::new(ip, true, vec![udp, tcp])];
            (config, ResolverOpts::default())
        }
        None => system_config()?,
    };
    options.use_hosts_file = use_hosts_file;
    let mut builder =
        TokioResolver::builder_with_config(config, runtime::TokioRuntimeProvider::default());
    *builder.options_mut() = options;
    builder
        .build()
        .map_err(|source| Error::DnsResolverConfig(source.to_string()))
}

/// The machine's DNS configuration and the options it sets, which the system resolver is built
/// from.
///
/// This is what the system builder of `hickory-resolver` 0.26.3 reads: `Resolver::builder`
/// (`resolver.rs:112-117`, on every target where it exists: Unix and Windows) calls
/// `system_conf::read_system_conf`, builds with that configuration (`builder_with_config`) and
/// sets those options, and so does the caller here. Reading the configuration apart from the
/// builder lets a test compare the whole of it with the dependency's own read. Under test, the
/// configuration and the options that a test stands in for (`system_stand_in`) replace the read.
///
/// # Errors
///
/// Returns [`Error::DnsResolverConfig`] when the configuration cannot be read, with the text of
/// the error that `Resolver::builder` would return.
fn system_config() -> Result<(ResolverConfig, ResolverOpts), Error> {
    #[cfg(test)]
    if let Some(read) = system_stand_in::current() {
        return Ok(read);
    }
    system_conf::read_system_conf().map_err(|source| Error::DnsResolverConfig(net_text(source)))
}

/// The text of `source` as a [`NetError`].
///
/// `Resolver::builder` of `hickory-resolver` 0.26.3 converts the error of `read_system_conf` into
/// a `NetError` with `?`: that error is a `NetError` on the Unix systems other than Apple's and
/// Android (`system_conf/unix.rs`) and a `ProtoError` on the others, which the conversion prefixes
/// with `protocol error: `.
fn net_text<E>(source: E) -> String
where
    NetError: From<E>,
{
    NetError::from(source).to_string()
}

/// The configuration that a test stands in for the system's DNS configuration.
///
/// The system resolver reads the machine's DNS configuration and cannot be built where that
/// configuration cannot be read or is refused (`dns_resolver_with_hosts` says when). The tests
/// that pin the OPTIONS of a resolver of the system arm are not about the machine's name servers,
/// so each stands in a one-server configuration ([`StandIn::serving`]) for the system's, and builds
/// the same resolver with the same options on every machine (FU-TST-P81). The configuration is per
/// thread, and `libtest` gives every test its own thread (measured with the toolchain 1.100.0,
/// `--test-threads=1` included), so no test sees what another set; the drop of the stand-in clears
/// it. A test that sets none builds the machine's resolver.
#[cfg(test)]
pub(crate) mod system_stand_in {
    use core::{cell::RefCell, net::SocketAddr};

    use hickory_resolver::config::{
        ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts,
    };

    std::thread_local! {
        /// The configuration and the options that stand for the system's on this thread.
        static CONFIG: RefCell<Option<(ResolverConfig, ResolverOpts)>> =
            const { RefCell::new(None) };
    }

    /// The system configuration of this thread until it is dropped: one name server.
    #[must_use]
    pub(crate) struct StandIn;

    impl StandIn {
        /// A stand-in whose one name server is `server`, over UDP and TCP, with the default
        /// options of the resolver (`ResolverOpts::default()`): those that a configuration file
        /// that sets `options edns0` and no other option gives (one that sets no option gives
        /// `edns0` false).
        ///
        /// Nothing is sent to it unless the test asks a question.
        pub(crate) fn serving(server: SocketAddr) -> Self {
            Self::serving_with(server, ResolverOpts::default())
        }

        /// A stand-in whose one name server is `server`, over UDP and TCP, with `options` as the
        /// options that the configuration sets.
        pub(crate) fn serving_with(server: SocketAddr, options: ResolverOpts) -> Self {
            let mut udp = ConnectionConfig::udp();
            udp.port = server.port();
            let mut tcp = ConnectionConfig::tcp();
            tcp.port = server.port();
            let mut config = ResolverConfig::default();
            config.name_servers = vec![NameServerConfig::new(server.ip(), true, vec![udp, tcp])];
            CONFIG.with(|cell| *cell.borrow_mut() = Some((config, options)));
            Self
        }
    }

    impl Drop for StandIn {
        fn drop(&mut self) {
            CONFIG.with(|cell| *cell.borrow_mut() = None);
        }
    }

    /// The configuration and the options that stand for the system's on this thread, if a test
    /// set them.
    pub(super) fn current() -> Option<(ResolverConfig, ResolverOpts)> {
        CONFIG.with(|cell| cell.borrow().clone())
    }
}

/// The resolvers that this thread asked for, in the order asked, as `(explicit server, hosts
/// file use)`, for the tests that pin which resolver a call site builds.
///
/// A resolver builder of this crate takes its choice of the hosts file from its caller, so the
/// call site, not the builder, decides it; the helper tests of [`txt_resolver`] and
/// [`locate_resolver`] pin the helpers and cannot see which one a site uses. The record is made
/// when the resolver is asked for, before the build, so a failing build is recorded too.
/// The record is per thread, and `libtest` gives every test its own thread (measured with the
/// toolchain 1.100.0, `--test-threads=1` included), so no test sees what another left; a test that
/// reads the record still clears it first ([`built::take`]) and asserts the whole of it, as a cheap
/// guard.
#[cfg(test)]
pub(crate) mod built {
    use core::cell::RefCell;

    use hickory_resolver::config::ResolveHosts;

    std::thread_local! {
        /// The resolvers asked for on this thread since the last [`take`].
        static ASKED: RefCell<Vec<(bool, ResolveHosts)>> = const { RefCell::new(Vec::new()) };
    }

    /// Record one resolver.
    pub(super) fn record(explicit_server: bool, use_hosts_file: ResolveHosts) {
        ASKED.with(|asked| asked.borrow_mut().push((explicit_server, use_hosts_file)));
    }

    /// The resolvers asked for on this thread since the last call, which are then forgotten.
    pub(crate) fn take() -> Vec<(bool, ResolveHosts)> {
        ASKED.with(RefCell::take)
    }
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
/// reason than finding no record, or when the generic name forms no DNS name
/// ([`owner_name`]; no question is sent).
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
    use core::{
        error::Error,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use hickory_resolver::{
        TokioResolver,
        config::{ResolveHosts, ResolverOpts},
        net::NetError,
        proto::{ProtoError, rr::Name},
        system_conf,
    };

    use super::{
        dns_resolver_with_hosts, locate_resolver, net_text, owner_name, system_config,
        system_stand_in::{self, StandIn},
        txt_resolver,
    };
    use crate::error::Client as ClientError;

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

    /// The two ways to name a DNS server: the system's and an explicit one.
    const SERVERS: [Option<(IpAddr, u16)>; 2] =
        [None, Some((IpAddr::V4(Ipv4Addr::LOCALHOST), 5300))];

    /// The stand-in for the system's DNS configuration of the tests below, whose subject is the
    /// options of the resolver and not the machine's name servers.
    fn system() -> StandIn {
        StandIn::serving(SocketAddr::from((Ipv4Addr::LOCALHOST, 5300)))
    }

    /// FU-DSC-P60: the resolver of a TXT lookup reads no hosts file.
    ///
    /// The builder of the resolver reads and parses the whole system hosts file, with no bound,
    /// unless its options say `Never`, and the table answers address and PTR questions only: a
    /// TXT question never consults it. Both realm lookups (`dns_default_realm`, `txt_for_host`)
    /// build this resolver, with either way to name the server.
    #[test]
    fn the_resolver_of_a_txt_lookup_reads_no_hosts_file() -> Result<(), Box<dyn Error>> {
        let _system = system();
        for server in SERVERS {
            assert_eq!(
                txt_resolver(server)?.options().use_hosts_file,
                ResolveHosts::Never,
                "{server:?}"
            );
        }
        Ok(())
    }

    /// FU-DSC-P60: the resolver of the discovery of servers reads the hosts file only where it
    /// resolves the targets of the records, which is with an explicit DNS server.
    ///
    /// The URI and SRV questions never consult the table. The targets are looked up with
    /// `lookup_ip`, which does, only when a server is named: with the system resolver the
    /// targets are kept as endpoint hosts (`srv_targets::resolve`), so no address lookup can
    /// happen through the resolver and no hosts file is read. Windows reads none with either way to
    /// name the server: see the test below.
    #[cfg(unix)]
    #[test]
    fn the_resolver_of_the_discovery_of_servers_reads_the_hosts_file_only_to_resolve_targets()
    -> Result<(), Box<dyn Error>> {
        let _system = system();
        for (server, expected) in SERVERS
            .into_iter()
            .zip([ResolveHosts::Never, ResolveHosts::Auto])
        {
            assert_eq!(
                locate_resolver(server)?.options().use_hosts_file,
                expected,
                "{server:?}"
            );
        }
        Ok(())
    }

    /// FU-DSC-P66: on Windows the resolver of the discovery of servers reads no hosts file, with
    /// either way to name the DNS server.
    ///
    /// The resolver builder of `hickory-resolver` 0.26.3 reads the machine's hosts file for
    /// `Auto` and `Always`, and on Windows takes its path from the `SystemRoot` variable by an
    /// `expect`, which panics where the variable is unset (`hosts.rs:229-235`, called at
    /// `resolver.rs:565-567` before `unwrap_or_default` could make an empty table). `Never`
    /// builds the empty table and reads no hosts file.
    #[cfg(windows)]
    #[test]
    fn the_resolver_of_the_discovery_of_servers_reads_no_hosts_file_on_windows()
    -> Result<(), Box<dyn Error>> {
        let _system = system();
        for server in SERVERS {
            assert_eq!(
                locate_resolver(server)?.options().use_hosts_file,
                ResolveHosts::Never,
                "{server:?}"
            );
        }
        Ok(())
    }

    /// FU-TST-P91 (C30-U2-07), FU-TST-P101 (C30-U4-04): with no stand-in set, the system resolver
    /// is built from the dependency's own read of the machine's configuration, the whole of it, on
    /// every machine.
    ///
    /// Each test above sets a stand-in ([`system`]) so that it builds the same resolver wherever it
    /// runs, and none of them reaches the production line of `system_config`: the call of
    /// `system_conf::read_system_conf` and the mapping of its error. A mutant that fails every
    /// discovery with the system resolver survived the whole tree (FU-TST-P91). A comparison of
    /// four options (`ndots`, `timeout`, `attempts`, `edns0`) did not see a configuration that
    /// ignores the machine's where the machine's options are the defaults, as those of the stub
    /// file of systemd-resolved are (`options edns0 trust-ad`, FU-TST-P101). This test compares the
    /// whole configuration and every option (their `Debug` text: the name servers, the search list
    /// and the domain too) with the dependency's own read, which is the read that
    /// `Resolver::builder` makes, so that it holds on a machine whose configuration can be read and
    /// on one whose cannot (a missing, empty or nameserver-less `/etc/resolv.conf`, a last `search`
    /// directive with an entry that the resolver refuses): both are `Ok` with the same text, or
    /// both are `Err` and the `DnsResolverConfig` of ours holds the text of the error of
    /// `TokioResolver::builder_tokio`. The stand-in is a thread-local, empty on a test's own thread
    /// (`libtest` gives every test a thread of its own, measured with the toolchain 1.100.0,
    /// `--test-threads=1` included), so a stand-in that leaked into production (one name server,
    /// 127.0.0.1 port 5300 in these tests) would be seen here on every machine whose configuration
    /// is not that one server with the default options and no search list or domain.
    ///
    /// FU-TST-P102 (C30-U3-01, C30-U4-01): the comparison of the read does not see what the
    /// builder does with it, and the explicit-server arm passes the default options, under which a
    /// builder that keeps only the use of the hosts file changes nothing. Where the read is `Ok`,
    /// this test also builds the system resolver for each use of the hosts file of `HOSTS_USES`
    /// and compares the options of the resolver it gets (their `Debug` text) with the
    /// options read, with that use of the hosts file. On a machine whose configuration sets the
    /// options that the defaults hold, that comparison sees nothing either: the test below stands
    /// in options that differ from the defaults.
    ///
    /// On Windows and on macOS the two reads read the same system source within one test (the
    /// adapters and the registry, the System Configuration store: `system_conf/windows.rs` and
    /// `apple.rs` of `hickory-resolver` 0.26.3), so the comparison holds there too, but what a
    /// hosted runner's source holds is not observable here.
    #[test]
    fn the_system_builder_without_a_stand_in_is_the_dependencys_own() -> Result<(), Box<dyn Error>>
    {
        assert!(
            system_stand_in::current().is_none(),
            "a stand-in is set on the thread of a test that has set none"
        );
        let ours = system_config()
            .map(|read| format!("{read:?}"))
            .map_err(|error| {
                if let ClientError::DnsResolverConfig(text) = error {
                    text
                } else {
                    "an error of another variant than DnsResolverConfig".to_owned()
                }
            });
        let machine = system_conf::read_system_conf();
        let theirs = match &machine {
            Ok(read) => Ok(format!("{read:?}")),
            Err(_unreadable) => Err(TokioResolver::builder_tokio().err().map_or_else(
                || "builder_tokio succeeded where read_system_conf failed".to_owned(),
                |source| source.to_string(),
            )),
        };
        if ours != theirs {
            return Err(format!(
                "the system configuration is not the dependency's own: {ours:?} against {theirs:?}"
            )
            .into());
        }
        if let Ok((_config, options)) = machine {
            for &hosts in HOSTS_USES {
                assert_eq!(
                    format!("{:?}", dns_resolver_with_hosts(None, hosts)?.options()),
                    with_hosts(options.clone(), hosts),
                    "{hosts:?}"
                );
            }
        }
        Ok(())
    }

    /// The uses of the hosts file that the tests build the system resolver with.
    ///
    /// Every call site asks the system resolver for `Never` (`txt_resolver`, `locate_resolver`
    /// without a server, `expand_resolver` of `discovery::hostname`); `Auto` is the use that
    /// `locate_resolver` asks for with an explicit server, off Windows, and is built here too, so
    /// that a builder that sets `Never` whatever use it is given fails the test below (on Windows
    /// the builder takes the path of the hosts file for `Auto` from `SystemRoot` and panics without
    /// it).
    const HOSTS_USES: &[ResolveHosts] = if cfg!(windows) {
        &[ResolveHosts::Never]
    } else {
        &[ResolveHosts::Never, ResolveHosts::Auto]
    };

    /// The `Debug` text of `options` with `hosts` as the use of the hosts file.
    fn with_hosts(mut options: ResolverOpts, hosts: ResolveHosts) -> String {
        options.use_hosts_file = hosts;
        format!("{options:?}")
    }

    /// FU-TST-P102 (C30-U3-01, C30-U4-01): the system resolver takes every option that the system
    /// configuration sets, with the use of the hosts file that its caller passes, on every
    /// machine.
    ///
    /// The stand-in's options differ from the defaults in each option that the Unix reader of
    /// `hickory-resolver` 0.26.3 takes from `/etc/resolv.conf` (`ndots`, `timeout`, `attempts`,
    /// `edns0`: `system_conf/unix.rs`) and in the use of the hosts file, so a builder that drops
    /// any of them, or keeps only the use of the hosts file, fails here whatever the machine's
    /// configuration sets.
    #[test]
    fn the_system_resolver_takes_the_options_of_the_system_configuration()
    -> Result<(), Box<dyn Error>> {
        let mut options = ResolverOpts::default();
        options.ndots = 4;
        options.timeout = Duration::from_secs(1);
        options.attempts = 1;
        options.edns0 = !options.edns0;
        options.use_hosts_file = ResolveHosts::Always;
        let defaults = ResolverOpts::default();
        assert!(
            options.ndots != defaults.ndots
                && options.timeout != defaults.timeout
                && options.attempts != defaults.attempts
                && options.edns0 != defaults.edns0,
            "an option of the stand-in is the default: {options:?}"
        );
        let _system = StandIn::serving_with(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 5300)),
            options.clone(),
        );
        for &hosts in HOSTS_USES {
            assert_eq!(
                format!("{:?}", dns_resolver_with_hosts(None, hosts)?.options()),
                with_hosts(options.clone(), hosts),
                "{hosts:?}"
            );
        }
        Ok(())
    }

    /// FU-TST-P101 (C30-U4-04): the text of an error of the system configuration is the text of
    /// the error that `Resolver::builder` returns.
    ///
    /// The differential above reaches the error only on a machine whose configuration cannot be
    /// read, so where it can be read no other test reaches the conversion (a mutant of it survived
    /// the whole lib binary on such a machine); it is pinned here for both types that
    /// `read_system_conf` of `hickory-resolver` 0.26.3 returns: a `ProtoError` (Windows, Apple
    /// systems, Android) becomes the `Proto` variant of `NetError`, as the `?` of
    /// `Resolver::builder` makes it, and a `NetError` (the other Unix systems) stays as it is.
    #[test]
    fn the_text_of_an_unreadable_system_configuration_is_the_builders_own() {
        assert_eq!(
            net_text(ProtoError::from("no name servers in the store")),
            NetError::Proto(ProtoError::from("no name servers in the store")).to_string()
        );
        assert_eq!(
            net_text(NetError::from("no nameservers found in config")),
            NetError::from("no nameservers found in config").to_string()
        );
    }
}
