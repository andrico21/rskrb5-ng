//! Ordered SRV target address resolution.

use hickory_resolver::proto::rr;

use super::{
    Error, KdcEndpoint, KdcEndpointSource, KdcProtocol, TokioResolver, resolve_dns_endpoint_host,
};

/// The target of an SRV or URI record.
pub(crate) struct Target {
    /// The host text: the endpoint host kept when targets are not resolved, and
    /// the name of a URI target.
    pub text: String,
    /// The DNS name an SRV record carries, looked up as it is: its text form
    /// would read back as another name for a label of raw bytes. `None` for a URI
    /// target, whose name is formed from `text`.
    pub name: Option<rr::Name>,
}

impl Target {
    /// The target of an SRV record named `name`.
    ///
    /// The text is the wire text of the name without the dot that roots it: a punycode label
    /// stays as it is and a byte that is not a host-name byte is escaped, as MIT reads the
    /// name (`ns_name_uncompress`, `src/lib/krb5/os/dnsglue.c:232-246`) before it hands the
    /// text to `getaddrinfo`, which refuses such a host. The resolver's `Display` decodes a
    /// punycode label to Unicode, which no zone holds.
    pub(crate) fn of_srv(name: &rr::Name) -> Self {
        let wire = name.to_ascii();
        Self {
            text: wire.strip_suffix('.').unwrap_or(&wire).to_owned(),
            name: Some(name.clone()),
        }
    }
}

/// What the lookup of one target's addresses gave.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum HostLookup {
    /// The addresses, as text, of a target that has some (an IP literal is its own).
    Addresses(Vec<String>),
    /// The name was asked and has no address data.
    NoRecords,
    /// The text forms no DNS name, so no question was sent.
    NoName,
}

/// One SRV answer before its targets are resolved.
pub(crate) struct SrvAnswer {
    /// The answer held at least one record, a root one included.
    pub published: bool,
    /// A record named the root target, which stands for no service.
    pub root: bool,
    /// `(priority, weight, target, port)` of the non-root records in service order.
    pub records: Vec<(u16, u16, Target, u16)>,
}

/// The endpoints of an SRV set and the targets that gave none.
pub(crate) struct Resolved {
    /// Endpoints in service order.
    pub endpoints: Vec<KdcEndpoint>,
    /// One `target <name>: <reason>` entry for each target skipped because it
    /// has no address data (it was asked) or forms no DNS name (it was not).
    pub failures: Vec<String>,
}

impl Resolved {
    /// The endpoints, or the failure of a set none of whose targets resolved.
    ///
    /// A set without records is not a failure: it gives no endpoints and no
    /// error.
    ///
    /// # Errors
    /// Returns [`Error::KdcEndpointFailures`], one entry for the set, when no
    /// endpoint resulted and at least one target was skipped.
    pub(crate) fn endpoints_or_failures(
        self,
        realm: &str,
        protocol: KdcProtocol,
    ) -> Result<Vec<KdcEndpoint>, Error> {
        if self.endpoints.is_empty() && !self.failures.is_empty() {
            return Err(Error::KdcEndpointFailures {
                realm: realm.to_owned(),
                protocol,
                failures: vec![self.failures.join("; ")],
            });
        }
        Ok(self.endpoints)
    }
}

/// Resolve selected SRV targets while preserving their service order.
///
/// Only with `resolve_targets` (an explicit DNS server); otherwise each target
/// name is kept as the endpoint host and is looked up when it is contacted, so
/// the same record fails or is skipped per endpoint there. A target that
/// [`resolve_dns_endpoint_host`] gives no address, because it has no address
/// data ([`HostLookup::NoRecords`]) or forms no DNS name ([`HostLookup::NoName`]),
/// is skipped and reported in [`Resolved::failures`] with that reason; the
/// targets after it are still resolved.
///
/// # Errors
/// Returns the lookup error of a target whose lookup failed for another reason
/// than having no address data or forming no name.
///
/// # Cancel safety
/// cancel-safe: DNS lookups change no credential state.
pub(crate) async fn resolve(
    resolver: &TokioResolver,
    realm: &str,
    protocol: KdcProtocol,
    records: Vec<(u16, u16, Target, u16)>,
    resolve_targets: bool,
) -> Result<Resolved, Error> {
    let mut endpoints = Vec::with_capacity(records.len());
    let mut failures = Vec::new();
    for (_, _, target, port) in records {
        let hosts = if resolve_targets {
            match resolve_dns_endpoint_host(resolver, realm, protocol, &target).await? {
                HostLookup::Addresses(hosts) => hosts,
                HostLookup::NoRecords => {
                    failures.push(format!("target {}: no address records found", target.text));
                    continue;
                }
                HostLookup::NoName => {
                    failures.push(format!("target {}: forms no DNS name", target.text));
                    continue;
                }
            }
        } else {
            vec![target.text]
        };
        endpoints.extend(hosts.into_iter().map(|host| KdcEndpoint {
            protocol,
            host,
            port,
            source: KdcEndpointSource::DnsSrv,
            proxy: None,
        }));
    }
    Ok(Resolved {
        endpoints,
        failures,
    })
}

/// Empty successful SRV lookup handling.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::{
        error::Error as StdError,
        net::{IpAddr, Ipv4Addr},
    };

    use hickory_resolver::proto::rr::Name;

    use super::{Error, HostLookup, KdcProtocol, Target, TokioResolver, resolve};
    use crate::client::transport::{
        closed_port_tests::reserve_closed_tcp_port, locate_resolver, resolve_dns_endpoint_host,
    };

    /// A resolver that is never asked: it names an explicit server, so no machine file decides
    /// whether it can be built (FU-TST-P81).
    fn unused_resolver() -> Result<TokioResolver, Error> {
        locate_resolver(Some((IpAddr::V4(Ipv4Addr::LOCALHOST), 5300)))
    }

    /// No SRV answers means no endpoints, not a target resolution failure.
    #[tokio::test]
    async fn empty_srv_answers_preserve_empty_success() -> Result<(), Error> {
        let resolver = unused_resolver()?;
        let endpoints = resolve(&resolver, "TEST.GOKRB5", KdcProtocol::Tcp, vec![], false)
            .await?
            .endpoints_or_failures("TEST.GOKRB5", KdcProtocol::Tcp)?;
        assert!(
            endpoints.is_empty(),
            "empty answers must yield no endpoints"
        );
        Ok(())
    }

    /// A URI target that forms no DNS name is `NoName`, not the `NoRecords` of a name that was
    /// asked, and an IP literal is its own address; none of these sends a question.
    ///
    /// FU-DSC-P46, FU-DSC-P52: a text that holds a backslash forms no DNS name, whatever follows
    /// it (the end of the text, a digit, a dot, another backslash). The resolver is bound to a
    /// closed loopback port, so a question that is wrongly sent ends in a failure and not in an
    /// answer from the network.
    #[tokio::test]
    async fn a_target_that_forms_no_name_is_told_from_an_address() -> Result<(), Box<dyn StdError>>
    {
        let port = reserve_closed_tcp_port()?;
        let resolver = locate_resolver(Some((IpAddr::V4(Ipv4Addr::LOCALHOST), port)))?;
        for (text, expected) in [
            ("a..b", HostLookup::NoName),
            ("a\u{1}b.example", HostLookup::NoName),
            ("a\\", HostLookup::NoName),
            ("host.example\\", HostLookup::NoName),
            ("a\\1", HostLookup::NoName),
            ("a\\12", HostLookup::NoName),
            ("a\\\\", HostLookup::NoName),
            ("a\\123", HostLookup::NoName),
            ("a\\400", HostLookup::NoName),
            ("a\\8", HostLookup::NoName),
            ("host\\.example", HostLookup::NoName),
            ("*", HostLookup::NoName),
            ("*.example", HostLookup::NoName),
            ("*kdc.example", HostLookup::NoName),
            ("a.*.example", HostLookup::NoName),
            ("kdc\u{3002}example", HostLookup::NoName),
            ("\u{ff0e}", HostLookup::NoName),
            ("a\u{ff61}b.example", HostLookup::NoName),
            (".", HostLookup::NoName),
            ("", HostLookup::NoName),
            (
                "127.0.0.1",
                HostLookup::Addresses(vec!["127.0.0.1".to_owned()]),
            ),
        ] {
            let target = Target {
                text: text.to_owned(),
                name: None,
            };
            let found =
                resolve_dns_endpoint_host(&resolver, "TEST.GOKRB5", KdcProtocol::Tcp, &target)
                    .await?;
            assert_eq!(found, expected, "{text:?}");
        }
        Ok(())
    }

    /// FU-DSC-P42: the text kept for an SRV target is the wire text of its name.
    ///
    /// A punycode label stays as it is (the resolver's `Display` decodes it to Unicode, a name no
    /// zone holds), a byte that is not a host-name byte is escaped, and only the one dot that
    /// roots the name is cut, so the root is the empty text.
    #[test]
    fn an_srv_target_text_is_the_wire_form_of_its_name() -> Result<(), Box<dyn StdError>> {
        let dotted_last = Name::from_labels([b"x".as_slice(), b"a."])?;
        for (name, expected) in [
            (
                Name::from_ascii("xn--hst-sna.example.")?,
                "xn--hst-sna.example",
            ),
            (
                Name::from_ascii("xn--bcher-kva.example.")?,
                "xn--bcher-kva.example",
            ),
            (Name::from_ascii("kdc.example.")?, "kdc.example"),
            (
                Name::from_labels([b"h\xc3\xa9st".as_slice(), b"example"])?,
                "h\\303\\251st.example",
            ),
            (dotted_last, "x.a\\."),
            (Name::root(), ""),
            (Name::from_labels([b".".as_slice()])?, "\\."),
        ] {
            assert_eq!(Target::of_srv(&name).text, expected);
        }
        Ok(())
    }

    /// FU-DSC-P42: where the targets are not resolved the endpoint host is the text of the target.
    ///
    /// The system resolver arm of the discovery passes `false`; the contact then looks the host up
    /// like any host name. No question is asked, so the resolver is the unused one.
    #[tokio::test]
    async fn the_system_resolver_arm_keeps_the_target_text() -> Result<(), Box<dyn StdError>> {
        let resolver = unused_resolver()?;
        let name = Name::from_ascii("xn--hst-sna.example.")?;
        let records = vec![(0, 0, Target::of_srv(&name), 88)];
        let set = resolve(&resolver, "TEST.GOKRB5", KdcProtocol::Tcp, records, false).await?;
        let hosts: Vec<&str> = set
            .endpoints
            .iter()
            .map(|endpoint| endpoint.host.as_str())
            .collect();
        assert_eq!(hosts, ["xn--hst-sna.example"]);
        assert_eq!(set.failures, Vec::<String>::new());
        Ok(())
    }
}
