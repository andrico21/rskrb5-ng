//! Server location: registered locators, the profile, DNS URI records, DNS SRV records.
//!
//! The order is MIT's `locate_server` (`src/lib/krb5/os/locate_kdc.c:819-836`):
//! locator modules, then the profile, then (when the list is still empty and
//! `dns_lookup_kdc` is on) DNS URI records when `dns_uri_lookup` is on, then DNS SRV
//! records. The built-in steps never authenticate a server: the reply keys do.

use hickory_resolver::TokioResolver;

use crate::{
    client::transport::{KdcEndpoint, KdcEndpointSource, KdcProtocol, Tokio, srv_targets},
    config::{Config, restrictions},
    discovery::{records, uri},
    error::{Client as Error, Config as ConfigError},
    extensions::{LocateRequest, LocateService, LocateTransport, Registry, ServerAddress},
    transport::proxy::Url,
};

/// The kind of server to locate (MIT `locate_service_type`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EndpointRole {
    /// Any KDC: `kdc`, `_kerberos`, port 88.
    Kdc,
    /// A primary KDC: `primary_kdc` (then `master_kdc`), URI records flagged `m`,
    /// `_kerberos-master`, port 88.
    PrimaryKdc,
    /// The administration server: `admin_server`, `_kerberos-adm`, port 749. TCP only
    /// (MIT `no_udp`): a UDP or `Auto` request is answered with TCP endpoints, at every stage.
    Kadmin,
    /// The password-change server: `kpasswd_server`, `_kpasswd`, port 464.
    Kpasswd,
}

impl EndpointRole {
    /// The service label of this role's DNS URI records and, except for the
    /// primary KDC, of its SRV records.
    #[must_use]
    #[inline]
    pub const fn service(self) -> &'static str {
        match self {
            Self::Kdc | Self::PrimaryKdc => "_kerberos",
            Self::Kadmin => "_kerberos-adm",
            Self::Kpasswd => "_kpasswd",
        }
    }

    /// The service label of this role's SRV records (MIT `dns_locate_server_srv`,
    /// `locate_kdc.c:756-790`).
    #[must_use]
    #[inline]
    pub const fn srv_service(self) -> &'static str {
        match self {
            Self::PrimaryKdc => "_kerberos-master",
            Self::Kdc | Self::Kadmin | Self::Kpasswd => self.service(),
        }
    }

    /// The port of a server named without one.
    #[must_use]
    #[inline]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Kdc | Self::PrimaryKdc => 88,
            Self::Kadmin => 749,
            Self::Kpasswd => 464,
        }
    }

    /// The matching extension-interface service.
    const fn locate_service(self) -> LocateService {
        match self {
            Self::Kdc => LocateService::Kdc,
            Self::PrimaryKdc => LocateService::PrimaryKdc,
            Self::Kadmin => LocateService::Kadmin,
            Self::Kpasswd => LocateService::Kpasswd,
        }
    }
}

/// The site of `realm`, the `sitename` relation of its `[realms]` entry.
#[must_use]
#[inline]
pub fn sitename<'config>(config: &'config Config, realm: &str) -> Option<&'config str> {
    use crate::config::section_values::Value;
    match config.realm(realm)?.relations.get("sitename")? {
        Value::Text(name) | Value::Choice(name) => {
            Some(name.as_str()).filter(|text| !text.is_empty())
        }
        Value::List(names) => names
            .last()
            .map(String::as_str)
            .filter(|text| !text.is_empty()),
        Value::Boolean(_) | Value::Locations(_) => None,
    }
}

/// Locates the servers of a realm.
///
/// Built with [`Tokio::locator`]; it uses that transport's DNS server selection.
#[derive(Clone, Debug)]
pub struct ServerLocator<'config> {
    /// The transport whose DNS server is used.
    transport: Tokio,
    /// The profile.
    config: &'config Config,
}

/// The endpoints a registered locator named for `transport`.
fn endpoints(addresses: Vec<ServerAddress>, transport: LocateTransport) -> Vec<KdcEndpoint> {
    let protocol = match transport {
        LocateTransport::Udp => KdcProtocol::Udp,
        LocateTransport::Tcp => KdcProtocol::Tcp,
    };
    addresses
        .into_iter()
        .map(|address| KdcEndpoint {
            protocol,
            host: address.host,
            port: address.port,
            source: KdcEndpointSource::Provider,
            proxy: None,
        })
        .collect()
}

impl<'config> ServerLocator<'config> {
    /// A locator over `config` that asks DNS through `transport`.
    pub(crate) const fn new(transport: Tokio, config: &'config Config) -> Self {
        Self { transport, config }
    }

    /// The servers of `role` for `realm`, in the order to try them.
    ///
    /// The locators registered in `registry` are asked first, as MIT asks its locator
    /// modules before the profile; `None` skips that step. An empty list means that no step knows a server. For
    /// [`EndpointRole::Kpasswd`] the profile and DNS steps are those of
    /// [`Tokio::discover_kpasswd_servers`], and `registry` is the one asked for the `kadmin`
    /// locators of its administrative stage as well. For [`EndpointRole::Kadmin`] `protocol` is
    /// ignored: every stage answers with TCP endpoints.
    ///
    /// # Security
    ///
    /// DNS only says where to send the request; it authenticates nothing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] for a refused configuration or an unknown
    /// realm that no step knows, [`Error::Locate`] for a registered locator
    /// that fails or answers malformed data, [`Error::InvalidKdcEndpoint`] for a
    /// malformed profile entry, and the DNS errors of [`Tokio::discover_kdcs`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it only reads `config`, the registry and DNS.
    #[inline]
    pub async fn locate(
        &self,
        registry: Option<&Registry>,
        realm: &str,
        role: EndpointRole,
        protocol: KdcProtocol,
    ) -> Result<Vec<KdcEndpoint>, Error> {
        restrictions::config(self.config)?;
        if realm.is_empty() {
            return Err(ConfigError::NoRealm(String::new()).into());
        }
        // MIT asks for the administration server with `no_udp` (`changepw.c:69-70`,
        // `locate_kdc.c:858`), at every stage; the password role is asked without it
        // (`changepw.c:66-67`) and the KDC roles never are.
        let wire = if role == EndpointRole::Kadmin {
            KdcProtocol::Tcp
        } else {
            protocol
        };
        if let Some(found) = Self::provided(registry, realm, role, wire)? {
            return Ok(found);
        }
        if role == EndpointRole::Kpasswd {
            return self
                .transport
                .discover_kpasswd_servers_in(registry, self.config, realm, wire)
                .await;
        }
        if let Some(found) = self.configured(realm, role, wire)? {
            return Ok(found);
        }
        if self.config.libdefaults.dns_lookup_kdc.is_enabled() {
            return Box::pin(self.dns(realm, role, wire)).await;
        }
        Ok(Vec::new())
    }

    /// The first registered locator's servers: for [`KdcProtocol::Auto`] its UDP
    /// servers, then the TCP servers of that same locator (MIT `module_locate_server`:
    /// a locator that declined UDP is not asked for TCP).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Locate`] for a locator that fails or answers malformed data.
    pub(crate) fn provided(
        registry: Option<&Registry>,
        realm: &str,
        role: EndpointRole,
        protocol: KdcProtocol,
    ) -> Result<Option<Vec<KdcEndpoint>>, Error> {
        let Some(providers) = registry else {
            return Ok(None);
        };
        let ask = |transport| LocateRequest::new(realm, role.locate_service(), transport);
        let located = |source| Error::Locate(Box::new(source));
        let first = match protocol {
            KdcProtocol::Tcp => LocateTransport::Tcp,
            KdcProtocol::Udp | KdcProtocol::Auto => LocateTransport::Udp,
        };
        let Some((id, answered)) = providers.locate_first(&ask(first)).map_err(located)? else {
            return Ok(None);
        };
        let mut found = endpoints(answered, first);
        if protocol == KdcProtocol::Auto
            && let Some(tcp) = providers
                .locate_from(id, &ask(LocateTransport::Tcp))
                .map_err(located)?
        {
            found.extend(endpoints(tcp, LocateTransport::Tcp));
        }
        Ok(Some(found))
    }

    /// The profile's servers of `role`, `None` when the realm lists none.
    ///
    /// An `https://` entry is a KDC proxy endpoint; a UDP-only request skips it, as
    /// MIT's UDP-only strategy skips HTTPS entries (`sendto_kdc.c:819-823`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidKdcEndpoint`] for a malformed entry.
    fn configured(
        &self,
        realm: &str,
        role: EndpointRole,
        protocol: KdcProtocol,
    ) -> Result<Option<Vec<KdcEndpoint>>, Error> {
        let Some(entry) = self.config.realm(realm) else {
            return Ok(None);
        };
        let values = match role {
            EndpointRole::Kdc => &entry.kdc,
            EndpointRole::PrimaryKdc => &entry.primary_kdc,
            EndpointRole::Kadmin => &entry.admin_server,
            EndpointRole::Kpasswd => return Ok(None),
        };
        if values.is_empty() {
            return Ok(None);
        }
        let mut found = Vec::with_capacity(values.len());
        for value in values {
            let endpoint =
                KdcEndpoint::configured_with_default_port(protocol, value, role.default_port())?;
            if !(protocol == KdcProtocol::Udp && endpoint.proxy.is_some()) {
                found.push(endpoint);
            }
        }
        Ok(Some(found))
    }

    /// DNS URI records, then DNS SRV records.
    ///
    /// # Errors
    ///
    /// The DNS errors of [`Tokio::discover_kdcs`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: DNS lookups change no state.
    async fn dns(
        &self,
        realm: &str,
        role: EndpointRole,
        protocol: KdcProtocol,
    ) -> Result<Vec<KdcEndpoint>, Error> {
        let found = uri_servers(&self.transport, self.config, realm, role, protocol).await?;
        if !found.is_empty() {
            return Ok(found);
        }
        self.transport
            .discover_srv_endpoints(
                role.srv_service(),
                realm,
                protocol,
                sitename(self.config, realm),
            )
            .await
    }
}

/// The servers of `role` that DNS URI records name, `[]` when `dns_uri_lookup` is off.
///
/// # Errors
///
/// Returns [`Error::DnsResolverConfig`] when the system resolver cannot be built (only with
/// `dns_uri_lookup`), [`Error::DnsSrvLookup`] for the lookup of the generic URI name, and the
/// errors of resolving its targets.
///
/// # Cancel safety
///
/// cancel-safe: DNS lookups change no state.
pub(crate) async fn uri_servers(
    transport: &Tokio,
    config: &Config,
    realm: &str,
    role: EndpointRole,
    protocol: KdcProtocol,
) -> Result<Vec<KdcEndpoint>, Error> {
    if !config.libdefaults.dns_uri_lookup.is_enabled() {
        return Ok(Vec::new());
    }
    let (resolver, resolve_targets) = transport.discovery_resolver()?;
    let found = records::uri_records(
        &resolver,
        (role.service(), sitename(config, realm), realm),
        protocol,
    )
    .await?;
    let targets = uri_targets(&found, role, protocol);
    resolve_uri_targets(&resolver, (realm, protocol), targets, resolve_targets).await
}

/// The endpoints a set of URI record targets names for `role`.
///
/// A record is skipped when its target does not parse (MIT `parse_uri_fields`),
/// when its transport is not the requested one (`Auto` accepts both datagrams and
/// streams; an MS-KKDCP record counts as a stream, and its target must be an
/// `https://` URL, MIT `locate_kdc.c:683-690`) and, for
/// [`EndpointRole::PrimaryKdc`], when it lacks the `m` flag. Targets that are not
/// literals are kept as names, or resolved by `resolve` (then a name that has no
/// address or forms no DNS name is skipped, see
/// [`srv_targets::resolve`]); a proxy URL is kept as it is, because TLS verifies
/// its host name.
fn uri_targets(
    records: &[(u16, Vec<u8>)],
    role: EndpointRole,
    protocol: KdcProtocol,
) -> Vec<UriTarget> {
    records
        .iter()
        .filter_map(|(_, bytes)| uri::parse(bytes))
        .filter(|target| role != EndpointRole::PrimaryKdc || target.primary)
        .filter_map(|target| {
            let wire = match target.transport {
                uri::Transport::Udp => KdcProtocol::Udp,
                uri::Transport::Tcp | uri::Transport::Kkdcp => KdcProtocol::Tcp,
            };
            if protocol != KdcProtocol::Auto && protocol != wire {
                return None;
            }
            if target.transport == uri::Transport::Kkdcp {
                return Url::parse(&target.spec)
                    .ok()
                    .flatten()
                    .map(UriTarget::Proxy);
            }
            let (host, port) = uri::host_port(&target.spec, role.default_port())?;
            Some(UriTarget::Direct(wire, host, port))
        })
        .collect()
}

/// One usable URI record target.
enum UriTarget {
    /// A UDP or TCP server: protocol, host, port.
    Direct(KdcProtocol, String, u16),
    /// An MS-KKDCP proxy.
    Proxy(Url),
}

/// Resolve the targets of URI records as SRV targets are resolved: the skip rule
/// of [`srv_targets::resolve`] applies to each.
///
/// # Errors
///
/// Returns the error of [`srv_targets::resolve`], and
/// [`Error::KdcEndpointFailures`] when no endpoint resulted and a target was
/// skipped.
///
/// # Cancel safety
///
/// cancel-safe: DNS lookups change no state.
async fn resolve_uri_targets(
    resolver: &TokioResolver,
    (realm, protocol): (&str, KdcProtocol),
    targets: Vec<UriTarget>,
    resolve_names: bool,
) -> Result<Vec<KdcEndpoint>, Error> {
    let mut endpoints = Vec::new();
    let mut failures = Vec::new();
    for target in targets {
        let (wire, host, port) = match target {
            UriTarget::Direct(wire, host, port) => (wire, host, port),
            UriTarget::Proxy(url) => {
                endpoints.push(KdcEndpoint {
                    protocol: KdcProtocol::Tcp,
                    host: url.host().to_owned(),
                    port: url.port(),
                    source: KdcEndpointSource::DnsUri,
                    proxy: Some(url),
                });
                continue;
            }
        };
        let set = srv_targets::resolve(
            resolver,
            realm,
            wire,
            vec![(
                0,
                0,
                srv_targets::Target {
                    text: host,
                    name: None,
                },
                port,
            )],
            resolve_names,
        )
        .await?;
        failures.extend(set.failures);
        endpoints.extend(set.endpoints.into_iter().map(|endpoint| KdcEndpoint {
            source: KdcEndpointSource::DnsUri,
            ..endpoint
        }));
    }
    srv_targets::Resolved {
        endpoints,
        failures,
    }
    .endpoints_or_failures(realm, protocol)
}
