//! Tokio-backed KDC transport, endpoint discovery, and network exchanges.

use alloc::sync::Arc;
use core::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    time::Duration,
};

/// Service-specific TCP record length validation.
mod framing;

/// Validate a KDC TCP record mark before allocating its response body, and
/// return the record length it declares.
///
/// # Errors
/// Returns [`Error::TcpReservedBitSet`] for the RFC 4120 reserved high bit,
/// otherwise [`Error::TcpResponseTooLarge`] above `max` and
/// [`Error::EmptyKdcResponse`] for a zero-length record. This validator does
/// not apply to kpasswd framing.
#[inline]
pub fn kdc_tcp_record_length(header: [u8; 4], max: usize) -> Result<usize, Error> {
    framing::kdc_record_length(header, max)
}
/// The request budget and the transport timeout of one attempt.
#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[path = "transport/tests/budget.rs"]
mod budget_tests;
/// Loopback port numbers that the in-crate tests need refused.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod closed_port_tests;
/// DNS server literal boundary tests.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod dns_literal_tests;
/// `disable_encrypted_timestamp` on the raw configured AS route.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "transport/tests/encts.rs"]
mod encts_tests;
/// Trace events of the transport.
mod events;
/// The discovery with an explicit DNS server in a process without `SystemRoot` (Windows).
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "transport/tests/no_system_root.rs"]
mod no_system_root_tests;
/// MIT-shaped password transport for `KdcProtocol::Auto`.
mod password_auto;
/// Single-delivery password mutation transport.
mod password_delivery;
/// Configured password endpoint selection.
mod password_discovery;
/// DNS password-service fallback.
mod password_dns;
/// Password result consumption after a transport exchange.
mod password_result;
/// The primary-KDC retry of an initial login.
mod primary;
/// MS-KKDCP endpoints: the request through the KDC proxy transport.
mod proxied;
/// An `https://` admin server as the kpasswd fallback.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "transport/tests/proxy_admin.rs"]
mod proxy_admin_tests;
/// `https://` endpoints through a caller's KDC proxy transport.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "transport/tests/proxy.rs"]
mod proxy_tests;
/// Configured realm protocol preference.
mod realm_auto;
/// The caller's extension registry.
mod registered;
/// The resolver that each discovery call site builds.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "transport/tests/resolver_choice.rs"]
mod resolver_choice_tests;
/// Ordered SRV target address resolution.
pub(crate) mod srv_targets;
/// Bounded UDP socket primitives.
mod udp;
use framing::tcp_request_length;
#[cfg(test)]
use framing::validate_tcp_length;
use hickory_resolver::{TokioResolver, proto::rr};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpStream, ToSocketAddrs},
    time::{Instant, timeout_at},
};

use super::{
    AsRepSession, AsReq, BuiltAsReq, BuiltTgsReq, Error, KRB_ERR_RESPONSE_TOO_BIG, Password,
    Principal, ReferralTgsResult, TgsRepSession, TgsReq, build_s4u2proxy_req, build_s4u2self_req,
    build_tgt_renewal_req, build_ticket_renewal_req, keytab_initial_as_rep_session,
    keytab_initial_as_req, password_initial_as_rep_session, password_initial_as_req,
    preauth::{keytab_preauth_request, password_preauth_request},
    process_as_rep, process_tgs_rep,
    stepwise::{
        InitCreds, InitCredsOptions, NoResponder, TicketCreds, TicketOptions, drive_tokio,
        options::timestamp_permitted,
    },
    tgt_realm,
};
use crate::{
    client::kpasswd::{BuiltKpasswdRequest, DEFAULT_CLOCK_SKEW, RequestOptions},
    config::{
        Config,
        endpoint_text::{self, Entry},
        restrictions,
    },
    discovery::{
        locate::{EndpointRole, ServerLocator},
        realm::HostRealmResolver,
        records::{locate_resolver, lookup_name, owner_name},
    },
    error::Config as ConfigError,
    extensions::Registry,
    iana::error_code::KDC_ERR_SVC_UNAVAILABLE,
    kadmin,
    keytab::{EncryptionKey, Keytab},
    krb_error::decode as decode_krb_error,
    messages::secret_der::SecretDer,
    preauth::fast::Policy as FastPolicy,
    routing::RealmPath,
    trace::{Guard, TransportStep},
    transport::proxy::{KdcProxyTransport, Url},
};

/// Default timeout applied to each KDC exchange, and to each phase of the
/// built-in HTTP exchange.
#[cfg(feature = "tokio")]
pub(crate) const DEFAULT_KDC_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest span a deadline is set ahead (tokio's own bound for a timer, about 30 years):
/// a timeout beyond it is no deadline.
#[cfg(feature = "tokio")]
const FAR_FUTURE: Duration = Duration::from_hours(24 * 365 * 30);
/// Default maximum accepted TCP response body size, 16 MiB.
#[cfg(feature = "tokio")]
const DEFAULT_TCP_RESPONSE_LIMIT: usize = 16 * 1024 * 1024;
/// Largest UDP payload over IPv4: 65,535 minus the 8-byte UDP and 20-byte IP
/// headers.
#[cfg(feature = "tokio")]
const MAX_UDP_DATAGRAM: usize = 65_507;
/// Default maximum number of cross-realm referrals followed for one ticket.
#[cfg(feature = "tokio")]
const DEFAULT_MAX_REFERRALS: usize = 5;
/// Byte length of the RFC 4120 section 7.2.2 record mark prefixing each TCP message.
#[cfg(feature = "tokio")]
const TCP_RECORD_MARK_LEN: usize = 4;

/// The record `mark` followed by `request`, in one allocation sized for both.
///
/// The reserved capacity holds the whole frame and a `Vec` does not reallocate within its
/// capacity, so no earlier allocation keeps an unerased copy of `request`.
#[cfg(feature = "tokio")]
fn tcp_record_frame(mark: [u8; TCP_RECORD_MARK_LEN], request: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(TCP_RECORD_MARK_LEN.saturating_add(request.len()));
    frame.extend_from_slice(&mark);
    frame.extend_from_slice(request);
    frame
}

/// TCP length rules belong to the service, not to the underlying stream.
#[derive(Clone, Copy)]
enum TcpFraming {
    /// RFC 4120 reserves the high bit for KDC messages.
    Kdc,
    /// RFC 3244 uses its own unsigned length field.
    Kpasswd,
}

/// Wire protocol for Tokio transport operations.
#[cfg(feature = "tokio")]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum KdcProtocol {
    /// UDP: the request and the reply are one datagram each, with no length
    /// prefix (RFC 4120 for KDC messages, RFC 3244 for password changes).
    Udp,
    /// TCP: each message is preceded by its four-byte big-endian length (RFC
    /// 4120 section 7.2.2 for KDC messages, whose length's high bit is
    /// reserved; RFC 3244 for password changes).
    Tcp,
    /// gokrb5-style UDP/TCP fallback for KDC requests: UDP first to an explicit
    /// address ([`Tokio::send`]), and for a realm in the order that
    /// `udp_preference_limit` selects ([`Tokio::send_to_realm`]). Password
    /// changes follow MIT's `changepw.c` instead: one discovery for both
    /// protocols, then TCP first (every endpoint), then UDP (one datagram per
    /// endpoint, no retransmit) only after a definite TCP failure, whatever
    /// `udp_preference_limit` says. They never fail over once
    /// a request may have been delivered, so UDP is never tried after a TCP
    /// request that may have been delivered.
    Auto,
}

/// Where a [`KdcEndpoint`] came from.
#[cfg(feature = "tokio")]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum KdcEndpointSource {
    /// Built from a configured value by [`KdcEndpoint::configured`] or
    /// [`KdcEndpoint::configured_with_default_port`]; discovery uses them for the
    /// realm's configured KDCs and kpasswd servers.
    Config,
    /// Came from a DNS SRV record found by discovery (`_kerberos`, `_kpasswd`
    /// or `_kerberos-adm`).
    DnsSrv,
    /// Came from a DNS URI record (`krb5srv:` target) found by discovery.
    DnsUri,
    /// Came from a registered server locator.
    Provider,
}

/// One endpoint of a KDC or kpasswd server.
#[cfg(feature = "tokio")]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct KdcEndpoint {
    /// Wire protocol to use for this endpoint.
    pub protocol: KdcProtocol,
    /// Host name or IP literal.
    pub host: String,
    /// Kerberos service port.
    pub port: u16,
    /// Where this endpoint came from.
    pub source: KdcEndpointSource,
    /// The MS-KKDCP proxy URL of an `https://` server entry, `None` for a UDP or TCP
    /// endpoint. A proxy endpoint has `protocol` [`KdcProtocol::Tcp`] and the URL's
    /// `host` and `port`; its requests go as KDC-PROXY-MESSAGEs through the KDC
    /// proxy transport ([`Tokio::with_kdc_proxy`]).
    pub proxy: Option<Url>,
}

#[cfg(feature = "tokio")]
impl KdcEndpoint {
    /// Create a configured endpoint from a `host[:port]` value with default
    /// port 88, as [`Self::configured_with_default_port`] does.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::configured_with_default_port`].
    #[inline]
    pub fn configured(protocol: KdcProtocol, value: &str) -> Result<Self, Error> {
        Self::configured_with_default_port(protocol, value, 88)
    }

    /// Create a configured endpoint from a `host[:port]` value and default port, or
    /// a KDC proxy endpoint from an `https://` URL.
    ///
    /// `value` is trimmed with `str::trim` first (Unicode white space included, as every reader
    /// of a server entry trims it), so a padded `https://` value is a proxy URL as well (MIT
    /// compares the text from its first byte). A trimmed value that starts with `https://`
    /// (lower case, as MIT compares it) is an MS-KKDCP proxy URL (MIT
    /// `locate_kdc.c:216-231`), read by [`Url::parse`] with the default port 443 whatever
    /// `default_port` says; the endpoint has `protocol` [`KdcProtocol::Tcp`] whatever
    /// `protocol` says. Any other trimmed value is read in the first of these forms that fits:
    ///
    /// - a value that `core::net::Ipv6Addr` parses, with an optional `%zone`, is the host, with
    ///   `default_port` (so `fd00::1:88` is an IPv6 address); this form is checked first. A zone
    ///   is one name: it is not empty and holds no `%`, `:`, `[`, `]`, blank or ASCII control
    ///   character;
    /// - a value that starts with `[` takes the host from between that `[` and the first `]`
    ///   (an IPv6 address as above or a host name, which must not contain another `[`); after
    ///   that `]` it has either nothing (the port is `default_port`) or a `:` and the port;
    /// - when the text after the last `:` is one or more ASCII digits and the text before it is
    ///   a host name (see below, so it holds no `:`), they are the port and the host. An IPv6
    ///   address with a port needs brackets: an unbracketed `fe80::1%eth0:749` or
    ///   `::ffff:192.0.2.1:749` is refused as ambiguous, as MIT refuses it
    ///   (`k5_parse_host_string` ends a host at the first colon and reads the rest as the port,
    ///   `src/lib/krb5/krb/parse_host_string.c:98-108`);
    /// - a value without a `:` is the host, with `default_port`.
    ///
    /// The port is ASCII digits only, without a sign or blank. A host name is not empty, holds
    /// no ASCII blank or control character and no `:`, and does not start with white space (a
    /// bracketed host can: `[\u{a0}host]` is refused, as that white space is padding). A value
    /// of digits only is a port without a host, as MIT reads it. In a value that does not start
    /// with `[`, a `[` or `]` is an ordinary character.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidKdcEndpoint`] for a trimmed `value` that fits none of those
    /// forms: an empty one (or one of white space only); one of digits only; one that starts
    /// with `[` and has no `]`, has no host or another `[` between the `[` and the first `]`, or
    /// has text after that `]` that is not `:` and a port; one with a port that is not ASCII
    /// digits of a `u16`; one whose host is empty, holds a blank or an ASCII control character,
    /// or starts with white space; one with a `:` that is neither a port separator nor part of an
    /// IPv6 address (`host:`, `a:b:80`, `http://adm.example:8080/kpx`); and one that looks like
    /// an IPv6 address but is not one or has an empty or repeated zone (`:::`, `1::2::3`,
    /// `1:2:3:4:5:6:7:8:9`, `::1%`, `::1%%`, and `fe80::1%eth0:749`, an address with a port and
    /// no brackets). Returns [`Error::KdcProxy`] with
    /// [`crate::error::KdcProxy::InvalidUrl`] for an `https://` value that [`Url::parse`]
    /// refuses.
    #[inline]
    pub fn configured_with_default_port(
        protocol: KdcProtocol,
        value: &str,
        default_port: u16,
    ) -> Result<Self, Error> {
        if let Some(url) = Url::parse(value)? {
            return Ok(Self {
                protocol: KdcProtocol::Tcp,
                host: url.host().to_owned(),
                port: url.port(),
                source: KdcEndpointSource::Config,
                proxy: Some(url),
            });
        }
        let (host, port) = parse_kdc_endpoint(value, default_port)?;
        Ok(Self {
            protocol,
            host,
            port,
            source: KdcEndpointSource::Config,
            proxy: None,
        })
    }

    /// The proxy URL of a proxy endpoint, otherwise [`Self::authority`]: how
    /// failures and traces name the endpoint.
    #[must_use]
    #[inline]
    pub fn target(&self) -> String {
        self.proxy
            .as_ref()
            .map_or_else(|| self.authority(), ToString::to_string)
    }

    #[must_use]
    /// Return `host:port`, with the host in brackets (`[host]:port`) when it
    /// contains a `:` and does not start with `[`.
    #[inline]
    pub fn authority(&self) -> String {
        endpoint_text::authority(&self.host, self.port)
    }
}

/// The total time one request may take, set from `request_timeout`.
#[cfg(feature = "tokio")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Budget {
    /// The instant the request must be over.
    deadline: Instant,
    /// The configured total, reported when the budget ends the request.
    total: Duration,
}

/// Tokio-backed KDC and kpasswd transport, with endpoint discovery.
#[cfg(feature = "tokio")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tokio {
    /// Explicit DNS server for DNS discovery; otherwise use the system resolver.
    dns_server: Option<(IpAddr, u16)>,
    /// Timeout applied to each KDC exchange.
    timeout: Duration,
    /// Maximum accepted UDP response size; `None` takes the largest UDP payload of
    /// the peer's address family.
    udp_response_limit: Option<usize>,
    /// Maximum accepted TCP response body size.
    tcp_response_limit: usize,
    /// Locate only primary KDCs: the retry after a replica's failure.
    primary_only: bool,
    /// The total budget of the request in progress, none outside one.
    budget: Option<Budget>,
    /// The key under which the login in progress records the KDCs that answer.
    watch: Option<u64>,
    /// The transport of `https://` (MS-KKDCP) endpoints, if any.
    proxy: Option<proxied::Handle>,
    /// The caller's registry: its locators and host-realm mappers are asked first.
    registry: Option<registered::Shared>,
    /// Whether the TGS exchanges of service tickets are armored with FAST.
    tgs_fast: FastPolicy,
}

#[cfg(feature = "tokio")]
impl Default for Tokio {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "tokio")]
impl Tokio {
    #[must_use]
    /// Create a transport with the system resolver, a 5-second timeout, a UDP
    /// response limit of the largest UDP payload of the peer's address family
    /// (65,507 bytes over IPv4, 65,527 over IPv6) and a TCP response body limit
    /// of 16 MiB.
    #[inline]
    pub const fn new() -> Self {
        Self {
            dns_server: None,
            timeout: DEFAULT_KDC_TIMEOUT,
            udp_response_limit: None,
            tcp_response_limit: DEFAULT_TCP_RESPONSE_LIMIT,
            primary_only: false,
            budget: None,
            watch: None,
            proxy: proxied::Handle::builtin(),
            registry: None,
            tgs_fast: FastPolicy::Off,
        }
    }

    /// Armor the TGS requests of service-ticket acquisition with FAST under
    /// `policy` (RFC 6113 section 5.4.2); the default is [`FastPolicy::Off`].
    ///
    /// MIT armors every TGS request (`send_tgs.c:178`). This client does so only
    /// when asked, because the armored request differs from the plain one that
    /// every KDC without FAST accepts (Samba and Active Directory among them).
    /// The switch covers [`Self::get_service_ticket_with_referral_trace_limit`]
    /// and the host-based acquisitions that use it; renewals and S4U requests
    /// stay plain.
    ///
    /// # Security
    ///
    /// Under [`FastPolicy::Opportunistic`] a KDC that answers without FAST is
    /// served as plain RFC 4120, as MIT does, so an attacker who strips the
    /// armor downgrades the exchange to plain; [`FastPolicy::Required`] refuses
    /// such a reply with [`crate::error::Fast::Unarmored`] or
    /// [`crate::error::Fast::UnarmoredError`]. A reply that carries `PA-FX-FAST`
    /// and fails any check is an error under every policy.
    #[must_use]
    #[inline]
    pub const fn with_tgs_fast(mut self, policy: FastPolicy) -> Self {
        self.tgs_fast = policy;
        self
    }

    /// Ask the server locators and host-realm mappers of `registry` first on
    /// every exchange route of this transport: KDC requests, the primary-KDC
    /// retry, password changes, and the realm of a service host.
    ///
    /// Without this call no registered provider is asked. The registry's
    /// `[plugins]` controls come from the profile of each call.
    ///
    /// # Security
    ///
    /// Registered providers are trusted code: a locator decides where requests
    /// go and a mapper decides a service's realm. Their answers are bounded and
    /// validated ([`crate::extensions`]), and a failing provider stops the
    /// request instead of being skipped. An explicit service realm is never
    /// remapped.
    #[must_use]
    #[inline]
    pub fn with_registry(mut self, registry: Arc<Registry>) -> Self {
        self.registry = Some(registered::Shared::new(registry));
        self
    }

    /// The registry of [`Self::with_registry`], if any.
    pub(crate) fn registry(&self) -> Option<&Registry> {
        self.registry.as_ref().map(registered::Shared::get)
    }

    /// Send the requests for `https://` (MS-KKDCP) endpoints through `transport`.
    ///
    /// Without this call they go through the built-in rustls transport when the
    /// `kkdcp-rustls` feature is compiled in, and fail with
    /// [`crate::error::KdcProxy::Unavailable`] otherwise. A transport configured at
    /// run time can be made `'static` with `Box::leak` once at start-up.
    #[must_use]
    #[inline]
    pub const fn with_kdc_proxy(mut self, transport: &'static dyn KdcProxyTransport) -> Self {
        self.proxy = Some(proxied::Handle::new(transport));
        self
    }

    /// This transport with the total budget `total` for the request it is about to make.
    ///
    /// Zero is no budget (MIT `request_timeout = 0`). Under a budget that is already
    /// running the earlier deadline stays, so nested calls share one budget.
    pub(crate) fn with_request_budget(&self, total: Duration) -> Self {
        let mut this = self.clone();
        if total.is_zero() {
            return this;
        }
        let begun = Instant::now();
        let deadline = deadline_after(begun, total);
        if self
            .budget
            .is_none_or(|running| deadline < running.deadline)
        {
            this.budget = Some(Budget { deadline, total });
        }
        this
    }

    /// Run `operation` within the request budget, if there is one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TransportTimeout`] with the configured total when the
    /// budget ends first, and otherwise the error of `operation`.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe exactly when `operation` is.
    pub(crate) async fn within_budget<F, T>(&self, operation: F) -> Result<T, Error>
    where
        F: Future<Output = Result<T, Error>>,
    {
        match self.budget {
            None => operation.await,
            Some(budget) => timeout_at(budget.deadline, operation)
                .await
                .unwrap_or(Err(Error::TransportTimeout(budget.total))),
        }
    }

    /// The error that ends a request whose budget has run out, if it has.
    pub(crate) fn budget_exhausted(&self) -> Option<Error> {
        self.budget
            .filter(|budget| Instant::now() >= budget.deadline)
            .map(|budget| Error::TransportTimeout(budget.total))
    }

    /// This transport, reporting the KDCs that answer under the login `key`.
    pub(crate) fn with_watch(&self, key: u64) -> Self {
        Self {
            watch: Some(key),
            ..self.clone()
        }
    }

    /// This transport, locating primary KDCs only.
    pub(crate) fn with_primary_kdcs(&self) -> Self {
        Self {
            primary_only: true,
            ..self.clone()
        }
    }

    /// The explicit DNS server of [`Self::with_dns_server`], if any.
    pub(crate) const fn dns_server(&self) -> Option<(IpAddr, u16)> {
        self.dns_server
    }

    /// The resolver of the discovery of servers, and whether the targets of the records it
    /// finds are resolved through it.
    ///
    /// The one place that derives both from the DNS server of [`Self::with_dns_server`], so that
    /// no site pairs the resolver of one choice with the flag of the other: with an explicit
    /// server the targets are resolved through the resolver ([`locate_resolver`] then reads the
    /// hosts file where it can), with the system resolver they are kept as endpoint hosts and
    /// looked up when contacted. The URI lookup, the SRV lookup and the two lookups of the
    /// password service take the pair from here.
    ///
    /// # Errors
    ///
    /// The errors of [`locate_resolver`].
    pub(crate) fn discovery_resolver(&self) -> Result<(TokioResolver, bool), Error> {
        Ok((locate_resolver(self.dns_server)?, self.dns_server.is_some()))
    }

    /// A host-to-realm resolver over `config` that asks DNS through this transport.
    #[must_use]
    #[inline]
    pub fn host_realms<'config>(&self, config: &'config Config) -> HostRealmResolver<'config> {
        HostRealmResolver::new(self.clone(), config)
    }

    /// A server locator over `config` that asks DNS through this transport.
    ///
    /// Pass a registry to [`ServerLocator::locate`] to ask its locators first; the
    /// exchange methods of this transport ask the registry of
    /// [`Self::with_registry`].
    #[must_use]
    #[inline]
    pub fn locator<'config>(&self, config: &'config Config) -> ServerLocator<'config> {
        ServerLocator::new(self.clone(), config)
    }

    #[must_use]
    /// Override the timeout applied to each KDC exchange.
    ///
    /// Password mutations deliberately use separate preparation and send/reply
    /// budgets, each of this duration, so one attempt can take up to twice it.
    /// With [`KdcProtocol::Auto`] and an explicit address the name is also
    /// resolved under a budget of its own and a definite TCP failure can be
    /// followed by a UDP attempt, so a call can take up to four times it.
    ///
    /// The profile's `request_timeout` is a separate, total budget: a call that
    /// takes a configuration ends with [`Error::TransportTimeout`] carrying that
    /// total once DNS lookups, connects, retries and the wait for the reply have
    /// used it up, whatever this timeout says. Zero (the default) is no budget.
    /// A kpasswd request whose budget ends after it was sent is
    /// [`Error::KpasswdOutcomeUnknown`], as for this timeout.
    ///
    /// A timeout of about 30 years or more, [`Duration::MAX`] included, is no timeout.
    #[inline]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Select an explicit DNS server using an IP literal and optional port.
    ///
    /// `value` is trimmed with `str::trim`; an empty result selects the system
    /// resolver. Otherwise a value that parses as a `core::net::SocketAddr`
    /// (IPv4 `address:port`, IPv6 `[address]:port`, for example
    /// `[fd00::1]:5353`) gives the server's address and port, and a value that
    /// parses as a `core::net::IpAddr` gives its address with port 53. An
    /// explicit IPv6 port therefore requires brackets: bare `fd00::1:5353` is an
    /// IPv6 address using port 53, and `[fd00::1]` without a port is refused.
    /// A zone id (`%`, as in `[fe80::1%2]:5353`) is refused: the resolver's
    /// server address has no scope field, so it cannot be honoured, and
    /// dropping it would query a different link-local peer. The port is ASCII
    /// digits only, the rule of [`KdcEndpoint::configured`] too.
    ///
    /// The server is used for DNS discovery and for the lookups of host-name canonicalization
    /// ([`CanonicalizationPolicy`](crate::discovery::hostname::CanonicalizationPolicy)); configured
    /// host names and the host names of explicit addresses are resolved by the system in either
    /// mode. With the system resolver (the default) discovery and canonicalization ask the system's
    /// name servers. The mode decides when the target names of DNS SRV records are
    /// resolved. With an explicit server, discovery also resolves each target
    /// name with it (an IP literal target is kept as it is) and the endpoints carry the addresses
    /// found: a target that does not resolve gives no endpoint, and the discovery errors
    /// documented for a record set none of whose targets resolves arise only in
    /// this mode. With the system resolver,
    /// discovery keeps the target names as endpoint hosts, and each name is
    /// looked up like any host name when its endpoint is contacted: a name that
    /// does not resolve then fails that endpoint before anything is sent to it,
    /// the call goes on to the next endpoint as it does after any failure before
    /// a request is sent, and [`Error::KdcEndpointFailures`] lists it as that
    /// endpoint's entry when it reports that pass.
    ///
    /// With an explicit server the resolver of the discovery of servers reads the system hosts file
    /// first, whole and WITHOUT a size bound (a 5.5 MB block list costs about 300 MB of memory and,
    /// in a release build, about 1 s per resolver build); with the system resolver it reads no
    /// hosts file; on Windows the explicit-server resolver reads no hosts file. Host-name
    /// canonicalization reads the file with either, up to 16 MiB.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DnsResolverConfig`] when the trimmed `value` is not empty
    /// and has a zone id or parses as neither a `core::net::SocketAddr` nor a
    /// `core::net::IpAddr`.
    #[inline]
    pub fn with_dns_server(mut self, value: &str) -> Result<Self, Error> {
        self.dns_server = if value.trim().is_empty() {
            None
        } else {
            Some(parse_dns_server(value).map_err(Error::DnsResolverConfig)?)
        };
        Ok(self)
    }

    #[must_use]
    /// Override the maximum accepted UDP response size, for both address families.
    #[inline]
    pub const fn with_udp_response_limit(mut self, udp_response_limit: usize) -> Self {
        self.udp_response_limit = Some(udp_response_limit);
        self
    }

    #[must_use]
    /// Override the maximum accepted TCP response body size.
    #[inline]
    pub const fn with_tcp_response_limit(mut self, tcp_response_limit: usize) -> Self {
        self.tcp_response_limit = tcp_response_limit;
        self
    }

    /// Send an encoded KDC request over UDP.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UdpRequestTooLarge`] when `request` is longer than 65,507
    /// bytes (the largest UDP payload over IPv4), [`Error::UdpResponseTooLarge`]
    /// when a reply exceeds the configured receive cap (including Windows
    /// WSAEMSGSIZE), [`Error::Io`] when the address lookup or the socket fails,
    /// [`Error::TransportTimeout`] when the exchange exceeds the transport
    /// timeout, and [`Error::EmptyKdcResponse`] for an empty reply.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future closes any socket it opened and abandons the request, which the
    /// caller can send again.
    #[inline]
    pub async fn send_udp<A>(&self, addr: A, request: &[u8]) -> Result<Vec<u8>, Error>
    where
        A: ToSocketAddrs,
    {
        if request.len() > MAX_UDP_DATAGRAM {
            return Err(Error::UdpRequestTooLarge {
                actual: request.len(),
                limit: MAX_UDP_DATAGRAM,
            });
        }

        self.with_transport_timeout(async {
            let socket = udp::connect(addr).await?;
            let limit = udp::reply_limit(&socket, self.udp_response_limit)?;
            let _: usize = socket.send(request).await?;
            udp::receive(&socket, limit).await
        })
        .await
        .and_then(non_empty_kdc_response)
    }

    /// Send an encoded KDC request over RFC 4120 TCP framing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the address lookup, the connection or the
    /// stream fails,
    /// [`Error::TcpReservedBitSet`] when the reply record's reserved high bit is set,
    /// [`Error::TransportTimeout`] when the exchange exceeds the transport
    /// timeout, [`Error::TcpRequestTooLarge`] or [`Error::TcpResponseTooLarge`]
    /// when a message exceeds its limit, and [`Error::EmptyKdcResponse`] for an
    /// empty reply.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future closes any socket it opened and abandons the request, which the
    /// caller can send again.
    #[inline]
    pub async fn send_tcp<A>(&self, addr: A, request: &[u8]) -> Result<Vec<u8>, Error>
    where
        A: ToSocketAddrs,
    {
        self.send_tcp_pinned(addr, request)
            .await
            .map(|(response, _)| response)
    }

    /// Perform a TCP exchange and keep the stream open for a follow-up request.
    ///
    /// RFC 4120 section 7.2.2 permits the KDC to leave the stream open when it
    /// expects a follow-up, which lets a two-phase AS exchange avoid a second
    /// connect.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the address lookup, the connection or the
    /// stream fails,
    /// [`Error::TransportTimeout`] when the exchange exceeds the transport
    /// timeout, and the framing errors of [`Self::exchange_tcp`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future closes any socket it opened and abandons the request, which the
    /// caller can send again.
    async fn send_tcp_pinned<A>(
        &self,
        addr: A,
        request: &[u8],
    ) -> Result<(Vec<u8>, TcpStream), Error>
    where
        A: ToSocketAddrs,
    {
        self.with_transport_timeout(async {
            let mut stream = Self::connect_tcp(addr).await?;
            let response = self.exchange_tcp(&mut stream, request).await?;
            Ok((response, stream))
        })
        .await
    }

    /// Open a KDC stream with Nagle disabled.
    ///
    /// Applies no timeout of its own; callers wrap this in
    /// [`Self::with_transport_timeout`] together with the exchanges they intend
    /// to perform, so one logical request keeps one timeout budget.
    /// Password mutation is the exception: connection preparation and the
    /// send/reply phase each receive the full timeout, so one attempt can take
    /// up to twice it; `password_delivery::send` states the bound for a whole
    /// call. Post-send expiry is outcome-unknown.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the connection or `TCP_NODELAY` cannot be
    /// set up.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: dropping the future drops the half-open socket and changes no
    /// state.
    async fn connect_tcp<A>(addr: A) -> Result<TcpStream, Error>
    where
        A: ToSocketAddrs,
    {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    /// Perform one RFC 4120 framed request/response exchange on an open stream.
    ///
    /// The record mark and the request body are written as a single segment:
    /// splitting them leaves the body waiting on the peer's delayed-ACK timer
    /// before Nagle will release it. Applies no timeout of its own; see
    /// [`Self::connect_tcp`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::TcpRequestTooLarge`] when `request` does not fit a record
    /// mark, [`Error::Io`] when the stream fails, [`Error::TcpReservedBitSet`]
    /// when the reply record's reserved high bit is set,
    /// [`Error::TcpResponseTooLarge`] when the reply exceeds the configured
    /// limit, and [`Error::EmptyKdcResponse`] for an empty reply.
    ///
    /// # Cancel safety
    ///
    /// NOT cancel-safe for `stream`: dropping the future mid-exchange can leave a
    /// partial record written to or unread from the stream. Discard the stream
    /// then instead of reusing it.
    async fn exchange_tcp(&self, stream: &mut TcpStream, request: &[u8]) -> Result<Vec<u8>, Error> {
        self.exchange_tcp_framed(stream, request, TcpFraming::Kdc)
            .await
    }

    /// Exchange one bounded TCP record using the service's length rules.
    ///
    /// The record built from `request` is erased when this function returns or
    /// its future is dropped.
    ///
    /// # Errors
    /// Returns I/O, length, reserved-bit or empty-response errors.
    ///
    /// # Cancel safety
    /// NOT cancel-safe for the stream: discard it after a cancelled exchange.
    async fn exchange_tcp_framed(
        &self,
        stream: &mut TcpStream,
        request: &[u8],
        framing: TcpFraming,
    ) -> Result<Vec<u8>, Error> {
        let request_len = tcp_request_length(request.len(), framing)?;
        // Nothing that can fail runs between filling the frame and handing it to its owner.
        let framed = SecretDer::new(
            tcp_record_frame(request_len.to_be_bytes(), request),
            "tcp request frame",
        );
        stream.write_all(&framed).await?;

        let mut header = [0; TCP_RECORD_MARK_LEN];
        let _: usize = stream.read_exact(&mut header).await?;
        let response_len_usize =
            framing::response_length(header, framing, self.tcp_response_limit)?;

        let mut response = vec![0; response_len_usize];
        let _: usize = stream.read_exact(&mut response).await?;
        non_empty_kdc_response(response)
    }

    /// Send an encoded KDC request and keep a TCP stream open for a follow-up.
    ///
    /// Returns no stream for [`KdcProtocol::Udp`], which has none. For
    /// [`KdcProtocol::Auto`] a stream exists exactly when the request fell back
    /// to TCP, so a follow-up reuses the connection that answered instead of
    /// probing UDP again and opening a second connection.
    ///
    /// # Errors
    ///
    /// Returns the errors of the transport that carried the request: those of
    /// [`Self::send_udp`] for [`KdcProtocol::Udp`], and those of the TCP exchange
    /// for [`KdcProtocol::Tcp`] and for an [`KdcProtocol::Auto`] fallback.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future closes any socket it opened and abandons the request, which the
    /// caller can send again.
    async fn send_pinned<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        request: &[u8],
    ) -> Result<(Vec<u8>, Option<TcpStream>), Error>
    where
        A: ToSocketAddrs + Clone,
    {
        match protocol {
            KdcProtocol::Tcp => self
                .send_tcp_pinned(addr, request)
                .await
                .map(|(response, stream)| (response, Some(stream))),
            KdcProtocol::Udp => self
                .send_udp(addr, request)
                .await
                .map(|response| (response, None)),
            KdcProtocol::Auto => match self.send_udp(addr.clone(), request).await {
                Ok(response) if kdc_error_code(&response) == Some(KRB_ERR_RESPONSE_TOO_BIG) => self
                    .send_tcp_pinned(addr, request)
                    .await
                    .map(|(tcp_response, stream)| (tcp_response, Some(stream))),
                Ok(response) => Ok((response, None)),
                Err(_) => self
                    .send_tcp_pinned(addr, request)
                    .await
                    .map(|(response, stream)| (response, Some(stream))),
            },
        }
    }

    /// Send a follow-up request on a stream pinned by an earlier exchange.
    ///
    /// Returns `Ok(None)` when there is no pinned stream, or when the exchange on
    /// it fails with an I/O error, as when the KDC closed it: RFC 4120 section
    /// 7.2.2 permits the KDC to close the stream at any time after a response
    /// and requires that closure not be treated as fatal, so the caller retries
    /// on a fresh connection. Protocol errors would recur on a new connection,
    /// so they propagate instead of spending another round trip.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TransportTimeout`] when the follow-up exceeds the
    /// transport timeout, and the framing errors of [`Self::exchange_tcp`]; an
    /// I/O error, a closed stream among them, is `Ok(None)` instead.
    ///
    /// # Cancel safety
    ///
    /// NOT cancel-safe for the pinned stream: dropping the future mid-exchange can leave a
    /// partial record written to or unread from the stream. Discard the stream
    /// then instead of reusing it.
    pub(super) async fn send_follow_up(
        &self,
        pinned: Option<&mut TcpStream>,
        request: &[u8],
    ) -> Result<Option<Vec<u8>>, Error> {
        let Some(stream) = pinned else {
            return Ok(None);
        };
        match self
            .with_transport_timeout(self.exchange_tcp(stream, request))
            .await
        {
            Ok(response) => Ok(Some(response)),
            Err(Error::Io(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Send an encoded KDC request over the selected protocol.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::send_udp`] for [`KdcProtocol::Udp`] and of
    /// [`Self::send_tcp`] for [`KdcProtocol::Tcp`]. [`KdcProtocol::Auto`] retries
    /// over TCP after a failed or `KRB_ERR_RESPONSE_TOO_BIG` UDP attempt and
    /// returns the TCP errors.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future closes any socket it opened and abandons the request, which the
    /// caller can send again.
    #[inline]
    pub async fn send<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        request: &[u8],
    ) -> Result<Vec<u8>, Error>
    where
        A: ToSocketAddrs + Clone,
    {
        match protocol {
            KdcProtocol::Udp => self.send_udp(addr, request).await,
            KdcProtocol::Tcp => self.send_tcp(addr, request).await,
            KdcProtocol::Auto => {
                let udp = self.send_udp(addr.clone(), request).await;
                match udp {
                    Ok(response) if kdc_error_code(&response) == Some(KRB_ERR_RESPONSE_TOO_BIG) => {
                        self.send_tcp(addr, request).await
                    }
                    Ok(response) => Ok(response),
                    Err(_) => self.send_tcp(addr, request).await,
                }
            }
        }
    }

    /// Discover KDC endpoints for a realm using `krb5.conf` semantics.
    ///
    /// Configured `[realms]` KDCs are preferred. DNS is asked only when no KDCs
    /// are configured and `dns_lookup_kdc = true`: URI records first when
    /// `dns_uri_lookup = true`, then SRV records, each under the realm's
    /// `sitename` first when it has one (see [`ServerLocator`]).
    /// Whole-configuration restrictions are admitted before endpoint selection or DNS.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] for an unsupported or malformed configuration restriction,
    /// [`Error::InvalidKdcEndpoint`] for a malformed configured KDC
    /// entry, [`Error::DnsResolverConfig`] or [`Error::DnsSrvLookup`] when DNS
    /// discovery fails, [`Error::DnsServiceUnavailable`] for a lone root SRV target,
    /// [`Error::NoKdcEndpoints`] when the realm is configured
    /// without KDCs or DNS finds none, and a configuration error when the realm is
    /// unknown and DNS lookup is disabled.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and only reads `config` and DNS. Dropping
    /// the future abandons the lookup and changes no state.
    #[inline]
    pub async fn discover_kdcs(
        &self,
        config: &Config,
        realm: &str,
        protocol: KdcProtocol,
    ) -> Result<Vec<KdcEndpoint>, Error> {
        let this = self.with_request_budget(config.libdefaults.request_timeout);
        let role = if this.primary_only {
            EndpointRole::PrimaryKdc
        } else {
            EndpointRole::Kdc
        };
        let endpoints = this
            .within_budget(Box::pin(this.locator(config).locate(
                this.registry(),
                realm,
                role,
                protocol,
            )))
            .await?;
        events::located(realm, protocol, endpoints.len());
        if !endpoints.is_empty() {
            return Ok(endpoints);
        }
        if config.realm(realm).is_some() || config.libdefaults.dns_lookup_kdc.is_enabled() {
            Err(Error::NoKdcEndpoints {
                realm: realm.to_owned(),
                protocol,
            })
        } else {
            Err(ConfigError::NoRealm(realm.to_owned()).into())
        }
    }

    /// Discover kpasswd endpoints for a realm.
    ///
    /// The stages follow MIT `changepw.c:60-85`: a configured `kpasswd_server`;
    /// DNS `_kpasswd` records, only with `dns_lookup_kdc = true` (URI records
    /// first when `dns_uri_lookup = true`); then, when those found nothing, the
    /// administration servers on port 464: the registered `kadmin` locators, the
    /// realm's `admin_server` and DNS `_kerberos-adm`. It discovers for the one
    /// `protocol` given; [`Self::send_to_kpasswd_realm`] with
    /// [`KdcProtocol::Auto`] discovers once for both protocols instead. An explicit
    /// [`KdcProtocol::Tcp`] (or `Udp`) asks only the `_kpasswd._tcp` (`._udp`) set
    /// before the administrative stage: that is a crate extension, since MIT has
    /// no explicit transport for a password change; `changepw.c:66-85` locates the
    /// servers for both transports and tries TCP first.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] for an unsupported or malformed configuration
    /// restriction, [`Error::InvalidKdcEndpoint`] for a malformed server entry,
    /// [`Error::DnsServiceUnavailable`] for a root SRV target,
    /// [`Error::KdcEndpointFailures`] when, with [`Self::with_dns_server`], the
    /// published `_kpasswd` set of the protocol has no target that resolves (the
    /// system resolver keeps target names, see there), [`Error::DnsResolverConfig`],
    /// [`Error::DnsSrvLookup`] or [`Error::NoKdcEndpoints`] when DNS SRV
    /// discovery fails or finds nothing, and a configuration error when no
    /// kpasswd server can be derived from the realm's configuration.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and only reads `config` and DNS. Dropping
    /// the future abandons the lookup and changes no state.
    #[inline]
    pub async fn discover_kpasswd_servers(
        &self,
        config: &Config,
        realm: &str,
        protocol: KdcProtocol,
    ) -> Result<Vec<KdcEndpoint>, Error> {
        self.discover_kpasswd_servers_in(self.registry(), config, realm, protocol)
            .await
    }

    /// [`Self::discover_kpasswd_servers`] with the `kadmin` locators of `registry` rather
    /// than those of this transport's registry.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::discover_kpasswd_servers`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and only reads `config`, `registry` and DNS.
    pub(crate) async fn discover_kpasswd_servers_in(
        &self,
        registry: Option<&Registry>,
        config: &Config,
        realm: &str,
        protocol: KdcProtocol,
    ) -> Result<Vec<KdcEndpoint>, Error> {
        let this = self.with_request_budget(config.libdefaults.request_timeout);
        let endpoints = this
            .within_budget(Box::pin(password_discovery::discover(
                &this, registry, config, realm, protocol,
            )))
            .await?;
        events::located(realm, protocol, endpoints.len());
        Ok(endpoints)
    }

    /// Send an encoded request to the first reachable KDC discovered from config.
    ///
    /// # Errors
    ///
    /// Returns the discovery errors of [`Self::discover_kdcs`],
    /// [`Error::NoKdcEndpoints`] when no endpoint is available, and
    /// [`Error::KdcEndpointFailures`] when every endpoint fails.
    /// [`KdcProtocol::Auto`] tries UDP first when the request is no longer than
    /// the effective `udp_preference_limit` (1465 when the setting is negative,
    /// otherwise the setting capped at 32700) and TCP first otherwise, retries
    /// over the other protocol after a failure of the first (or, from UDP, after
    /// `KRB_ERR_RESPONSE_TOO_BIG`) and returns the errors of that retry only:
    /// [`Error::KdcEndpointFailures`], [`Error::NoKdcEndpoints`] and
    /// [`Error::DnsSrvLookup`] then carry the protocol of the second pass (`Tcp`
    /// after UDP first, `Udp` after TCP first), and `failures` lists only its
    /// endpoints; the first pass's errors are dropped.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future closes any socket it opened and abandons the request, which the
    /// caller can send again.
    #[inline]
    pub async fn send_to_realm(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        realm: &str,
        request: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.send_to_realm_pinned(config, protocol, realm, request)
            .await
            .map(|(response, _)| response)
    }

    /// Send to a realm's KDC and keep a TCP stream open for a follow-up request.
    ///
    /// Discovery runs once here rather than once per request, so a two-phase AS
    /// exchange no longer repeats the DNS SRV lookup.
    ///
    /// # Errors
    ///
    /// Returns the discovery errors of [`Self::discover_kdcs`] and the errors of
    /// [`Self::send_to_endpoints_pinned`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future closes any socket it opened and abandons the request, which the
    /// caller can send again.
    pub(super) async fn send_to_realm_pinned(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        realm: &str,
        request: &[u8],
    ) -> Result<(Vec<u8>, Option<TcpStream>), Error> {
        let this = self.with_request_budget(config.libdefaults.request_timeout);
        this.within_budget(async {
            if protocol == KdcProtocol::Auto {
                return this.send_to_realm_auto(config, realm, request).await;
            }
            let endpoints = this.discover_kdcs(config, realm, protocol).await?;
            this.send_to_endpoints_pinned((config, realm), protocol, endpoints, request)
                .await
        })
        .await
    }

    /// Send to password endpoints with RFC 3244 framing.
    ///
    /// # Errors
    /// Returns endpoint failures when no exchange succeeds.
    ///
    /// # Cancel safety
    /// NOT cancel-safe: a delivered password request may already have committed.
    async fn send_to_password_endpoints(
        &self,
        destination: (&Config, &str),
        protocol: KdcProtocol,
        endpoints: Vec<KdcEndpoint>,
        request: &[u8],
    ) -> Result<Vec<u8>, Error> {
        password_delivery::send_to_endpoints(self, destination, protocol, endpoints, request).await
    }

    /// Send one password mutation, reporting uncertainty after possible delivery.
    ///
    /// An uncertain outcome returns immediately; the mutation is never retried.
    ///
    /// # Errors
    /// Returns preparation errors before a send, or `KpasswdOutcomeUnknown` afterward.
    ///
    /// # Cancel safety
    /// NOT cancel-safe: a cancelled send or reply wait may already have committed.
    async fn send_password_once<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        request: &[u8],
    ) -> Result<Vec<u8>, Error>
    where
        A: ToSocketAddrs,
    {
        password_delivery::send(self, protocol, addr, request).await
    }

    /// Send to configured KDC endpoints using KDC framing.
    ///
    /// # Errors
    /// Returns discovery errors or failures from all endpoints.
    ///
    /// # Cancel safety
    /// cancel-safe: no client state is changed and sockets close on cancellation.
    async fn send_to_realm_explicit(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        realm: &str,
        request: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let endpoints = self.discover_kdcs(config, realm, protocol).await?;
        self.send_to_endpoints((config, realm), protocol, endpoints, request)
            .await
    }

    /// Send an encoded kpasswd request to the first reachable kpasswd server
    /// discovered for `realm`.
    ///
    /// # Errors
    ///
    /// Returns the discovery errors of [`Self::discover_kpasswd_servers`],
    /// [`Error::NoKdcEndpoints`] when no endpoint is available, and
    /// [`Error::KdcEndpointFailures`] when every endpoint fails.
    /// Failover is permitted only before possible delivery. Later failures return
    /// [`Error::KpasswdOutcomeUnknown`] without resending the mutation.
    ///
    /// With [`KdcProtocol::Auto`] the servers are discovered once for both
    /// protocols, as MIT's `changepw.c` does: `_kpasswd._udp` and
    /// `_kpasswd._tcp` are both queried and form one list, a root SRV target
    /// adds no server and the other records of its set are kept, and the
    /// `_kerberos-adm._tcp` hosts (port 464, both protocols) are used only when
    /// no earlier stage named a server: the registered `kpasswd` locators, the
    /// `kpasswd_server` relation, the two `_kpasswd` sets, the registered
    /// `kadmin` locators and the `admin_server` relation come first. A published
    /// set none of whose targets resolves counts as published, and when, with
    /// [`Self::with_dns_server`], no endpoint is left the call fails with [`Error::KdcEndpointFailures`] naming
    /// every such set; the system resolver keeps target names, so such a set
    /// gives endpoints that fail when they are contacted (see there). Every TCP
    /// endpoint is then tried before any UDP endpoint, and
    /// `udp_preference_limit` does not apply. UDP is tried only after a definite
    /// TCP failure; a UDP refusal
    /// (`ConnectionRefused`, or `ConnectionReset` where Windows reports an ICMP
    /// port-unreachable that way) while the single reply is awaited is a
    /// definite endpoint failure, not [`Error::KpasswdOutcomeUnknown`].
    ///
    /// With [`KdcProtocol::Auto`] the endpoint failures are those of the last
    /// pass that ran: [`Error::KdcEndpointFailures`] carries `protocol` `Udp` and
    /// lists only the UDP endpoints (the TCP failures that preceded them are not
    /// in the list), or `protocol` `Tcp` and the TCP endpoints when the
    /// discovered list holds no UDP endpoint. A discovery failure keeps
    /// `protocol` `Auto` in [`Error::KdcEndpointFailures`] and
    /// [`Error::NoKdcEndpoints`].
    ///
    /// # Cancel safety
    ///
    /// NOT cancel-safe: this mutates credentials on the KDC. Dropping the future
    /// after the kpasswd request is sent does not roll the server back, so the
    /// password may or may not have changed; treat the outcome as unknown and
    /// verify it (for example with a fresh login) before retrying.
    #[inline]
    pub async fn send_to_kpasswd_realm(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        realm: &str,
        request: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let this = self.with_request_budget(config.libdefaults.request_timeout);
        if protocol == KdcProtocol::Auto {
            return Box::pin(this.send_to_kpasswd_realm_auto(config, realm, request)).await;
        }
        Box::pin(this.send_to_kpasswd_realm_explicit(config, protocol, realm, request)).await
    }

    /// Send an encoded kpasswd request over one explicit protocol to the first
    /// reachable configured server.
    ///
    /// # Errors
    ///
    /// Returns the discovery errors of [`Self::discover_kpasswd_servers`],
    /// [`Error::NoKdcEndpoints`] when no endpoint is available, and
    /// [`Error::KdcEndpointFailures`] when every endpoint fails.
    ///
    /// # Cancel safety
    ///
    /// NOT cancel-safe: this mutates credentials on the KDC. Dropping the future
    /// after the kpasswd request is sent does not roll the server back, so the
    /// password may or may not have changed; treat the outcome as unknown and
    /// verify it (for example with a fresh login) before retrying.
    async fn send_to_kpasswd_realm_explicit(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        realm: &str,
        request: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let endpoints =
            match ServerLocator::provided(self.registry(), realm, EndpointRole::Kpasswd, protocol)?
            {
                Some(located) => located,
                None => {
                    self.discover_kpasswd_servers(config, realm, protocol)
                        .await?
                }
            };
        self.send_to_password_endpoints((config, realm), protocol, endpoints, request)
            .await
    }

    /// Send a framed kpasswd request through Tokio transport and parse the reply.
    ///
    /// # Security
    /// This raw API does not authenticate AP-REP or validate protected reply
    /// controls. Use [`Self::exchange_kpasswd_result`] for a checked outcome.
    /// An unsigned result is diagnostic data, never confirmation of rejection.
    ///
    /// # Errors
    ///
    /// Returns an error when the request cannot be encoded, the errors of
    /// the password transport, and [`Error::KpasswdOutcomeUnknown`] wrapping
    /// [`Error::Kadmin`] when a delivered request receives a malformed reply.
    ///
    /// With [`KdcProtocol::Auto`] and an explicit address the request goes over
    /// TCP first and over UDP (one datagram, no retransmit) only after a definite
    /// TCP failure; an uncertain TCP outcome is returned and UDP is never
    /// tried. A UDP refusal (`ConnectionRefused`, or `ConnectionReset` where
    /// Windows reports an ICMP port-unreachable that way) while the reply is
    /// awaited is the plain I/O error, not [`Error::KpasswdOutcomeUnknown`].
    ///
    /// # Cancel safety
    ///
    /// NOT cancel-safe: this mutates credentials on the KDC. Dropping the future
    /// after the kpasswd request is sent does not roll the server back, so the
    /// password may or may not have changed; treat the outcome as unknown and
    /// verify it (for example with a fresh login) before retrying.
    #[inline]
    pub async fn exchange_kpasswd_request<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        request: &kadmin::Request,
    ) -> Result<kadmin::Reply, Error>
    where
        A: ToSocketAddrs,
    {
        let frame = SecretDer::new(request.encode()?, "kpasswd request frame");
        let response = self.send_password_once(protocol, addr, &frame).await?;
        kadmin::Reply::parse(&response)
            .map_err(|source| Error::KpasswdOutcomeUnknown(Box::new(Error::from(source))))
    }

    /// Send a framed kpasswd request to a kpasswd server discovered for `realm`
    /// and parse the reply.
    ///
    /// # Security
    /// This raw API only parses the response. Use
    /// [`Self::exchange_kpasswd_result_with_config`] to authenticate its context
    /// before treating its result as a confirmed password-change outcome.
    ///
    /// # Errors
    ///
    /// Returns an error when the request cannot be encoded, the errors of
    /// [`Self::send_to_kpasswd_realm`], and [`Error::KpasswdOutcomeUnknown`]
    /// wrapping [`Error::Kadmin`] when a delivered request receives a malformed reply.
    ///
    /// # Cancel safety
    ///
    /// NOT cancel-safe: this mutates credentials on the KDC. Dropping the future
    /// after the kpasswd request is sent does not roll the server back, so the
    /// password may or may not have changed; treat the outcome as unknown and
    /// verify it (for example with a fresh login) before retrying.
    #[inline]
    pub async fn exchange_kpasswd_request_with_config(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        realm: &str,
        request: &kadmin::Request,
    ) -> Result<kadmin::Reply, Error> {
        restrictions::config(config)?;
        let frame = SecretDer::new(request.encode()?, "kpasswd request frame");
        let response =
            Box::pin(self.send_to_kpasswd_realm(config, protocol, realm, &frame)).await?;
        kadmin::Reply::parse(&response)
            .map_err(|source| Error::KpasswdOutcomeUnknown(Box::new(Error::from(source))))
    }

    /// Send a framed kpasswd request and return a checked password-change result.
    ///
    /// # Errors
    ///
    /// Before any I/O it returns [`Error::Crypto`] carrying the typed policy
    /// refusal when the crypto policy does not permit an encryption type of the
    /// request's keys. Then returns the pre-delivery errors of
    /// [`Self::exchange_kpasswd_request`].
    /// After possible delivery, decryption, AP-REP, freshness, sequence,
    /// address, reflection and unsigned-result failures are wrapped exactly
    /// once in [`Error::KpasswdOutcomeUnknown`]. Only an authenticated,
    /// contextually valid rejection returns `Kadmin::PasswordChangeFailed`.
    /// Server-selected AP-REP subkeys are honored.
    ///
    /// # Cancel safety
    ///
    /// NOT cancel-safe: this mutates credentials on the KDC. Dropping the future
    /// after the kpasswd request is sent does not roll the server back, so the
    /// password may or may not have changed; treat the outcome as unknown and
    /// verify it (for example with a fresh login) before retrying.
    #[inline]
    pub async fn exchange_kpasswd_result<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        request: &BuiltKpasswdRequest,
        options: &RequestOptions,
    ) -> Result<kadmin::ChangePasswordResult, Error>
    where
        A: ToSocketAddrs,
    {
        password_result::outgoing(request, request.crypto_policy())?;
        let reply = self
            .exchange_kpasswd_request(protocol, addr, request.request())
            .await?;
        password_result::checked(
            &reply,
            request,
            (options, DEFAULT_CLOCK_SKEW),
            request.crypto_policy(),
        )
    }

    /// Send a framed kpasswd request to a kpasswd server discovered for `realm`
    /// and return a checked result.
    ///
    /// # Errors
    ///
    /// Before any I/O it returns [`Error::Config`] when the configuration is
    /// refused for a reason other than a permanently rejected `[libdefaults]`
    /// choice or a request list names an enctype outside the permitted list
    /// ([`crate::error::Config::EnctypeNotPermitted`]) and [`Error::Crypto`]
    /// carrying the typed policy refusal when `[libdefaults]` makes a choice the
    /// policy permanently rejects (as [`Self::exchange_as_req_with_config`] and
    /// [`Self::exchange_tgs_req_with_config`] report it) or the crypto policy does
    /// not permit an encryption type of the request's keys. Then returns the pre-delivery
    /// errors of [`Self::exchange_kpasswd_request_with_config`]
    /// and the same authenticated outcome classification as
    /// [`Self::exchange_kpasswd_result`]. Invalid or unauthenticated replies
    /// after delivery return exactly one [`Error::KpasswdOutcomeUnknown`];
    /// only a contextually valid authenticated rejection is definite.
    ///
    /// # Cancel safety
    ///
    /// NOT cancel-safe: this mutates credentials on the KDC. Dropping the future
    /// after the kpasswd request is sent does not roll the server back, so the
    /// password may or may not have changed; treat the outcome as unknown and
    /// verify it (for example with a fresh login) before retrying.
    #[inline]
    pub async fn exchange_kpasswd_result_with_config(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        realm: &str,
        request: &BuiltKpasswdRequest,
        options: &RequestOptions,
    ) -> Result<kadmin::ChangePasswordResult, Error> {
        restrictions::config(config)?;
        let policy = super::crypto_policy::configured(&config.libdefaults)?;
        password_result::outgoing(request, &policy)?;
        let reply = self
            .exchange_kpasswd_request_with_config(config, protocol, realm, request.request())
            .await?;
        password_result::checked(
            &reply,
            request,
            (options, config.libdefaults.clockskew),
            &policy,
        )
    }

    /// Send an AS-REQ through Tokio transport and process the returned AS-REP.
    ///
    /// # Errors
    ///
    /// Before any I/O it returns [`Error::Encode`] when the request DER does not
    /// encode the message it carries or a PA-DATA entry is a known unsupported PA
    /// type, a peer-only enctype hint or the embedding wrapper
    /// PA-GET-FROM-TYPED-DATA (type 22), [`Error::Decode`] when a PA-DATA value does
    /// not decode, and [`Error::Crypto`] carrying the typed policy refusal when the
    /// crypto policy does not permit an encryption type that the request or the reply
    /// key uses or a PA-DATA entry has a permanently rejected type (draft-9 PKINIT,
    /// types 14 and 15).
    ///
    /// Returns the errors of [`Self::send`], [`Error::Kdc`] when the KDC answers
    /// with a KRB-ERROR, and an error when the AS-REP cannot be decoded,
    /// decrypted with `reply_key` or matched to `request`.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn exchange_as_req<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        request: &BuiltAsReq,
        reply_key: &EncryptionKey,
    ) -> Result<AsRepSession, Error>
    where
        A: ToSocketAddrs + Clone,
    {
        super::crypto_policy::wire_message(&request.message, &request.der, "AS-REQ")?;
        super::crypto_policy::before_exchange(
            &request.crypto_policy,
            &request.message.0,
            reply_key,
        )?;
        let response = self.send(protocol, addr, &request.der).await?;
        process_as_rep(request, &response, reply_key)
    }

    /// Send an AS-REQ through a config-discovered KDC and process the AS-REP.
    ///
    /// # Errors
    ///
    /// Before any I/O it returns [`Error::Config`] when the configuration is refused
    /// for a reason other than a permanently rejected `[libdefaults]` choice (for
    /// example an unknown enctype name, an RC4 or DES3 name without `allow_rc4` or
    /// `allow_des3`, an unsupported relation, or a removed protocol mode in a
    /// `[realms]` relation, whose typed cause stays inside the configuration error)
    /// or a request list names an enctype outside the permitted list
    /// ([`crate::error::Config::EnctypeNotPermitted`]), [`Error::Encode`] when the
    /// request DER does not encode the message it carries or a PA-DATA entry is a
    /// known unsupported PA type, a peer-only enctype hint or the embedding wrapper
    /// PA-GET-FROM-TYPED-DATA (type 22), [`Error::Decode`] when a PA-DATA value does
    /// not decode, and [`Error::Crypto`] carrying the typed policy refusal when the
    /// crypto policy does not permit an encryption type that the request or the reply
    /// key uses, `[libdefaults]` makes a choice the policy permanently rejects (a
    /// removed enctype such as `des-cbc-crc` in an enctype list, `allow_weak_crypto`,
    /// or an unkeyed `safe_checksum_type`) or a PA-DATA entry has a permanently
    /// rejected type (draft-9 PKINIT, types 14 and 15). Still before any I/O it
    /// returns [`Error::EncryptedTimestampDisabled`] when `request` carries
    /// PA-ENC-TIMESTAMP and the client realm sets `disable_encrypted_timestamp` or
    /// `[plugins] clpreauth` excludes `encrypted_timestamp`.
    ///
    /// Returns the errors of [`Self::send_to_realm`], [`Error::Kdc`] when the KDC
    /// answers with a KRB-ERROR, an error when the AS-REP cannot be decoded,
    /// decrypted with `reply_key` or matched to `request`, and
    /// [`Error::EnctypeNotPermitted`] when an explicit `permitted_enctypes`
    /// excludes the session-key enctype.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn exchange_as_req_with_config(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        request: &BuiltAsReq,
        reply_key: &EncryptionKey,
    ) -> Result<AsRepSession, Error> {
        restrictions::config(config)?;
        let policy = super::crypto_policy::configured(&config.libdefaults)?;
        super::crypto_policy::wire_message(&request.message, &request.der, "AS-REQ")?;
        super::crypto_policy::before_exchange(&policy, &request.message.0, reply_key)?;
        refuse_disabled_timestamp(config, request)?;
        let mut bound = request.clone();
        bound.crypto_policy = policy;
        let response = self
            .send_to_realm(config, protocol, &request.client.realm, &request.der)
            .await?;
        let session = process_as_rep(&bound, &response, reply_key)?;
        if config.libdefaults.permitted_enctypes_explicit.is_enabled() {
            super::ensure_permitted_enctype(
                &config.libdefaults.permitted_enctype_ids(),
                session.session_key().etype(),
            )?;
        }
        Ok(session)
    }

    /// Send a TGS-REQ through Tokio transport and process the returned TGS-REP.
    ///
    /// # Errors
    ///
    /// Before any I/O it returns [`Error::Encode`] when the request DER does not
    /// encode the message it carries or a PA-DATA entry is a known unsupported PA
    /// type, a peer-only enctype hint or the embedding wrapper
    /// PA-GET-FROM-TYPED-DATA (type 22), [`Error::Decode`] when a PA-DATA value does
    /// not decode, and [`Error::Crypto`] carrying the typed policy refusal when the
    /// crypto policy does not permit an encryption type that the request or the reply
    /// key uses or a PA-DATA entry has a permanently rejected type (draft-9 PKINIT,
    /// types 14 and 15).
    ///
    /// Returns the errors of [`Self::send`], [`Error::Kdc`] when the KDC answers
    /// with a KRB-ERROR, and an error when the TGS-REP cannot be decoded,
    /// decrypted with `tgs_session_key` or matched to `request`.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn exchange_tgs_req<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        request: &BuiltTgsReq,
        tgs_session_key: &EncryptionKey,
    ) -> Result<TgsRepSession, Error>
    where
        A: ToSocketAddrs + Clone,
    {
        super::crypto_policy::wire_message(&request.message, &request.der, "TGS-REQ")?;
        super::crypto_policy::before_exchange(
            &request.crypto_policy,
            &request.message.0,
            tgs_session_key,
        )?;
        let response = self.send(protocol, addr, &request.der).await?;
        process_tgs_rep(request, &response, tgs_session_key)
    }

    /// Send a TGS-REQ through a config-discovered KDC and process the TGS-REP.
    ///
    /// # Errors
    ///
    /// Before any I/O it returns [`Error::Config`] when the configuration is refused
    /// for a reason other than a permanently rejected `[libdefaults]` choice (for
    /// example an unknown enctype name, an RC4 or DES3 name without `allow_rc4` or
    /// `allow_des3`, an unsupported relation, or a removed protocol mode in a
    /// `[realms]` relation, whose typed cause stays inside the configuration error)
    /// or a request list names an enctype outside the permitted list
    /// ([`crate::error::Config::EnctypeNotPermitted`]), [`Error::Encode`] when the
    /// request DER does not encode the message it carries or a PA-DATA entry is a
    /// known unsupported PA type, a peer-only enctype hint or the embedding wrapper
    /// PA-GET-FROM-TYPED-DATA (type 22), [`Error::Decode`] when a PA-DATA value does
    /// not decode, and [`Error::Crypto`] carrying the typed policy refusal when the
    /// crypto policy does not permit an encryption type that the request or the reply
    /// key uses, `[libdefaults]` makes a choice the policy permanently rejects (a
    /// removed enctype such as `des-cbc-crc` in an enctype list, `allow_weak_crypto`,
    /// or an unkeyed `safe_checksum_type`) or a PA-DATA entry has a permanently
    /// rejected type (draft-9 PKINIT, types 14 and 15).
    ///
    /// Returns the errors of [`Self::send_to_realm`], [`Error::Kdc`] when the KDC
    /// answers with a KRB-ERROR, an error when the TGS-REP cannot be decoded,
    /// decrypted with `tgs_session_key` or matched to `request`, and
    /// [`Error::EnctypeNotPermitted`] when an explicit `permitted_enctypes`
    /// excludes the session-key enctype.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn exchange_tgs_req_with_config(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        request: &BuiltTgsReq,
        tgs_session_key: &EncryptionKey,
    ) -> Result<TgsRepSession, Error> {
        let policy = super::crypto_policy::configured(&config.libdefaults)?;
        super::crypto_policy::wire_message(&request.message, &request.der, "TGS-REQ")?;
        super::crypto_policy::before_exchange(&policy, &request.message.0, tgs_session_key)?;
        let mut bound = request.clone();
        bound.crypto_policy = policy;
        let response = self
            .send_to_realm(config, protocol, &request.kdc_realm, &request.der)
            .await?;
        let session = process_tgs_rep(&bound, &response, tgs_session_key)?;
        if config.libdefaults.permitted_enctypes_explicit.is_enabled() {
            super::ensure_permitted_enctype(
                &config.libdefaults.permitted_enctype_ids(),
                session.session_key().etype(),
            )?;
        }
        Ok(session)
    }

    /// Perform `S4U2Self` through an explicit KDC endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error when the `S4U2Self` TGS-REQ cannot be built from the
    /// given tickets and options, and the errors of [`Self::exchange_tgs_req`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn s4u2self<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        service_tgt: &AsRepSession,
        user: Principal,
        options: TgsReq,
    ) -> Result<TgsRepSession, Error>
    where
        A: ToSocketAddrs + Clone,
    {
        let request = build_s4u2self_req(service_tgt, user, options)?;
        self.exchange_tgs_req(protocol, addr, &request, &service_tgt.session_key)
            .await
    }

    /// Perform `S4U2Self` through a config-discovered KDC.
    ///
    /// # Errors
    ///
    /// Returns an error when the `S4U2Self` TGS-REQ cannot be built from the
    /// given tickets and options, and the errors of [`Self::exchange_tgs_req_with_config`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn s4u2self_with_config(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        service_tgt: &AsRepSession,
        user: Principal,
        mut options: TgsReq,
    ) -> Result<TgsRepSession, Error> {
        options.set_crypto_policy(Ok(super::crypto_policy::configured(&config.libdefaults)?));
        let request = build_s4u2self_req(service_tgt, user, options)?;
        self.exchange_tgs_req_with_config(config, protocol, &request, &service_tgt.session_key)
            .await
    }

    /// Perform `S4U2Proxy` through an explicit KDC endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error when the `S4U2Proxy` TGS-REQ cannot be built from the
    /// given tickets and options, and the errors of [`Self::exchange_tgs_req`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn s4u2proxy<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        service_tgt: &AsRepSession,
        evidence_ticket: &TgsRepSession,
        target_service: Principal,
        options: TgsReq,
    ) -> Result<TgsRepSession, Error>
    where
        A: ToSocketAddrs + Clone,
    {
        let request = build_s4u2proxy_req(service_tgt, evidence_ticket, target_service, options)?;
        self.exchange_tgs_req(protocol, addr, &request, &service_tgt.session_key)
            .await
    }

    /// Perform `S4U2Proxy` through a config-discovered KDC.
    ///
    /// # Errors
    ///
    /// Returns an error when the `S4U2Proxy` TGS-REQ cannot be built from the
    /// given tickets and options, and the errors of [`Self::exchange_tgs_req_with_config`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn s4u2proxy_with_config(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        service_tgt: &AsRepSession,
        evidence_ticket: &TgsRepSession,
        target_service: Principal,
        mut options: TgsReq,
    ) -> Result<TgsRepSession, Error> {
        options.set_crypto_policy(Ok(super::crypto_policy::configured(&config.libdefaults)?));
        let request = build_s4u2proxy_req(service_tgt, evidence_ticket, target_service, options)?;
        self.exchange_tgs_req_with_config(config, protocol, &request, &service_tgt.session_key)
            .await
    }

    /// Renew an existing TGT through an explicit KDC endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error when the renewal TGS-REQ cannot be built from the
    /// given tickets and options, and the errors of [`Self::exchange_tgs_req`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn renew_tgt<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        tgt: &AsRepSession,
        options: TgsReq,
    ) -> Result<TgsRepSession, Error>
    where
        A: ToSocketAddrs + Clone,
    {
        let request = build_tgt_renewal_req(tgt, options)?;
        self.exchange_tgs_req(protocol, addr, &request, &tgt.session_key)
            .await
    }

    /// Renew an existing TGT through a config-discovered KDC.
    ///
    /// # Errors
    ///
    /// Returns an error when the renewal TGS-REQ cannot be built from the
    /// given tickets and options, and the errors of [`Self::exchange_tgs_req_with_config`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn renew_tgt_with_config(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        tgt: &AsRepSession,
        mut options: TgsReq,
    ) -> Result<TgsRepSession, Error> {
        options.set_crypto_policy(Ok(super::crypto_policy::configured(&config.libdefaults)?));
        let request = build_tgt_renewal_req(tgt, options)?;
        self.exchange_tgs_req_with_config(config, protocol, &request, &tgt.session_key)
            .await
    }

    /// Renew an existing service ticket through an explicit KDC endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error when the renewal TGS-REQ cannot be built from the
    /// given tickets and options, and the errors of [`Self::exchange_tgs_req`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn renew_ticket<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        ticket: &AsRepSession,
        options: TgsReq,
    ) -> Result<TgsRepSession, Error>
    where
        A: ToSocketAddrs + Clone,
    {
        let request = build_ticket_renewal_req(ticket, options)?;
        self.exchange_tgs_req(protocol, addr, &request, &ticket.session_key)
            .await
    }

    /// Renew an existing service ticket through a config-discovered KDC.
    ///
    /// # Errors
    ///
    /// Returns an error when the renewal TGS-REQ cannot be built from the
    /// given tickets and options, and the errors of [`Self::exchange_tgs_req_with_config`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn renew_ticket_with_config(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        ticket: &AsRepSession,
        mut options: TgsReq,
    ) -> Result<TgsRepSession, Error> {
        options.set_crypto_policy(Ok(super::crypto_policy::configured(&config.libdefaults)?));
        let request = build_ticket_renewal_req(ticket, options)?;
        self.exchange_tgs_req_with_config(config, protocol, &request, &ticket.session_key)
            .await
    }

    /// Acquire a service ticket, following cross-realm TGS referrals.
    ///
    /// The supplied `tgt` is used as the starting TGT. If the service belongs
    /// to a different realm, this first obtains referral TGTs until it can ask
    /// the target realm for the final service ticket.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::get_service_ticket_with_referral_trace_limit`]
    /// with a limit of 5 referrals.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn get_service_ticket_with_referrals(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        tgt: &AsRepSession,
        service: Principal,
        options: TgsReq,
    ) -> Result<TgsRepSession, Error> {
        Ok(self
            .get_service_ticket_with_referral_trace(config, protocol, tgt, service, options)
            .await?
            .ticket)
    }

    /// Acquire a service ticket and return intermediate referral TGTs.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::get_service_ticket_with_referral_trace_limit`]
    /// with a limit of 5 referrals.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn get_service_ticket_with_referral_trace(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        tgt: &AsRepSession,
        service: Principal,
        options: TgsReq,
    ) -> Result<ReferralTgsResult, Error> {
        self.get_service_ticket_with_referral_trace_limit(
            config,
            protocol,
            tgt,
            service,
            options,
            DEFAULT_MAX_REFERRALS,
        )
        .await
    }

    /// Acquire a service ticket with an explicit referral limit.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::get_service_ticket_with_referral_trace_limit`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn get_service_ticket_with_referrals_limit(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        tgt: &AsRepSession,
        service: Principal,
        options: TgsReq,
        max_referrals: usize,
    ) -> Result<TgsRepSession, Error> {
        Ok(self
            .get_service_ticket_with_referral_trace_limit(
                config,
                protocol,
                tgt,
                service,
                options,
                max_referrals,
            )
            .await?
            .ticket)
    }

    /// Acquire a service ticket with an explicit referral limit, returning the referral trace.
    ///
    /// A `service` without a realm takes the realm of its host from
    /// [`HostRealmResolver::service_realm`] (`[domain_realm]`, then, only when
    /// `dns_lookup_realm` or `realm_try_domains` allow it, DNS, then
    /// `default_realm`), else the realm of `tgt`.
    ///
    /// A service in another realm is reached along the `[capaths]` path of
    /// `config` when it lists one ([`RealmPath::client`]), otherwise by asking
    /// for the service realm's TGT directly and following the KDC's referrals.
    /// A referral that answers the request for the service names the realm the
    /// service is then requested in (MIT 1.22.2 `get_creds.c:561-634`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Routing`] when the configured path loops or is too
    /// long, [`Error::ReferralLoop`] when a referral names a realm already
    /// reached, [`Error::Locate`] or [`Error::DnsSrvLookup`] when that lookup fails,
    /// [`Error::Config`] or [`Error::Crypto`] when the crypto policy
    /// refuses the `[libdefaults]` of `config`, [`Error::InvalidReferralTicket`]
    /// when `tgt` is not a TGT or a returned TGT is for the realm of the KDC that
    /// returned it, [`Error::ServicePrincipalMismatch`] when the KDC returns
    /// neither the requested ticket nor a referral, [`Error::MaxReferralDepth`]
    /// when more referrals are needed than allowed, and the errors of building
    /// each TGS-REQ, of [`Self::send_to_realm`] and of processing each TGS-REP.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn get_service_ticket_with_referral_trace_limit(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        tgt: &AsRepSession,
        service: Principal,
        options: TgsReq,
        max_referrals: usize,
    ) -> Result<ReferralTgsResult, Error> {
        self.ticket_exchange(
            config,
            protocol,
            (tgt, service),
            (options, max_referrals, None),
        )
        .await
    }

    /// Acquire a user-to-user ticket for `target.0`, sealed in the session key of
    /// `target.1`, the target's TGT (RFC 4120 section 3.7, ENC-TKT-IN-SKEY),
    /// reaching its realm as [`Self::get_service_ticket_with_referral_trace_limit`]
    /// does, with a limit of 5 referrals.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Decode`] when `target.1` is not a DER Ticket, and the
    /// errors of [`Self::get_service_ticket_with_referral_trace_limit`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn get_user_to_user_ticket(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        tgt: &AsRepSession,
        target: (Principal, &[u8]),
        options: TgsReq,
    ) -> Result<ReferralTgsResult, Error> {
        let (service, second_ticket) = target;
        self.ticket_exchange(
            config,
            protocol,
            (tgt, service),
            (options, DEFAULT_MAX_REFERRALS, Some(second_ticket)),
        )
        .await
    }

    /// One TGS exchange through referrals and the `[capaths]` client path.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::get_service_ticket_with_referral_trace_limit`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state; dropping the
    /// future abandons the exchange and closes its sockets.
    async fn ticket_exchange(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        request: (&AsRepSession, Principal),
        options: (TgsReq, usize, Option<&[u8]>),
    ) -> Result<ReferralTgsResult, Error> {
        let (tgt, mut service) = request;
        let (mut template, max_referrals, second_ticket) = options;
        template.set_crypto_policy(Ok(super::crypto_policy::configured(&config.libdefaults)?));
        let current_realm = tgt_realm(tgt).ok_or_else(|| Error::InvalidReferralTicket {
            service: tgt.service.name(),
        })?;
        if service.realm.is_empty() {
            // `[domain_realm]`, then the opt-in TXT record and domain search, then `default_realm`.
            let mapped = match service.components.last() {
                Some(host) => {
                    self.host_realms(config)
                        .service_realm(self.registry(), host)
                        .await?
                }
                None => None,
            };
            service.realm = mapped.unwrap_or_else(|| current_realm.clone());
        }
        let mut ticket_options = TicketOptions::new(template).with_max_referrals(max_referrals);
        if current_realm != service.realm {
            ticket_options = ticket_options.with_realm_path(
                RealmPath::client(&config.capaths, &current_realm, &service.realm)
                    .map_err(Error::Routing)?,
            );
        }
        if let Some(ticket) = second_ticket {
            ticket_options = ticket_options.with_user_to_user(ticket)?;
        }
        let mut exchange =
            TicketCreds::new(tgt.clone(), service, ticket_options)?.with_fast(self.tgs_fast);
        let ticket = drive_tokio(self, (config, protocol), &mut exchange, &mut NoResponder).await?;
        Ok(ReferralTgsResult::new(
            ticket,
            exchange.referral_tgts().to_vec(),
        ))
    }

    /// Perform a TGT AS login using password credentials and KDC preauth hints.
    ///
    /// # Security
    /// The caller owns and must erase the borrowed password and any caller-made
    /// copies. Borrow from a `zeroize::Zeroizing<Vec<u8>>` to erase input on drop;
    /// internal erasure does not erase the supplied allocation.
    ///
    /// # Errors
    ///
    /// Returns an error when the AS-REQ cannot be built from the password, the
    /// errors of [`Self::send`], [`Error::Kdc`] when the KDC rejects the login,
    /// and an error when the AS-REP cannot be decrypted with the password-derived
    /// key or matched to the request.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn login_tgt_with_password<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        client: Principal,
        password: &[u8],
        options: AsReq,
    ) -> Result<AsRepSession, Error>
    where
        A: ToSocketAddrs + Clone,
    {
        let service = Principal::tgt_service(client.realm.clone());
        self.login_as_service_with_password(protocol, addr, client, service, password, options)
            .await
    }

    /// Perform an AS login for an explicit service using password credentials and KDC preauth hints.
    ///
    /// # Security
    /// The caller owns and must erase the borrowed password and any caller-made
    /// copies. Borrow from a `zeroize::Zeroizing<Vec<u8>>` to erase input on drop;
    /// internal erasure does not erase the supplied allocation.
    ///
    /// # Errors
    ///
    /// Returns an error when the AS-REQ cannot be built from the password, the
    /// errors of [`Self::send`], [`Error::Kdc`] when the KDC rejects the login,
    /// and an error when the AS-REP cannot be decrypted with the password-derived
    /// key or matched to the request.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn login_as_service_with_password<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        client: Principal,
        service: Principal,
        password: &[u8],
        options: AsReq,
    ) -> Result<AsRepSession, Error>
    where
        A: ToSocketAddrs + Clone,
    {
        let initial_request =
            password_initial_as_req(client.clone(), service.clone(), password, options.clone())?;
        let (mut initial_response, mut pinned) = self
            .send_pinned(protocol, addr.clone(), &initial_request.der)
            .await?;
        if let Some(session) =
            password_initial_as_rep_session(&initial_request, &initial_response, &client, password)?
        {
            return Ok(session);
        }
        if let Some(probe) =
            super::preauth::discovery_request(&initial_request, &options, &initial_response)?
        {
            initial_response =
                if let Some(response) = self.send_follow_up(pinned.as_mut(), &probe.der).await? {
                    response
                } else {
                    let (response, connection) =
                        self.send_pinned(protocol, addr.clone(), &probe.der).await?;
                    pinned = connection;
                    response
                };
            super::preauth::validate_discovery(&initial_response, &options)?;
        }
        let (request, reply_key) =
            password_preauth_request(client, service, password, options, &initial_response)?;
        let response = match self.send_follow_up(pinned.as_mut(), &request.der).await? {
            Some(response) => response,
            None => self.send(protocol, addr, &request.der).await?,
        };
        process_as_rep(&request, &response, &reply_key)
    }

    /// Perform a password TGT AS login using KDCs discovered from `krb5.conf`.
    ///
    /// # Security
    /// The caller owns and must erase the borrowed password and any caller-made
    /// copies. Borrow from a `zeroize::Zeroizing<Vec<u8>>` to erase input on drop;
    /// internal erasure does not erase the supplied allocation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] or [`Error::Crypto`] when the crypto policy
    /// refuses the `[libdefaults]` of `config`, an error when the AS-REQ cannot
    /// be built from the password, the errors of [`Self::send_to_realm`],
    /// [`Error::Kdc`] when the KDC rejects the login,
    /// and an error when the AS-REP cannot be decrypted with the password-derived
    /// key or matched to the request.
    ///
    /// When an exchange ran over TCP, the next request goes first over the
    /// stream it kept: an I/O failure there (a closed stream, for example)
    /// sends the request again as [`Self::send_to_realm`] does, and any other
    /// failure there is returned, as one of the errors of [`Self::send_tcp`]
    /// other than [`Error::Io`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn login_tgt_with_password_config(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        client: Principal,
        password: &[u8],
        options: AsReq,
    ) -> Result<AsRepSession, Error> {
        let service = Principal::tgt_service(client.realm.clone());
        self.login_as_service_with_password_config(
            config, protocol, client, service, password, options,
        )
        .await
    }

    /// Perform a password AS login for an explicit service using KDCs discovered from `krb5.conf`.
    ///
    /// # Security
    /// The caller owns and must erase the borrowed password and any caller-made
    /// copies. Borrow from a `zeroize::Zeroizing<Vec<u8>>` to erase input on drop;
    /// internal erasure does not erase the supplied allocation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] or [`Error::Crypto`] when the crypto policy
    /// refuses the `[libdefaults]` of `config`, an error when the AS-REQ cannot
    /// be built from the password, the errors of [`Self::send_to_realm`],
    /// [`Error::Kdc`] when the KDC rejects the login,
    /// and an error when the AS-REP cannot be decrypted with the password-derived
    /// key or matched to the request.
    ///
    /// When an exchange ran over TCP, the next request goes first over the
    /// stream it kept: an I/O failure there (a closed stream, for example)
    /// sends the request again as [`Self::send_to_realm`] does, and any other
    /// failure there is returned, as one of the errors of [`Self::send_tcp`]
    /// other than [`Error::Io`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn login_as_service_with_password_config(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        client: Principal,
        service: Principal,
        password: &[u8],
        mut options: AsReq,
    ) -> Result<AsRepSession, Error> {
        restrictions::config(config)?;
        options.set_crypto_policy(Ok(super::crypto_policy::configured(&config.libdefaults)?));
        let engine_options = InitCredsOptions::new(options).with_service(service);
        let realm = client.realm.clone();
        primary::login(self, (config, protocol, &realm), || {
            let owned = Password::from_vec(password.to_vec());
            InitCreds::with_password(client.clone(), Some(owned), engine_options.clone())
        })
        .await
    }

    /// Perform a TGT AS login using keytab credentials and KDC preauth hints.
    ///
    /// # Errors
    ///
    /// Returns an error when the AS-REQ cannot be built from the keytab, the
    /// errors of [`Self::send`], [`Error::Kdc`] when the KDC rejects the login,
    /// and an error when the AS-REP cannot be decrypted with the keytab-derived
    /// key or matched to the request.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn login_tgt_with_keytab<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        client: Principal,
        keytab: &Keytab,
        options: AsReq,
    ) -> Result<AsRepSession, Error>
    where
        A: ToSocketAddrs + Clone,
    {
        let service = Principal::tgt_service(client.realm.clone());
        self.login_as_service_with_keytab(protocol, addr, client, service, keytab, options)
            .await
    }

    /// Perform an AS login for an explicit service using keytab credentials and KDC preauth hints.
    ///
    /// # Errors
    ///
    /// Returns an error when the AS-REQ cannot be built from the keytab, the
    /// errors of [`Self::send`], [`Error::Kdc`] when the KDC rejects the login,
    /// and an error when the AS-REP cannot be decrypted with the keytab-derived
    /// key or matched to the request.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn login_as_service_with_keytab<A>(
        &self,
        protocol: KdcProtocol,
        addr: A,
        client: Principal,
        service: Principal,
        keytab: &Keytab,
        options: AsReq,
    ) -> Result<AsRepSession, Error>
    where
        A: ToSocketAddrs + Clone,
    {
        let initial_request =
            keytab_initial_as_req(client.clone(), service.clone(), keytab, options.clone())?;
        let (mut initial_response, mut pinned) = self
            .send_pinned(protocol, addr.clone(), &initial_request.der)
            .await?;
        if let Some(session) =
            keytab_initial_as_rep_session(&initial_request, &initial_response, &client, keytab)?
        {
            return Ok(session);
        }
        if let Some(probe) =
            super::preauth::discovery_request(&initial_request, &options, &initial_response)?
        {
            initial_response =
                if let Some(response) = self.send_follow_up(pinned.as_mut(), &probe.der).await? {
                    response
                } else {
                    let (response, connection) =
                        self.send_pinned(protocol, addr.clone(), &probe.der).await?;
                    pinned = connection;
                    response
                };
            super::preauth::validate_discovery(&initial_response, &options)?;
        }
        let (request, reply_key) =
            keytab_preauth_request(client, service, keytab, options, &initial_response)?;
        let response = match self.send_follow_up(pinned.as_mut(), &request.der).await? {
            Some(response) => response,
            None => self.send(protocol, addr, &request.der).await?,
        };
        process_as_rep(&request, &response, &reply_key)
    }

    /// Perform a keytab TGT AS login using KDCs discovered from `krb5.conf`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] or [`Error::Crypto`] when the crypto policy
    /// refuses the `[libdefaults]` of `config`, an error when the AS-REQ cannot
    /// be built from the keytab, the errors of [`Self::send_to_realm`],
    /// [`Error::Kdc`] when the KDC rejects the login,
    /// and an error when the AS-REP cannot be decrypted with the keytab-derived
    /// key or matched to the request.
    ///
    /// When an exchange ran over TCP, the next request goes first over the
    /// stream it kept: an I/O failure there (a closed stream, for example)
    /// sends the request again as [`Self::send_to_realm`] does, and any other
    /// failure there is returned, as one of the errors of [`Self::send_tcp`]
    /// other than [`Error::Io`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn login_tgt_with_keytab_config(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        client: Principal,
        keytab: &Keytab,
        options: AsReq,
    ) -> Result<AsRepSession, Error> {
        let service = Principal::tgt_service(client.realm.clone());
        self.login_as_service_with_keytab_config(config, protocol, client, service, keytab, options)
            .await
    }

    /// Perform a keytab AS login for an explicit service using KDCs discovered from `krb5.conf`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] or [`Error::Crypto`] when the crypto policy
    /// refuses the `[libdefaults]` of `config`, an error when the AS-REQ cannot
    /// be built from the keytab, the errors of [`Self::send_to_realm`],
    /// [`Error::Kdc`] when the KDC rejects the login,
    /// and an error when the AS-REP cannot be decrypted with the keytab-derived
    /// key or matched to the request.
    ///
    /// When an exchange ran over TCP, the next request goes first over the
    /// stream it kept: an I/O failure there (a closed stream, for example)
    /// sends the request again as [`Self::send_to_realm`] does, and any other
    /// failure there is returned, as one of the errors of [`Self::send_tcp`]
    /// other than [`Error::Io`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future abandons the exchange and closes its sockets; a KDC that already
    /// answered keeps no state the caller depends on, so the exchange can be
    /// repeated.
    #[inline]
    pub async fn login_as_service_with_keytab_config(
        &self,
        config: &Config,
        protocol: KdcProtocol,
        client: Principal,
        service: Principal,
        keytab: &Keytab,
        mut options: AsReq,
    ) -> Result<AsRepSession, Error> {
        restrictions::config(config)?;
        options.set_crypto_policy(Ok(super::crypto_policy::configured(&config.libdefaults)?));
        let engine_options = InitCredsOptions::new(options).with_service(service);
        let realm = client.realm.clone();
        primary::login(self, (config, protocol, &realm), || {
            InitCreds::with_keytab(client.clone(), keytab.clone(), engine_options.clone())
        })
        .await
    }

    /// Look up the `<service>._udp` or `._tcp` SRV records of `realm` and order
    /// them by priority, then weighted selection without replacement.
    ///
    /// A root target stands for "no such service" only when it is the whole
    /// set: in a set that also holds real records it drops only itself (MIT adds
    /// every record, and the root entry never resolves,
    /// `src/lib/krb5/os/locate_kdc.c:376-390`). With an explicit DNS server set,
    /// each target is also resolved to an IP address through the same resolver.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DnsResolverConfig`] when the system resolver cannot be built (only without
    /// an explicit DNS server: the system resolver reads `/etc/resolv.conf` on Unix systems other
    /// than Apple's and Android, the System Configuration store on Apple systems, the active
    /// network's link properties on Android, and on Windows the adapters plus the computer's search
    /// list and domain, and cannot be built when that configuration cannot be read, when the file
    /// lists no name server or the store has no list of name servers or lists one that is no IP
    /// address, or when the last `search` or `domain` directive of the file, a search domain of the
    /// store or the computer's search list or domain on Windows holds a name that the resolver
    /// refuses as a DNS name), and [`Error::DnsSrvLookup`] when the SRV lookup fails or finds no
    /// record, or an explicit DNS server fails to resolve a target for another reason than a name
    /// with no address data. Returns [`Error::KdcEndpointFailures`] when, with an explicit DNS
    /// server, no target of the set resolves (MIT skips such hosts and then cannot contact any KDC,
    /// `src/lib/krb5/os/sendto_kdc.c:773-779,1603`), and [`Error::DnsServiceUnavailable`] when the
    /// set is a lone root target.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: DNS lookups change no state. Dropping the future abandons
    /// the lookup, which the caller can repeat.
    pub(crate) async fn discover_srv_endpoints(
        &self,
        service: &str,
        realm: &str,
        protocol: KdcProtocol,
        site: Option<&str>,
    ) -> Result<Vec<KdcEndpoint>, Error> {
        let (resolver, resolve_targets) = self.discovery_resolver()?;
        let Some(answer) = self
            .srv_answer(&resolver, (service, site), realm, protocol)
            .await?
        else {
            return Err(Error::DnsSrvLookup {
                realm: realm.to_owned(),
                protocol,
                message: format!("no {service} SRV records"),
            });
        };
        if answer.root && answer.records.is_empty() {
            return Err(Error::DnsServiceUnavailable {
                service: service.to_owned(),
                realm: realm.to_owned(),
            });
        }
        srv_targets::resolve(&resolver, realm, protocol, answer.records, resolve_targets)
            .await?
            .endpoints_or_failures(realm, protocol)
    }

    /// Look up one SRV name and order its non-root records as
    /// [`Self::discover_srv_endpoints`] does, without resolving their targets.
    ///
    /// `Ok(None)` means the name holds no SRV set: NXDOMAIN or an empty NOERROR
    /// answer, the only two answers that mean absent. Every other failure of the
    /// lookup, a SERVFAIL, a refusal or a timeout among them, is an error, so a
    /// broken resolver never reads as an absent set (MIT swallows it,
    /// `src/lib/krb5/os/locate_kdc.c:370-374`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::DnsSrvLookup`] when the SRV lookup fails for a reason
    /// other than absence or when the name forms no DNS name even by the relaxed
    /// rule of [`owner_name`] (no question is sent), and the error of the
    /// weighted draw.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: a DNS lookup changes no state. Dropping the future
    /// abandons it, which the caller can repeat.
    pub(crate) async fn srv_answer(
        &self,
        resolver: &TokioResolver,
        (service, site): (&str, Option<&str>),
        realm: &str,
        protocol: KdcProtocol,
    ) -> Result<Option<srv_targets::SrvAnswer>, Error> {
        let label = match protocol {
            KdcProtocol::Udp | KdcProtocol::Auto => "_udp",
            KdcProtocol::Tcp => "_tcp",
        };
        if let Some(named) = site {
            // A site's answer is preferred; any failure of that query falls back to the
            // realm's own name, as MIT does (`dnssrv.c:289-294`).
            let query = lookup_name(service, Some(label), Some(named), realm);
            if let Ok(Some(answer)) = Self::srv_at(resolver, &query, realm, protocol).await
                && answer.published
            {
                return Ok(Some(answer));
            }
        }
        let query = lookup_name(service, Some(label), None, realm);
        Self::srv_at(resolver, &query, realm, protocol).await
    }

    /// Look up one fully qualified SRV name.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::srv_answer`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: a DNS lookup changes no state.
    async fn srv_at(
        resolver: &TokioResolver,
        query: &str,
        realm: &str,
        protocol: KdcProtocol,
    ) -> Result<Option<srv_targets::SrvAnswer>, Error> {
        let owner = owner_name(query).map_err(|source| Error::DnsSrvLookup {
            realm: realm.to_owned(),
            protocol,
            message: source.to_string(),
        })?;
        let lookup = match resolver.srv_lookup(owner).await {
            Ok(lookup) => lookup,
            Err(source) if source.is_no_records_found() => return Ok(None),
            Err(source) => {
                return Err(Error::DnsSrvLookup {
                    realm: realm.to_owned(),
                    protocol,
                    message: source.to_string(),
                });
            }
        };

        let root = lookup
            .answers()
            .iter()
            .any(|record| matches!(&record.data, rr::RData::SRV(srv) if srv.target.is_root()));
        let mut records = lookup
            .answers()
            .iter()
            .filter_map(|record| {
                if let rr::RData::SRV(srv) = &record.data {
                    Some(srv)
                } else {
                    None
                }
            })
            .map(|srv| {
                (
                    srv.priority,
                    srv.weight,
                    srv_targets::Target::of_srv(&srv.target),
                    srv.port,
                )
            })
            .filter(|(_, _, target, _)| !target.text.is_empty())
            .collect::<Vec<_>>();
        order_srv_records(&mut records, srv_draw)?;
        Ok(Some(srv_targets::SrvAnswer {
            published: root || !records.is_empty(),
            root,
            records,
        }))
    }

    /// Try each endpoint in turn and return the first response.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoKdcEndpoints`] when `endpoints` is empty, and
    /// [`Error::KdcEndpointFailures`] when every endpoint fails.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future closes any socket it opened and abandons the request, which the
    /// caller can send again.
    async fn send_to_endpoints(
        &self,
        destination: (&Config, &str),
        protocol: KdcProtocol,
        endpoints: Vec<KdcEndpoint>,
        request: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.send_to_endpoints_pinned(destination, protocol, endpoints, request)
            .await
            .map(|(response, _)| response)
    }

    /// Try each endpoint in turn, keeping the winning TCP stream open.
    ///
    /// Failover still triggers on a failed exchange rather than on a failed
    /// connect, so the endpoint that answers is the one that gets pinned. An
    /// endpoint that answers `KDC_ERR_SVC_UNAVAILABLE` is passed over like a
    /// failed one (MIT does the same); when no endpoint answers otherwise that
    /// answer is returned.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoKdcEndpoints`] when `endpoints` is empty, and
    /// [`Error::KdcEndpointFailures`] when every endpoint fails.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future closes any socket it opened and abandons the request, which the
    /// caller can send again.
    async fn send_to_endpoints_pinned(
        &self,
        (config, realm): (&Config, &str),
        protocol: KdcProtocol,
        endpoints: Vec<KdcEndpoint>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Option<TcpStream>), Error> {
        if endpoints.is_empty() {
            return Err(Error::NoKdcEndpoints {
                realm: realm.to_owned(),
                protocol,
            });
        }

        let mut failures = Vec::new();
        let mut unavailable = None;
        for endpoint in endpoints {
            if let Some(expired) = self.budget_exhausted() {
                return Err(expired);
            }
            events::at(TransportStep::Sending, &endpoint, request.len());
            let outcome = match &endpoint.proxy {
                Some(url) => proxied::send(self, (config, realm), url, request)
                    .await
                    .map(|response| (response, None)),
                None => {
                    self.send_pinned(
                        endpoint.protocol,
                        (endpoint.host.as_str(), endpoint.port),
                        request,
                    )
                    .await
                }
            };
            match outcome {
                Ok(answered) if kdc_error_code(&answered.0) == Some(KDC_ERR_SVC_UNAVAILABLE) => {
                    events::at(TransportStep::Unanswered, &endpoint, answered.0.len());
                    unavailable = Some(answered);
                }
                Ok(answered) => {
                    events::at(TransportStep::Answered, &endpoint, answered.0.len());
                    primary::record_answer(self.watch, &endpoint.host, endpoint.port);
                    return Ok(answered);
                }
                Err(error) => {
                    events::at(TransportStep::Unanswered, &endpoint, 0);
                    failures.push(format!("{}: {error}", endpoint.target()));
                }
            }
        }

        // MIT `sendto_kdc.c` `check_for_svc_unavailable`: when no KDC answered otherwise, the
        // result is the KDC's own error, not a failure to contact one.
        unavailable.ok_or_else(|| Error::KdcEndpointFailures {
            realm: realm.to_owned(),
            protocol,
            failures,
        })
    }

    /// Send to a realm's KDCs over the protocol `udp_preference_limit` selects,
    /// retrying over the other one after a failure or, from UDP, after
    /// `KRB_ERR_RESPONSE_TOO_BIG`.
    ///
    /// # Errors
    ///
    /// Returns the errors of the retry over the second protocol, those of
    /// [`Self::send_to_realm_explicit`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: it takes `&self` and changes no client state. Dropping the
    /// future closes any socket it opened and abandons the request, which the
    /// caller can send again.
    async fn send_to_realm_auto(
        &self,
        config: &Config,
        realm: &str,
        request: &[u8],
    ) -> Result<(Vec<u8>, Option<TcpStream>), Error> {
        realm_auto::send(self, config, realm, request).await
    }

    /// Send to a realm's kpasswd servers over TCP, then over UDP, after one discovery.
    ///
    /// This is the MIT shape of `changepw.c`: discovery runs once and builds one
    /// list of TCP and UDP entries; every TCP entry is tried before any UDP
    /// entry, and `udp_preference_limit` does not apply. UDP is tried only
    /// after TCP failed definitely; an uncertain TCP outcome stops the exchange.
    ///
    /// # Errors
    ///
    /// Returns the discovery errors (see [`Self::send_to_kpasswd_realm`]), the
    /// uncertain TCP outcome, or the endpoint failures of the last pass that
    /// ran.
    ///
    /// # Cancel safety
    ///
    /// NOT cancel-safe: this mutates credentials on the KDC. Dropping the future
    /// after the kpasswd request is sent does not roll the server back, so the
    /// password may or may not have changed; treat the outcome as unknown and
    /// verify it (for example with a fresh login) before retrying.
    async fn send_to_kpasswd_realm_auto(
        &self,
        config: &Config,
        realm: &str,
        request: &[u8],
    ) -> Result<Vec<u8>, Error> {
        password_auto::send(self, config, realm, request).await
    }

    /// Run `operation` under the transport timeout and the request budget.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TransportTimeout`] when `operation` does not finish within
    /// the timeout (with the configured total when the request budget ends first),
    /// and otherwise the error of `operation`.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe exactly when `operation` is: dropping the future drops
    /// `operation` and the timer and changes no state of its own.
    async fn with_transport_timeout<F, T>(&self, operation: F) -> Result<T, Error>
    where
        F: Future<Output = Result<T, Error>>,
    {
        let attempt = deadline_after(Instant::now(), self.timeout);
        let (deadline, expiry) = match self.budget {
            Some(budget) if budget.deadline < attempt => (budget.deadline, budget.total),
            Some(_) | None => (attempt, self.timeout),
        };
        match timeout_at(deadline, operation).await {
            Ok(result) => result,
            Err(_elapsed) => Err(Error::TransportTimeout(expiry)),
        }
    }
}

/// The instant `span` after `from`, at most [`FAR_FUTURE`] after it: a span that does not fit
/// an `Instant` is no deadline, never an elapsed one.
#[cfg(feature = "tokio")]
fn deadline_after(from: Instant, span: Duration) -> Instant {
    from.checked_add(span.min(FAR_FUTURE)).unwrap_or(from)
}

/// Run `future` with `guard` receiving the transport's trace events.
///
/// Every transport call `future` makes on this task emits
/// [`crate::trace::Event::Transport`] events: the endpoints found for a realm, each
/// send to an endpoint with its answer or failure, and each switch to the other
/// protocol.
///
/// The high-level [`super::Tokio`] client runs its logins and ticket requests this
/// way under its own guard ([`super::Tokio::with_trace`]); call it directly to trace
/// the raw methods of [`Tokio`]. A call outside `future`, or on another task, emits
/// nothing. The returned future is boxed, so it stays small whatever `future` is.
///
/// # Security
///
/// An event carries sizes, a step and a protocol name, and one identity (the realm
/// or the endpoint), which the guard withholds unless its options allow identities.
/// No request or reply byte is traced.
///
/// # Cancel safety
///
/// cancel-safe exactly when `future` is.
#[inline]
pub fn traced<'future, F>(
    guard: Guard,
    future: F,
) -> Pin<Box<dyn Future<Output = F::Output> + Send + 'future>>
where
    F: Future + Send + 'future,
{
    Box::pin(events::scope(guard, future))
}

/// Refuse a caller-built PA-ENC-TIMESTAMP that the profile does not permit.
///
/// The client realm's `disable_encrypted_timestamp` or `[plugins] clpreauth`
/// excludes it, as the exchange engine refuses its own (MIT
/// `preauth_encts.c:68-73`).
///
/// # Errors
/// Returns [`Error::EncryptedTimestampDisabled`] naming the client realm.
fn refuse_disabled_timestamp(config: &Config, request: &BuiltAsReq) -> Result<(), Error> {
    let stamped = request
        .message
        .0
        .padata
        .as_deref()
        .is_some_and(|padata| super::padata_contains(padata, super::PA_ENC_TIMESTAMP));
    if stamped && !timestamp_permitted(config, &request.client.realm) {
        return Err(Error::EncryptedTimestampDisabled {
            realm: request.client.realm.clone(),
        });
    }
    Ok(())
}

/// Select without replacement within ascending priorities using RFC 2782 draws.
///
/// # Errors
/// Returns the draw error or a transport error for an invalid draw.
fn order_srv_records<T, F>(records: &mut [(u16, u16, T, u16)], mut draw: F) -> Result<(), Error>
where
    F: FnMut(u64) -> Result<u64, Error>,
{
    records.sort_by_key(|record| record.0);
    for offset in 0..records.len() {
        let remaining = records
            .get_mut(offset..)
            .ok_or_else(|| Error::Transport("SRV selection offset".to_owned()))?;
        let Some(first) = remaining.first() else {
            break;
        };
        let priority = first.0;
        let count = remaining
            .iter()
            .take_while(|record| record.0 == priority)
            .count();
        let group = remaining
            .get_mut(..count)
            .ok_or_else(|| Error::Transport("SRV priority group".to_owned()))?;
        group.sort_by_key(|record| record.1 != 0);
        let total = group.iter().map(|record| u64::from(record.1)).sum::<u64>();
        let selected = if total == 0 {
            usize::try_from(draw(
                u64::try_from(count.saturating_sub(1))
                    .map_err(|error| Error::Transport(error.to_string()))?,
            )?)
            .map_err(|error| Error::Transport(error.to_string()))?
        } else {
            let ticket = draw(total)?;
            let mut cumulative = 0_u64;
            group
                .iter()
                .position(|record| {
                    cumulative = cumulative.saturating_add(u64::from(record.1));
                    cumulative >= ticket
                })
                .ok_or_else(|| Error::Transport("SRV draw outside weight range".to_owned()))?
        };
        group
            .get_mut(..=selected)
            .ok_or_else(|| Error::Transport("SRV draw outside group".to_owned()))?
            .rotate_right(1);
    }
    Ok(())
}

/// Draw uniformly from the inclusive range, rejecting the biased remainder.
///
/// # Errors
/// Returns a transport error if entropy acquisition or range construction fails.
fn srv_draw(maximum: u64) -> Result<u64, Error> {
    let range = maximum
        .checked_add(1)
        .ok_or_else(|| Error::Transport("SRV weight overflow".to_owned()))?;
    let threshold = range
        .wrapping_neg()
        .checked_rem(range)
        .ok_or_else(|| Error::Transport("empty SRV range".to_owned()))?;
    loop {
        let value = getrandom::u64()?;
        if value >= threshold {
            return value
                .checked_rem(range)
                .ok_or_else(|| Error::Transport("empty SRV range".to_owned()));
        }
    }
}

/// Reject an empty KDC reply.
///
/// # Errors
///
/// Returns [`Error::EmptyKdcResponse`] when `response` is empty.
#[cfg(feature = "tokio")]
fn non_empty_kdc_response(response: Vec<u8>) -> Result<Vec<u8>, Error> {
    if response.is_empty() {
        return Err(Error::EmptyKdcResponse);
    }
    Ok(response)
}

/// Split a `host[:port]` KDC entry into host and port, by the rule that
/// [`KdcEndpoint::configured_with_default_port`] documents.
///
/// # Errors
///
/// Returns [`Error::InvalidKdcEndpoint`] in the cases that
/// [`KdcEndpoint::configured_with_default_port`] documents.
#[cfg(feature = "tokio")]
pub(crate) fn parse_kdc_endpoint(value: &str, default_port: u16) -> Result<(String, u16), Error> {
    match endpoint_text::classify(value) {
        Entry::Host { host, port } => Ok((host.to_owned(), port.unwrap_or(default_port))),
        Entry::Ipv6 { text } => Ok((text.to_owned(), default_port)),
        Entry::Malformed => Err(Error::InvalidKdcEndpoint(
            endpoint_text::trimmed(value).to_owned(),
        )),
    }
}

/// Resolve every address of an SRV or URI record target; IP literals pass through.
///
/// The name of an SRV target is the one its record carries and is looked up as
/// it is. The name of a URI target is formed from its text by the relaxed rule
/// ([`owner_name`]), so an underscore label (an Active Directory host name) is
/// looked up.
///
/// A name that does not exist or has no address data gives
/// [`srv_targets::HostLookup::NoRecords`]; the text of a URI target that cannot be formed as a
/// DNS name gives [`srv_targets::HostLookup::NoName`] and no question is sent. The relaxed rule
/// of the name ([`owner_name`]) refuses an empty label, a label longer than 63 bytes, a name
/// longer than 255 wire bytes, a control character or white space, an ASCII label that starts
/// with a hyphen (a label with non-ASCII text is IDNA-encoded first, so `-é` is formed as
/// `xn----bga`), ASCII punctuation other than `-` and `_`, a colon, and non-ASCII text that IDNA
/// refuses; the rule also refuses a text that holds a backslash, a name without a label (a host
/// that is the root dot or empty) and a label that holds a dot or starts with a star (the
/// ideographic full stop U+3002 and its two siblings are IDNA-mapped to a dot inside the label).
/// Either way the target is skipped, as MIT skips an entry whose lookup gives
/// `EAI_NONAME` or `EAI_NODATA` (`src/lib/krb5/os/sendto_kdc.c:773-779`).
///
/// MIT looks a URI or SRV target host up with `getaddrinfo(host, port, AI_ADDRCONFIG |
/// AI_NUMERICSERV)` (`sendto_kdc.c:845-858`), and glibc sends no question for a name of most of
/// the kinds that the rule refuses (an empty label, a label or name that is too long, white
/// space, a control character, ASCII punctuation, a label that starts with a star or holds a
/// dot, a first label that starts with a hyphen), so the skip follows MIT there. The rule is
/// stricter than `getaddrinfo` for five kinds of name that glibc asks or answers (an EXECUTOR
/// decision: security beats leniency): a lone `*`, which glibc reads as no host name and, with
/// the port, answers with the loopback addresses; a label that starts with a hyphen after the
/// first label (`a.-b.example`); a backslash before a letter, an underscore, or a hyphen that
/// does not start the first label (`a\b.example` is asked as `ab.example`); the three-digit
/// decimal escape of a digit, a letter, an underscore or a hyphen (`a\065b.example` is asked as
/// `aAb.example`: glibc asks 64 of the 256 values, 63 at the start of the first label, where the
/// hyphen is not asked); and the root dot. A realm, a site and the host of a TXT realm lookup
/// are not looked up by `getaddrinfo` but by `res_nsearch` (`src/lib/krb5/os/dnsglue.c:93,161`),
/// which asks every name except one with an empty label, a label over 63 bytes, a name over 253
/// bytes or a malformed escape (`\1`, `\12`). For those names every other refusal of the rule
/// is this crate's stricter rule too, not MIT behaviour: a backslash that forms an escape, a
/// control character, white space, ASCII punctuation, a colon, a label that starts with a star
/// or a hyphen (and so a lone `*`), and non-ASCII text that IDNA refuses or maps to a dot.
///
/// # Errors
///
/// Returns [`Error::DnsSrvLookup`] when the address lookup fails for any other
/// reason (a SERVFAIL, a refusal, a timeout), which aborts discovery as MIT's
/// `EAI_AGAIN` does (`src/lib/krb5/os/sendto_kdc.c:764-766,1542-1545`).
///
/// # Cancel safety
///
/// cancel-safe: DNS lookups change no state. Dropping the future abandons
/// the lookup, which the caller can repeat.
#[cfg(feature = "tokio")]
async fn resolve_dns_endpoint_host(
    resolver: &TokioResolver,
    realm: &str,
    protocol: KdcProtocol,
    target: &srv_targets::Target,
) -> Result<srv_targets::HostLookup, Error> {
    let text = target.text.as_str();
    if text.parse::<IpAddr>().is_ok() {
        return Ok(srv_targets::HostLookup::Addresses(vec![text.to_owned()]));
    }

    let name = if let Some(name) = &target.name {
        name.clone()
    } else {
        let mut fully_qualified = text.to_owned();
        if !fully_qualified.ends_with('.') {
            fully_qualified.push('.');
        }
        let Ok(name) = owner_name(&fully_qualified) else {
            return Ok(srv_targets::HostLookup::NoName);
        };
        name
    };
    match resolver.lookup_ip(name).await {
        Ok(lookup) => {
            let hosts: Vec<String> = lookup.iter().map(|ip| ip.to_string()).collect();
            Ok(if hosts.is_empty() {
                srv_targets::HostLookup::NoRecords
            } else {
                srv_targets::HostLookup::Addresses(hosts)
            })
        }
        Err(source) if source.is_no_records_found() => Ok(srv_targets::HostLookup::NoRecords),
        Err(source) => Err(Error::DnsSrvLookup {
            realm: realm.to_owned(),
            protocol,
            message: format!("target {text}: {source}"),
        }),
    }
}

/// Parse a DNS server literal by the rule that [`Tokio::with_dns_server`]
/// documents, after trimming `value` with `str::trim`.
///
/// A `core::net::SocketAddr` gives its address and port; else a
/// `core::net::IpAddr` gives its address with port 53. A zone id (`%` in the
/// text) is refused: the resolver's server address has no scope, so dropping it
/// would send queries to another interface's link-local peer.
///
/// # Errors
///
/// Returns a description of the problem when the trimmed `value` is empty, has a
/// zone id, or parses as neither a `core::net::SocketAddr` nor a
/// `core::net::IpAddr`.
#[cfg(feature = "tokio")]
fn parse_dns_server(value: &str) -> Result<(IpAddr, u16), String> {
    let server = value.trim();
    if server.is_empty() {
        return Err("empty DNS server override".to_owned());
    }

    if server.contains('%') {
        return Err(format!("a zone id is not supported in {server:?}"));
    }

    if let Ok(addr) = server.parse::<SocketAddr>() {
        return Ok((addr.ip(), addr.port()));
    }

    if let Ok(ip) = server.parse::<IpAddr>() {
        return Ok((ip, 53));
    }

    Err(format!("expected IP literal or IP:port, got {server:?}"))
}

/// The KRB-ERROR code of `bytes`, if they decode as a KRB-ERROR.
#[cfg(feature = "tokio")]
fn kdc_error_code(bytes: &[u8]) -> Option<i32> {
    decode_krb_error(bytes).ok().map(|error| error.error_code)
}

/// Whether [`KdcProtocol::Auto`] tries UDP first for a request of
/// `request_len` bytes under `udp_preference_limit`.
#[cfg(feature = "tokio")]
fn auto_uses_udp_first(config: &Config, request_len: usize) -> bool {
    let configured = config.libdefaults.udp_preference_limit;
    let limit: i32 = if configured < 0_i32 {
        1465_i32
    } else {
        configured.min(32_700_i32)
    };
    usize::try_from(limit).is_ok_and(|max| request_len <= max)
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::{error::Error as StdError, net::IpAddr, time::Duration};
    use std::{sync::mpsc::channel, thread};

    use chrono::DateTime;
    use rasn::der;
    use rasn_kerberos::{KerberosString, KerberosTime, KrbError, PrincipalName};
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::UdpSocket,
        time::timeout,
    };

    use self::loopback_pair::bind_tcp_and_udp_pair;
    use super::{TCP_RECORD_MARK_LEN, parse_dns_server, tcp_record_frame};

    /// Loopback TCP and UDP port pairs for the tests of this module.
    mod loopback_pair;

    /// The frame is the mark then the request, in one allocation sized for exactly that.
    ///
    /// `Vec::with_capacity(n)` requests exactly `n` bytes from the allocator, and `capacity()` is
    /// documented as at least `n` and not more than the allocation, never as exactly `n`. A frame
    /// that was grown instead ends with the capacity of a growth step, which no request of this
    /// test reaches.
    #[test]
    fn tcp_record_frame_reserves_exactly_the_frame() -> Result<(), super::Error> {
        // Given requests short enough that a frame grown by doubling would end larger than the frame.
        for request in [&[1_u8][..], &[1, 2], &[1, 2, 3]] {
            // When the frame is built with the record mark of the request.
            let mark =
                super::tcp_request_length(request.len(), super::TcpFraming::Kdc)?.to_be_bytes();
            let frame = tcp_record_frame(mark, request);
            // Then it is the mark followed by the request.
            assert_eq!(frame.get(..TCP_RECORD_MARK_LEN), Some(mark.as_slice()));
            assert_eq!(frame.get(TCP_RECORD_MARK_LEN..), Some(request));
            // And it holds at least the frame, with the capacity that an exact request of the
            // frame's size gives, so that no reallocation grew it.
            let reserved = TCP_RECORD_MARK_LEN.saturating_add(request.len());
            assert!(frame.capacity() >= reserved, "capacity below the frame");
            assert_eq!(
                frame.capacity(),
                Vec::<u8>::with_capacity(reserved).capacity(),
                "reallocated for a request of {} bytes",
                request.len()
            );
        }
        Ok(())
    }

    /// Parsed UDP limits reach Auto transport with MIT fallback, cap and boundary.
    #[test]
    fn profile_udp_preference_boundaries() -> Result<(), super::ConfigError> {
        for (limit, size, expected) in [
            (-1_i32, 1465_usize, true),
            (0_i32, 1_usize, false),
            (-1_i32, 1466_usize, false),
            (1_i32, 1_usize, true),
            (1_i32, 2_usize, false),
            (32_701_i32, 32_701_usize, false),
            (32_701_i32, 32_700_usize, true),
        ] {
            let config =
                super::Config::parse(&format!("[libdefaults]\n udp_preference_limit = {limit}\n"))?;
            assert_eq!(super::auto_uses_udp_first(&config, size), expected);
        }
        Ok(())
    }

    /// Invalid entropy ranges are errors rather than a fabricated zero draw.
    #[test]
    fn srv_draw_rejects_overflowing_range() {
        assert!(matches!(
            super::srv_draw(u64::MAX),
            Err(super::Error::Transport(_))
        ));
    }

    /// A singleton entropy range returns its sole index without rejecting every draw.
    #[test]
    fn srv_draw_singleton_terminates() -> Result<(), Box<dyn StdError>> {
        let (sender, receiver) = channel();
        let worker = thread::spawn(move || sender.send(super::srv_draw(0)));
        let draw = receiver.recv_timeout(Duration::from_secs(10))??;
        worker
            .join()
            .map_err(|_panic| "SRV draw worker panicked")??;
        assert_eq!(draw, 0);
        Ok(())
    }

    /// Default transport configuration retains the documented 16 MiB TCP cap.
    #[test]
    fn default_tcp_response_limit_is_sixteen_mib() {
        assert_eq!(super::Tokio::new().tcp_response_limit, 0x0100_0000);
    }

    /// Endpoint syntax preserves explicit ports, default ports and malformed-host handling.
    #[test]
    fn endpoint_port_boundaries() -> Result<(), super::Error> {
        for (input, host, port) in [
            ("kdc:89", "kdc", 89),
            ("fe80::1%eth0", "fe80::1%eth0", 88),
            ("[::1]:65535", "::1", 0xFFFF),
        ] {
            assert_eq!(
                super::parse_kdc_endpoint(input, 88)?,
                (host.to_owned(), port)
            );
        }
        for input in [
            "",
            ":88",
            "host:",
            "[::1]:65536",
            "host::89",
            "a:b:80",
            "749",
            "host :88",
        ] {
            assert!(matches!(
                super::parse_kdc_endpoint(input, 88),
                Err(super::Error::InvalidKdcEndpoint(_))
            ));
        }
        Ok(())
    }

    /// Pinned Auto preserves an ordinary UDP response instead of opening TCP.
    #[tokio::test]
    async fn pinned_auto_preserves_ordinary_udp_reply() -> Result<(), Box<dyn StdError>> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let address = socket.local_addr()?;
        let transport = super::Tokio::new();
        let peer = async {
            let mut request = [0; 32];
            let (_, client) =
                timeout(Duration::from_secs(10), socket.recv_from(&mut request)).await??;
            let _: usize = socket.send_to(b"ordinary", client).await?;
            Ok::<_, Box<dyn StdError>>(())
        };
        let (sent, result) = tokio::join!(
            peer,
            transport.send_pinned(super::KdcProtocol::Auto, address, b"request")
        );
        sent?;
        let (response, stream) = result?;
        assert_eq!(response, b"ordinary");
        assert!(
            stream.is_none(),
            "UDP must not fabricate a TCP conversation"
        );
        Ok(())
    }

    /// Pinned Auto retries a UDP response-too-big error on a retained TCP stream.
    #[tokio::test]
    async fn pinned_auto_retries_response_too_big() -> Result<(), Box<dyn StdError>> {
        let (listener, socket) = bind_tcp_and_udp_pair().await?;
        let address = listener.local_addr()?;
        let response = der::encode(&KrbError {
            pvno: 5_i32.into(),
            msg_type: 30_i32.into(),
            ctime: None,
            cusec: None,
            stime: KerberosTime(
                DateTime::from_timestamp(1_893_553_440, 0)
                    .ok_or("time")?
                    .fixed_offset(),
            ),
            susec: 0_i32.into(),
            error_code: super::KRB_ERR_RESPONSE_TOO_BIG,
            crealm: None,
            cname: None,
            realm: KerberosString::try_from("TEST.GOKRB5")?,
            sname: PrincipalName {
                r#type: 2_i32,
                string: vec![KerberosString::try_from("krbtgt")?],
            },
            e_text: None,
            e_data: None,
        })?;
        let transport = super::Tokio::new();
        let peer = async {
            let mut request = [0; 32];
            let (_, client) =
                timeout(Duration::from_secs(10), socket.recv_from(&mut request)).await??;
            let _: usize = socket.send_to(&response, client).await?;
            let (mut stream, _) = timeout(Duration::from_secs(10), listener.accept()).await??;
            let mut framed = [0; 11];
            let _: usize =
                timeout(Duration::from_secs(10), stream.read_exact(&mut framed)).await??;
            stream.write_all(&[0, 0, 0, 1, 42]).await?;
            Ok::<_, Box<dyn StdError>>(stream)
        };
        let (sent, result) = tokio::join!(
            peer,
            transport.send_pinned(super::KdcProtocol::Auto, address, b"request")
        );
        let connection = sent?;
        let (reply, stream) = result?;
        assert_eq!(reply, [42]);
        assert!(stream.is_some(), "TCP fallback retains its connection");
        drop(connection);
        Ok(())
    }

    /// Numeric framing boundaries are tested without allocating multi-gigabyte requests.
    #[test]
    fn tcp_lengths_are_service_specific() -> Result<(), super::Error> {
        assert_eq!(
            super::tcp_request_length(0x7FFF_FFFF, super::TcpFraming::Kdc)?,
            0x7FFF_FFFF
        );
        assert!(
            super::tcp_request_length(0x8000_0000, super::TcpFraming::Kdc)
                .err()
                .is_some()
        );
        assert_eq!(
            super::tcp_request_length(0x8000_0000, super::TcpFraming::Kpasswd)?,
            0x8000_0000
        );
        super::validate_tcp_length(u32::MAX, super::TcpFraming::Kpasswd)?;
        Ok(())
    }

    /// A zero draw selects zero-weight records before weighted peers at equal priority.
    #[test]
    fn srv_zero_draw_selects_zero_weight() -> Result<(), super::Error> {
        let mut records = vec![
            (1, 3, "heavy".to_owned(), 88),
            (1, 0, "zero".to_owned(), 88),
            (2, 8, "later".to_owned(), 88),
        ];
        super::order_srv_records(&mut records, |_| Ok(0))?;
        assert_eq!(
            records.first().map(|record| record.2.as_str()),
            Some("zero")
        );
        assert_eq!(
            records.last().map(|record| record.2.as_str()),
            Some("later")
        );
        Ok(())
    }

    /// Inclusive draws cover both weighted boundaries without replacing selected records.
    #[test]
    fn srv_weight_boundaries_select_each_peer() -> Result<(), super::Error> {
        for (ticket, expected) in [(0, "light"), (1, "light"), (2, "heavy"), (4, "heavy")] {
            let mut records = vec![
                (1, 1, "light".to_owned(), 88),
                (1, 3, "heavy".to_owned(), 88),
            ];
            let mut first = true;
            super::order_srv_records(&mut records, |_| {
                let value = if first { ticket } else { 0 };
                first = false;
                Ok(value)
            })?;
            assert_eq!(
                records.first().map(|record| record.2.as_str()),
                Some(expected)
            );
            assert_ne!(records.first(), records.last());
        }
        Ok(())
    }

    /// All-zero groups use the injected index draw rather than a fixed ordering.
    #[test]
    fn srv_all_zero_weights_use_uniform_index() -> Result<(), super::Error> {
        let mut records = vec![
            (1, 0, "first".to_owned(), 88),
            (1, 0, "second".to_owned(), 88),
        ];
        super::order_srv_records(&mut records, Ok)?;
        assert_eq!(
            records.first().map(|record| record.2.as_str()),
            Some("second")
        );
        Ok(())
    }

    /// A bare IP literal selects the standard DNS port 53.
    #[test]
    fn parses_dns_server_override_ip_and_default_port() -> Result<(), String> {
        assert_eq!(
            parse_dns_server("127.0.0.1")?,
            (IpAddr::from([127, 0, 0, 1]), 53),
            "a bare IP literal must use port 53"
        );
        Ok(())
    }

    /// An `ip:port` literal keeps its explicit port.
    #[test]
    fn parses_dns_server_override_ip_and_explicit_port() -> Result<(), String> {
        assert_eq!(
            parse_dns_server("127.0.88.53:5353")?,
            (IpAddr::from([127, 0, 88, 53]), 5353),
            "an explicit port must be kept"
        );
        Ok(())
    }

    /// A host name is rejected: the override must be an IP literal.
    #[test]
    fn rejects_dns_server_override_hostname() {
        assert!(
            parse_dns_server("dns.test.gokrb5:53").is_err(),
            "a host name must be rejected"
        );
    }
}
