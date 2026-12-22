//! The resolver that each discovery call site builds (FU-TST-P73, C30-U2-02).
//!
//! A resolver builder takes its choice of the hosts file from its caller, so the call site decides
//! it, and the tests of the helpers (`txt_resolver`, `locate_resolver`) cannot see which one a
//! site uses. `built` of `records.rs` records `(explicit server, hosts file use)` of every
//! resolver this thread asks for, before the build; each test here drives ONE entry point with an
//! explicit DNS server on a closed loopback port (nothing answers, no network is reached), polls
//! it once (an entry point builds its resolver before its first question, so the first poll
//! records it) and drops it, and asserts the whole record: `[(true, Never)]` for the two TXT
//! lookups of a realm, and
//! `[(true, EXPLICIT)]` for the discovery of servers, whose resolver reads the hosts file with an
//! explicit server on Unix and none on Windows (`FU-DSC-P66`).
//!
//! The arms with the system resolver are covered by the test of `discovery_resolver`, the one
//! choke point of the four discovery sites: the other entry points would reach the machine's
//! name server.
//!
//! The record is per thread and `libtest` gives every test its own thread (measured with the
//! toolchain 1.100.0, `--test-threads=1` included): every test still clears the record first and
//! asserts the whole of it, as a cheap guard, so none passes on what an earlier test left.

use core::{
    error::Error,
    net::{Ipv4Addr, SocketAddr},
    pin::pin,
    task::{Context, Waker},
};

use hickory_resolver::config::ResolveHosts;

use super::{KdcProtocol, Tokio, closed_port_tests::reserve_closed_tcp_port, password_dns};
use crate::{
    config::Config,
    discovery::{
        locate::{EndpointRole, uri_servers},
        records::{built, system_stand_in::StandIn},
    },
};

/// What `locate_resolver` builds with an explicit server: the machine's hosts file on Unix, none
/// on Windows (the resolver builder panics there without `SystemRoot`).
#[cfg(not(windows))]
const EXPLICIT: ResolveHosts = ResolveHosts::Auto;

/// What `locate_resolver` builds with an explicit server on Windows.
#[cfg(windows)]
const EXPLICIT: ResolveHosts = ResolveHosts::Never;

/// A transport whose explicit DNS server is a closed loopback port.
fn closed_server() -> Result<Tokio, Box<dyn Error>> {
    let port = reserve_closed_tcp_port()?;
    Ok(Tokio::new().with_dns_server(&format!("127.0.0.1:{port}"))?)
}

/// A profile that discovers by SRV records only (no URI lookup) and by TXT records.
fn srv_only() -> Result<Config, Box<dyn Error>> {
    Ok(Config::parse(
        "[libdefaults]\ndns_lookup_kdc = true\ndns_lookup_realm = true\ndns_uri_lookup = false\nrequest_timeout = 5s\n",
    )?)
}

/// The resolvers asked for by the first poll of `future`.
///
/// The record of this thread is cleared first. The future is polled once and dropped, so it waits
/// for no answer (a closed port is answered after the timeouts of the resolver, and by a refusal
/// that Windows delays by about two seconds per address).
fn asked<T>(future: impl Future<Output = T>) -> Vec<(bool, ResolveHosts)> {
    drop(built::take());
    let mut call = pin!(future);
    let _state = call.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    built::take()
}

/// The global `_kerberos` TXT lookup of `default_realm` builds the resolver of a TXT lookup.
#[tokio::test]
async fn the_global_txt_lookup_of_the_default_realm_builds_the_txt_resolver()
-> Result<(), Box<dyn Error>> {
    let transport = closed_server()?;
    let config = srv_only()?;
    assert_eq!(
        asked(transport.host_realms(&config).default_realm(None, None)),
        [(true, ResolveHosts::Never)]
    );
    Ok(())
}

/// The TXT lookup of a host's realm builds the resolver of a TXT lookup, for the fallback realm
/// and for the default realm of a local host name.
#[tokio::test]
async fn the_txt_lookup_of_a_host_realm_builds_the_txt_resolver() -> Result<(), Box<dyn Error>> {
    let transport = closed_server()?;
    let config = srv_only()?;
    assert_eq!(
        asked(
            transport
                .host_realms(&config)
                .fallback_realm(None, "host.example.com")
        ),
        [(true, ResolveHosts::Never)],
        "fallback_realm"
    );
    assert_eq!(
        asked(
            transport
                .host_realms(&config)
                .default_realm(None, Some("host.example.com"))
        ),
        [(true, ResolveHosts::Never)],
        "default_realm of a local host name"
    );
    Ok(())
}

/// The URI lookup builds the resolver of the discovery of servers, through the locator and
/// directly.
#[tokio::test]
async fn the_uri_lookup_builds_the_resolver_of_the_discovery_of_servers()
-> Result<(), Box<dyn Error>> {
    let transport = closed_server()?;
    let config = Config::parse("[libdefaults]\ndns_lookup_kdc = true\ndns_uri_lookup = true\n")?;
    assert_eq!(
        asked(uri_servers(
            &transport,
            &config,
            "EXAMPLE.COM",
            EndpointRole::Kdc,
            KdcProtocol::Udp
        )),
        [(true, EXPLICIT)],
        "uri_servers"
    );
    assert_eq!(
        asked(transport.locator(&config).locate(
            None,
            "EXAMPLE.COM",
            EndpointRole::Kdc,
            KdcProtocol::Udp
        )),
        [(true, EXPLICIT)],
        "locate"
    );
    Ok(())
}

/// The SRV lookup of the KDCs builds the resolver of the discovery of servers.
#[tokio::test]
async fn the_srv_lookup_builds_the_resolver_of_the_discovery_of_servers()
-> Result<(), Box<dyn Error>> {
    let transport = closed_server()?;
    let config = srv_only()?;
    assert_eq!(
        asked(transport.discover_kdcs(&config, "EXAMPLE.COM", KdcProtocol::Udp)),
        [(true, EXPLICIT)],
        "discover_kdcs"
    );
    assert_eq!(
        asked(transport.discover_srv_endpoints("_kerberos", "EXAMPLE.COM", KdcProtocol::Tcp, None)),
        [(true, EXPLICIT)],
        "discover_srv_endpoints"
    );
    Ok(())
}

/// The `_kpasswd` lookups, for one protocol and for both, build the resolver of the discovery of
/// servers.
#[tokio::test]
async fn the_kpasswd_lookups_build_the_resolver_of_the_discovery_of_servers()
-> Result<(), Box<dyn Error>> {
    let transport = closed_server()?;
    let config = srv_only()?;
    for (protocol, what) in [
        (KdcProtocol::Udp, "discover"),
        (KdcProtocol::Auto, "discover_auto"),
    ] {
        assert_eq!(
            asked(transport.discover_kpasswd_servers(&config, "EXAMPLE.COM", protocol)),
            [(true, EXPLICIT)],
            "discover_kpasswd_servers {what}"
        );
    }
    assert_eq!(
        asked(password_dns::discover(
            &transport,
            &config,
            "EXAMPLE.COM",
            KdcProtocol::Tcp
        )),
        [(true, EXPLICIT)],
        "password_dns::discover"
    );
    assert_eq!(
        asked(password_dns::discover_auto(
            &transport,
            &config,
            "EXAMPLE.COM"
        )),
        [(true, EXPLICIT)],
        "password_dns::discover_auto"
    );
    Ok(())
}

/// The choke point derives the resolver and the flag from the one DNS server.
///
/// An explicit server resolves the targets and reads the hosts file where the platform allows,
/// the system resolver resolves none and reads no hosts file. The system arm builds its resolver
/// from the configuration that the test stands in for the machine's (FU-TST-P81), as the helper
/// tests of `records.rs` do: what is pinned is the choice of the resolver and its options, not
/// the machine's name servers.
#[test]
fn the_choke_point_derives_the_resolver_and_the_flag_from_the_one_server()
-> Result<(), Box<dyn Error>> {
    let _system = StandIn::serving(SocketAddr::from((Ipv4Addr::LOCALHOST, 5300)));
    drop(built::take());
    let (explicit, explicit_resolves) = closed_server()?.discovery_resolver()?;
    assert_eq!(built::take(), [(true, EXPLICIT)], "an explicit server");
    assert!(explicit_resolves, "an explicit server resolves the targets");
    assert_eq!(explicit.options().use_hosts_file, EXPLICIT);
    let (system, system_resolves) = Tokio::new().discovery_resolver()?;
    assert_eq!(
        built::take(),
        [(false, ResolveHosts::Never)],
        "the system resolver"
    );
    assert!(!system_resolves, "the system resolver keeps the targets");
    assert_eq!(system.options().use_hosts_file, ResolveHosts::Never);
    Ok(())
}
