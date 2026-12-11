//! Server roles and registered locators (MIT-dns-1, -7, MIT-plugin-6): the typed
//! `discovery::locate` API.

extern crate alloc;

use alloc::sync::Arc;
use std::sync::{Mutex, PoisonError};

use hickory_resolver::proto::rr::RecordType;
use rskrb5_ng::{
    client::transport::{KdcEndpoint, KdcEndpointSource, KdcProtocol, Tokio},
    config::Config,
    discovery::locate::EndpointRole,
    error::Client as ClientError,
    extensions::{
        Extension, LocateRequest, LocateService, LocateTransport, ProviderError, Registry,
        ServerAddress, ServerLocator,
    },
};

use crate::{
    TestError,
    fixture::{Dns, Reply, srv, uri},
};

/// The realm every test discovers.
const REALM: &str = "TEST.GOKRB5";
/// URI discovery name of the KDC service.
const KDC_URI: &str = "_kerberos.test.gokrb5.";

/// A profile with DNS discovery and URI records.
fn config(uri_lookup: bool) -> Result<Config, TestError> {
    Ok(Config::parse(&format!(
        "[libdefaults]\ndns_lookup_kdc = true\ndns_uri_lookup = {uri_lookup}\n"
    ))?)
}

/// A transport that asks `dns`.
fn via(dns: &Dns) -> Result<Tokio, TestError> {
    Ok(Tokio::new().with_dns_server(&dns.address().to_string())?)
}

/// The `host:port` of each endpoint.
fn authorities(endpoints: &[KdcEndpoint]) -> Vec<String> {
    endpoints.iter().map(KdcEndpoint::authority).collect()
}

/// MIT-dns-7 (record side): a primary KDC is a URI record with the `m` flag.
#[tokio::test]
async fn the_primary_role_needs_the_m_flag() -> Result<(), TestError> {
    // Given a flagged and an unflagged record.
    let dns = Dns::start([(
        KDC_URI,
        RecordType::Unknown(256),
        Reply::Records(vec![
            uri(0, "krb5srv::tcp:127.0.0.1:1088"),
            uri(1, "krb5srv:m:tcp:127.0.0.1:1089"),
        ]),
    )])
    .await?;
    let transport = via(&dns)?;
    let profile = config(true)?;
    // When each role is located.
    let any = transport
        .locator(&profile)
        .locate(None, REALM, EndpointRole::Kdc, KdcProtocol::Tcp)
        .await?;
    let primary = transport
        .locator(&profile)
        .locate(None, REALM, EndpointRole::PrimaryKdc, KdcProtocol::Tcp)
        .await?;
    // Then the primary role sees only the flagged record.
    assert_eq!(authorities(&any), ["127.0.0.1:1088", "127.0.0.1:1089"]);
    assert_eq!(authorities(&primary), ["127.0.0.1:1089"]);
    Ok(())
}

/// MIT-dns-1: the administration server has its own role, port and labels.
#[tokio::test]
async fn the_admin_role_uses_its_own_profile_key_and_dns_labels() -> Result<(), TestError> {
    // Given a configured realm and a DNS-only realm.
    let dns = Dns::start([
        (
            "_kerberos-adm._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 7749, "127.0.0.1.")?]),
        ),
        (
            "_kerberos._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 88, "127.0.0.2.")?]),
        ),
    ])
    .await?;
    let transport = via(&dns)?;
    let configured = Config::parse(
        "[libdefaults]\ndns_lookup_kdc = true\n[realms]\nTEST.GOKRB5 = {\nadmin_server = adm.example\n}\n",
    )?;
    // When the administration server is located for each.
    let listed = transport
        .locator(&configured)
        .locate(None, REALM, EndpointRole::Kadmin, KdcProtocol::Tcp)
        .await?;
    let published = transport
        .locator(&config(false)?)
        .locate(None, REALM, EndpointRole::Kadmin, KdcProtocol::Tcp)
        .await?;
    // Then the profile's host takes port 749 and DNS answers `_kerberos-adm`.
    assert_eq!(authorities(&listed), ["adm.example:749"]);
    assert_eq!(authorities(&published), ["127.0.0.1:7749"]);
    Ok(())
}

/// The protocol and `host:port` of each endpoint.
fn typed(endpoints: &[KdcEndpoint]) -> Vec<(KdcProtocol, String)> {
    endpoints
        .iter()
        .map(|endpoint| (endpoint.protocol, endpoint.authority()))
        .collect()
}

/// Every protocol a caller can ask for.
const PROTOCOLS: [KdcProtocol; 3] = [KdcProtocol::Tcp, KdcProtocol::Udp, KdcProtocol::Auto];

/// The profile stage gives the `Kadmin` role TCP only, whatever protocol the caller asks for.
///
/// MIT asks for the administration server with `no_udp` (`changepw.c:69-70`,
/// `k5_locate_server(.., locate_service_kadmin, TRUE)`; `locate_kdc.c:858`:
/// `transport = no_udp ? TCP : TCP_OR_UDP`). The `Kpasswd` role is asked with `no_udp` false
/// (`changepw.c:66-67`), and the KDC roles never are: they keep the protocol asked for.
#[tokio::test]
async fn the_profile_gives_the_kadmin_role_tcp_only() -> Result<(), TestError> {
    // Given a profile that lists a server of every role.
    let dns = Dns::start([]).await?;
    let profile = Config::parse(
        "[libdefaults]\ndns_lookup_kdc = false\n[realms]\nTEST.GOKRB5 = {\nkdc = kdc.example\nprimary_kdc = primary.example\nadmin_server = adm.example\nkpasswd_server = pw.example\n}\n",
    )?;
    for (role, authority) in [
        (EndpointRole::Kdc, "kdc.example:88"),
        (EndpointRole::PrimaryKdc, "primary.example:88"),
        (EndpointRole::Kadmin, "adm.example:749"),
        (EndpointRole::Kpasswd, "pw.example:464"),
    ] {
        for protocol in PROTOCOLS {
            if role == EndpointRole::Kpasswd && protocol == KdcProtocol::Auto {
                continue;
            }
            // When the role is located with each protocol.
            let found = via(&dns)?
                .locator(&profile)
                .locate(None, REALM, role, protocol)
                .await?;
            // Then only the administration server is pinned to TCP.
            let expected = if role == EndpointRole::Kadmin {
                KdcProtocol::Tcp
            } else {
                protocol
            };
            assert_eq!(
                typed(&found),
                [(expected, authority.to_owned())],
                "{role:?} {protocol:?}"
            );
        }
    }
    Ok(())
}

/// The DNS stages of the `Kadmin` role are TCP only as well: the URI records of a UDP and of a
/// TCP server, then the SRV records.
#[tokio::test]
async fn dns_gives_the_kadmin_role_tcp_only() -> Result<(), TestError> {
    // Given a realm that publishes a UDP and a TCP URI record for the administration server.
    let uri_dns = Dns::start([(
        "_kerberos-adm.test.gokrb5.",
        RecordType::Unknown(256),
        Reply::Records(vec![
            uri(0, "krb5srv::udp:127.0.0.1:7750"),
            uri(1, "krb5srv::tcp:127.0.0.1:7749"),
        ]),
    )])
    .await?;
    // And a realm that publishes only an SRV record.
    let srv_dns = Dns::start([(
        "_kerberos-adm._tcp.test.gokrb5.",
        RecordType::SRV,
        Reply::Records(vec![srv(0, 7749, "127.0.0.1.")?]),
    )])
    .await?;
    for protocol in PROTOCOLS {
        // When the administration server is located with each protocol.
        let by_uri = via(&uri_dns)?
            .locator(&config(true)?)
            .locate(None, REALM, EndpointRole::Kadmin, protocol)
            .await?;
        let by_srv = via(&srv_dns)?
            .locator(&config(false)?)
            .locate(None, REALM, EndpointRole::Kadmin, protocol)
            .await?;
        // Then both stages answer with the TCP server.
        let tcp = [(KdcProtocol::Tcp, "127.0.0.1:7749".to_owned())];
        assert_eq!(typed(&by_uri), tcp, "uri {protocol:?}");
        assert_eq!(typed(&by_srv), tcp, "srv {protocol:?}");
    }
    Ok(())
}

/// A locator that answers the administration server and records the transports it was asked for.
struct Administration(Arc<Mutex<Vec<LocateTransport>>>);

impl ServerLocator for Administration {
    fn id(&self) -> &'static str {
        "administration"
    }

    fn locate(
        &self,
        request: &LocateRequest<'_>,
    ) -> Result<Option<Vec<ServerAddress>>, ProviderError> {
        if request.service != LocateService::Kadmin {
            return Ok(None);
        }
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request.transport);
        Ok(Some(vec![ServerAddress::new("loc.example", 749)]))
    }
}

/// The registered locators are asked for TCP only when the administration server is located.
#[tokio::test]
async fn a_registered_locator_is_asked_for_tcp_only_for_the_kadmin_role() -> Result<(), TestError> {
    for protocol in PROTOCOLS {
        // Given a locator that records what it is asked.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut registry = Registry::new();
        registry.register(Extension::ServerLocator(Arc::new(Administration(
            Arc::clone(&seen),
        ))))?;
        let dns = Dns::start([]).await?;
        // When the administration server is located with each protocol.
        let found = via(&dns)?
            .locator(&config(false)?)
            .locate(Some(&registry), REALM, EndpointRole::Kadmin, protocol)
            .await?;
        // Then the locator was asked for TCP once, and its server is a TCP server.
        assert_eq!(
            typed(&found),
            [(KdcProtocol::Tcp, "loc.example:749".to_owned())],
            "{protocol:?}"
        );
        assert_eq!(
            *seen.lock().unwrap_or_else(PoisonError::into_inner),
            [LocateTransport::Tcp],
            "{protocol:?}"
        );
    }
    Ok(())
}

/// A registered locator, a failing one, and the profile all come before DNS (MIT-plugin-6).
struct Fixed(Result<Vec<ServerAddress>, &'static str>);

impl ServerLocator for Fixed {
    fn id(&self) -> &'static str {
        "fixed"
    }

    fn locate(
        &self,
        request: &LocateRequest<'_>,
    ) -> Result<Option<Vec<ServerAddress>>, ProviderError> {
        match (&self.0, request.service) {
            (Ok(addresses), LocateService::Kdc) => Ok(Some(addresses.clone())),
            (Err(reason), LocateService::Kdc) => Err((*reason).into()),
            (Ok(_) | Err(_), _) => Ok(None),
        }
    }
}

/// A registry holding `locator`.
fn registry_of(locator: Fixed) -> Result<Registry, TestError> {
    let mut registry = Registry::new();
    registry.register(Extension::ServerLocator(Arc::new(locator)))?;
    Ok(registry)
}

/// MIT-plugin-6: a registered locator is asked before the profile and DNS.
#[tokio::test]
async fn a_registered_locator_answers_before_the_profile_and_dns() -> Result<(), TestError> {
    // Given a locator and a profile that lists a different KDC.
    let dns = Dns::start([]).await?;
    let registry = registry_of(Fixed(Ok(vec![ServerAddress::new(
        "provided.example",
        8888,
    )])))?;
    let profile = Config::parse(
        "[libdefaults]\ndns_lookup_kdc = true\n[realms]\nTEST.GOKRB5 = {\nkdc = listed.example\n}\n",
    )?;
    // When the KDCs are located with and without the registry.
    let transport = via(&dns)?;
    let provided = transport
        .locator(&profile)
        .locate(Some(&registry), REALM, EndpointRole::Kdc, KdcProtocol::Tcp)
        .await?;
    let listed = transport
        .locator(&profile)
        .locate(None, REALM, EndpointRole::Kdc, KdcProtocol::Tcp)
        .await?;
    // Then the locator wins, the profile is used without it, and DNS is never asked.
    assert_eq!(authorities(&provided), ["provided.example:8888"]);
    assert_eq!(
        provided.first().map(|endpoint| endpoint.source),
        Some(KdcEndpointSource::Provider)
    );
    assert_eq!(authorities(&listed), ["listed.example:88"]);
    assert_eq!(dns.questions()?, Vec::<String>::new());
    Ok(())
}

/// A locator that fails stops the lookup with a typed error.
#[tokio::test]
async fn a_failing_locator_stops_the_lookup() -> Result<(), TestError> {
    // Given a locator that fails.
    let dns = Dns::start([]).await?;
    let registry = registry_of(Fixed(Err("no route to the locator")))?;
    // When the KDCs are located.
    let result = via(&dns)?
        .locator(&config(false)?)
        .locate(Some(&registry), REALM, EndpointRole::Kdc, KdcProtocol::Tcp)
        .await;
    // Then the failure is the error, and DNS is not asked.
    assert!(matches!(result, Err(ClientError::Locate(_))), "{result:?}");
    assert_eq!(dns.questions()?, Vec::<String>::new());
    Ok(())
}

/// A locator that names one KDC host, for one transport only.
struct For {
    /// The locator's identifier.
    id: &'static str,
    /// The only transport it answers.
    transport: LocateTransport,
    /// The host it names.
    host: &'static str,
}

impl ServerLocator for For {
    fn id(&self) -> &'static str {
        self.id
    }

    fn locate(
        &self,
        request: &LocateRequest<'_>,
    ) -> Result<Option<Vec<ServerAddress>>, ProviderError> {
        Ok(
            (request.service == LocateService::Kdc && request.transport == self.transport)
                .then(|| vec![ServerAddress::new(self.host, 88)]),
        )
    }
}

/// The `Auto` servers of the realm's KDCs from a registry that holds `locators`, in order.
async fn auto_servers(locators: [For; 2]) -> Result<Vec<String>, TestError> {
    let mut registry = Registry::new();
    for locator in locators {
        registry.register(Extension::ServerLocator(Arc::new(locator)))?;
    }
    let dns = Dns::start([]).await?;
    let found = via(&dns)?
        .locator(&config(false)?)
        .locate(Some(&registry), REALM, EndpointRole::Kdc, KdcProtocol::Auto)
        .await?;
    Ok(authorities(&found))
}

/// MIT `module_locate_server`: the locator that answered the UDP lookup is the one asked for TCP;
/// a locator that declined UDP is never asked for TCP.
#[tokio::test]
async fn tcp_is_asked_of_the_locator_that_answered_udp() -> Result<(), TestError> {
    // Given a locator that answers only TCP, registered before one that answers only UDP.
    let tcp_only = For {
        id: "tcp-only",
        transport: LocateTransport::Tcp,
        host: "tcp-only.example",
    };
    let udp_only = For {
        id: "udp-only",
        transport: LocateTransport::Udp,
        host: "udp-only.example",
    };
    // When the Auto servers are located, then only the UDP locator's server is offered.
    assert_eq!(
        auto_servers([tcp_only, udp_only]).await?,
        ["udp-only.example:88"]
    );
    Ok(())
}

/// The locator that answered UDP supplies the TCP servers too, and a later locator supplies none.
#[tokio::test]
async fn one_locator_supplies_both_transports() -> Result<(), TestError> {
    // Given two locators; the first answers UDP only, the second answers TCP only.
    let first = For {
        id: "first",
        transport: LocateTransport::Udp,
        host: "first.example",
    };
    let second = For {
        id: "second",
        transport: LocateTransport::Tcp,
        host: "second.example",
    };
    // When the Auto servers are located, then the second locator's TCP server is not mixed in.
    assert_eq!(auto_servers([first, second]).await?, ["first.example:88"]);
    Ok(())
}

/// The services a [`Recording`] locator was asked for.
type Asked = Arc<Mutex<Vec<LocateService>>>;

/// A locator that answers nothing and records which services it was asked for.
struct Recording(Asked);

impl Recording {
    /// A registry holding a recording locator, and the list it records into.
    fn registry() -> Result<(Registry, Asked), TestError> {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let mut registry = Registry::new();
        registry.register(Extension::ServerLocator(Arc::new(Self(Arc::clone(&asked)))))?;
        Ok((registry, asked))
    }
}

impl ServerLocator for Recording {
    fn id(&self) -> &'static str {
        "recording"
    }

    fn locate(
        &self,
        request: &LocateRequest<'_>,
    ) -> Result<Option<Vec<ServerAddress>>, ProviderError> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request.service);
        Ok(None)
    }
}

/// The services a recording locator was asked for so far.
fn asked(list: &Mutex<Vec<LocateService>>) -> Vec<LocateService> {
    list.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// The password role asks the registry it is given, for `kpasswd` and for `kadmin` alike; the
/// registry of the transport is not asked, and `None` asks no registry at all.
#[tokio::test]
async fn the_password_role_asks_the_registry_it_is_given() -> Result<(), TestError> {
    // Given a transport whose own registry B records, a second registry A that records, and a
    // realm that names only an admin_server.
    let (given, given_asked) = Recording::registry()?;
    let (own, own_asked) = Recording::registry()?;
    let transport = Tokio::new().with_registry(Arc::new(own));
    let profile = Config::parse(
        "[libdefaults]\ndns_lookup_kdc = false\n[realms]\nTEST.GOKRB5 = {\nadmin_server = adm.example:749\n}\n",
    )?;
    // When the password servers are located with A, then with no registry.
    let with_given = transport
        .locator(&profile)
        .locate(Some(&given), REALM, EndpointRole::Kpasswd, KdcProtocol::Tcp)
        .await?;
    assert_eq!(authorities(&with_given), ["adm.example:464"]);
    assert_eq!(
        asked(&given_asked),
        [LocateService::Kpasswd, LocateService::Kadmin],
        "the given registry is asked for both services"
    );
    assert_eq!(asked(&own_asked), [], "the transport registry is not asked");
    let without = transport
        .locator(&profile)
        .locate(None, REALM, EndpointRole::Kpasswd, KdcProtocol::Tcp)
        .await?;
    // Then the profile answers and no registry was asked.
    assert_eq!(authorities(&without), ["adm.example:464"]);
    assert_eq!(asked(&own_asked), [], "None asks no registry");
    assert_eq!(asked(&given_asked).len(), 2, "A is not asked again");
    Ok(())
}

/// FU-TST-P29: a realm that forms no owner name is a lookup error at the password role as well
/// (FU-DSC-P11: a broken query must not choose another source).
///
/// The `_kpasswd` lookup of each protocol, and the two lookups of `Auto` that a password request
/// runs, fail as a lookup and send no question instead of reporting an absent set, which would
/// let the realm's `admin_server` host be used.
#[tokio::test]
async fn a_kpasswd_realm_that_forms_no_owner_name_is_a_lookup_error_not_the_admin_fallback()
-> Result<(), TestError> {
    for uri_lookup in [false, true] {
        let profile = Config::parse(&format!(
            "[libdefaults]\ndns_lookup_kdc = true\ndns_uri_lookup = {uri_lookup}\n[realms]\nA..B = {{\nadmin_server = adm.example\n}}\n"
        ))?;
        for protocol in [KdcProtocol::Tcp, KdcProtocol::Udp, KdcProtocol::Auto] {
            // Given a peer that would answer anything.
            let dns = Dns::start([]).await?;
            // When the password servers of a realm with an empty label are located.
            let found = via(&dns)?
                .locator(&profile)
                .locate(None, "A..B", EndpointRole::Kpasswd, protocol)
                .await;
            // Then the lookup failed, and nothing was asked.
            assert!(
                matches!(
                    &found,
                    Err(ClientError::DnsSrvLookup {
                        realm: _,
                        protocol: _,
                        message: _
                    })
                ),
                "{uri_lookup} {protocol:?}: {found:?}"
            );
            assert_eq!(
                dns.questions()?,
                Vec::<String>::new(),
                "{uri_lookup} {protocol:?}"
            );
        }
        // And the `Auto` discovery of a password request, which has a call site of its own.
        let dns = Dns::start([]).await?;
        let sent = via(&dns)?
            .send_to_kpasswd_realm(&profile, KdcProtocol::Auto, "A..B", b"request")
            .await;
        assert!(
            matches!(
                &sent,
                Err(ClientError::DnsSrvLookup {
                    realm: _,
                    protocol: _,
                    message: _
                })
            ),
            "{uri_lookup} send: {sent:?}"
        );
        assert_eq!(dns.questions()?, Vec::<String>::new(), "{uri_lookup} send");
    }
    Ok(())
}
