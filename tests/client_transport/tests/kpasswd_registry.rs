//! Password changes to located servers keep the A8 delivery rules (MIT-plugin-6).
//!
//! TCP goes first, and a request that may have been delivered is never repeated
//! over UDP.

extern crate alloc;

use alloc::sync::Arc;

use rskrb5_ng::extensions::{
    Extension, LocateRequest, LocateService, ProviderError, Registry, ServerAddress, ServerLocator,
};

use super::{
    kpasswd_order::{REQUEST, assert_no_datagram, closed_port, describe},
    *,
};

/// A locator that names one loopback port for every password-change request.
struct Kpasswd(u16);

impl ServerLocator for Kpasswd {
    fn id(&self) -> &'static str {
        "kpasswd"
    }

    fn locate(
        &self,
        request: &LocateRequest<'_>,
    ) -> Result<Option<Vec<ServerAddress>>, ProviderError> {
        Ok((request.service == LocateService::Kpasswd)
            .then(|| vec![ServerAddress::new("127.0.0.1", self.0)]))
    }
}

/// A transport whose registry holds a [`Kpasswd`] locator for `port`.
fn located(port: u16) -> Result<Tokio, TestError> {
    let mut registry = Registry::new();
    registry.register(Extension::ServerLocator(Arc::new(Kpasswd(port))))?;
    Ok(Tokio::new()
        .with_timeout(Duration::from_millis(300))
        .with_registry(Arc::new(registry)))
}

/// A located password server that may have received the request leaves the
/// outcome unknown, and the UDP side of the same server receives nothing.
#[test]
fn kpasswd_locator_preserves_delivery_rules() -> Result<(), TestError> {
    runtime()?.block_on(async {
        // Given a realm the profile does not know, and a locator that names a TCP
        // server which reads the request and drops the connection.
        let (listener, udp) = bind_tcp_and_udp_pair().await?;
        let transport = located(udp.local_addr()?.port())?;
        let config = Config::parse("[libdefaults]\ndns_lookup_kdc = false\n")?;
        let server = tokio::spawn(async move {
            let (request, socket) = read_tcp_request(&listener).await?;
            drop(socket);
            Ok::<_, io::Error>(request)
        });
        // When the Auto password change runs.
        let result = transport
            .send_to_kpasswd_realm(&config, KdcProtocol::Auto, "LOCATED.TEST", REQUEST)
            .await;
        // Then the located server got the request, the outcome is unknown, and
        // UDP is never tried.
        assert!(
            matches!(result, Err(ClientError::KpasswdOutcomeUnknown(_))),
            "expected KpasswdOutcomeUnknown, got {}",
            describe(&result)
        );
        assert_no_datagram(&udp, "located unknown TCP outcome").await;
        assert_eq!(
            bounded(Duration::from_secs(10), "TCP peer", server).await???,
            REQUEST
        );
        Ok(())
    })
}

/// An explicit TCP password change goes to the located server before the
/// profile's servers.
#[test]
fn kpasswd_locator_answers_before_the_profile() -> Result<(), TestError> {
    runtime()?.block_on(async {
        // Given a profile server that refuses and a located server that reads the request.
        let (listener, udp) = bind_tcp_and_udp_pair().await?;
        let transport = located(udp.local_addr()?.port())?;
        let config = Config::parse(&format!(
            "[libdefaults]\ndns_lookup_kdc = false\n[realms]\nTEST.GOKRB5 = {{\nkpasswd_server = {}\n}}\n",
            closed_port().await?
        ))?;
        let server = tokio::spawn(async move {
            let (request, socket) = read_tcp_request(&listener).await?;
            drop(socket);
            Ok::<_, io::Error>(request)
        });
        // When the TCP password change runs.
        let result = transport
            .send_to_kpasswd_realm(&config, KdcProtocol::Tcp, "TEST.GOKRB5", REQUEST)
            .await;
        // Then the located server, not the profile's, received it.
        assert!(
            matches!(result, Err(ClientError::KpasswdOutcomeUnknown(_))),
            "expected KpasswdOutcomeUnknown, got {}",
            describe(&result)
        );
        assert_eq!(
            bounded(Duration::from_secs(10), "TCP peer", server).await???,
            REQUEST
        );
        drop(udp);
        Ok(())
    })
}

/// A locator that names one loopback port for every administration-server request only.
struct Kadmin(u16);

impl ServerLocator for Kadmin {
    fn id(&self) -> &'static str {
        "kadmin"
    }

    fn locate(
        &self,
        request: &LocateRequest<'_>,
    ) -> Result<Option<Vec<ServerAddress>>, ProviderError> {
        Ok((request.service == LocateService::Kadmin)
            .then(|| vec![ServerAddress::new("127.0.0.1", self.0)]))
    }
}

/// A transport whose registry holds a [`Kadmin`] locator for `port`.
fn kadmin_located(port: u16) -> Result<Tokio, TestError> {
    let mut registry = Registry::new();
    registry.register(Extension::ServerLocator(Arc::new(Kadmin(port))))?;
    Ok(Tokio::new().with_registry(Arc::new(registry)))
}

/// The `protocol host:port` of each endpoint a password change would try.
async fn password_servers(
    transport: &Tokio,
    profile: &str,
    protocol: KdcProtocol,
) -> Result<Vec<String>, TestError> {
    configured_servers(transport, &Config::parse(profile)?, protocol).await
}

/// The `protocol host:port` of each endpoint a password change for `config` would try.
async fn configured_servers(
    transport: &Tokio,
    config: &Config,
    protocol: KdcProtocol,
) -> Result<Vec<String>, TestError> {
    Ok(transport
        .discover_kpasswd_servers(config, "TEST.GOKRB5", protocol)
        .await?
        .iter()
        .map(|endpoint| {
            format!(
                "{:?} {}:{}",
                endpoint.protocol, endpoint.host, endpoint.port
            )
        })
        .collect())
}

/// A locator that answers only for the administration service is asked when the realm names no
/// password server, and its hosts are offered on the password port (MIT `changepw.c:66-85`).
#[test]
fn kadmin_locator_is_asked_when_no_kpasswd_server_is_known() -> Result<(), TestError> {
    runtime()?.block_on(async {
        let transport = kadmin_located(749)?;
        let profile = "[libdefaults]\ndns_lookup_kdc = false\n[realms]\nTEST.GOKRB5 = {\n}\n";
        assert_eq!(
            password_servers(&transport, profile, KdcProtocol::Tcp).await?,
            ["Tcp 127.0.0.1:464"]
        );
        // The Auto password change tries the located host at the password port.
        let result = transport
            .with_timeout(Duration::from_millis(300))
            .send_to_kpasswd_realm(
                &Config::parse(profile)?,
                KdcProtocol::Auto,
                "TEST.GOKRB5",
                REQUEST,
            )
            .await;
        assert!(
            matches!(&result, Err(ClientError::KdcEndpointFailures { realm: _, protocol: _, failures })
                if failures.iter().any(|failure| failure.contains("127.0.0.1:464"))),
            "expected an attempt at 127.0.0.1:464, got {}",
            describe(&result)
        );
        Ok(())
    })
}

/// The stages keep MIT's order: an explicit `kpasswd_server`, then the administration locators,
/// then the profile's `admin_server`.
#[test]
fn the_password_server_stages_keep_mit_order() -> Result<(), TestError> {
    runtime()?.block_on(async {
        let transport = kadmin_located(749)?;
        let admin = "[libdefaults]\ndns_lookup_kdc = false\n[realms]\nTEST.GOKRB5 = {\n admin_server = adm.test.gokrb5:749\n}\n";
        let explicit = "[libdefaults]\ndns_lookup_kdc = false\n[realms]\nTEST.GOKRB5 = {\n admin_server = adm.test.gokrb5:749\n kpasswd_server = kp.test.gokrb5:4464\n}\n";
        assert_eq!(
            password_servers(&transport, explicit, KdcProtocol::Tcp).await?,
            ["Tcp kp.test.gokrb5:4464"],
            "explicit"
        );
        assert_eq!(
            password_servers(&transport, admin, KdcProtocol::Tcp).await?,
            ["Tcp 127.0.0.1:464"],
            "the locator answers before the admin_server"
        );
        assert_eq!(
            password_servers(&Tokio::new(), admin, KdcProtocol::Tcp).await?,
            ["Tcp adm.test.gokrb5:464"],
            "without a locator"
        );
        Ok(())
    })
}

/// A profile whose realm names only an `admin_server`, with the kadmin locator in the registry.
const ADMIN_ONLY: &str = "[libdefaults]\ndns_lookup_kdc = false\n[realms]\nTEST.GOKRB5 = {\n admin_server = adm.test.gokrb5:749\n}\n";

/// A configuration that went through serde keeps the stage order: the `admin_server` fallback is
/// still asked after the administration locators, not as an explicit `kpasswd_server`.
#[cfg(feature = "serde")]
#[test]
fn a_serde_round_trip_keeps_the_password_server_order() -> Result<(), TestError> {
    runtime()?.block_on(async {
        let transport = kadmin_located(749)?;
        let restored: Config =
            serde_json::from_value(serde_json::to_value(Config::parse(ADMIN_ONLY)?)?)?;
        assert_eq!(
            configured_servers(&transport, &restored, KdcProtocol::Tcp).await?,
            ["Tcp 127.0.0.1:464"],
            "the locator answers before the derived admin_server"
        );
        Ok(())
    })
}

/// A `kpasswd_server` a caller assigns on a parsed realm that had none is an explicit server:
/// it is the first stage, before the administration locators.
#[test]
fn an_assigned_kpasswd_server_stays_the_first_stage() -> Result<(), TestError> {
    runtime()?.block_on(async {
        let transport = kadmin_located(749)?;
        let mut config = Config::parse(ADMIN_ONLY)?;
        config
            .realms
            .first_mut()
            .ok_or("fixture realm")?
            .kpasswd_server = vec!["kp.test.gokrb5:4464".to_owned()];
        assert_eq!(
            configured_servers(&transport, &config, KdcProtocol::Tcp).await?,
            ["Tcp kp.test.gokrb5:4464"],
            "an assigned server wins"
        );
        Ok(())
    })
}
