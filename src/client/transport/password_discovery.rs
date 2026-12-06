//! Password server selection, in the order of MIT `changepw.c:60-85`.
//!
//! A password change asks, in turn: the configured `kpasswd_server`, DNS (`_kpasswd`), the
//! registered `kadmin` locators, the realm's `admin_server` and DNS (`_kerberos-adm`). The
//! registered `kpasswd` locators come before all of them, from the callers.

use super::{Config, Error, KdcEndpoint, KdcProtocol, Tokio, password_dns};
use crate::{
    config::restrictions,
    discovery::locate::{EndpointRole, ServerLocator},
    error::Config as ConfigError,
    extensions::Registry,
};

/// Discover the password servers of one protocol, asking the `kadmin` locators of `registry`.
///
/// # Errors
/// Returns configuration, endpoint parsing or DNS discovery errors.
///
/// # Cancel safety
/// cancel-safe: discovery reads configuration and DNS without mutating credentials.
pub(super) async fn discover(
    transport: &Tokio,
    registry: Option<&Registry>,
    config: &Config,
    realm: &str,
    protocol: KdcProtocol,
) -> Result<Vec<KdcEndpoint>, Error> {
    if let Some(endpoints) = configured(config, realm, &[protocol])? {
        return Ok(endpoints);
    }
    if config.libdefaults.dns_lookup_kdc.is_enabled()
        && let Some(endpoints) = password_dns::discover(transport, config, realm, protocol).await?
    {
        return Ok(endpoints);
    }
    administrative(transport, registry, config, realm, &[protocol]).await
}

/// Discover the password servers of [`KdcProtocol::Auto`] once, MIT-shaped.
///
/// The result is one list of endpoints tagged [`KdcProtocol::Tcp`] or
/// [`KdcProtocol::Udp`]: a configured server appears once per protocol, DNS
/// entries keep the protocol of their record set, and administrative hosts,
/// found only when no `_kpasswd` server was, appear for both.
///
/// # Errors
/// Returns configuration, endpoint parsing or DNS discovery errors.
///
/// # Cancel safety
/// cancel-safe: discovery reads configuration and DNS without mutating credentials.
pub(super) async fn discover_auto(
    transport: &Tokio,
    registry: Option<&Registry>,
    config: &Config,
    realm: &str,
) -> Result<Vec<KdcEndpoint>, Error> {
    const BOTH: [KdcProtocol; 2] = [KdcProtocol::Tcp, KdcProtocol::Udp];
    if let Some(endpoints) = configured(config, realm, &BOTH)? {
        return Ok(endpoints);
    }
    if config.libdefaults.dns_lookup_kdc.is_enabled()
        && let Some(endpoints) = password_dns::discover_auto(transport, config, realm).await?
    {
        return Ok(endpoints);
    }
    administrative(transport, registry, config, realm, &BOTH).await
}

/// The administrative stage, which MIT runs when no password server was found.
///
/// It asks the `kadmin` locators of `registry`, the realm's `admin_server` and DNS
/// `_kerberos-adm`, each host on the password port over each of `protocols`.
///
/// # Errors
/// Returns configuration, endpoint parsing, locator or DNS discovery errors, and the
/// error of a realm that names no server at all.
///
/// # Cancel safety
/// cancel-safe: discovery reads configuration and DNS without mutating credentials.
async fn administrative(
    transport: &Tokio,
    registry: Option<&Registry>,
    config: &Config,
    realm: &str,
    protocols: &[KdcProtocol],
) -> Result<Vec<KdcEndpoint>, Error> {
    if let Some(hosts) =
        ServerLocator::provided(registry, realm, EndpointRole::Kadmin, KdcProtocol::Tcp)?
    {
        return Ok(password_dns::on_password_port(hosts, protocols));
    }
    if let Some(realm_entry) = config.realm(realm)
        && let Some(endpoints) = as_endpoints(&realm_entry.admin_kpasswd_servers(), protocols)?
    {
        return Ok(endpoints);
    }
    if config.libdefaults.dns_lookup_kdc.is_enabled() {
        return password_dns::administrative(transport, config, realm, protocols).await;
    }
    Err(missing(config, realm))
}

/// The realm's `kpasswd_server` relation as endpoints, once per protocol, when it lists any.
///
/// # Errors
/// Returns configuration or endpoint parsing errors.
fn configured(
    config: &Config,
    realm: &str,
    protocols: &[KdcProtocol],
) -> Result<Option<Vec<KdcEndpoint>>, Error> {
    restrictions::config(config)?;
    let Some(realm_entry) = config.realm(realm) else {
        return Ok(None);
    };
    as_endpoints(&realm_entry.kpasswd_server, protocols)
}

/// `servers` as endpoints on the password port, once per protocol, when there are any.
///
/// # Errors
/// Returns endpoint parsing errors.
fn as_endpoints(
    servers: &[String],
    protocols: &[KdcProtocol],
) -> Result<Option<Vec<KdcEndpoint>>, Error> {
    if servers.is_empty() {
        return Ok(None);
    }
    let mut found = Vec::new();
    for value in servers {
        for protocol in protocols {
            let endpoint = KdcEndpoint::configured_with_default_port(*protocol, value, 464)?;
            // A proxy entry is one HTTPS endpoint, listed once, never for UDP.
            if endpoint.proxy.is_none() || *protocol == KdcProtocol::Tcp {
                found.push(endpoint);
            }
        }
    }
    Ok(Some(found))
}

/// The error for a realm without a configured server when DNS is off.
fn missing(config: &Config, realm: &str) -> Error {
    match config.realm(realm) {
        Some(_) => ConfigError::NoKpasswdServer(realm.to_owned()).into(),
        None => ConfigError::NoRealm(realm.to_owned()).into(),
    }
}

/// Configuration-only discovery boundaries.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error as StdError;

    use super::{Config, Error, KdcProtocol, Tokio};
    use crate::error::Config as ConfigError;

    /// Missing realms and emptied lists preserve exact configuration errors.
    #[tokio::test]
    async fn configured_password_errors_are_precise() -> Result<(), Box<dyn StdError>> {
        // Given DNS-disabled configuration with no realm.
        let mut config = Config::parse("[libdefaults]\ndns_lookup_kdc = false\n")?;
        let transport = Tokio::new();
        // When discovery runs, then absence is not silently replaced by a fallback.
        assert!(
            matches!(transport.discover_kpasswd_servers(&config, "TEST.GOKRB5", KdcProtocol::Tcp).await,
            Err(Error::Config(ConfigError::NoRealm(realm))) if realm == "TEST.GOKRB5")
        );
        config = Config::parse(
            "[libdefaults]\ndns_lookup_kdc = false\n[realms]\nTEST.GOKRB5 = {\nkpasswd_server = 127.0.0.1:1464\n}\n",
        )?;
        config
            .realms
            .first_mut()
            .ok_or("fixture realm")?
            .kpasswd_server
            .clear();
        assert!(
            matches!(transport.discover_kpasswd_servers(&config, "TEST.GOKRB5", KdcProtocol::Tcp).await,
            Err(Error::Config(ConfigError::NoKpasswdServer(realm))) if realm == "TEST.GOKRB5")
        );
        Ok(())
    }
}
