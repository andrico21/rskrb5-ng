//! Host-to-realm mapping (MIT `hostrealm.c` and its built-in modules).
//!
//! The chain is MIT's: registered mappers, then the profile (`[domain_realm]`, then
//! `default_realm`), then DNS TXT records (`dns_lookup_realm`, off by default), then
//! the domain heuristic (`realm_try_domains`).

use core::net::Ipv6Addr;

use crate::{
    client::transport::{KdcProtocol, Tokio},
    config::Config,
    discovery::{
        locate::EndpointRole,
        records::{MAX_HOST_BYTES, owner_name, txt_realm, txt_resolver},
    },
    error::Client as Error,
    extensions::{Interface, RealmQuery, Registry, order},
};

/// MIT's built-in `profile` module: `[domain_realm]` and `default_realm`.
const PROFILE: &str = "profile";
/// MIT's built-in `dns` module: TXT records under `dns_lookup_realm`.
const DNS: &str = "dns";
/// MIT's built-in `domain` module: the domain heuristic.
const DOMAIN: &str = "domain";
/// The built-in `hostrealm` modules in MIT's registration order
/// (`src/lib/krb5/os/hostrealm.c:78-90`; the Windows-only `registry` module has
/// no counterpart here).
const BUILTINS: [&str; 3] = [PROFILE, DNS, DOMAIN];

/// One `hostrealm` module.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Module<'name> {
    /// A registered mapper, by id.
    Registered(&'name str),
    /// A built-in module, by name.
    Builtin(&'static str),
}

/// Maps host names to Kerberos realms.
///
/// Built with [`Tokio::host_realms`].
#[derive(Clone, Debug)]
pub struct HostRealmResolver<'config> {
    /// The transport whose DNS server is used.
    transport: Tokio,
    /// The profile.
    config: &'config Config,
}

impl<'config> HostRealmResolver<'config> {
    /// A resolver over `config` that asks DNS through `transport`.
    pub(crate) const fn new(transport: Tokio, config: &'config Config) -> Self {
        Self { transport, config }
    }

    /// The realm of `host` by registered mappers and `[domain_realm]`: `None` when
    /// none maps it (MIT then asks the KDC for a referral).
    ///
    /// The modules are asked in `[plugins] hostrealm` order: the registered
    /// mappers, then the built-in `profile` module (`[domain_realm]`); the
    /// built-in `dns` and `domain` modules map no host here. A host that holds
    /// a NUL byte has no realm and no module is asked, where MIT uses the text
    /// before the NUL (`hostrealm.c:361-398`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Locate`] for a registered mapper that fails or answers
    /// malformed data.
    #[inline]
    pub fn host_realm(
        &self,
        registry: Option<&Registry>,
        host: &str,
    ) -> Result<Option<String>, Error> {
        let Some(cleaned) = clean(host) else {
            return Ok(None);
        };
        for module in self.modules(registry) {
            let found = match module {
                Module::Registered(id) => Self::mapped(registry, id, &RealmQuery::Host(&cleaned))?,
                Module::Builtin(PROFILE) if !is_numeric_address(&cleaned) => {
                    self.config.resolve_realm(&cleaned).map(str::to_owned)
                }
                Module::Builtin(_) => None,
            };
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// The realm for a host that [`Self::host_realm`] did not map: registered
    /// mappers, DNS TXT records, then the domain heuristic.
    ///
    /// The domain heuristic is MIT's `hostrealm_domain.c`: with `realm_try_domains`
    /// of `n` (default `-1`, off), the domain of the host and `n` of its parents
    /// that are realms (a realm is a name that has servers), and in any case the
    /// host's parent domain in upper case. The modules are asked in
    /// `[plugins] hostrealm` order. A host that holds a NUL byte has no realm
    /// and no module is asked, where MIT uses the text before the NUL
    /// (`hostrealm.c:400-418`).
    ///
    /// # Security
    ///
    /// DNS TXT lookup is used only with `dns_lookup_realm = true`, never for an
    /// address literal. The answer names a realm; it authenticates nothing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Locate`] for a failing mapper, [`Error::DnsSrvLookup`] for a TXT lookup
    /// that fails other than by finding no record, and [`Error::DnsResolverConfig`] when the TXT
    /// lookup (only with `dns_lookup_realm`, and never for an address literal) needs the system
    /// resolver and it cannot be built (without an explicit DNS server: the system resolver reads
    /// `/etc/resolv.conf` on Unix systems other than Apple's and Android, the System Configuration
    /// store on Apple systems, the active network's link properties on Android, and on Windows the
    /// adapters plus the computer's search list and domain, and cannot be built when that
    /// configuration cannot be read, when the file lists no name server or the store has no list of
    /// name servers or lists one that is no IP address, or when the last `search` or `domain`
    /// directive of the file, a search domain of the store or the computer's search list or domain
    /// on Windows holds a name that the resolver refuses as a DNS name).
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: DNS lookups change no state.
    #[inline]
    pub async fn fallback_realm(
        &self,
        registry: Option<&Registry>,
        host: &str,
    ) -> Result<Option<String>, Error> {
        let Some(cleaned) = clean(host) else {
            return Ok(None);
        };
        for module in self.modules(registry) {
            let found = match module {
                Module::Registered(id) => {
                    Self::mapped(registry, id, &RealmQuery::Fallback(&cleaned))?
                }
                Module::Builtin(DNS) => self.txt_for_host(&cleaned).await?,
                Module::Builtin(DOMAIN) if !is_numeric_address(&cleaned) => {
                    let searched = self.try_domains(registry, &cleaned).await;
                    searched.or_else(|| {
                        cleaned
                            .split_once('.')
                            .map(|(_, parent)| parent.to_ascii_uppercase())
                    })
                }
                Module::Builtin(_) => None,
            };
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// The realm of the service host `host` for a ticket request: the first of
    /// [`Self::host_realm`], an opt-in TXT record (`dns_lookup_realm`), an opt-in
    /// domain search (`realm_try_domains` of `0` or more), then `default_realm`.
    ///
    /// Without those opt-ins this is the lookup the transport always made:
    /// `[domain_realm]`, then `default_realm`. A module that `[plugins] hostrealm`
    /// disables takes no part: `dns` (the TXT record), `domain` (the domain
    /// search) and `profile` (`[domain_realm]` and `default_realm`). A host that
    /// holds a NUL byte gets the default realm only.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::host_realm`] and [`Self::fallback_realm`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: DNS lookups change no state.
    #[inline]
    pub async fn service_realm(
        &self,
        registry: Option<&Registry>,
        host: &str,
    ) -> Result<Option<String>, Error> {
        if let Some(realm) = self.host_realm(registry, host)? {
            return Ok(Some(realm));
        }
        let modules = self.modules(registry);
        if let Some(cleaned) = clean(host) {
            for module in &modules {
                let found = match module {
                    Module::Builtin(DNS) => self.txt_for_host(&cleaned).await?,
                    Module::Builtin(DOMAIN) if !is_numeric_address(&cleaned) => {
                        self.try_domains(registry, &cleaned).await
                    }
                    Module::Registered(_) | Module::Builtin(_) => None,
                };
                if found.is_some() {
                    return Ok(found);
                }
            }
        }
        let configured = &self.config.libdefaults.default_realm;
        Ok(
            (modules.contains(&Module::Builtin(PROFILE)) && !configured.is_empty())
                .then(|| configured.clone()),
        )
    }

    /// The default realm: registered mappers, `default_realm`, then, with
    /// `dns_lookup_realm` and the local host's fully qualified name, the TXT
    /// record of that name or of a parent and last the global `_kerberos` record.
    ///
    /// The library has no source for the local host name (reading it is an
    /// ambient input), so the caller supplies `local_fqdn` when it wants DNS. The
    /// modules are asked in `[plugins] hostrealm` order. When the `dns` module is
    /// asked, a `local_fqdn` that forms no TXT name (an empty or root-only name and
    /// one that holds a NUL byte, has more than 253 bytes, the root dot not counted, or
    /// holds a colon and is no IPv6 address included) is an error and nothing is asked:
    /// it never falls back to the global record. An address literal (an IPv6 address,
    /// or a name of only digits and three dots that forms a TXT name, such as an IPv4
    /// address) asks no record of its own and takes the global one; a name of only digits
    /// and three dots that forms no TXT name (an empty label, a label of more than 63
    /// bytes, or too long with the `_kerberos.` prefix) is no address literal and is that
    /// error.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Locate`] for a failing mapper, [`Error::DnsSrvLookup`] for a TXT lookup
    /// that fails other than by finding no record or a `local_fqdn` that forms no TXT name (no
    /// question is sent; such a name that the empty-name, NUL, 253-byte, colon and digits-and-dots
    /// rules all keep, a label of more than 63 bytes for one, is [`Error::DnsResolverConfig`]
    /// instead when the system resolver cannot be built), and [`Error::DnsResolverConfig`] when
    /// the `dns` module is asked (`dns_lookup_realm`) and the system resolver cannot be built
    /// (without an explicit DNS server: the system resolver reads `/etc/resolv.conf` on Unix
    /// systems other than Apple's and Android, the System Configuration store on Apple systems, the
    /// active network's link properties on Android, and on Windows the adapters plus the computer's
    /// search list and domain, and cannot be built when that configuration cannot be read, when the
    /// file lists no name server or the store has no list of name servers or lists one that is no
    /// IP address, or when the last `search` or `domain` directive of the file, a search domain of
    /// the store or the computer's search list or domain on Windows holds a name that the resolver
    /// refuses as a DNS name). The global `_kerberos` lookup builds the resolver whatever
    /// `local_fqdn` is, unless it is empty or the root alone, holds a NUL byte, has more than
    /// 253 bytes, the root dot not counted, holds a colon and is no IPv6 address, or is only
    /// digits and three dots and forms no TXT name, so this arises for an address literal
    /// `local_fqdn` and for none as well, where [`Self::fallback_realm`] never builds it for an
    /// address literal.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: DNS lookups change no state.
    #[inline]
    pub async fn default_realm(
        &self,
        registry: Option<&Registry>,
        local_fqdn: Option<&str>,
    ) -> Result<Option<String>, Error> {
        for module in self.modules(registry) {
            let found = match module {
                Module::Registered(id) => Self::mapped(registry, id, &RealmQuery::Default)?,
                Module::Builtin(PROFILE) => Some(self.config.libdefaults.default_realm.clone())
                    .filter(|configured| !configured.is_empty()),
                Module::Builtin(DNS) if self.config.libdefaults.dns_lookup_realm.is_enabled() => {
                    self.dns_default_realm(local_fqdn).await?
                }
                Module::Builtin(_) => None,
            };
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// The `dns` module's default realm: the TXT record of `local_fqdn` or of a
    /// parent, then the global `_kerberos` record.
    ///
    /// # Errors
    ///
    /// [`Error::DnsSrvLookup`] for a `local_fqdn` that is empty or the root alone, holds a NUL
    /// byte, has more than 253 bytes, the root dot not counted, holds a colon and is no IPv6
    /// address, or is only digits and three dots ([`is_numeric_address`]) and forms no TXT name
    /// ([`owner_name`]) (nothing is asked), the errors of [`txt_realm`], and
    /// [`Error::DnsResolverConfig`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: DNS lookups change no state.
    async fn dns_default_realm(&self, local_fqdn: Option<&str>) -> Result<Option<String>, Error> {
        if let Some(local) = local_fqdn {
            let Some(host) = clean(local).filter(|host| {
                if host.contains(':') {
                    host.parse::<Ipv6Addr>().is_ok()
                } else {
                    !is_numeric_address(host) || owner_name(&format!("_kerberos.{host}.")).is_ok()
                }
            }) else {
                return Err(Error::DnsSrvLookup {
                    realm: local.to_owned(),
                    protocol: KdcProtocol::Auto,
                    message: "the local host name is empty, holds a NUL byte, is longer than 253 \
                              bytes, holds a colon and is no IPv6 address, or is digits and dots \
                              that form no TXT name"
                        .to_owned(),
                });
            };
            if let Some(realm) = self.txt_for_host(&host).await? {
                return Ok(Some(realm));
            }
        }
        let resolver = txt_resolver(self.transport.dns_server())?;
        txt_realm(&resolver, "_kerberos", "").await
    }

    /// The `hostrealm` modules in consultation order: the registered mappers,
    /// then the built-in ones, under the `[plugins] hostrealm` controls.
    fn modules<'registry>(&self, registry: Option<&'registry Registry>) -> Vec<Module<'registry>> {
        let registered =
            registry.map_or_else(Vec::new, |providers| providers.ids(Interface::HostRealm));
        order::arrange(
            Interface::HostRealm,
            self.config,
            registered.iter().copied().chain(BUILTINS),
        )
        .into_iter()
        .map(|name| {
            if registered.contains(&name) {
                Module::Registered(name)
            } else {
                BUILTINS
                    .into_iter()
                    .find(|builtin| *builtin == name)
                    .map_or(Module::Registered(name), Module::Builtin)
            }
        })
        .collect()
    }

    /// The first realm the registered mapper `id` answers.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Locate`] for a mapper that fails or answers malformed data.
    fn mapped(
        registry: Option<&Registry>,
        id: &str,
        query: &RealmQuery<'_>,
    ) -> Result<Option<String>, Error> {
        let Some(providers) = registry else {
            return Ok(None);
        };
        let found = providers
            .realms_from(id, query)
            .map_err(|source| Error::Locate(Box::new(source)))?;
        Ok(found.and_then(|realms| realms.into_iter().next()))
    }

    /// The `_kerberos` TXT realm of `host` or of the first parent that has one.
    ///
    /// A host that holds a backslash forms no TXT name: no question is sent and the lookup fails
    /// like that of any other host that forms no name ([`txt_realm`]).
    ///
    /// # Errors
    ///
    /// The errors of [`txt_realm`], and [`Error::DnsResolverConfig`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: DNS lookups change no state.
    async fn txt_for_host(&self, host: &str) -> Result<Option<String>, Error> {
        if !self.config.libdefaults.dns_lookup_realm.is_enabled() || is_numeric_address(host) {
            return Ok(None);
        }
        let resolver = txt_resolver(self.transport.dns_server())?;
        let mut name = host;
        loop {
            let query = format!("_kerberos.{name}.");
            if let Some(realm) = txt_realm(&resolver, &query, host).await? {
                return Ok(Some(realm));
            }
            match name.split_once('.') {
                Some((_, parent)) if !parent.is_empty() => name = parent,
                _ => return Ok(None),
            }
        }
    }

    /// The first of the host's domain and `realm_try_domains` parents that is a realm.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: DNS lookups change no state.
    async fn try_domains(&self, registry: Option<&Registry>, host: &str) -> Option<String> {
        let limit = self.config.libdefaults.realm_try_domains;
        if limit < 0_i32 {
            return None;
        }
        let locator = self.transport.locator(self.config);
        let mut candidate = host.split_once('.')?.1;
        let mut remaining = limit;
        while remaining >= 0_i32 && candidate.contains('.') {
            let realm = candidate.to_ascii_uppercase();
            if locator
                .locate(registry, &realm, EndpointRole::Kdc, KdcProtocol::Auto)
                .await
                .is_ok_and(|found| !found.is_empty())
            {
                return Some(realm);
            }
            remaining = remaining.saturating_sub(1);
            candidate = candidate.split_once('.')?.1;
        }
        None
    }
}

/// `host` folded to lower case without a trailing dot (MIT `clean_hostname`).
///
/// `None` when it is empty, holds a NUL byte (MIT takes the text before it, `hostrealm.c:361-418`)
/// or has more than `MAX_HOST_BYTES` (253) bytes of UTF-8 text, the root dot not counted.
fn clean(host: &str) -> Option<String> {
    let bare = host.strip_suffix('.').unwrap_or(host);
    (!bare.is_empty() && bare.len() <= MAX_HOST_BYTES && !bare.contains('\0'))
        .then(|| bare.to_ascii_lowercase())
}

/// Whether `name` looks like an IPv4 or IPv6 address (MIT `k5_is_numeric_address`,
/// `src/lib/krb5/os/hostrealm.c:316-339`).
fn is_numeric_address(name: &str) -> bool {
    let ipv4 = name
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && name.bytes().filter(|byte| *byte == b'.').count() == 3;
    ipv4 || name.contains(':')
}
