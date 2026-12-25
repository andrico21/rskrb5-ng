/// What a credential may be used for (`gss_cred_usage_t`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum CredentialUsage {
    /// `GSS_C_INITIATE`: start contexts.
    Initiate,
    /// `GSS_C_ACCEPT`: accept contexts.
    Accept,
    /// `GSS_C_BOTH`: both.
    Both,
}

/// The key-value credential store of `gss_acquire_cred_from`.
///
/// It is also the target of `gss_store_cred_into` (MIT `doc/appdev/gssapi.rst`,
/// "Credential store extensions"); the keys are `ccache`, `client_keytab`,
/// `keytab`, `rcache`, `password` and `verify`.
///
/// The password is held in a zeroizing owner and never shown by `Debug`.
#[derive(Clone, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct CredStore {
    /// `ccache`: the credential cache name.
    ccache: Option<String>,
    /// `client_keytab`: the client keytab name.
    client_keytab: Option<String>,
    /// `keytab`: the acceptor keytab name.
    keytab: Option<String>,
    /// `rcache`: the replay cache name.
    rcache: Option<String>,
    /// `password`: the initiator's password.
    password: Option<Zeroizing<String>>,
    /// `verify`: verify password-acquired initial credentials against the
    /// `keytab`, with this host principal or, empty, any of its keys.
    verify: Option<String>,
}

impl fmt::Debug for CredStore {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredStore")
            .field("ccache", &self.ccache)
            .field("client_keytab", &self.client_keytab)
            .field("keytab", &self.keytab)
            .field("rcache", &self.rcache)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("verify", &self.verify)
            .finish()
    }
}

impl CredStore {
    /// An empty store.
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add the pair `key = value`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedCredStoreKey`] for a key other than `ccache`,
    /// `client_keytab`, `keytab`, `rcache`, `password` and `verify`, and
    /// [`Error::DuplicateCredStoreKey`] for a key given twice.
    #[inline]
    pub fn with(mut self, key: &str, value: &str) -> Result<Self, Error> {
        let slot = match key {
            "ccache" => &mut self.ccache,
            "client_keytab" => &mut self.client_keytab,
            "keytab" => &mut self.keytab,
            "rcache" => &mut self.rcache,
            "verify" => &mut self.verify,
            "password" => {
                if self.password.is_some() {
                    return Err(Error::DuplicateCredStoreKey(key.to_owned()));
                }
                self.password = Some(Zeroizing::new(value.to_owned()));
                return Ok(self);
            }
            _ => return Err(Error::UnsupportedCredStoreKey(key.to_owned())),
        };
        if slot.is_some() {
            return Err(Error::DuplicateCredStoreKey(key.to_owned()));
        }
        *slot = Some(value.to_owned());
        Ok(self)
    }
}

/// A GSS credential of the Kerberos mechanism: initiator tickets (or the
/// client keytab or password that acquires them) and acceptor keys.
///
/// Every key, ticket and password it holds is erased when it is dropped and is
/// never shown by `Debug`.
#[non_exhaustive]
pub struct Credential {
    /// The credential's name: the cache's client, the desired initiator or the
    /// desired acceptor.
    name: Option<Name>,
    /// What the credential may be used for.
    usage: CredentialUsage,
    /// The initiator's tickets.
    cache: Option<CCache>,
    /// The client keytab that acquires initial tickets.
    client_keytab: Option<Keytab>,
    /// The password that acquires initial tickets.
    password: Option<Zeroizing<Vec<u8>>>,
    /// The acceptor's keys.
    keytab: Option<Keytab>,
    /// The acceptor's replay store, when the store named an `rcache` key
    /// (`none:` included); without one, `default_replay` serves.
    replay: Option<Arc<dyn Store>>,
    /// The in-memory replay store of a credential that names no `rcache` key,
    /// created by the first acceptor built over it and shared by all of them;
    /// it is never exported.
    default_replay: OnceLock<Arc<dyn Store>>,
    /// The keytab that verifies password-acquired initial credentials (the
    /// `verify` store key).
    verify_keytab: Option<Keytab>,
    /// The host principal of the verification; `None` tries every host key.
    verify_server: Option<Principal>,
    /// The impersonator of a proxy credential: its tickets are `S4U2Proxy`
    /// tickets in the name of this credential's client.
    impersonator: Option<Box<Self>>,
}

impl fmt::Debug for Credential {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("name", &self.name)
            .field("usage", &self.usage)
            .field(
                "tickets",
                &self.cache.as_ref().map(|cache| cache.credentials().len()),
            )
            .field("client_keytab", &self.client_keytab.is_some())
            .field("password", &self.password.is_some())
            .field(
                "keytab_entries",
                &self.keytab.as_ref().map(|keys| keys.entries().len()),
            )
            .field("verify", &self.verify_keytab.is_some())
            .field(
                "impersonator",
                &self
                    .impersonator
                    .as_ref()
                    .and_then(|cred| cred.name.as_ref()),
            )
            .finish_non_exhaustive()
    }
}

impl Credential {
    /// An initiator credential of the tickets in `cache`, named for its client.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoCredential`] for a cache without a client.
    #[inline]
    pub fn from_ccache(cache: CCache) -> Result<Self, Error> {
        cred::from_ccache(cache)
    }

    /// An initiator credential holding one service ticket.
    #[inline]
    #[must_use]
    pub fn from_service_ticket(ticket: &TgsRepSession) -> Self {
        cred::from_service_ticket(ticket)
    }

    /// An acceptor credential of the keys in `keytab`, accepting any principal
    /// it holds a key for until [`Self::with_name`] names one.
    ///
    /// The credential owns an in-memory replay store that every acceptor built
    /// over it shares, so the second acceptor refuses a replay of what the
    /// first accepted. The store lives as long as the credential, shares
    /// nothing with another credential, and is lost at a restart. It is bounded
    /// and never evicts live evidence: it keeps at most 65,536 records, at most
    /// 8,192 per client, each for 900 s. A client over its share, or a clock
    /// that steps back by more than the skew, is refused with
    /// [`crate::error::Service::ReplayCacheCapacityExceeded`] or
    /// [`crate::error::Service::ReplayCacheClockRollback`] by every acceptor of
    /// the credential. A store that holds 65,536 live records refuses every
    /// client, whatever its share: eight principals at their share fill it, so
    /// size the store for the number of distinct clients; [`Acceptor`] says how
    /// to size or replace it.
    #[inline]
    #[must_use]
    pub const fn from_keytab(keytab: Keytab) -> Self {
        Self {
            name: None,
            usage: CredentialUsage::Accept,
            cache: None,
            client_keytab: None,
            password: None,
            keytab: Some(keytab),
            replay: None,
            default_replay: OnceLock::new(),
            verify_keytab: None,
            verify_server: None,
            impersonator: None,
        }
    }

    /// Name the credential: an acceptor accepts only tickets for `name`, an
    /// initiator must be `name`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoCredential`] when the keytab holds no key for `name`
    /// (MIT `check_keytab`) or the initiator is another principal.
    #[inline]
    pub fn with_name(self, name: Name) -> Result<Self, Error> {
        cred::with_name(self, name)
    }

    /// `gss_acquire_cred_from`: acquire a credential from the store's explicit
    /// names, with no ambient default.
    ///
    /// An initiator credential comes from `ccache`: with `desired_name`, the
    /// cache of that client in the collection `ccache` names (realm and
    /// components equal, MIT `krb5_cc_cache_match`; MIT itself checks only the
    /// named cache there), else its primary cache; the primary cache is never
    /// switched and never stands in for another client. Failing `ccache`,
    /// `client_keytab` or `password` with `desired_name` make one that acquires
    /// its tickets when used. An acceptor credential comes from `keytab`; `rcache` names its
    /// replay cache (`dfl:`, `file2:<path>`, `memory:`), or `none:` to
    /// switch replay detection off by name. Every acceptor built over the
    /// credential shares its store: the one `rcache` names (`dfl:` and
    /// `file2:<path>` share their file with every credential that names it,
    /// `memory:` opens a new store for each acquired credential), or, without
    /// an `rcache` key, an in-memory store the credential owns, as
    /// [`Self::from_keytab`] does.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoCredential`] when the store names nothing usable, the
    /// desired name does not match or the cache names no client,
    /// [`Error::UnsupportedReplayCache`] for another `rcache`, and the errors of
    /// loading the named cache or keytab.
    #[inline]
    pub fn acquire_cred_from(
        desired_name: Option<&Name>,
        usage: CredentialUsage,
        store: &CredStore,
    ) -> Result<Self, Error> {
        cred::acquire_from(desired_name, usage, store)
    }

    /// `gss_acquire_cred`: acquire a credential from the default stores.
    ///
    /// With `desired_name`, an initiator credential is that client's cache in
    /// the default collection (MIT `get_cache_for_name`), else the default
    /// client keytab when it holds the client's key; without it, the default
    /// cache.
    ///
    /// # Ambient input
    /// Reads `KRB5CCNAME` before the configured `default_ccache_name`,
    /// `KRB5_CLIENT_KTNAME` before `default_client_keytab_name` and
    /// `KRB5_KTNAME` before `default_keytab_name`; the configured names expand
    /// `TMPDIR`, `TEMP`, `APPDATA` and process identity. Use
    /// [`Self::acquire_cred_from`] with literal names, which `CCache::load_name`,
    /// `Keytab::load_name` and `with_keytab_name` also take, to avoid this
    /// discovery.
    ///
    /// In a set-uid or set-gid process the variables named here are ignored, as MIT 1.22.2
    /// ignores them (`secure_getenv`); see the secure-environment decision of
    /// `docs/security-policy.md`.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::acquire_cred_from`] and of reading the
    /// default names.
    ///
    /// # Replay cache
    ///
    /// The acceptor credential names no `rcache` key, so it owns an in-memory
    /// replay store, as [`Self::from_keytab`] does, with the same bounds.
    /// Neither `KRB5RCACHENAME`, `KRB5RCACHETYPE` nor `default_rcache_name` is
    /// read: MIT's acceptor opens the default replay cache from them, else the
    /// `dfl:` file (`rd_req_dec.c:543-547`, `rc_base.c:28-67`; a named
    /// acceptor, `acquire_cred.c:217-222`). Use [`Self::acquire_cred_from`]
    /// with an `rcache` key to name `dfl:` or `file2:<path>`.
    #[cfg(feature = "tokio")]
    #[inline]
    pub fn acquire_cred(
        desired_name: Option<&Name>,
        usage: CredentialUsage,
        config: &Config,
    ) -> Result<Self, Error> {
        cred::acquire_default(desired_name, usage, config)
    }

    /// Acquire a service ticket for `target` from the KDC and keep it.
    ///
    /// The ticket comes through the cache's TGT, the client keytab or the
    /// password, and is kept in this credential's cache; a client keytab or
    /// password credential acquires its TGT first.
    ///
    /// # Errors
    ///
    /// Returns [`Error::WrongCredentialUsage`] for an acceptor credential,
    /// [`Error::NoCredential`] without a ticket source, [`Error::BadName`] for
    /// a host-based target without a host, and the errors of the exchanges.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: the ticket is kept only after its exchange completes.
    #[cfg(feature = "tokio")]
    #[inline]
    pub async fn acquire_service_ticket(
        &mut self,
        target: &Name,
        config: &Config,
    ) -> Result<(), Error> {
        cred::acquire_service_ticket(self, target, config).await
    }

    /// Acquire a service ticket for the host-based service `service` on `host`
    /// under the profile's host-name canonicalization, keep it, and return the
    /// name of the principal it is for: the target of an [`Initiator`].
    ///
    /// [`Name::import`] never canonicalizes, so a host-based name stays the
    /// host the caller wrote. This is the explicit alternative: the profile's
    /// `dns_canonicalize_hostname`, `rdns` and `qualify_shortname` propose
    /// names, each one other than `host` itself (folded) is used only when
    /// `policy` approves it, and DNS is asked only as far as those relations
    /// say ([`CanonicalizationPolicy::acquire`]). The ticket source is the
    /// credential's cache, client keytab or password, as for
    /// [`Self::acquire_service_ticket`].
    ///
    /// # Security
    ///
    /// DNS answers are not authenticated: `policy` decides which canonical name
    /// may receive the credential's ticket request and, through the returned
    /// name, the context token.
    ///
    /// # Errors
    ///
    /// Returns [`Error::WrongCredentialUsage`] for an acceptor credential,
    /// [`Error::NoCredential`] without a ticket source or for an impersonator
    /// credential, and the errors of
    /// [`crate::client::Tokio::get_host_service_ticket`] ([`Error::Client`], among
    /// them [`crate::error::Client::HostNameNotApproved`]).
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: the ticket is kept only after its exchange completes.
    ///
    /// [`CanonicalizationPolicy::acquire`]: crate::discovery::hostname::CanonicalizationPolicy::acquire
    #[cfg(feature = "tokio")]
    #[inline]
    pub async fn acquire_host_service_ticket(
        &mut self,
        (service, host): (&str, &str),
        policy: &dyn HostNamePolicy,
        config: &Config,
    ) -> Result<Name, Error> {
        cred::acquire_host_service_ticket(self, (service, host), (policy, config)).await
    }

    /// `gss_store_cred_into`: store the initiator tickets into the store's `ccache`.
    ///
    /// Without `overwrite`, a cache that already holds tickets is not replaced
    /// (MIT `GSS_S_DUPLICATE_ELEMENT`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoCredential`] without initiator tickets or a `ccache`
    /// key, [`Error::DuplicateElement`] for a cache that holds tickets, and the
    /// errors of writing the cache.
    #[inline]
    pub fn store_cred_into(&self, store: &CredStore, overwrite: bool) -> Result<(), Error> {
        cred::store_into(self, store, overwrite)
    }

    /// `gss_inquire_cred`: the credential's name, usage, lifetime and mechanism.
    #[inline]
    #[must_use]
    pub fn inquire(&self) -> CredentialInquiry {
        cred::inquire(self)
    }

    /// `gss_export_cred` under the transfer contract of
    /// [`EstablishedContext::export`]: consume the credential and seal its
    /// tickets, keytabs and password under `key`.
    ///
    /// The blob holds no replay evidence: an acceptor credential that names no
    /// `rcache` key exports, and the imported credential owns a new, empty
    /// in-memory store.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotNegotiated`] for a credential with a replay cache
    /// (any `rcache` store key), whose replay evidence the blob cannot carry,
    /// and the serialization, random-source and encryption errors.
    #[inline]
    pub fn export(self, key: &TransferKey) -> Result<TransferBlob, Error> {
        export::export_credential(self, key)
    }

    /// `gss_import_cred` under the transfer contract of
    /// [`EstablishedContext::import`].
    ///
    /// # Errors
    ///
    /// Returns the errors of [`EstablishedContext::import`] and the cache and
    /// keytab errors.
    #[inline]
    pub fn import(
        blob: &TransferBlob,
        key: &TransferKey,
        ledger: &mut dyn TransferLedger,
    ) -> Result<Self, Error> {
        export::import_credential(blob, key, ledger)
    }

    /// `gss_acquire_cred_impersonate_name`: a credential for `user` from this
    /// impersonator credential, holding the `S4U2Self` evidence ticket (MIT
    /// `s4u_gss_glue.c:40-210`). Its service tickets come by `S4U2Proxy`
    /// through [`Self::acquire_service_ticket`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::WrongCredentialUsage`] for a credential that cannot
    /// initiate, [`Error::NoCredential`] for a credential without a name,
    /// without the impersonator's keytab, or (for a certificate `user`) whose
    /// name has an empty realm, [`Error::BadName`] for a certificate `user`
    /// that an `S4U2Self` request cannot carry (an empty certificate), and the
    /// errors of the `S4U2Self` exchange.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: nothing changes until the exchange completes.
    #[cfg(feature = "tokio")]
    #[inline]
    pub async fn acquire_impersonate_name(
        &self,
        user: &Name,
        config: &Config,
    ) -> Result<Self, Error> {
        impersonate::acquire(self, user, config).await
    }

    /// The impersonator of a proxy credential: the service whose `S4U2Proxy`
    /// tickets it uses.
    #[inline]
    #[must_use]
    pub fn impersonator(&self) -> Option<&Name> {
        let inner = self.impersonator.as_ref()?;
        inner.name.as_ref()
    }

    /// The initiator's credential cache.
    #[inline]
    #[must_use]
    pub const fn ccache(&self) -> Option<&CCache> {
        self.cache.as_ref()
    }

    /// The acceptor's keytab.
    #[inline]
    #[must_use]
    pub const fn keytab(&self) -> Option<&Keytab> {
        self.keytab.as_ref()
    }
}

/// What `gss_inquire_cred` reports about a [`Credential`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct CredentialInquiry {
    /// The credential's name.
    name: Option<Name>,
    /// What it may be used for.
    usage: CredentialUsage,
    /// When its TGT, or its first ticket, expires.
    expires: Option<SystemTime>,
    /// Its mechanisms: krb5.
    mechanisms: Vec<ObjectIdentifier>,
}

impl CredentialInquiry {
    /// The credential's name.
    #[inline]
    #[must_use]
    pub const fn name(&self) -> Option<&Name> {
        self.name.as_ref()
    }

    /// What it may be used for.
    #[inline]
    #[must_use]
    pub const fn usage(&self) -> CredentialUsage {
        self.usage
    }

    /// When its TGT, or its first ticket, expires; `None` when it holds no
    /// ticket yet.
    #[inline]
    #[must_use]
    pub const fn expires(&self) -> Option<SystemTime> {
        self.expires
    }

    /// Its mechanisms.
    #[inline]
    #[must_use]
    pub fn mechanisms(&self) -> &[ObjectIdentifier] {
        &self.mechanisms
    }
}
