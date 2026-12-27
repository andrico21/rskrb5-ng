//! Host-to-realm mapping: opt-in TXT records, `realm_try_domains`, the provider chain
//! (MIT-config-16, -36, MIT-dns-3, MIT-authz-6, MIT-plugin-3).

extern crate alloc;

use alloc::sync::Arc;
use std::sync::Mutex;

use hickory_resolver::proto::{op::ResponseCode, rr::RecordType};
use rskrb5_ng::{
    client::transport::Tokio,
    config::Config,
    error::Client as ClientError,
    extensions::{Extension, HostRealm, ProviderError, RealmQuery, Registry},
};

use crate::{
    TestError,
    fixture::{Dns, Reply, txt},
};

/// A transport that asks `dns`.
fn via(dns: &Dns) -> Result<Tokio, TestError> {
    Ok(Tokio::new().with_dns_server(&dns.address().to_string())?)
}

/// A profile with the given `[libdefaults]` lines and realm entries.
fn profile(lines: &str, realms: &str) -> Result<Config, TestError> {
    Ok(Config::parse(&format!("[libdefaults]\n{lines}\n{realms}"))?)
}

/// MIT-config-16: with `dns_lookup_realm` off (the default) no TXT record is asked.
#[tokio::test]
async fn txt_lookup_is_off_by_default() -> Result<(), TestError> {
    // Given a TXT record that would name another realm than the domain heuristic.
    let dns = Dns::start([(
        "_kerberos.host.example.com.",
        RecordType::TXT,
        Reply::Records(vec![txt("TXT.REALM")]),
    )])
    .await?;
    // When the fallback realm of the host is asked with and without the relation.
    let off = profile("dns_lookup_realm = false", "")?;
    let on = profile("dns_lookup_realm = true", "")?;
    let without = via(&dns)?
        .host_realms(&off)
        .fallback_realm(None, "host.example.com")
        .await?;
    let asked_off = dns.questions()?.len();
    let with = via(&dns)?
        .host_realms(&on)
        .fallback_realm(None, "host.example.com")
        .await?;
    // Then only the enabled relation asks, and it wins over the parent-domain heuristic.
    assert_eq!(without.as_deref(), Some("EXAMPLE.COM"));
    assert_eq!(asked_off, 0);
    assert_eq!(with.as_deref(), Some("TXT.REALM"));
    Ok(())
}

/// The TXT lookup walks the host and its parents, a trailing dot is removed, and an
/// untrusted value that is not a realm name is ignored.
#[tokio::test]
async fn txt_lookup_walks_the_parents_and_distrusts_the_answer() -> Result<(), TestError> {
    // Given a bad value at the host, a good one with a trailing dot at the parent.
    let dns = Dns::start([
        (
            "_kerberos.a.b.example.com.",
            RecordType::TXT,
            Reply::Records(vec![txt("BAD@REALM")]),
        ),
        (
            "_kerberos.example.com.",
            RecordType::TXT,
            Reply::Records(vec![txt("PARENT.REALM.")]),
        ),
    ])
    .await?;
    let on = profile("dns_lookup_realm = true", "")?;
    // When the realm of a host is asked.
    let realm = via(&dns)?
        .host_realms(&on)
        .fallback_realm(None, "A.B.Example.COM.")
        .await?;
    // Then the walk goes host, parent, parent and stops at the first valid answer.
    assert_eq!(realm.as_deref(), Some("PARENT.REALM"));
    assert_eq!(
        dns.questions()?,
        [
            "TXT _kerberos.a.b.example.com.",
            "TXT _kerberos.b.example.com.",
            "TXT _kerberos.example.com."
        ]
    );
    Ok(())
}

/// An address literal is never looked up, and a failing TXT lookup is an error.
#[tokio::test]
async fn txt_lookup_skips_addresses_and_reports_failures() -> Result<(), TestError> {
    // Given a zone whose TXT lookups fail.
    let dns = Dns::start([(
        "_kerberos.host.example.com.",
        RecordType::TXT,
        Reply::Code(ResponseCode::ServFail),
    )])
    .await?;
    let on = profile("dns_lookup_realm = true", "")?;
    let resolver = via(&dns)?;
    // When literals and then a name are asked.
    let v4 = resolver
        .host_realms(&on)
        .fallback_realm(None, "192.0.2.1")
        .await?;
    let v6 = resolver
        .host_realms(&on)
        .fallback_realm(None, "fd00::1")
        .await?;
    let failed = resolver
        .host_realms(&on)
        .fallback_realm(None, "host.example.com")
        .await;
    // Then literals give no realm and no query, and the failure is not turned into a parent's answer.
    assert_eq!((v4, v6), (None, None));
    assert!(
        matches!(
            failed,
            Err(ClientError::DnsSrvLookup {
                realm: _,
                protocol: _,
                message: _
            })
        ),
        "{failed:?}"
    );
    assert!(
        dns.questions()?
            .iter()
            .all(|question| question.contains("host.example.com")),
        "the walk went on to a parent: {:?}",
        dns.questions()?
    );
    Ok(())
}

/// MIT-config-36: `realm_try_domains` searches the host's domain and as many parents as it
/// says, only names that are realms, never a one-label name.
#[tokio::test]
async fn realm_try_domains_is_bounded_and_needs_a_realm() -> Result<(), TestError> {
    // Given a realm for the grandparent domain only.
    let dns = Dns::start([]).await?;
    let realms = "[realms]\nEXAMPLE.COM = {\nkdc = kdc.example.com\n}\n";
    // When the realm of a.b.example.com is asked with each limit.
    let mut found = Vec::new();
    for limit in [-1_i32, 0_i32, 1_i32, 5_i32] {
        let config = profile(&format!("realm_try_domains = {limit}"), realms)?;
        found.push(
            via(&dns)?
                .host_realms(&config)
                .fallback_realm(None, "a.b.example.com")
                .await?,
        );
    }
    // Then -1 and 0 reach no realm and use the parent domain, 1 and more find EXAMPLE.COM.
    let expected: Vec<Option<String>> = vec![
        Some("B.EXAMPLE.COM".to_owned()),
        Some("B.EXAMPLE.COM".to_owned()),
        Some("EXAMPLE.COM".to_owned()),
        Some("EXAMPLE.COM".to_owned()),
    ];
    assert_eq!(found, expected);
    Ok(())
}

/// A bounded search asks no one-label realm, however large the limit.
#[tokio::test]
async fn realm_try_domains_stops_before_a_one_label_name() -> Result<(), TestError> {
    // Given DNS discovery of KDCs and a large limit, with no realm anywhere.
    let dns = Dns::start([]).await?;
    let config = profile("dns_lookup_kdc = true\nrealm_try_domains = 99", "")?;
    // When the realm of a deep host is asked.
    let realm = via(&dns)?
        .host_realms(&config)
        .fallback_realm(None, "a.b.example.com")
        .await?;
    // Then the parent domain is the answer, and `com` was never tried as a realm.
    assert_eq!(realm.as_deref(), Some("B.EXAMPLE.COM"));
    let questions = dns.questions()?;
    assert!(
        questions
            .iter()
            .any(|question| question.contains("_kerberos._udp.example.com.")),
        "{questions:?}"
    );
    assert!(
        questions
            .iter()
            .all(|question| !question.ends_with("._udp.com.")),
        "{questions:?}"
    );
    Ok(())
}

/// A registered mapper answers before the profile.
struct Mapper;

impl HostRealm for Mapper {
    fn id(&self) -> &'static str {
        "mapper"
    }

    fn realms(&self, query: &RealmQuery<'_>) -> Result<Option<Vec<String>>, ProviderError> {
        if matches!(query, RealmQuery::Host("mapped.example.com")) {
            Ok(Some(vec!["PROVIDED.REALM".to_owned()]))
        } else if matches!(query, RealmQuery::Default) {
            Ok(Some(vec!["DEFAULT.PROVIDED".to_owned()]))
        } else {
            Ok(None)
        }
    }
}

/// A registered mapper that is named like a built-in module, declines and counts its questions.
struct Namesake(Mutex<usize>);

impl HostRealm for Namesake {
    fn id(&self) -> &'static str {
        "dns"
    }

    fn realms(&self, _query: &RealmQuery<'_>) -> Result<Option<Vec<String>>, ProviderError> {
        let mut asked = self.0.lock().map_err(|_poisoned| "poisoned")?;
        *asked = asked.saturating_add(1);
        drop(asked);
        Ok(None)
    }
}

/// MIT-authz-6, MIT-plugin-3: registered mappers, then `[domain_realm]`, then `default_realm`.
#[tokio::test]
async fn the_provider_chain_is_registry_then_profile_then_default() -> Result<(), TestError> {
    // Given a mapper, a `[domain_realm]` entry and a default realm.
    let dns = Dns::start([]).await?;
    let mut registry = Registry::new();
    registry.register(Extension::HostRealm(Arc::new(Mapper)))?;
    let config = profile(
        "default_realm = DEFAULT.REALM",
        "[domain_realm]\n.example.com = DOMAIN.REALM\n",
    )?;
    let transport = via(&dns)?;
    let resolver = transport.host_realms(&config);
    let chained = Some(&registry);
    // When hosts are mapped without and with the registry.
    let results = (
        resolver.host_realm(None, "mapped.example.com")?,
        resolver.host_realm(chained, "mapped.example.com")?,
        resolver.host_realm(chained, "other.example.com")?,
        resolver.service_realm(None, "elsewhere.test").await?,
        resolver.default_realm(chained, None).await?,
        resolver.default_realm(None, None).await?,
    );
    // Then each step wins in its turn, and no DNS is asked without an opt-in.
    assert_eq!(
        results,
        (
            Some("DOMAIN.REALM".to_owned()),
            Some("PROVIDED.REALM".to_owned()),
            Some("DOMAIN.REALM".to_owned()),
            Some("DEFAULT.REALM".to_owned()),
            Some("DEFAULT.PROVIDED".to_owned()),
            Some("DEFAULT.REALM".to_owned()),
        )
    );
    assert_eq!(dns.questions()?, Vec::<String>::new());
    // A mapper named like a built-in module (`dns`) is one module without `[plugins]` controls:
    // it is asked once per question, not once for each name that spells it.
    let namesake = Arc::new(Namesake(Mutex::new(0)));
    let mut named = Registry::new();
    named.register(Extension::HostRealm(Arc::<Namesake>::clone(&namesake)))?;
    assert_eq!(
        resolver.host_realm(Some(&named), "unmapped.example.org")?,
        None
    );
    assert_eq!(*namesake.0.lock().map_err(|_poisoned| "poisoned")?, 1);
    Ok(())
}

/// With the opt-in, the service realm uses a TXT record before `default_realm`.
#[tokio::test]
async fn the_service_realm_prefers_an_opted_in_txt_record_to_the_default() -> Result<(), TestError>
{
    // Given a TXT record and a default realm.
    let dns = Dns::start([(
        "_kerberos.svc.example.net.",
        RecordType::TXT,
        Reply::Records(vec![txt("NET.REALM")]),
    )])
    .await?;
    let on = profile("default_realm = DEFAULT.REALM\ndns_lookup_realm = true", "")?;
    let off = profile("default_realm = DEFAULT.REALM", "")?;
    // When the service realm is asked with and without the relation.
    let with = via(&dns)?
        .host_realms(&on)
        .service_realm(None, "svc.example.net")
        .await?;
    let without = via(&dns)?
        .host_realms(&off)
        .service_realm(None, "svc.example.net")
        .await?;
    // Then the opt-in changes the answer.
    assert_eq!(with.as_deref(), Some("NET.REALM"));
    assert_eq!(without.as_deref(), Some("DEFAULT.REALM"));
    Ok(())
}

/// `[plugins] hostrealm` controls apply to the built-in modules (MIT-config-54).
///
/// A disabled `profile` module maps no host and gives no default realm, and
/// `enable_only` keeps only the named modules, in its order.
#[tokio::test]
async fn disabled_builtin_hostrealm_is_not_consulted() -> Result<(), TestError> {
    // Given `[domain_realm]`, a default realm and a registered mapper.
    let dns = Dns::start([]).await?;
    let mut registry = Registry::new();
    registry.register(Extension::HostRealm(Arc::new(Mapper)))?;
    let chained = Some(&registry);
    let lines = "default_realm = DEFAULT.REALM";
    let domains = "[domain_realm]\n.example.com = DOMAIN.REALM\n";
    let without_profile = profile(
        lines,
        &format!("{domains}[plugins]\nhostrealm = {{\n disable = profile\n}}\n"),
    )?;
    let profile_first = profile(
        lines,
        &format!(
            "{domains}[plugins]\nhostrealm = {{\n enable_only = profile\n enable_only = mapper\n}}\n"
        ),
    )?;
    let transport = via(&dns)?;
    // When hosts and the default realm are mapped.
    let off = transport.host_realms(&without_profile);
    let first = transport.host_realms(&profile_first);
    let results = (
        off.host_realm(None, "other.example.com")?,
        off.service_realm(None, "elsewhere.test").await?,
        off.default_realm(None, None).await?,
        off.host_realm(chained, "mapped.example.com")?,
        first.host_realm(chained, "mapped.example.com")?,
        first.default_realm(chained, None).await?,
    );
    // Then the disabled profile answers nothing, the mapper still does, and
    // `enable_only` puts the profile before the mapper.
    assert_eq!(
        results,
        (
            None,
            None,
            None,
            Some("PROVIDED.REALM".to_owned()),
            Some("DOMAIN.REALM".to_owned()),
            Some("DEFAULT.REALM".to_owned()),
        )
    );
    assert_eq!(dns.questions()?, Vec::<String>::new());
    Ok(())
}

/// FU-DSC-P35: a host with an underscore label gets its TXT realm: the owner name is formed
/// by the relaxed rule, so the question is sent.
#[tokio::test]
async fn a_host_with_an_underscore_label_gets_its_txt_realm() -> Result<(), TestError> {
    // Given a TXT record at the name of a host with an underscore label.
    let dns = Dns::start([(
        "_kerberos.my_host.example.com.",
        RecordType::TXT,
        Reply::Records(vec![txt("TXT.REALM")]),
    )])
    .await?;
    let on = profile("dns_lookup_realm = true", "")?;
    // When the realm of the host is asked.
    let realm = via(&dns)?
        .host_realms(&on)
        .fallback_realm(None, "my_host.example.com")
        .await?;
    // Then the record's realm is the answer.
    assert_eq!(realm.as_deref(), Some("TXT.REALM"));
    Ok(())
}

/// FU-DSC-P35: a host whose owner name not even the relaxed rule forms is a lookup error that
/// asks nothing and does not go on to a parent (FU-DSC-P11).
#[tokio::test]
async fn a_host_that_forms_no_owner_name_is_a_lookup_error_without_a_question()
-> Result<(), TestError> {
    // Given a peer with a record at the parent.
    let dns = Dns::start([(
        "_kerberos.example.com.",
        RecordType::TXT,
        Reply::Records(vec![txt("PARENT.REALM")]),
    )])
    .await?;
    let on = profile("dns_lookup_realm = true", "")?;
    // When the realm of a host with an empty label is asked.
    let found = via(&dns)?
        .host_realms(&on)
        .fallback_realm(None, "a..b.example.com")
        .await;
    // Then it is a lookup error and nothing was asked.
    assert!(
        matches!(
            &found,
            Err(ClientError::DnsSrvLookup {
                realm: _,
                protocol: _,
                message: _
            })
        ),
        "{found:?}"
    );
    assert_eq!(dns.questions()?, Vec::<String>::new());
    Ok(())
}

/// FU-DSC-P48, FU-DSC-P52: a host that holds a backslash forms no TXT name, so no question is
/// sent and the lookup is an error, as for a host with an empty label (FU-DSC-P35).
///
/// The rule refuses the text whatever follows the backslash: the end of the host (the root dot
/// that the name ends in would be the escaped character), a numeric escape, a dot, another
/// backslash. The neighbours are the hosts without one, which are asked and have no realm.
#[tokio::test]
async fn a_host_that_holds_a_backslash_sends_no_txt_question() -> Result<(), TestError> {
    let on = profile(
        "dns_lookup_realm = true",
        "[plugins]\nhostrealm = {\n enable_only = dns\n}\n",
    )?;
    // Given a peer that answers every question, and the hosts of the table.
    for (host, asked) in [
        ("host.example.com\\", false),
        ("host.example.com\\1", false),
        ("host.example.com\\12", false),
        ("host.example.com\\123", false),
        ("host.example.com\\\\", false),
        ("host\\.example.com", false),
        ("host.example.com", true),
    ] {
        let dns = Dns::start([]).await?;
        // When the TXT realm of the host is asked.
        let found = via(&dns)?.host_realms(&on).fallback_realm(None, host).await;
        // Then a host that holds a backslash is a lookup error that asks nothing, and the others
        // are asked and have no realm.
        if asked {
            assert_eq!(found?, None, "{host}");
        } else {
            assert!(
                matches!(
                    &found,
                    Err(ClientError::DnsSrvLookup {
                        realm: _,
                        protocol: _,
                        message: _
                    })
                ),
                "{host}: {found:?}"
            );
        }
        assert_eq!(
            !dns.questions()?.is_empty(),
            asked,
            "{host}: {:?}",
            dns.questions()?
        );
    }
    Ok(())
}

/// A mapper that answers every host question and counts them.
struct Anyone(Mutex<usize>);

impl HostRealm for Anyone {
    fn id(&self) -> &'static str {
        "anyone"
    }

    fn realms(&self, query: &RealmQuery<'_>) -> Result<Option<Vec<String>>, ProviderError> {
        if matches!(query, RealmQuery::Default) {
            return Ok(None);
        }
        let mut asked = self.0.lock().map_err(|_poisoned| "poisoned")?;
        *asked = asked.saturating_add(1);
        drop(asked);
        Ok(Some(vec!["ANY.REALM".to_owned()]))
    }
}

/// FU-CFG-P07: a host that holds a NUL byte gets no realm and asks nothing.
///
/// Wherever the NUL is, neither a registered mapper, `[domain_realm]`, a TXT record nor the domain
/// heuristic answers, and the service realm is the default realm. MIT takes the host as a C string,
/// which ends at the NUL (`hostrealm.c:361-398,400-418`).
#[tokio::test]
async fn a_host_that_holds_a_nul_gets_no_realm() -> Result<(), TestError> {
    // Given a mapper that answers every host, a `[domain_realm]` domain and TXT lookups.
    let anyone = Arc::new(Anyone(Mutex::new(0)));
    let mut registry = Registry::new();
    let mapper: Arc<dyn HostRealm> = Arc::<Anyone>::clone(&anyone);
    registry.register(Extension::HostRealm(mapper))?;
    let config = profile(
        "default_realm = DEFAULT.TEST\ndns_lookup_realm = true",
        "[domain_realm]\n.example.com = EXAMPLE.COM\n",
    )?;
    for host in ["\0.example.com", "www\0.example.com", "www.example.com\0"] {
        let dns = Dns::start([]).await?;
        let resolver = via(&dns)?;
        let realms = resolver.host_realms(&config);
        // When each realm of the host is asked, with and without the mapper.
        // Then none is found and nothing is asked.
        assert_eq!(realms.host_realm(None, host)?, None, "{host:?}");
        assert_eq!(realms.host_realm(Some(&registry), host)?, None, "{host:?}");
        assert_eq!(realms.fallback_realm(None, host).await?, None, "{host:?}");
        assert_eq!(
            realms.fallback_realm(Some(&registry), host).await?,
            None,
            "{host:?}"
        );
        assert_eq!(
            realms
                .service_realm(Some(&registry), host)
                .await?
                .as_deref(),
            Some("DEFAULT.TEST"),
            "{host:?}"
        );
        assert_eq!(dns.questions()?, Vec::<String>::new(), "{host:?}");
        assert_eq!(
            *anyone.0.lock().map_err(|_poisoned| "poisoned")?,
            0,
            "{host:?}"
        );
    }
    // The same host without its NUL is mapped.
    let dns = Dns::start([]).await?;
    assert_eq!(
        via(&dns)?
            .host_realms(&config)
            .host_realm(None, "www.example.com")?
            .as_deref(),
        Some("EXAMPLE.COM")
    );
    Ok(())
}

/// FU-DSC-P75: a local host name that holds a NUL byte is a default-realm lookup error.
///
/// It asks nothing, as a host that forms no TXT name (FU-DSC-P35), and never falls back to the
/// global `_kerberos` record.
///
/// The NUL is at the first, a middle and the last byte, before the root dot and in a name that
/// looks like an IPv6 address (which asks no TXT record of its own). The neighbours: another
/// control byte is the same error, a clean name is asked and takes its parent's record, and no
/// local name takes the global record.
#[tokio::test]
async fn a_local_name_that_holds_a_nul_is_a_default_realm_error() -> Result<(), TestError> {
    let on = profile(
        "dns_lookup_realm = true",
        "[plugins]\nhostrealm = {\n enable_only = dns\n}\n",
    )?;
    let records = || {
        [
            (
                "_kerberos.",
                RecordType::TXT,
                Reply::Records(vec![txt("GLOBAL.REALM")]),
            ),
            (
                "_kerberos.example.com.",
                RecordType::TXT,
                Reply::Records(vec![txt("PARENT.REALM")]),
            ),
        ]
    };
    for local in [
        "\0local.example.com",
        "local\0.example.com",
        "local.example.com\0",
        "local.example.com\0.",
        "\0",
        "fe80::1\0",
        "local\u{1}.example.com",
    ] {
        // Given a peer with a global and a parent record.
        let dns = Dns::start(records()).await?;
        // When the default realm is asked with the local name.
        let found = via(&dns)?
            .host_realms(&on)
            .default_realm(None, Some(local))
            .await;
        // Then it is a lookup error and nothing was asked.
        assert!(
            matches!(
                &found,
                Err(ClientError::DnsSrvLookup {
                    realm: _,
                    protocol: _,
                    message: _
                })
            ),
            "{local:?}: {found:?}"
        );
        assert_eq!(dns.questions()?, Vec::<String>::new(), "{local:?}");
    }
    for (local, realm) in [
        (Some("local.example.com"), "PARENT.REALM"),
        (None, "GLOBAL.REALM"),
    ] {
        let dns = Dns::start(records()).await?;
        let found = via(&dns)?
            .host_realms(&on)
            .default_realm(None, local)
            .await?;
        assert_eq!(found.as_deref(), Some(realm), "{local:?}");
    }
    Ok(())
}

/// FU-DSC-P76: every local host name that the host rule refuses is a default-realm lookup error.
///
/// An empty name, the root alone and a name of more than 253 bytes (the root dot not counted)
/// form no TXT name, so they ask nothing and never fall back to the global `_kerberos` record,
/// as a name with a NUL byte or a label of 64 bytes. The neighbours: a 253-byte name, with and
/// without the root dot, is the same error, and no local name takes the global record.
#[tokio::test]
async fn a_local_name_that_forms_no_txt_name_is_a_default_realm_error() -> Result<(), TestError> {
    let on = profile(
        "dns_lookup_realm = true",
        "[plugins]\nhostrealm = {\n enable_only = dns\n}\n",
    )?;
    let records = || {
        [(
            "_kerberos.",
            RecordType::TXT,
            Reply::Records(vec![txt("GLOBAL.REALM")]),
        )]
    };
    let labels = |last: usize| {
        format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(last)
        )
    };
    let long = labels(62);
    let longer = labels(63);
    let limit = labels(61);
    assert_eq!(
        (long.len(), longer.len(), limit.len()),
        (254, 255, 253),
        "the generated names"
    );
    for local in [
        String::new(),
        ".".to_owned(),
        long.clone(),
        format!("{long}."),
        longer,
        limit.clone(),
        format!("{limit}."),
        "a".repeat(64),
    ] {
        // Given a peer with a global record.
        let dns = Dns::start(records()).await?;
        // When the default realm is asked with the local name.
        let found = via(&dns)?
            .host_realms(&on)
            .default_realm(None, Some(&local))
            .await;
        // Then it is a lookup error and nothing was asked.
        assert!(
            matches!(
                &found,
                Err(ClientError::DnsSrvLookup {
                    realm: _,
                    protocol: _,
                    message: _
                })
            ),
            "{} bytes: {found:?}",
            local.len()
        );
        assert_eq!(
            dns.questions()?,
            Vec::<String>::new(),
            "{} bytes",
            local.len()
        );
    }
    let dns = Dns::start(records()).await?;
    let found = via(&dns)?
        .host_realms(&on)
        .default_realm(None, None)
        .await?;
    assert_eq!(found.as_deref(), Some("GLOBAL.REALM"));
    Ok(())
}

/// FU-DSC-P77: a local host name with a colon that is no IPv6 address is a default-realm error.
///
/// Such a name forms no TXT name, so it asks nothing and never takes the global `_kerberos`
/// record: a host with a port, two names around a colon, a bracketed address and an address with
/// a zone. An address literal (an IPv6 address, or four dot-separated digit groups that form a TXT
/// name) asks no record of its own and takes the global one.
#[tokio::test]
async fn a_local_name_with_a_colon_that_is_no_ipv6_address_is_a_default_realm_error()
-> Result<(), TestError> {
    let on = profile(
        "dns_lookup_realm = true",
        "[plugins]\nhostrealm = {\n enable_only = dns\n}\n",
    )?;
    let records = || {
        [(
            "_kerberos.",
            RecordType::TXT,
            Reply::Records(vec![txt("GLOBAL.REALM")]),
        )]
    };
    for local in [
        "host.example.com:88",
        "1.2.3.4:88",
        "a:b",
        "a:b.example",
        ":",
        ":::",
        "::1:",
        "::g",
        "[::1]",
        "[fe80::1]:88",
        "fe80::1%eth0",
        "fe80::1%25eth0",
    ] {
        // Given a peer with a global record.
        let dns = Dns::start(records()).await?;
        // When the default realm is asked with the local name.
        let found = via(&dns)?
            .host_realms(&on)
            .default_realm(None, Some(local))
            .await;
        // Then it is a lookup error and nothing was asked.
        assert!(
            matches!(
                &found,
                Err(ClientError::DnsSrvLookup {
                    realm: _,
                    protocol: _,
                    message: _
                })
            ),
            "{local:?}: {found:?}"
        );
        assert_eq!(dns.questions()?, Vec::<String>::new(), "{local:?}");
    }
    for local in [
        "::1",
        "fe80::1",
        "FE80::1",
        "fe80::1.",
        "::ffff:1.2.3.4",
        "2001:db8::8:800:200c:417a",
        "1.2.3.4",
    ] {
        let dns = Dns::start(records()).await?;
        let found = via(&dns)?
            .host_realms(&on)
            .default_realm(None, Some(local))
            .await?;
        assert_eq!(found.as_deref(), Some("GLOBAL.REALM"), "{local:?}");
        assert_eq!(
            dns.questions()?,
            vec!["TXT _kerberos.".to_owned()],
            "{local:?}"
        );
    }
    Ok(())
}

/// A local name of only digits and three dots that forms no TXT name is a default-realm error.
///
/// Such a name (an empty label, a label of more than 63 bytes, too long with the `_kerberos.`
/// prefix) is no address literal: it asks nothing and never takes the global `_kerberos` record.
/// Its neighbours that do form a name still take the global record.
#[tokio::test]
async fn an_address_shaped_local_name_that_forms_no_txt_name_is_a_default_realm_error()
-> Result<(), TestError> {
    let on = profile(
        "dns_lookup_realm = true",
        "[plugins]\nhostrealm = {\n enable_only = dns\n}\n",
    )?;
    let records = || {
        [(
            "_kerberos.",
            RecordType::TXT,
            Reply::Records(vec![txt("GLOBAL.REALM")]),
        )]
    };
    let digits = |count: usize| "1".repeat(count);
    for local in [
        "1..2.3".to_owned(),
        "....".to_owned(),
        "1.2.3..".to_owned(),
        ".1.2.3".to_owned(),
        "1.2.3...".to_owned(),
        format!("1.2.3.{}", digits(64)),
        format!("{}.1.2.3", digits(64)),
        format!("{0}.{0}.{0}.{1}", digits(60), digits(61)),
    ] {
        // Given a peer with a global record.
        let dns = Dns::start(records()).await?;
        // When the default realm is asked with the local name.
        let found = via(&dns)?
            .host_realms(&on)
            .default_realm(None, Some(&local))
            .await;
        // Then it is a lookup error and nothing was asked.
        assert!(
            matches!(
                &found,
                Err(ClientError::DnsSrvLookup {
                    realm: _,
                    protocol: _,
                    message: _
                })
            ),
            "{local:?}: {found:?}"
        );
        assert_eq!(dns.questions()?, Vec::<String>::new(), "{local:?}");
    }
    for local in [
        "1.2.3.4".to_owned(),
        "1.2.3.4.".to_owned(),
        "0.0.0.01".to_owned(),
        format!("1.2.3.{}", digits(63)),
        format!("{0}.{0}.{0}.{1}", digits(60), digits(60)),
    ] {
        let dns = Dns::start(records()).await?;
        let found = via(&dns)?
            .host_realms(&on)
            .default_realm(None, Some(&local))
            .await?;
        assert_eq!(found.as_deref(), Some("GLOBAL.REALM"), "{local:?}");
        assert_eq!(
            dns.questions()?,
            vec!["TXT _kerberos.".to_owned()],
            "{local:?}"
        );
    }
    Ok(())
}
