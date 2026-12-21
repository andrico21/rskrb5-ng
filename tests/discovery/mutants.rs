//! Survivor-driven discovery tests (todo 29).
//!
//! Host name bound, KDC error stop, realm guards, URI failures and `host:port`.

use std::sync::Mutex;

use hickory_resolver::proto::{op::ResponseCode, rr::RecordType};
use rskrb5_ng::{
    client::{
        process_kdc_error,
        transport::{KdcEndpoint, KdcProtocol, Tokio},
    },
    config::{Config, section_values::Value},
    discovery::{hostname::CanonicalizationPolicy, locate, uri},
    error::Client as ClientError,
};

use crate::{
    TestError,
    fixture::{Dns, Reply, cname, documentation, srv, txt},
    primary::krb_error,
};

/// A transport that asks `dns`.
fn via(dns: &Dns) -> Result<Tokio, TestError> {
    Ok(Tokio::new().with_dns_server(&dns.address().to_string())?)
}

/// A profile with the given `[libdefaults]` lines and extra sections.
fn profile(lines: &str, sections: &str) -> Result<Config, TestError> {
    Ok(Config::parse(&format!(
        "[libdefaults]\n{lines}\n{sections}"
    ))?)
}

/// A DNS name of exactly `length` bytes made of three 63-byte labels and a rest.
fn long_name(length: usize) -> Result<String, TestError> {
    let label = "a".repeat(63);
    let tail = length.checked_sub(3 * 64).ok_or("length too small")?;
    let name = format!("{label}.{label}.{label}.{}", "b".repeat(tail));
    assert_eq!(name.len(), length);
    Ok(name)
}

/// The DNS-assisted canonical form is used for a 253-byte host and skipped above it.
#[tokio::test]
async fn expansion_asks_dns_up_to_253_bytes() -> Result<(), TestError> {
    let exact = long_name(253)?;
    let over = long_name(254)?;
    let leaked: &'static str = Box::leak(format!("{exact}.").into_boxed_str());
    let dns = Dns::start([(
        leaked,
        RecordType::A,
        Reply::Owned(vec![
            (leaked, cname("real.example.com.")?),
            ("real.example.com.", documentation()),
        ]),
    )])
    .await?;
    let transport = via(&dns)?;
    let policy =
        CanonicalizationPolicy::from_config(&Config::parse("[libdefaults]\nrdns = false\n")?);
    assert_eq!(
        policy.expand(&transport, &exact, true).await?,
        "real.example.com"
    );
    // Above 253 bytes no lookup is made and the name is only folded.
    let questions = dns.questions()?.len();
    assert_eq!(policy.expand(&transport, &over, true).await?, over);
    assert_eq!(dns.questions()?.len(), questions);
    Ok(())
}

/// A KDC error other than "principal unknown" ends the acquisition at once.
#[tokio::test]
async fn acquisition_stops_at_another_kdc_error() -> Result<(), TestError> {
    let dns = Dns::start([(
        "short.",
        RecordType::A,
        Reply::Owned(vec![
            ("short.", cname("real.example.com.")?),
            ("real.example.com.", documentation()),
        ]),
    )])
    .await?;
    let transport = via(&dns)?;
    let policy = CanonicalizationPolicy::from_config(&Config::parse(
        "[libdefaults]\ndns_canonicalize_hostname = fallback\nrdns = false\n",
    )?);
    // Code 6 is KDC_ERR_C_PRINCIPAL_UNKNOWN: the client, not the host, is unknown.
    let other = krb_error(6)?;
    let tried = Mutex::new(Vec::new());
    let approve = |_requested: &str, _candidate: &str| true;
    let result = policy
        .acquire(&transport, ("short", &approve), async |name: &str| {
            tried
                .lock()
                .map_err(|_poisoned| ClientError::HostNameNotApproved {
                    host: "poisoned".to_owned(),
                })?
                .push(name.to_owned());
            Err::<String, _>(ClientError::Kdc(Box::new(process_kdc_error(&other)?)))
        })
        .await;
    assert!(matches!(&result, Err(ClientError::Kdc(error)) if error.error_code() == 6_i32));
    assert_eq!(
        tried.into_inner().map_err(|_poisoned| "poisoned")?,
        ["short"]
    );
    Ok(())
}

/// The site of a realm is its non-empty `sitename`.
#[test]
fn sitename_ignores_an_empty_value() -> Result<(), TestError> {
    let set =
        Config::parse("[realms]\nA.TEST = {\nsitename = HQ\n}\nB.TEST = {\nsitename = \"\"\n}\n")?;
    assert_eq!(locate::sitename(&set, "A.TEST"), Some("HQ"));
    assert_eq!(locate::sitename(&set, "B.TEST"), None);
    assert_eq!(locate::sitename(&set, "C.TEST"), None);
    // A list value (a relation set programmatically) names its last non-empty entry.
    let mut listed =
        Config::parse("[realms]\nD.TEST = {\nsitename = HQ\n}\nE.TEST = {\nsitename = HQ\n}\n")?;
    for realm in &mut listed.realms {
        let value = if realm.name == "D.TEST" {
            vec!["HQ".to_owned(), "BRANCH".to_owned()]
        } else {
            vec!["HQ".to_owned(), String::new()]
        };
        drop(
            realm
                .relations
                .insert("sitename".to_owned(), Value::List(value)),
        );
    }
    assert_eq!(locate::sitename(&listed, "D.TEST"), Some("BRANCH"));
    assert_eq!(locate::sitename(&listed, "E.TEST"), None);
    Ok(())
}

/// A bare number is a port without a host.
#[test]
fn a_bare_number_has_no_host() {
    assert_eq!(uri::host_port("1088", 88), None);
    assert_eq!(uri::host_port("", 88), None);
    // An empty bracketed host, and a host that holds a second bracket.
    assert_eq!(uri::host_port("[]", 88), None);
    assert_eq!(uri::host_port("[a[b]", 88), None);
    assert_eq!(uri::host_port(":88", 88), None);
    assert_eq!(
        uri::host_port("kdc.example", 88),
        Some(("kdc.example".to_owned(), 88))
    );
}

/// A numeric address is never mapped by `[domain_realm]` or the domain heuristic.
#[tokio::test]
async fn addresses_are_not_mapped_to_realms() -> Result<(), TestError> {
    let dns = Dns::start([]).await?;
    let config = profile(
        "realm_try_domains = 5\ndefault_realm = DEFAULT.TEST",
        "[domain_realm]\n192.0.2.1 = ADDRESS.TEST\n.example.com = EXAMPLE.COM\n\
         [realms]\n0.2.1 = {\nkdc = kdc.example.com\n}\n",
    )?;
    let resolver = via(&dns)?.host_realms(&config);
    assert_eq!(resolver.host_realm(None, "192.0.2.1")?, None);
    assert_eq!(
        resolver.host_realm(None, "www.example.com")?.as_deref(),
        Some("EXAMPLE.COM")
    );
    // The domain heuristic would name the realm "0.2.1" for the address.
    assert_eq!(
        resolver.service_realm(None, "192.0.2.1").await?.as_deref(),
        Some("DEFAULT.TEST")
    );
    Ok(())
}

/// A host of 254 bytes maps to no realm; 253 bytes still does.
#[tokio::test]
async fn host_realm_needs_a_name_within_the_dns_bound() -> Result<(), TestError> {
    let dns = Dns::start([]).await?;
    let config = profile("", "[domain_realm]\n.b.example = LONG.TEST\n")?;
    let resolver = via(&dns)?.host_realms(&config);
    let fits = format!(
        "{}.{}.{}.{}.b.example",
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "c".repeat(253 - 3 * 64 - ".b.example".len())
    );
    assert_eq!(fits.len(), 253);
    let over = format!("c{fits}");
    assert_eq!(
        resolver.host_realm(None, &fits)?.as_deref(),
        Some("LONG.TEST")
    );
    assert_eq!(resolver.host_realm(None, &over)?, None);
    assert_eq!(resolver.host_realm(None, "")?, None);
    Ok(())
}

/// `realm_try_domains` is off at -1 and starts at the host's own domain at 0.
#[tokio::test]
async fn service_realm_follows_realm_try_domains() -> Result<(), TestError> {
    let dns = Dns::start([]).await?;
    let realms = "[realms]\nEXAMPLE.COM = {\nkdc = kdc.example.com\n}\n";
    let off = profile("realm_try_domains = -1", realms)?;
    let zero = profile("realm_try_domains = 0", realms)?;
    assert_eq!(
        via(&dns)?
            .host_realms(&off)
            .service_realm(None, "host.example.com")
            .await?,
        None
    );
    assert_eq!(
        via(&dns)?
            .host_realms(&zero)
            .service_realm(None, "host.example.com")
            .await?
            .as_deref(),
        Some("EXAMPLE.COM")
    );
    Ok(())
}

/// The built-in `dns` module asks TXT records for the default realm only when enabled.
#[tokio::test]
async fn default_realm_reads_txt_only_when_enabled() -> Result<(), TestError> {
    let dns = Dns::start([(
        "_kerberos.local.example.com.",
        RecordType::TXT,
        Reply::Records(vec![txt("TXT.REALM")]),
    )])
    .await?;
    let on = profile("dns_lookup_realm = true", "")?;
    let off = profile("dns_lookup_realm = false", "")?;
    assert_eq!(
        via(&dns)?
            .host_realms(&on)
            .default_realm(None, Some("local.example.com"))
            .await?
            .as_deref(),
        Some("TXT.REALM")
    );
    let before = dns.questions()?.len();
    assert_eq!(
        via(&dns)?
            .host_realms(&off)
            .default_realm(None, Some("local.example.com"))
            .await?,
        None
    );
    assert_eq!(dns.questions()?.len(), before);
    Ok(())
}

/// FU-TST-P73 (C30-U2-02): the global `_kerberos` TXT record names the default realm when no
/// local host name is given.
///
/// `default_realm` with no `local_fqdn` has only the global lookup of the `dns` module to ask, so
/// the realm can come from nowhere else: a lookup that is built and dropped (the resolver is made
/// and the answer discarded) leaves `None`. The question is the one of MIT's `dns` module,
/// `_kerberos.`, and with `dns_lookup_realm` off none is asked.
#[tokio::test]
async fn default_realm_reads_the_global_kerberos_txt_record() -> Result<(), TestError> {
    let dns = Dns::start([(
        "_kerberos.",
        RecordType::TXT,
        Reply::Records(vec![txt("GLOBAL.REALM")]),
    )])
    .await?;
    let on = profile("dns_lookup_realm = true", "")?;
    let off = profile("dns_lookup_realm = false", "")?;
    assert_eq!(
        via(&dns)?
            .host_realms(&on)
            .default_realm(None, None)
            .await?
            .as_deref(),
        Some("GLOBAL.REALM")
    );
    assert_eq!(dns.questions()?, ["TXT _kerberos."]);
    assert_eq!(
        via(&dns)?
            .host_realms(&off)
            .default_realm(None, None)
            .await?,
        None
    );
    assert_eq!(dns.questions()?.len(), 1);
    Ok(())
}

/// A URI lookup that finds no record falls back to SRV; a failed one is an error.
#[tokio::test]
async fn uri_lookup_failure_is_not_absence() -> Result<(), TestError> {
    let config = Config::parse("[libdefaults]\ndns_lookup_kdc = true\ndns_uri_lookup = true\n")?;
    for (answer, failed) in [
        (Reply::NoData, false),
        (Reply::Code(ResponseCode::NXDomain), false),
        (Reply::Code(ResponseCode::ServFail), true),
    ] {
        let dns = Dns::start([
            ("_kerberos.test.gokrb5.", RecordType::Unknown(256), answer),
            (
                "_kerberos._tcp.test.gokrb5.",
                RecordType::SRV,
                Reply::Records(vec![srv(0, 2088, "127.0.0.1.")?]),
            ),
        ])
        .await?;
        let found = via(&dns)?
            .discover_kdcs(&config, "TEST.GOKRB5", KdcProtocol::Tcp)
            .await;
        if failed {
            assert!(
                matches!(
                    found,
                    Err(ClientError::DnsSrvLookup {
                        realm: _,
                        protocol: _,
                        message: _
                    })
                ),
                "{found:?}"
            );
        } else {
            let endpoints = found?;
            assert_eq!(
                endpoints
                    .iter()
                    .map(KdcEndpoint::authority)
                    .collect::<Vec<_>>(),
                ["127.0.0.1:2088"]
            );
        }
    }
    Ok(())
}

/// A realm given with its trailing dot is asked as one fully qualified name.
#[tokio::test]
async fn discovery_names_end_in_one_dot() -> Result<(), TestError> {
    let dns = Dns::start([]).await?;
    let config = Config::parse("[libdefaults]\ndns_lookup_kdc = true\n")?;
    drop(
        via(&dns)?
            .discover_kdcs(&config, "TEST.GOKRB5.", KdcProtocol::Tcp)
            .await,
    );
    let questions = dns.questions()?;
    assert!(
        questions
            .iter()
            .any(|question| question == "SRV _kerberos._tcp.test.gokrb5."),
        "{questions:?}"
    );
    Ok(())
}
