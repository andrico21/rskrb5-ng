//! DNS URI records before SRV records, sites, roles, registered locators (MIT-dns-1, -2,
//! -6, MIT-config-17, -46, MIT-plugin-6).

use hickory_resolver::proto::{
    op::ResponseCode,
    rr::{Name, RData, RecordType, rdata::SRV},
};
use rskrb5_ng::{
    client::transport::{KdcEndpoint, KdcEndpointSource, KdcProtocol, Tokio},
    config::Config,
    error::Client as ClientError,
};

use crate::{
    TestError,
    fixture::{Dns, Reply, documentation, srv, txt, uri},
};

/// The realm every test discovers.
const REALM: &str = "TEST.GOKRB5";
/// URI discovery name of the KDC service.
const KDC_URI: &str = "_kerberos.test.gokrb5.";

/// A profile with DNS discovery and, optionally, URI records and a site.
fn config(uri_lookup: bool, site: Option<&str>) -> Result<Config, TestError> {
    let realm = site.map_or_else(String::new, |name| {
        format!("[realms]\nTEST.GOKRB5 = {{\nsitename = {name}\n}}\n")
    });
    Ok(Config::parse(&format!(
        "[libdefaults]\ndns_lookup_kdc = true\ndns_uri_lookup = {uri_lookup}\n{realm}"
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

/// The questions that ask for `kind`.
fn asked(dns: &Dns, kind: &str) -> Result<usize, TestError> {
    Ok(dns
        .questions()?
        .iter()
        .filter(|question| question.starts_with(kind))
        .count())
}

/// MIT-dns-2, MIT-config-17: URI records come before SRV records, and SRV is not asked
/// when a URI record gives a server.
#[tokio::test]
async fn uri_records_are_used_before_srv_records() -> Result<(), TestError> {
    // Given a URI record and an SRV record for the same realm.
    let dns = Dns::start([
        (
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, "krb5srv::tcp:127.0.0.1:1088")]),
        ),
        (
            "_kerberos._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 2088, "127.0.0.1.")?]),
        ),
    ])
    .await?;
    // When the KDCs are discovered with URI lookup on.
    let endpoints = via(&dns)?
        .discover_kdcs(&config(true, None)?, REALM, KdcProtocol::Tcp)
        .await?;
    // Then the URI record's server is used, and SRV was never asked.
    assert_eq!(authorities(&endpoints), ["127.0.0.1:1088"]);
    assert_eq!(
        endpoints.first().map(|endpoint| endpoint.source),
        Some(KdcEndpointSource::DnsUri)
    );
    assert_eq!(asked(&dns, "SRV")?, 0);
    Ok(())
}

/// MIT-config-17: URI lookup is off by default (this crate), so only SRV is asked.
#[tokio::test]
async fn uri_lookup_is_off_unless_enabled() -> Result<(), TestError> {
    // Given both kinds of record.
    let dns = Dns::start([
        (
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, "krb5srv::tcp:127.0.0.1:1088")]),
        ),
        (
            "_kerberos._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 2088, "127.0.0.1.")?]),
        ),
    ])
    .await?;
    // When URI lookup is off, then SRV is used and no URI question is sent.
    let endpoints = via(&dns)?
        .discover_kdcs(&config(false, None)?, REALM, KdcProtocol::Tcp)
        .await?;
    assert_eq!(authorities(&endpoints), ["127.0.0.1:2088"]);
    assert_eq!(asked(&dns, "Unknown")?, 0);
    Ok(())
}

/// QA failure scenario: a URI record with an unknown transport is ignored and the next one used.
#[tokio::test]
async fn a_uri_record_with_an_unknown_transport_is_ignored() -> Result<(), TestError> {
    // Given records that MIT's `parse_uri_fields` rejects, before an MS-KKDCP record
    // (a stream, MIT `locate_kdc.c:683-690`) and a good TCP one.
    let dns = Dns::start([(
        KDC_URI,
        RecordType::Unknown(256),
        Reply::Records(vec![
            uri(0, "krb5srv::carrier-pigeon:127.0.0.9:88"),
            uri(1, "http::tcp:127.0.0.9:88"),
            uri(2, "krb5srv:tcp:127.0.0.9:88"),
            uri(3, "krb5srv::kkdcp:https://kdc.example/KdcProxy"),
            uri(4, "KRB5SRV:M:TCP:127.0.0.1:1088"),
        ]),
    )])
    .await?;
    // When the KDCs are discovered.
    let endpoints = via(&dns)?
        .discover_kdcs(&config(true, None)?, REALM, KdcProtocol::Tcp)
        .await?;
    // Then only the proxy and the well-formed TCP record are used.
    assert_eq!(
        authorities(&endpoints),
        ["kdc.example:443", "127.0.0.1:1088"]
    );
    Ok(())
}

/// With no usable URI record discovery goes on to SRV.
#[tokio::test]
async fn srv_is_used_when_no_uri_record_is_usable() -> Result<(), TestError> {
    // Given only an unusable URI record and an SRV record.
    let dns = Dns::start([
        (
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, "krb5srv::bogus:127.0.0.9")]),
        ),
        (
            "_kerberos._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 2088, "127.0.0.1.")?]),
        ),
    ])
    .await?;
    // When the KDCs are discovered, then SRV answers.
    let endpoints = via(&dns)?
        .discover_kdcs(&config(true, None)?, REALM, KdcProtocol::Tcp)
        .await?;
    assert_eq!(authorities(&endpoints), ["127.0.0.1:2088"]);
    Ok(())
}

/// The requested transport selects URI records; `Auto` keeps each record's own.
#[tokio::test]
async fn uri_transport_follows_the_request() -> Result<(), TestError> {
    // Given a UDP and a TCP record.
    let dns = Dns::start([(
        KDC_URI,
        RecordType::Unknown(256),
        Reply::Records(vec![
            uri(0, "krb5srv::udp:127.0.0.1:1088"),
            uri(1, "krb5srv::tcp:127.0.0.1:1089"),
        ]),
    )])
    .await?;
    let transport = via(&dns)?;
    let profile = config(true, None)?;
    // When each protocol is requested.
    let udp = transport
        .discover_kdcs(&profile, REALM, KdcProtocol::Udp)
        .await?;
    let tcp = transport
        .discover_kdcs(&profile, REALM, KdcProtocol::Tcp)
        .await?;
    let auto = transport
        .discover_kdcs(&profile, REALM, KdcProtocol::Auto)
        .await?;
    // Then each gets its records, and `Auto` keeps the protocol of each.
    assert_eq!(authorities(&udp), ["127.0.0.1:1088"]);
    assert_eq!(authorities(&tcp), ["127.0.0.1:1089"]);
    assert_eq!(authorities(&auto), ["127.0.0.1:1088", "127.0.0.1:1089"]);
    assert_eq!(
        auto.iter()
            .map(|endpoint| endpoint.protocol)
            .collect::<Vec<_>>(),
        [KdcProtocol::Udp, KdcProtocol::Tcp]
    );
    Ok(())
}

/// MIT-dns-6, MIT-config-46: the realm's site is asked first, as
/// `<service>.<proto>.<site>._sites.<realm>`.
#[tokio::test]
async fn the_site_is_asked_before_the_realm() -> Result<(), TestError> {
    // Given a site-specific and a generic SRV set.
    let dns = Dns::start([
        (
            "_kerberos._tcp.hq._sites.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 3088, "127.0.0.1.")?]),
        ),
        (
            "_kerberos._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 4088, "127.0.0.1.")?]),
        ),
    ])
    .await?;
    // When a realm with and one without the site relation are discovered.
    let with = via(&dns)?
        .discover_kdcs(&config(false, Some("HQ"))?, REALM, KdcProtocol::Tcp)
        .await?;
    let without = via(&dns)?
        .discover_kdcs(&config(false, None)?, REALM, KdcProtocol::Tcp)
        .await?;
    // Then the site's servers come only for the realm that names its site.
    assert_eq!(authorities(&with), ["127.0.0.1:3088"]);
    assert_eq!(authorities(&without), ["127.0.0.1:4088"]);
    Ok(())
}

/// A site that has no records, or whose lookup fails, falls back to the realm's own name.
#[tokio::test]
async fn a_site_without_an_answer_falls_back_to_the_realm() -> Result<(), TestError> {
    // Given a site name that answers SERVFAIL for SRV and is absent for URI.
    let dns = Dns::start([
        (
            "_kerberos._tcp.hq._sites.test.gokrb5.",
            RecordType::SRV,
            Reply::Code(ResponseCode::ServFail),
        ),
        (
            "_kerberos._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 4088, "127.0.0.1.")?]),
        ),
        (
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, "krb5srv::tcp:127.0.0.1:5088")]),
        ),
    ])
    .await?;
    let transport = via(&dns)?;
    // When SRV and then URI discovery run for that site.
    let srv_only = transport
        .discover_kdcs(&config(false, Some("hq"))?, REALM, KdcProtocol::Tcp)
        .await?;
    let uri_first = transport
        .discover_kdcs(&config(true, Some("hq"))?, REALM, KdcProtocol::Tcp)
        .await?;
    // Then each falls back to the realm's own record.
    assert_eq!(authorities(&srv_only), ["127.0.0.1:4088"]);
    assert_eq!(authorities(&uri_first), ["127.0.0.1:5088"]);
    assert!(
        dns.questions()?
            .iter()
            .any(|question| question.contains("_kerberos.hq._sites.test.gokrb5.")),
        "the site's URI name was not asked"
    );
    Ok(())
}

/// MIT-dns-2: kpasswd discovery asks URI records before SRV records too.
#[tokio::test]
async fn kpasswd_discovery_uses_uri_records_first() -> Result<(), TestError> {
    // Given a `_kpasswd` URI record and a `_kpasswd._tcp` SRV record.
    let dns = Dns::start([
        (
            "_kpasswd.test.gokrb5.",
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, "krb5srv::tcp:127.0.0.1:1464")]),
        ),
        (
            "_kpasswd._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 2464, "127.0.0.1.")?]),
        ),
    ])
    .await?;
    // When the password servers are discovered for TCP.
    let endpoints = via(&dns)?
        .discover_kpasswd_servers(&config(true, None)?, REALM, KdcProtocol::Tcp)
        .await?;
    // Then the URI record's server is used.
    assert_eq!(authorities(&endpoints), ["127.0.0.1:1464"]);
    assert_eq!(asked(&dns, "SRV")?, 0);
    Ok(())
}

/// MIT-dns-6 for URI records: a site that answers with URI records is used and the
/// realm's own name is not asked; a site that answers with none falls back.
#[tokio::test]
async fn the_sites_uri_records_come_before_the_realms() -> Result<(), TestError> {
    // Given URI records for the site `hq`, none for the site `branch`, and the realm's own.
    let dns = Dns::start([
        (
            "_kerberos.hq._sites.test.gokrb5.",
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, "krb5srv::tcp:127.0.0.1:6088")]),
        ),
        (
            "_kerberos.branch._sites.test.gokrb5.",
            RecordType::Unknown(256),
            Reply::Records(Vec::new()),
        ),
        (
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, "krb5srv::tcp:127.0.0.1:5088")]),
        ),
    ])
    .await?;
    // When URI discovery runs for the site with records,
    let site = via(&dns)?
        .discover_kdcs(&config(true, Some("hq"))?, REALM, KdcProtocol::Tcp)
        .await?;
    // then the site's server is used and the realm's URI name was not asked,
    assert_eq!(authorities(&site), ["127.0.0.1:6088"]);
    assert_eq!(
        site.first().map(|endpoint| endpoint.source),
        Some(KdcEndpointSource::DnsUri)
    );
    assert!(
        !dns.questions()?
            .iter()
            .any(|question| question.contains(KDC_URI)),
        "the realm's URI name was asked"
    );
    // and the site without records falls back to the realm's own record.
    let fallback = via(&dns)?
        .discover_kdcs(&config(true, Some("branch"))?, REALM, KdcProtocol::Tcp)
        .await?;
    assert_eq!(authorities(&fallback), ["127.0.0.1:5088"]);
    Ok(())
}

/// A label of 63 bytes, the longest a DNS name allows.
const LABEL_63_HOST: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example";
/// A label of 64 bytes, one more than a DNS name allows.
const LABEL_64_HOST: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example";
/// The usable record that follows an unusable one.
const GOOD_URI: &str = "krb5srv::tcp:127.0.0.1:1088";

/// The KDCs that URI discovery finds in `dns`, the discovery error included.
async fn discover_uri(dns: &Dns) -> Result<Result<Vec<KdcEndpoint>, ClientError>, TestError> {
    Ok(via(dns)?
        .discover_kdcs(&config(true, None)?, REALM, KdcProtocol::Tcp)
        .await)
}

/// FU-DSC-P34: a URI target that forms no DNS name is skipped.
///
/// With an explicit DNS server the next record is used, as MIT skips an entry whose lookup
/// gives `EAI_NONAME` (`sendto_kdc.c:773-779`); the name that forms but is unknown is
/// skipped the same way.
#[tokio::test]
async fn a_uri_target_that_forms_no_dns_name_is_skipped() -> Result<(), TestError> {
    for bad in [
        "a..b",
        LABEL_64_HOST,
        "a\u{1}b.example",
        "a_b.example",
        "-a.example",
        "a/b",
        "a%b",
        "missing.example",
    ] {
        // Given a record for `bad` before a usable one.
        let dns = Dns::start([(
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![
                uri(0, &format!("krb5srv::tcp:{bad}:88")),
                uri(1, GOOD_URI),
            ]),
        )])
        .await?;
        // When the KDCs are discovered, then the usable record answers.
        let found = discover_uri(&dns)
            .await?
            .map_err(|error| format!("{bad:?}: {error}"))?;
        assert_eq!(authorities(&found), ["127.0.0.1:1088"], "{bad:?}");
    }
    Ok(())
}

/// FU-DSC-P34: a set none of whose targets forms a name is the endpoint failure that a set
/// of unknown targets is, with one entry for the set.
#[tokio::test]
async fn a_set_of_unformable_targets_is_an_endpoint_failure() -> Result<(), TestError> {
    // Given records that name no formable host.
    let dns = Dns::start([(
        KDC_URI,
        RecordType::Unknown(256),
        Reply::Records(vec![
            uri(0, "krb5srv::tcp:a..b:88"),
            uri(1, "krb5srv::tcp:c..d:88"),
        ]),
    )])
    .await?;
    // When the KDCs are discovered, then the failure names the set once.
    let found = discover_uri(&dns).await?;
    assert!(
        matches!(&found, Err(ClientError::KdcEndpointFailures { failures, realm: _, protocol: _ }) if failures.len() == 1),
        "{found:?}"
    );
    Ok(())
}

/// FU-DSC-P34 neighbours: a label of 63 bytes is a name and is looked up, one of 64 bytes is
/// not and is never asked.
#[tokio::test]
async fn a_63_byte_label_is_looked_up_and_a_64_byte_label_is_not() -> Result<(), TestError> {
    // Given both hosts in records, the 63-byte one with an address.
    let dns = Dns::start([
        (
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![
                uri(0, &format!("krb5srv::tcp:{LABEL_64_HOST}:88")),
                uri(1, &format!("krb5srv::tcp:{LABEL_63_HOST}:2088")),
                uri(2, GOOD_URI),
            ]),
        ),
        (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.",
            RecordType::A,
            Reply::Records(vec![documentation()]),
        ),
    ])
    .await?;
    // When the KDCs are discovered, then the 63-byte host's address comes before the literal.
    let found = discover_uri(&dns).await?;
    assert_eq!(
        authorities(&found?),
        vec!["192.0.2.7:2088".to_owned(), "127.0.0.1:1088".to_owned()]
    );
    // and only the 63-byte name was asked.
    let questions = dns.questions()?;
    assert!(
        questions
            .iter()
            .any(|question| question.contains(LABEL_63_HOST)),
        "{questions:?}"
    );
    assert!(
        !questions
            .iter()
            .any(|question| question.contains(LABEL_64_HOST)),
        "{questions:?}"
    );
    Ok(())
}

/// FU-DSC-P34 neighbour: a target with a non-ASCII label is looked up by its punycode name.
#[tokio::test]
async fn an_internationalized_target_is_looked_up_by_its_punycode_name() -> Result<(), TestError> {
    // Given a record for `h\u{e9}st.example` and an address for its punycode form.
    let dns = Dns::start([
        (
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![
                uri(0, "krb5srv::tcp:h\u{e9}st.example:88"),
                uri(1, GOOD_URI),
            ]),
        ),
        (
            "xn--hst-bma.example.",
            RecordType::A,
            Reply::Records(vec![documentation()]),
        ),
    ])
    .await?;
    // When the KDCs are discovered, then the address of the punycode name comes first.
    let found = discover_uri(&dns).await?;
    assert_eq!(authorities(&found?), ["192.0.2.7:88", "127.0.0.1:1088"]);
    Ok(())
}

/// FU-DSC-P34 neighbours: the root name is skipped and an IP literal passes through, in a
/// URI target and in an SRV target.
#[tokio::test]
async fn the_root_name_is_skipped_and_an_ip_literal_passes_through() -> Result<(), TestError> {
    // Given a URI record for the root name before a literal, and a root SRV target before a literal.
    let dns = Dns::start([
        (
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, "krb5srv::tcp:.:88"), uri(1, GOOD_URI)]),
        ),
        (
            "_kerberos._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 88, ".")?, srv(1, 2088, "127.0.0.1.")?]),
        ),
    ])
    .await?;
    // When each kind is discovered, then the literal is the one server.
    let by_uri = discover_uri(&dns).await?;
    assert_eq!(authorities(&by_uri?), vec!["127.0.0.1:1088".to_owned()]);
    let by_srv = via(&dns)?
        .discover_kdcs(&config(false, None)?, REALM, KdcProtocol::Tcp)
        .await;
    assert_eq!(authorities(&by_srv?), vec!["127.0.0.1:2088".to_owned()]);
    // And the root name was asked for nothing (FU-DSC-P51): `.` is the owner name of a question.
    assert!(
        dns.questions()?
            .iter()
            .all(|question| !question.ends_with(" .")),
        "{:?}",
        dns.questions()?
    );
    Ok(())
}

/// FU-DSC-P34: an SRV target is looked up when it forms a name and skipped when it does not.
///
/// An underscore label (as Active Directory hosts have) is refused by the strict parser and
/// formed by the relaxed one; the set's other targets are used.
#[tokio::test]
async fn an_srv_target_is_looked_up_when_it_forms_a_name_and_skipped_when_it_does_not()
-> Result<(), TestError> {
    // Given targets `dc_1` (with an address), a name with a blank in its label, and a literal.
    let blank = Name::from_labels([b"a b".as_slice(), b"test".as_slice()])?;
    let dns = Dns::start([
        (
            "_kerberos._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![
                srv(0, 88, "dc_1.test.gokrb5.")?,
                RData::SRV(SRV::new(1, 0, 89, blank)),
                srv(2, 90, "127.0.0.1.")?,
            ]),
        ),
        (
            "dc_1.test.gokrb5.",
            RecordType::A,
            Reply::Records(vec![documentation()]),
        ),
    ])
    .await?;
    // When the KDCs are discovered, then the formable names are used in service order.
    let found = via(&dns)?
        .discover_kdcs(&config(false, None)?, REALM, KdcProtocol::Tcp)
        .await;
    assert_eq!(
        authorities(&found?),
        vec!["192.0.2.7:88".to_owned(), "127.0.0.1:90".to_owned()]
    );
    Ok(())
}

/// FU-DSC-P34 neighbour: a lookup that fails for another reason than a name that cannot be
/// formed stays a hard error, the records that follow are not used.
#[tokio::test]
async fn a_servfail_on_a_uri_target_stays_a_hard_error() -> Result<(), TestError> {
    // Given a formable host whose address lookup answers SERVFAIL, before a literal.
    let dns = Dns::start([
        (
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![
                uri(0, "krb5srv::tcp:broken.example:88"),
                uri(1, GOOD_URI),
            ]),
        ),
        (
            "broken.example.",
            RecordType::A,
            Reply::Code(ResponseCode::ServFail),
        ),
        (
            "broken.example.",
            RecordType::AAAA,
            Reply::Code(ResponseCode::ServFail),
        ),
    ])
    .await?;
    // When the KDCs are discovered, then the lookup error aborts the discovery.
    let found = discover_uri(&dns).await?;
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
    Ok(())
}

/// FU-DSC-P35: a realm with an underscore label is discovered by SRV and by URI.
///
/// The owner name is formed by the relaxed rule that targets already use (FU-DSC-P34), so
/// the question is sent; the strict parser refused it and no question was asked.
#[tokio::test]
async fn a_realm_with_an_underscore_label_is_discovered_by_srv_and_by_uri() -> Result<(), TestError>
{
    let realm = "MY_REALM.EXAMPLE";
    // Given the records of a realm whose name has an underscore label.
    let dns = Dns::start([
        (
            "_kerberos._tcp.my_realm.example.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 88, "127.0.0.1.")?]),
        ),
        (
            "_kerberos.my_realm.example.",
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, GOOD_URI)]),
        ),
    ])
    .await?;
    // When the KDCs are discovered by SRV, then the SRV record's server is used.
    let by_srv = via(&dns)?
        .discover_kdcs(&config(false, None)?, realm, KdcProtocol::Tcp)
        .await;
    assert_eq!(authorities(&by_srv?), ["127.0.0.1:88"]);
    // and by URI, then the URI record's server is used.
    let by_uri = via(&dns)?
        .discover_kdcs(&config(true, None)?, realm, KdcProtocol::Tcp)
        .await;
    assert_eq!(authorities(&by_uri?), ["127.0.0.1:1088"]);
    Ok(())
}

/// FU-DSC-P35: a site with an underscore label is asked before the realm, by SRV and by URI.
#[tokio::test]
async fn a_site_with_an_underscore_label_is_asked_before_the_realm() -> Result<(), TestError> {
    // Given a site `site_1` and the realm's own name, each with a server.
    let dns = Dns::start([
        (
            "_kerberos._tcp.site_1._sites.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 3088, "127.0.0.1.")?]),
        ),
        (
            "_kerberos._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 4088, "127.0.0.1.")?]),
        ),
        (
            "_kerberos.site_1._sites.test.gokrb5.",
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, "krb5srv::tcp:127.0.0.1:5088")]),
        ),
        (
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, "krb5srv::tcp:127.0.0.1:6088")]),
        ),
    ])
    .await?;
    // When the KDCs are discovered for that site by SRV and by URI.
    let by_srv = via(&dns)?
        .discover_kdcs(&config(false, Some("site_1"))?, REALM, KdcProtocol::Tcp)
        .await;
    let by_uri = via(&dns)?
        .discover_kdcs(&config(true, Some("site_1"))?, REALM, KdcProtocol::Tcp)
        .await;
    // Then the site's servers answer, not the realm's.
    assert_eq!(authorities(&by_srv?), ["127.0.0.1:3088"]);
    assert_eq!(authorities(&by_uri?), ["127.0.0.1:5088"]);
    Ok(())
}

/// FU-DSC-P35: a realm whose owner name not even the relaxed rule forms keeps the error of a
/// failed lookup and sends no question (FU-DSC-P11: a broken query must not choose another name).
#[tokio::test]
async fn a_realm_that_forms_no_owner_name_is_a_lookup_error_without_a_question()
-> Result<(), TestError> {
    for uri_lookup in [false, true] {
        // Given a peer that would answer anything.
        let dns = Dns::start([]).await?;
        // When the KDCs of a realm with an empty label are discovered.
        let found = via(&dns)?
            .discover_kdcs(&config(uri_lookup, None)?, "A..B", KdcProtocol::Tcp)
            .await;
        // Then the discovery fails as a lookup error, and nothing was asked.
        assert!(
            matches!(
                &found,
                Err(ClientError::DnsSrvLookup {
                    realm: _,
                    protocol: _,
                    message: _
                })
            ),
            "{uri_lookup}: {found:?}"
        );
        assert_eq!(dns.questions()?, Vec::<String>::new(), "{uri_lookup}");
    }
    Ok(())
}

/// FU-DSC-P52: a site that holds a backslash forms no lookup name: it is not asked, and the
/// realm's own name answers, as it does for a site whose lookup fails (`dnssrv.c:289-294`).
#[tokio::test]
async fn a_site_that_holds_a_backslash_is_not_asked() -> Result<(), TestError> {
    // Given the servers of the realm's own name, which the profile's sites do not have.
    let dns = Dns::start([
        (
            "_kerberos._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 4088, "127.0.0.1.")?]),
        ),
        (
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, "krb5srv::tcp:127.0.0.1:6088")]),
        ),
    ])
    .await?;
    for site in ["site\\", "site\\1", "site\\123"] {
        // When the KDCs are discovered for such a site by SRV and by URI.
        let by_srv = via(&dns)?
            .discover_kdcs(&config(false, Some(site))?, REALM, KdcProtocol::Tcp)
            .await;
        let by_uri = via(&dns)?
            .discover_kdcs(&config(true, Some(site))?, REALM, KdcProtocol::Tcp)
            .await;
        // Then the realm's servers answer.
        assert_eq!(authorities(&by_srv?), ["127.0.0.1:4088"], "{site}");
        assert_eq!(authorities(&by_uri?), ["127.0.0.1:6088"], "{site}");
    }
    // And no question named a site.
    assert!(
        dns.questions()?
            .iter()
            .all(|question| !question.contains("_sites")),
        "{:?}",
        dns.questions()?
    );
    Ok(())
}

/// FU-DSC-P37: an SRV target is looked up under the name the record carries.
///
/// A label of raw UTF-8 bytes and a label that holds a dot both went through text and back
/// and were asked under another name; the question is the record's own name.
#[tokio::test]
async fn an_srv_target_is_looked_up_by_the_name_of_its_record() -> Result<(), TestError> {
    // Given targets whose labels are raw bytes, each with an address at exactly that name.
    let utf8 = Name::from_labels(["h\u{e9}st".as_bytes(), b"example"])?;
    let dotted = Name::from_labels([b"a.b".as_slice(), b"example"])?;
    let (utf8_owner, dotted_owner): (&'static str, &'static str) = (
        Box::leak(utf8.to_ascii().to_ascii_lowercase().into_boxed_str()),
        Box::leak(dotted.to_ascii().to_ascii_lowercase().into_boxed_str()),
    );
    let dns = Dns::start([
        (
            "_kerberos._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![
                RData::SRV(SRV::new(0, 0, 89, utf8)),
                RData::SRV(SRV::new(1, 0, 90, dotted)),
                srv(2, 2088, "127.0.0.1.")?,
            ]),
        ),
        (
            utf8_owner,
            RecordType::A,
            Reply::Records(vec![documentation()]),
        ),
        (
            dotted_owner,
            RecordType::A,
            Reply::Records(vec![documentation()]),
        ),
    ])
    .await?;
    // When the KDCs are discovered.
    let found = via(&dns)?
        .discover_kdcs(&config(false, None)?, REALM, KdcProtocol::Tcp)
        .await;
    // Then each target's own address comes before the literal,
    assert_eq!(
        authorities(&found?),
        ["192.0.2.7:89", "192.0.2.7:90", "127.0.0.1:2088"]
    );
    // and the questions are the records' names.
    let questions = dns.questions()?;
    for owner in [utf8_owner, dotted_owner] {
        assert!(
            questions.iter().any(|question| question.ends_with(owner)),
            "{owner}: {questions:?}"
        );
    }
    Ok(())
}

/// FU-DSC-P36: a target that forms no DNS name fails for another reason than a name that was
/// asked and has no records: the entry says which, whatever its target.
///
/// The target is cut out of each entry, so what is compared is the reason and not its wording.
#[tokio::test]
async fn an_unformable_target_and_a_name_without_records_fail_for_different_reasons()
-> Result<(), TestError> {
    let mut reasons = Vec::new();
    for target in ["a..b", "missing.example"] {
        // Given a set with this one target.
        let dns = Dns::start([(
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, &format!("krb5srv::tcp:{target}:88"))]),
        )])
        .await?;
        // When the KDCs are discovered, then the set is one endpoint failure.
        let found = discover_uri(&dns).await?;
        let Err(ClientError::KdcEndpointFailures {
            failures,
            realm: _,
            protocol: _,
        }) = &found
        else {
            return Err(format!("{target:?}: {found:?}").into());
        };
        let [entry] = failures.as_slice() else {
            return Err(format!("{target:?}: {failures:?}").into());
        };
        assert!(entry.contains(target), "{target:?}: {entry:?}");
        reasons.push(entry.replace(target, ""));
    }
    // Then the two reasons differ.
    assert_eq!(reasons.len(), 2);
    assert_ne!(reasons.first(), reasons.get(1), "{reasons:?}");
    Ok(())
}

/// FU-DSC-P42: the name an SRV target is kept under is the wire text of its record's name.
///
/// A punycode label stays as the record has it (the decoded Unicode text is a name that no
/// zone holds, and the system resolver looks the kept text up when the endpoint is contacted);
/// the entry that names a target without addresses carries that same text.
#[tokio::test]
async fn an_srv_target_is_named_by_the_wire_text_of_its_record() -> Result<(), TestError> {
    // Given a set whose one target is a punycode name that has no address.
    let dns = Dns::start([(
        "_kerberos._tcp.test.gokrb5.",
        RecordType::SRV,
        Reply::Records(vec![srv(0, 88, "xn--hst-sna.example.")?]),
    )])
    .await?;
    // When the KDCs are discovered, then the set is one endpoint failure that names the A-label.
    let found = via(&dns)?
        .discover_kdcs(&config(false, None)?, REALM, KdcProtocol::Tcp)
        .await;
    let Err(ClientError::KdcEndpointFailures {
        failures,
        realm: _,
        protocol: _,
    }) = &found
    else {
        return Err(format!("{found:?}").into());
    };
    let [entry] = failures.as_slice() else {
        return Err(format!("{failures:?}").into());
    };
    assert!(entry.contains("xn--hst-sna.example"), "{entry:?}");
    Ok(())
}

/// FU-TST-P28: a URI target with an underscore label is looked up and found.
///
/// The relaxed rule forms the name (an Active Directory host has such a label); the strict
/// parser would refuse it and skip the target, as it does for `a_b.example` above, which has no
/// record to tell the two rules apart.
#[tokio::test]
async fn a_uri_target_with_an_underscore_label_is_looked_up() -> Result<(), TestError> {
    // Given a URI record for a host with an underscore label, and an address at that name.
    let dns = Dns::start([
        (
            KDC_URI,
            RecordType::Unknown(256),
            Reply::Records(vec![uri(0, "krb5srv::tcp:dc_1.test.gokrb5:88")]),
        ),
        (
            "dc_1.test.gokrb5.",
            RecordType::A,
            Reply::Records(vec![documentation()]),
        ),
    ])
    .await?;
    // When the KDCs are discovered, then the host's address is the server.
    let found = discover_uri(&dns).await?;
    assert_eq!(authorities(&found?), ["192.0.2.7:88"]);
    Ok(())
}

/// FU-TST-P28: a URI target written as a rooted name is looked up like the bare one.
///
/// The text that ends in a dot is already fully qualified; adding a second dot would form no
/// name and the target would be skipped.
#[tokio::test]
async fn a_rooted_uri_target_is_looked_up_like_the_bare_one() -> Result<(), TestError> {
    for target in ["kdc.example", "kdc.example.", "KDC.Example."] {
        // Given a URI record for the target and an address at its name.
        let dns = Dns::start([
            (
                KDC_URI,
                RecordType::Unknown(256),
                Reply::Records(vec![uri(0, &format!("krb5srv::tcp:{target}:88"))]),
            ),
            (
                "kdc.example.",
                RecordType::A,
                Reply::Records(vec![documentation()]),
            ),
        ])
        .await?;
        // When the KDCs are discovered, then the address is the server.
        let found = discover_uri(&dns)
            .await?
            .map_err(|error| format!("{target:?}: {error}"))?;
        assert_eq!(authorities(&found), ["192.0.2.7:88"], "{target:?}");
    }
    Ok(())
}

/// FU-DSC-P43: an address answer that holds no address record is a target without records.
///
/// The resolver returns a successful lookup whose answer section holds no address when the
/// address is only in the additional section; the target gives no endpoint, and a set none of
/// whose targets does is the endpoint failure of a set of unknown targets.
#[tokio::test]
async fn a_target_whose_answer_holds_no_address_is_a_target_without_records()
-> Result<(), TestError> {
    // Given a target whose address answer is a text record with the address in the additional section.
    let dns = Dns::start([
        (
            "_kerberos._tcp.test.gokrb5.",
            RecordType::SRV,
            Reply::Records(vec![srv(0, 88, "t.example.")?]),
        ),
        (
            "t.example.",
            RecordType::A,
            Reply::WithAdditional(vec![txt("not an address")], vec![documentation()]),
        ),
    ])
    .await?;
    // When the KDCs are discovered, then the set is one endpoint failure that names the target.
    let found = via(&dns)?
        .discover_kdcs(&config(false, None)?, REALM, KdcProtocol::Tcp)
        .await;
    let Err(ClientError::KdcEndpointFailures {
        failures,
        realm: _,
        protocol: _,
    }) = &found
    else {
        return Err(format!("{found:?}").into());
    };
    let [entry] = failures.as_slice() else {
        return Err(format!("{failures:?}").into());
    };
    assert!(entry.contains("t.example"), "{entry:?}");
    Ok(())
}

/// The `message` of the lookup error that discovering the KDCs of `realm` ends in.
async fn lookup_reason(realm: &str, uri_lookup: bool) -> Result<String, TestError> {
    let dns = Dns::start([]).await?;
    let found = via(&dns)?
        .discover_kdcs(&config(uri_lookup, None)?, realm, KdcProtocol::Tcp)
        .await;
    match found {
        Err(ClientError::DnsSrvLookup {
            message,
            realm: _,
            protocol: _,
        }) => Ok(message),
        other => Err(format!("{realm:?} {uri_lookup}: {other:?}").into()),
    }
}

/// FU-TST-P29: a realm that forms no owner name fails for another reason than a realm whose
/// records are absent, and each lookup step names its own reason.
///
/// The error variant is the same for both, so the reasons are what is compared and not their
/// wording: an unformable name must never read as an absent set, and the URI step's reason is not
/// the SRV step's.
#[tokio::test]
async fn an_unformable_realm_and_an_absent_set_fail_for_different_reasons() -> Result<(), TestError>
{
    for uri_lookup in [false, true] {
        // Given a realm that forms no owner name and a formable realm with no records.
        let unformable = lookup_reason("A..B", uri_lookup).await?;
        let absent = lookup_reason("ABSENT.EXAMPLE", uri_lookup).await?;
        // Then the two reasons differ.
        assert_ne!(unformable, absent, "{uri_lookup}");
    }
    // And the URI step reports the unformable name itself, not the SRV step that follows it.
    assert_ne!(
        lookup_reason("A..B", true).await?,
        lookup_reason("A..B", false).await?
    );
    Ok(())
}

/// FU-DSC-P46, FU-DSC-P52: a realm that holds a backslash forms no lookup name, so no question
/// is sent, at the SRV step and at the URI step alike.
///
/// The rule refuses the text whatever follows the backslash: the end of the realm (the root dot
/// that the lookup name ends in would be the escaped character), a numeric escape, a dot,
/// another backslash.
#[tokio::test]
async fn a_realm_that_holds_a_backslash_sends_no_question() -> Result<(), TestError> {
    for realm in [
        "EXAMPLE\\",
        "EXAMPLE\\1",
        "EXAMPLE\\12",
        "EXAMPLE\\123",
        "EXAMPLE\\\\",
        "EXAM\\.PLE",
    ] {
        for uri_lookup in [false, true] {
            // Given a peer that answers every question, and a realm that holds a backslash.
            let dns = Dns::start([]).await?;
            // When the KDCs of the realm are discovered with the URI step off and on.
            let found = via(&dns)?
                .discover_kdcs(&config(uri_lookup, None)?, realm, KdcProtocol::Tcp)
                .await;
            // Then the lookup is an error and nothing was asked.
            assert!(
                matches!(
                    &found,
                    Err(ClientError::DnsSrvLookup {
                        realm: _,
                        protocol: _,
                        message: _
                    })
                ),
                "{realm} {uri_lookup}: {found:?}"
            );
            assert_eq!(
                dns.questions()?,
                Vec::<String>::new(),
                "{realm} {uri_lookup}"
            );
        }
    }
    Ok(())
}
