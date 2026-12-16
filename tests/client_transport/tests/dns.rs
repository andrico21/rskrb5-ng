//! DNS protocol and target failover regressions.

use hickory_resolver::proto::op::ResponseCode;

use super::*;

/// Root SRV targets produce the precise unavailable-service error.
#[test]
fn root_srv_error_is_precise() -> Result<(), TestError> {
    runtime()?.block_on(async {
        // Given an authoritative root target for password service discovery.
        let socket = bind_udp_loopback().await?;
        let server = socket.local_addr()?;
        let task = tokio::spawn(dns_admin_fixture(socket, Some(Name::root())));
        let config = Config::parse("[libdefaults]\ndns_lookup_kdc = true\n")?;
        // When discovery runs, then it reports unavailable, not a generic lookup failure.
        let result = Tokio::new()
            .with_dns_server(&server.to_string())?
            .discover_kpasswd_servers(&config, "TEST.GOKRB5", KdcProtocol::Tcp)
            .await;
        stop(task).await?;
        assert!(
            matches!(result, Err(ClientError::DnsServiceUnavailable { service, realm })
            if service == "_kpasswd" && realm == "TEST.GOKRB5")
        );
        Ok(())
    })
}

/// Texts that name no server.
///
/// A port that is not ASCII digits of a `u16`, an empty host, a host that holds a blank or an
/// ASCII control character, a colon that is not part of an IPv6 address, a bare number, a URL, an
/// unclosed or empty bracket.
const MALFORMED_ENTRIES: [&str; 24] = [
    "host:",
    "host:abc",
    "host:70000",
    "host:+749",
    "[host]:abc",
    "[host]x",
    ":749",
    "[]",
    "[]:749",
    "http://adm.example/kpx",
    "http://adm.example:8080/kpx",
    "adm.example:749:extra",
    "adm.example:749:",
    "host:port:80",
    "a:b:80",
    "a:b:c",
    "749",
    "host :749",
    "a b",
    "a b:749",
    "[a b]",
    "[a:b]",
    "[http://adm.example:8080/kpx]:749",
    "host::749",
];

/// A malformed `admin_server` entry is refused by name, never rewritten into a server on port 464
/// (the route `send_to_kpasswd_realm` takes; MIT `locate_kpasswd` keeps no entry it cannot parse).
#[test]
fn a_malformed_admin_server_entry_is_refused_by_name() -> Result<(), TestError> {
    runtime()?.block_on(async {
        for entry in MALFORMED_ENTRIES {
            // Given a realm whose only server is the malformed `admin_server` entry.
            let config = Config::parse(&format!(
                "[libdefaults]\ndns_lookup_kdc = false\n[realms]\nTEST.GOKRB5 = {{\n admin_server = {entry}\n}}\n"
            ))?;
            // When the servers are discovered, then the endpoint parser names the entry.
            let result = Tokio::new()
                .discover_kpasswd_servers(&config, "TEST.GOKRB5", KdcProtocol::Tcp)
                .await;
            assert!(
                matches!(&result, Err(ClientError::InvalidKdcEndpoint(named)) if named == entry),
                "{entry}: {result:?}"
            );
        }
        Ok(())
    })
}

/// A malformed `kdc` or `kpasswd_server` entry is refused by name by the parser that
/// `admin_server` entries reach through the fallback.
#[test]
fn a_malformed_kdc_or_kpasswd_server_entry_is_refused_by_name() -> Result<(), TestError> {
    runtime()?.block_on(async {
        for entry in MALFORMED_ENTRIES {
            for relation in ["kdc", "kpasswd_server"] {
                // Given a realm whose only server is the malformed entry.
                let config = Config::parse(&format!(
                    "[libdefaults]\ndns_lookup_kdc = false\n[realms]\nTEST.GOKRB5 = {{\n {relation} = {entry}\n}}\n"
                ))?;
                // When the servers are discovered, then the endpoint parser names the entry.
                let result = if relation == "kdc" {
                    Tokio::new()
                        .discover_kdcs(&config, "TEST.GOKRB5", KdcProtocol::Tcp)
                        .await
                } else {
                    Tokio::new()
                        .discover_kpasswd_servers(&config, "TEST.GOKRB5", KdcProtocol::Tcp)
                        .await
                };
                assert!(
                    matches!(&result, Err(ClientError::InvalidKdcEndpoint(named)) if named == entry),
                    "{relation} = {entry}: {result:?}"
                );
            }
        }
        Ok(())
    })
}

/// Unicode white space at the edge of a `kdc`, `kpasswd_server` or `admin_server` entry is not part
/// of the host (FU-DSC-P31): the host is discovered as it would be without the padding.
#[test]
fn a_unicode_padded_entry_names_its_host_without_the_padding() -> Result<(), TestError> {
    runtime()?.block_on(async {
        for (relation, entry, port) in [
            ("kdc", "host\u{a0}", 88),
            ("kdc", "\u{3000}host:749\u{2003}", 749),
            ("kpasswd_server", "host\u{a0}", 464),
            ("kpasswd_server", "\u{a0}host:749", 749),
            ("admin_server", "host\u{a0}", 464),
            ("admin_server", "host:749\u{a0}", 464),
        ] {
            // Given a realm whose only server is the padded entry.
            let config = Config::parse(&format!(
                "[libdefaults]\ndns_lookup_kdc = false\n[realms]\nTEST.GOKRB5 = {{\n {relation} = {entry}\n}}\n"
            ))?;
            // When the servers are discovered, then the host has no padding.
            let found = if relation == "kdc" {
                Tokio::new()
                    .discover_kdcs(&config, "TEST.GOKRB5", KdcProtocol::Tcp)
                    .await?
            } else {
                Tokio::new()
                    .discover_kpasswd_servers(&config, "TEST.GOKRB5", KdcProtocol::Tcp)
                    .await?
            };
            assert_eq!(
                found.iter().map(|endpoint| (endpoint.host.as_str(), endpoint.port)).collect::<Vec<_>>(),
                [("host", port)],
                "{relation} = {entry:?}"
            );
        }
        Ok(())
    })
}

/// Every well-formed `admin_server` form is rewritten into an endpoint the parser accepts, on port 464.
#[test]
fn a_well_formed_admin_server_entry_parses_on_port_464() -> Result<(), TestError> {
    runtime()?.block_on(async {
        for (entry, host) in [
            ("adm.example", "adm.example"),
            ("adm.example:749", "adm.example"),
            ("192.0.2.7:749", "192.0.2.7"),
            ("2001:db8::1", "2001:db8::1"),
            ("[2001:db8::1]:749", "2001:db8::1"),
            ("[fe80::1%eth0]:749", "fe80::1%eth0"),
            ("fe80::1%eth0", "fe80::1%eth0"),
            ("[::1]", "::1"),
        ] {
            let config = Config::parse(&format!(
                "[libdefaults]\ndns_lookup_kdc = false\n[realms]\nTEST.GOKRB5 = {{\n admin_server = {entry}\n}}\n"
            ))?;
            let found = Tokio::new()
                .discover_kpasswd_servers(&config, "TEST.GOKRB5", KdcProtocol::Tcp)
                .await?;
            assert_eq!(
                found.iter().map(|endpoint| (endpoint.host.as_str(), endpoint.port)).collect::<Vec<_>>(),
                [(host, 464)],
                "{entry}"
            );
        }
        Ok(())
    })
}

/// Reserved KDC record marks are classified before attempting a body read.
#[test]
fn reserved_record_error_is_precise() -> Result<(), TestError> {
    runtime()?.block_on(async {
        // Given a peer advertising a reserved-bit response length.
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let peer = async {
            let (_request, mut stream) = read_tcp_request(&listener).await?;
            stream.write_all(&0x8000_0001_u32.to_be_bytes()).await?;
            Ok::<_, TestError>(())
        };
        let transport = Tokio::new();
        // When the transport reads the mark, then it returns the named framing error.
        let (sent, result) = tokio::join!(peer, transport.send_tcp(addr, &[1]));
        sent?;
        assert!(matches!(result, Err(ClientError::TcpReservedBitSet)));
        Ok(())
    })
}

/// A failed SRV target does not suppress another usable target in either service.
#[test]
fn srv_target_failure_keeps_usable_peers() -> Result<(), TestError> {
    runtime()?.block_on(async {
        for bad_first in [false, true] {
            for password in [false, true] {
                // Given ordered SRV records with one NXDOMAIN target and one usable literal.
                let socket = bind_udp_loopback().await?;
                let server = socket.local_addr()?;
                let fixture = tokio::spawn(async move {
                    for _ in 0_u8..16 {
                        let mut buffer = [0; 4096];
                        let (length, peer) = bounded(
                            Duration::from_secs(10),
                            "SRV fixture query",
                            socket.recv_from(&mut buffer),
                        )
                        .await??;
                        let request = Message::from_vec(buffer.get(..length).ok_or("DNS length")?)?;
                        let query = request.queries.first().ok_or("DNS question")?;
                        let mut response =
                            Message::response(request.metadata.id, request.metadata.op_code);
                        response.metadata.authoritative = true;
                        response.queries = request.queries.clone();
                        if query.query_type() == RecordType::SRV {
                            for (priority, target) in [
                                (u16::from(!bad_first), "missing.test.gokrb5."),
                                (u16::from(bad_first), "127.0.0.1."),
                            ] {
                                response.answers.push(Record::from_rdata(
                                    query.name().clone(),
                                    60,
                                    RData::SRV(SRV::new(
                                        priority,
                                        0,
                                        1464,
                                        Name::from_ascii(target)?,
                                    )),
                                ));
                            }
                        } else {
                            response.metadata.response_code = ResponseCode::NXDomain;
                        }
                        let _: usize = socket.send_to(&response.to_vec()?, peer).await?;
                    }
                    Ok::<(), TestError>(())
                });
                let config = Config::parse("[libdefaults]\ndns_lookup_kdc = true\n")?;
                let transport = Tokio::new().with_dns_server(&server.to_string())?;
                // When discovery resolves the ordered targets for either service.
                let operation = async {
                    if password {
                        transport
                            .discover_kpasswd_servers(&config, "TEST.GOKRB5", KdcProtocol::Tcp)
                            .await
                    } else {
                        transport
                            .discover_kdcs(&config, "TEST.GOKRB5", KdcProtocol::Tcp)
                            .await
                    }
                };
                let result = timeout(Duration::from_secs(2), operation).await;
                stop(fixture).await?;
                // Then the usable target remains available regardless of selected order.
                let endpoints = result??;
                assert_eq!(endpoints.len(), 1);
                assert_eq!(
                    endpoints.first().ok_or("usable endpoint")?.authority(),
                    "127.0.0.1:1464"
                );
            }
        }
        Ok(())
    })
}

/// UDP password discovery uses the administrative service's TCP SRV record.
#[test]
fn udp_password_discovers_admin_tcp_service() -> Result<(), TestError> {
    runtime()?.block_on(async {
        // Given a DNS peer that advertises only the administrative TCP service.
        let socket = bind_udp_loopback().await?;
        let server = socket.local_addr()?;
        let fixture = tokio::spawn(async move {
            for _ in 0_u8..8 {
                let mut buffer = [0; 4096];
                let (length, peer) = bounded(
                    Duration::from_secs(10),
                    "admin DNS query",
                    socket.recv_from(&mut buffer),
                )
                .await??;
                let request = Message::from_vec(buffer.get(..length).ok_or("DNS length")?)?;
                let query = request.queries.first().ok_or("DNS question")?;
                let mut response = Message::response(request.metadata.id, request.metadata.op_code);
                response.metadata.authoritative = true;
                response.queries = request.queries.clone();
                assert!(
                    !query
                        .name()
                        .to_utf8()
                        .eq_ignore_ascii_case("_kerberos-adm._udp.TEST.GOKRB5."),
                    "administration has no UDP service"
                );
                if query.query_type() == RecordType::SRV
                    && query
                        .name()
                        .to_utf8()
                        .eq_ignore_ascii_case("_kerberos-adm._tcp.TEST.GOKRB5.")
                {
                    response.answers.push(Record::from_rdata(
                        query.name().clone(),
                        60,
                        RData::SRV(SRV::new(0, 0, 749, Name::from_ascii("127.0.0.1.")?)),
                    ));
                }
                if query.query_type() == RecordType::SRV && response.answers.is_empty() {
                    response.additionals.push(Record::from_rdata(
                        query.name().clone(),
                        60,
                        RData::SRV(SRV::new(0, 0, 1464, Name::from_ascii("127.0.0.1.")?)),
                    ));
                }
                let _: usize = socket.send_to(&response.to_vec()?, peer).await?;
            }
            Ok::<(), TestError>(())
        });
        let config = Config::parse("[libdefaults]\ndns_lookup_kdc = true\n")?;
        let transport = Tokio::new().with_dns_server(&server.to_string())?;
        // When UDP password discovery falls back to administration SRV.
        let result = timeout(
            Duration::from_secs(2),
            transport.discover_kpasswd_servers(&config, "TEST.GOKRB5", KdcProtocol::Udp),
        )
        .await;
        stop(fixture).await?;
        let outcome = result??;
        // Then the host is retained but the password port and protocol are selected.
        assert_eq!(outcome.len(), 1);
        let endpoint = outcome.first().ok_or("password endpoint")?;
        assert_eq!(endpoint.authority(), "127.0.0.1:464");
        assert_eq!(endpoint.protocol, KdcProtocol::Udp);
        Ok(())
    })
}
