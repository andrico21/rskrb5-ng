//! `[realms] <realm> admin_server` names the kadm5 client's server.
//!
//! MIT-config-44: the first value, with an optional port, else port 749 (MIT
//! `alt_prof.c` `parse_admin_server_port` and `DEFAULT_KADM5_PORT`).

use std::io;

use rskrb5_ng::{
    config::Config,
    error::Kadm5,
    kadm5::{self, RemoteAdminClient},
};
use tokio::net::TcpListener;

use super::{
    context::TestError,
    rpc::privileges,
    server::{self, Script},
    support::{self, REALM},
};
use crate::closed_port::reserve_closed_tcp_port;

/// A profile whose realm has the `admin_server` lines `values`.
fn config(values: &[&str]) -> Result<Config, TestError> {
    let mut lines = String::new();
    for value in values {
        lines.push_str("  admin_server = ");
        lines.push_str(value);
        lines.push('\n');
    }
    Ok(Config::parse(&format!(
        "[libdefaults]\n default_realm = {REALM}\n[realms]\n {REALM} = {{\n{lines} }}\n"
    ))?)
}

/// The host and port each `admin_server` form selects.
#[test]
fn admin_server_selects_host_and_port() -> Result<(), TestError> {
    for (values, host, port) in [
        (&["kadmin.example.com"][..], "kadmin.example.com", 749),
        (&["kadmin.example.com:7749"], "kadmin.example.com", 7749),
        (&["[2001:db8::1]:750"], "2001:db8::1", 750),
        (&["[2001:db8::1]"], "2001:db8::1", 749),
        // Unicode white space at the edge is not part of the entry (FU-DSC-P31).
        (
            &["kadmin.example.com:7749\u{a0}"],
            "kadmin.example.com",
            7749,
        ),
        (&["\u{3000}kadmin.example.com"], "kadmin.example.com", 749),
        (&["\u{2003}[2001:db8::1]:750\u{2028}"], "2001:db8::1", 750),
        (
            &["first.example.com", "second.example.com:1"],
            "first.example.com",
            749,
        ),
    ] {
        // Given the profile, When the admin server is selected, Then it is the first value.
        let server = kadm5::admin_server(&config(values)?, REALM)?;
        assert_eq!((server.host(), server.port()), (host, port), "{values:?}");
    }
    Ok(())
}

/// No `admin_server`, or one that does not parse, is an error, never a guess.
#[test]
fn missing_or_malformed_admin_server_fails() -> Result<(), TestError> {
    let missing = kadm5::admin_server(&config(&[])?, REALM);
    assert!(
        matches!(missing, Err(Kadm5::NoAdminServer(_))),
        "{missing:?}"
    );
    for value in [
        "host:",
        "host:port",
        "host:7a",
        "host:70000",
        "host:65536",
        "host:0",
        "host:+749",
        "host:-749",
        "host: 749",
        "[2001:db8::1]:+749",
        "[2001:db8::1",
        ":749",
        "[]",
        "host:749:extra",
        "http://adm.example:8080/kpx",
        "host :749",
        "a b",
        "host\t:749",
        "[a b]:749",
        "[a:b]",
        "[a[b]",
        "fe80::1%eth0:749",
        "::1%",
        "[::1%]:749",
        "[::1%%]:749",
        "::1%a]b",
        "2001:db8::1",
        "749",
    ] {
        let malformed = kadm5::admin_server(&config(&[value])?, REALM);
        assert!(
            matches!(malformed, Err(Kadm5::BadAdminServer(_))),
            "{value}: {malformed:?}"
        );
    }
    Ok(())
}

/// The entry that does not parse is named without the padding at its edges, as every reader of
/// a server entry names it (FU-DSC-P40).
#[test]
fn a_malformed_admin_server_is_named_without_its_padding() -> Result<(), TestError> {
    for (value, named) in [
        ("a b", "a b"),
        ("\u{a0}a b\u{a0}", "a b"),
        ("\u{3000}host:\u{85}", "host:"),
        ("\u{2003}[\u{a0}host]\u{a0}", "[\u{a0}host]"),
    ] {
        let malformed = kadm5::admin_server(&config(&[value])?, REALM);
        assert!(
            matches!(&malformed, Err(Kadm5::BadAdminServer(entry)) if entry == named),
            "{value:?}: {malformed:?}"
        );
    }
    Ok(())
}

/// `RemoteAdminClient::connect` reaches the server `admin_server` names.
#[tokio::test]
async fn connect_uses_admin_server() -> Result<(), TestError> {
    // Given a listener named by the profile's admin_server.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let config = config(&[&format!("127.0.0.1:{}", address.port())])?;
    let accept = tokio::spawn(async move {
        let (socket, _peer) = listener.accept().await?;
        Ok::<_, io::Error>(server::spawn_on(socket, privileges(), Script::plain()))
    });
    // When the client connects through the profile and reads its privileges.
    let credential = support::credential()?;
    let mut client = RemoteAdminClient::connect(&config, &credential, support::options()).await?;
    let privileges = client.get_privileges().await?;
    client.destroy().await?;
    // Then the server at that address answered.
    assert_eq!(privileges.bits(), 0x0f);
    let seen = accept.await??.await??;
    assert!(seen.destroyed);
    Ok(())
}

/// FU-KAD-P10: the error of a refused connect names an IPv6 admin server with brackets, as
/// `KdcEndpoint::authority` names an endpoint: `::1:7749` would read as an IPv6 address.
#[tokio::test]
async fn connect_error_names_an_ipv6_server_with_brackets() -> Result<(), TestError> {
    // Given a profile whose admin server is the IPv6 loopback address on a closed port.
    let port = reserve_closed_tcp_port()?;
    let config = config(&[&format!("[::1]:{port}")])?;
    // When the client connects (nothing answers there, or the machine has no IPv6 loopback).
    let credential = support::credential()?;
    let failure = RemoteAdminClient::connect(&config, &credential, support::options())
        .await
        .err();
    // Then the error names the server with brackets, whichever way the connect failed.
    assert!(
        matches!(&failure, Some(Kadm5::Connect { server, source: _ }) if *server == format!("[::1]:{port}")),
        "{failure:?}"
    );
    Ok(())
}
