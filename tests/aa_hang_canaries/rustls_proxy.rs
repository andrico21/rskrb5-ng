//! The built-in HTTPS transport: the connection is driven while the request is sent.
//!
//! The KDC proxy POST needs `tokio` only, so the leaf's own closures run it; the
//! `HttpExchange` of the transport needs `http` too.
#![cfg(all(feature = "kkdcp-rustls", feature = "tokio"))]

// Declared here too: the root of the test binary declares it for `http` only.
extern crate alloc;

use alloc::sync::Arc;
use core::{str, time::Duration};
use std::{fs, path::PathBuf};

#[cfg(feature = "http")]
use http_types::{Method, Request};
#[cfg(feature = "http")]
use rskrb5_ng::http::wire::HttpExchange as _;
use rskrb5_ng::transport::{
    proxy::{KdcProxyTransport as _, Request as ProxyRequest, Url},
    rustls_proxy::RustlsTransport,
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
    runtime::Builder,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use crate::context::{Context as _, TestError};

/// A file of the test PKI of `tests/kkdcp/`.
fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/kkdcp")
        .join(name)
}

/// A TLS server for `localhost` that reads one request, body included, and answers it
/// with a `200` whose body is `ok`; returns its port.
///
/// # Errors
///
/// Returns an error when the test certificate cannot be loaded or the listener fails.
///
/// # Cancel safety
///
/// Dropping the future closes the listener.
async fn server() -> Result<u16, TestError> {
    let chain =
        CertificateDer::pem_file_iter(fixture("localhost.pem"))?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(fixture("localhost.key"))?;
    let config = ServerConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let _server = tokio::spawn(async move {
        let (tcp, _peer) = listener.accept().await.ok()?;
        let mut tls = acceptor.accept(tcp).await.ok()?;
        let mut request = Vec::new();
        let mut chunk = [0_u8; 4096];
        while !whole(&request) {
            let read = tls.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            request.extend_from_slice(chunk.get(..read)?);
        }
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        tls.write_all(response).await.ok()?;
        tls.shutdown().await.ok()
    });
    Ok(port)
}

/// Whether `request` holds its head and the `content-length` bytes of its body.
fn whole(request: &[u8]) -> bool {
    let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let length = request
        .get(..end)
        .and_then(|head| str::from_utf8(head).ok())
        .and_then(|head| {
            head.lines()
                .find_map(|line| line.strip_prefix("content-length: "))
        })
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or_default();
    request.len().saturating_sub(end.saturating_add(4)) >= length
}

/// The KDC proxy POST returns the body of a local TLS server's answer.
///
/// As for the exchange below, the request is written only while the connection's
/// driver is polled: without that the POST waits for ever.
#[test]
fn a_post_returns_the_proxys_body() -> Result<(), TestError> {
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            // Given a TLS proxy for `localhost` that answers one request with a `200`.
            let port = server().await?;
            // When the transport posts to it, Then the body comes back.
            let transport = RustlsTransport::new().with_pem_roots(&fs::read(fixture("ca.pem"))?)?;
            let url = Url::parse(&format!("https://localhost:{port}/KdcProxy"))?
                .context("an https proxy URL")?;
            let body = timeout(
                Duration::from_secs(10),
                transport.post(ProxyRequest::new(&url, b"ping")),
            )
            .await
            .context("an answer within the bound")??;
            assert_eq!(body.as_slice(), b"ok");
            Ok(())
        })
}

/// The exchange returns the response of a local TLS server.
///
/// The request is sent only while the connection's driver is polled: without
/// that the exchange waits for ever for an answer to a request never written.
#[cfg(feature = "http")]
#[test]
fn an_exchange_returns_the_servers_response() -> Result<(), TestError> {
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            // Given a TLS server for `localhost` that answers one request with a `200`.
            let port = server().await?;
            // When the exchange sends a request to it, Then the answer comes back.
            let transport = RustlsTransport::new().with_pem_roots(&fs::read(fixture("ca.pem"))?)?;
            let request = Request::builder()
                .method(Method::GET)
                .uri(format!("https://localhost:{port}/"))
                .body(Vec::new())?;
            let response = timeout(Duration::from_secs(10), transport.exchange(request))
                .await
                .context("an answer within the bound")??;
            assert_eq!(response.status().as_u16(), 200);
            assert_eq!(response.body().as_slice(), b"ok");
            Ok(())
        })
}
