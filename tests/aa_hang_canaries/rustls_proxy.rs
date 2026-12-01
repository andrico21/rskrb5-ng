//! `send` of the built-in HTTPS exchange: the connection is driven while the request is sent.
#![cfg(all(feature = "kkdcp-rustls", feature = "http", feature = "tokio"))]

use alloc::sync::Arc;
use core::time::Duration;
use std::{fs, path::PathBuf};

use http_types::{Method, Request};
use rskrb5_ng::{http::wire::HttpExchange as _, transport::rustls_proxy::RustlsTransport};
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

/// The exchange returns the response of a local TLS server.
///
/// The request is sent only while the connection's driver is polled: without
/// that the exchange waits for ever for an answer to a request never written.
#[test]
fn an_exchange_returns_the_servers_response() -> Result<(), TestError> {
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            // Given a TLS server for `localhost` that answers one request with a `200`.
            let chain = CertificateDer::pem_file_iter(fixture("localhost.pem"))?
                .collect::<Result<Vec<_>, _>>()?;
            let key = PrivateKeyDer::from_pem_file(fixture("localhost.key"))?;
            let config =
                ServerConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
                    .with_safe_default_protocol_versions()?
                    .with_no_client_auth()
                    .with_single_cert(chain, key)?;
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let port = listener.local_addr()?.port();
            let _server = tokio::spawn(async move {
                let (tcp, _peer) = listener.accept().await.ok()?;
                let mut tls = acceptor.accept(tcp).await.ok()?;
                let mut head = Vec::new();
                let mut chunk = [0_u8; 4096];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    let read = tls.read(&mut chunk).await.ok()?;
                    if read == 0 {
                        return None;
                    }
                    head.extend_from_slice(chunk.get(..read)?);
                }
                let response =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                tls.write_all(response).await.ok()?;
                tls.shutdown().await.ok()
            });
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
