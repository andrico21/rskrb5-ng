//! The built-in HTTPS `HttpExchange` against a local TLS server (plan 2 todo 26,
//! the `kkdcp-rustls` leaf): the test PKI of `tests/kkdcp/` (provenance:
//! `tests/kkdcp/gen.sh`) and a loopback server that answers one request.
#![cfg(all(feature = "kkdcp-rustls", feature = "http", feature = "tokio"))]

extern crate alloc;

/// The exchange scenarios.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use alloc::sync::Arc;
    use core::{error::Error as StdError, time::Duration};
    use std::{fs, path::PathBuf};

    use http_types::{
        Method, Request, StatusCode,
        header::{AUTHORIZATION, WWW_AUTHENTICATE},
    };
    use rskrb5_ng::{
        error::HttpExchange as ExchangeError, gss::ChannelBindings, http::wire::HttpExchange as _,
        transport::rustls_proxy::RustlsTransport,
    };
    use rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
    };
    use sha2::{Digest as _, Sha256};
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
        runtime::Builder,
        select,
        sync::oneshot,
        task::JoinHandle,
        time::timeout,
    };
    use tokio_rustls::TlsAcceptor;

    /// The fixture directory.
    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/kkdcp")
            .join(name)
    }

    /// The transport that trusts the test CA. Its phase bound is far above the
    /// default so that the multi-megabyte transfers of a debug build or a loaded
    /// machine never meet it.
    fn trusting() -> Result<RustlsTransport, Box<dyn StdError>> {
        Ok(RustlsTransport::new()
            .with_pem_roots(&fs::read(fixture("ca.pem"))?)?
            .with_timeout(Duration::from_mins(1)))
    }

    /// The TLS acceptor presenting `identity`.
    fn acceptor(identity: &str) -> Result<TlsAcceptor, Box<dyn StdError>> {
        let chain = CertificateDer::pem_file_iter(fixture(&format!("{identity}.pem")))?
            .collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(fixture(&format!("{identity}.key")))?;
        let config = ServerConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    /// A one-connection TLS server presenting `identity` that answers `response`
    /// and returns the request head it read (`None` when TLS failed).
    async fn server(
        identity: &str,
        response: Vec<u8>,
    ) -> Result<(u16, JoinHandle<Option<String>>), Box<dyn StdError>> {
        let acceptor = acceptor(identity)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.ok()?;
            let mut tls = acceptor.accept(tcp).await.ok()?;
            let mut bytes = Vec::new();
            let mut chunk = [0_u8; 4096];
            while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = tls.read(&mut chunk).await.ok()?;
                if read == 0 {
                    return None;
                }
                bytes.extend_from_slice(chunk.get(..read)?);
            }
            tls.write_all(&response).await.ok()?;
            tls.shutdown().await.ok()?;
            String::from_utf8(bytes).ok()
        });
        Ok((port, task))
    }

    /// A server that stalls until the returned sender is dropped.
    ///
    /// It accepts one TCP connection and, with `identity`, completes TLS and
    /// reads the request head, then answers nothing. The task ends when the
    /// sender is dropped, with whether a client had connected by then, so that
    /// a client that never connects is a plain `false` and not a wait.
    async fn stalled(
        identity: Option<&str>,
    ) -> Result<(u16, oneshot::Sender<()>, JoinHandle<bool>), Box<dyn StdError>> {
        let acceptor = identity.map(acceptor).transpose()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let (release, mut held) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let accepted = select! {
                accepted = listener.accept() => accepted,
                _ = &mut held => return false,
            };
            let Ok((tcp, _)) = accepted else {
                return false;
            };
            if let Some(tls) = acceptor {
                if let Ok(mut stream) = tls.accept(tcp).await {
                    let mut chunk = [0_u8; 4096];
                    drop(stream.read(&mut chunk).await);
                    drop(held.await);
                }
            } else {
                drop(held.await);
                drop(tcp);
            }
            true
        });
        Ok((port, release, task))
    }

    /// An HTTP response.
    fn http(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }

    /// The server task's result, bounded so a client that never connects fails here.
    async fn seen(task: JoinHandle<Option<String>>) -> Result<Option<String>, Box<dyn StdError>> {
        Ok(timeout(Duration::from_secs(10), task).await??)
    }

    /// A `GET` for `https://<host>:<port>/<path>` with an Authorization header.
    fn get_from(host: &str, port: u16, path: &str) -> Result<Request<Vec<u8>>, Box<dyn StdError>> {
        Ok(Request::builder()
            .method(Method::GET)
            .uri(format!("https://{host}:{port}/{path}"))
            .header(AUTHORIZATION, "Negotiate dG9rZW4=")
            .body(Vec::new())?)
    }

    /// A `GET` for `https://localhost:<port>/<path>` with an Authorization header.
    fn get(port: u16, path: &str) -> Result<Request<Vec<u8>>, Box<dyn StdError>> {
        get_from("localhost", port, path)
    }

    /// The response comes back whole: status, headers and body of a `401`, and
    /// the server saw the request line and the Authorization header.
    #[test]
    fn the_response_comes_back_whole() -> Result<(), Box<dyn StdError>> {
        Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let challenge = http(
                    "401 Unauthorized",
                    "WWW-Authenticate: Negotiate\r\n",
                    b"denied",
                );
                let (port, task) = server("localhost", challenge).await?;
                let response = trusting()?.exchange(get(port, "whoami?x=1")?).await?;
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                assert_eq!(
                    response
                        .headers()
                        .get(WWW_AUTHENTICATE)
                        .map(http_types::HeaderValue::as_bytes),
                    Some(&b"Negotiate"[..])
                );
                assert_eq!(response.body().as_slice(), b"denied");
                let head = seen(task).await?.ok_or("the server saw no request")?;
                assert!(head.starts_with("GET /whoami?x=1 HTTP/1.1\r\n"), "{head}");
                assert!(
                    head.to_ascii_lowercase()
                        .contains("authorization: negotiate dg9rzw4="),
                    "{head}"
                );
                Ok(())
            })
    }

    /// The transport's `Debug` reports its roots and its phase bound, no key material.
    #[test]
    fn debug_reports_the_roots_and_the_timeout() -> Result<(), Box<dyn StdError>> {
        let shown = format!(
            "{:?}",
            trusting()?.with_timeout(Duration::from_millis(1500))
        );
        assert!(shown.contains("roots: 1"), "{shown}");
        assert!(shown.contains("timeout: 1.5s"), "{shown}");
        Ok(())
    }

    /// A redirect is a response, never followed: the server is asked once.
    #[test]
    fn a_redirect_is_returned_not_followed() -> Result<(), Box<dyn StdError>> {
        Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let moved = http("302 Found", "Location: https://elsewhere.example/\r\n", b"");
                let (port, task) = server("localhost", moved).await?;
                let response = trusting()?.exchange(get(port, "")?).await?;
                assert_eq!(response.status(), StatusCode::FOUND);
                drop(seen(task).await?);
                Ok(())
            })
    }

    /// No configured root is a typed error before any connection; so is a
    /// cleartext URI, a server the roots do not vouch for and an oversized body.
    #[test]
    fn refusals_are_typed() -> Result<(), Box<dyn StdError>> {
        Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let none = RustlsTransport::new().exchange(get(9, "")?).await;
                assert!(matches!(none, Err(ExchangeError::NoAnchors)), "{none:?}");

                let plain = Request::builder()
                    .uri("http://localhost:9/")
                    .body(Vec::new())?;
                let cleartext = trusting()?.exchange(plain).await;
                assert!(
                    matches!(
                        cleartext,
                        Err(ExchangeError::UnsupportedScheme { scheme: _ })
                    ),
                    "{cleartext:?}"
                );

                let (port, task) = server("untrusted", http("200 OK", "", b"x")).await?;
                let untrusted = trusting()?.exchange(get(port, "")?).await;
                assert!(
                    matches!(untrusted, Err(ExchangeError::NotDelivered(_))),
                    "{untrusted:?}"
                );
                drop(seen(task).await?);

                let big = vec![b'x'; 9 * 1024 * 1024];
                let (big_port, big_task) = server("localhost", http("200 OK", "", &big)).await?;
                let oversized = trusting()?.exchange(get(big_port, "")?).await;
                assert!(
                    matches!(oversized, Err(ExchangeError::TooLarge { limit: _ })),
                    "{oversized:?}"
                );
                drop(seen(big_task).await?);
                Ok(())
            })
    }

    /// The DER end-entity certificate of the identity `identity`.
    fn end_entity(identity: &str) -> Result<Vec<u8>, Box<dyn StdError>> {
        let first = CertificateDer::pem_file_iter(fixture(&format!("{identity}.pem")))?
            .next()
            .ok_or("the PEM file holds a certificate")??;
        Ok(first.to_vec())
    }

    /// `connect` reports the TLS peer of the connection that then sends.
    ///
    /// The certificate the server presented comes with its SHA-256
    /// `tls-server-end-point` bindings (ECDSA with SHA-256, RFC 5929 section
    /// 4.1); the request travels over that connection, the only one the
    /// server accepts.
    #[test]
    fn connect_reports_the_peer_of_the_connection_that_sends() -> Result<(), Box<dyn StdError>> {
        Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let (port, task) = server("localhost", http("200 OK", "", b"bound")).await?;
                let transport = trusting()?;
                let request = get(port, "cbt")?;
                let connection = transport.connect(request.uri()).await?;
                let channel = connection
                    .tls_channel()
                    .ok_or("the built-in exchange reports its TLS peer")?;
                let der = end_entity("localhost")?;
                assert_eq!(channel.certificate(), der.as_slice());
                assert_eq!(
                    channel.server_end_point(),
                    Some(&ChannelBindings::tls_server_end_point(&Sha256::digest(
                        &der
                    ))?)
                );
                let response = connection.send(request).await?;
                assert_eq!(response.body().as_slice(), b"bound");
                let head = seen(task).await?.ok_or("the server saw no request")?;
                assert!(head.starts_with("GET /cbt HTTP/1.1\r\n"), "{head}");
                Ok(())
            })
    }

    /// A prepared connection carries a request for its own origin only.
    #[test]
    fn a_prepared_connection_refuses_another_origin() -> Result<(), Box<dyn StdError>> {
        Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let (port, task) = server("localhost", http("200 OK", "", b"")).await?;
                let transport = trusting()?;
                let connection = transport.connect(get(port, "")?.uri()).await?;
                let elsewhere = Request::builder()
                    .uri(format!("https://other.example:{port}/"))
                    .body(Vec::new())?;
                let refused = connection.send(elsewhere).await;
                assert!(
                    matches!(refused, Err(ExchangeError::InvalidRequest { reason: _ })),
                    "{refused:?}"
                );
                drop(timeout(Duration::from_secs(10), task).await);
                Ok(())
            })
    }

    /// A response body of exactly 8 MiB is accepted (the bound is inclusive); this one
    /// transfer takes a few seconds in a debug build, which is why only it is made.
    #[test]
    fn a_response_body_of_exactly_8_mib_is_accepted() -> Result<(), Box<dyn StdError>> {
        const LIMIT: usize = 8 * 1024 * 1024;
        Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let body = vec![b'x'; LIMIT];
                let (port, task) = server("localhost", http("200 OK", "", &body)).await?;
                let response = trusting()?.exchange(get(port, "big")?).await?;
                assert_eq!(response.body().len(), LIMIT);
                drop(timeout(Duration::from_secs(20), task).await);
                Ok(())
            })
    }

    /// How the request reaches a stalled server.
    #[derive(Clone, Copy)]
    enum Path {
        /// `HttpExchange::exchange`.
        OneShot,
        /// `HttpExchange::connect`, then `PreparedConnection::send`.
        Prepared,
    }

    /// The result of one request to a stalled server under a 200 ms phase bound,
    /// ended by the bound and not by the 10 s test limit.
    ///
    /// The request goes to the IP literal the test certificate also vouches for
    /// (`IP:127.0.0.1`, `tests/kkdcp/gen.sh`): the stalled server listens on
    /// IPv4 only, and a `localhost` name tries `::1` first, which Windows
    /// refuses only after two seconds, longer than the bound. The server is
    /// released and joined on every path, and one that no client reached is a
    /// failure naming what the exchange did.
    async fn against_stalled(
        identity: Option<&str>,
        path: Path,
    ) -> Result<Result<http_types::Response<Vec<u8>>, ExchangeError>, Box<dyn StdError>> {
        let transport = trusting()?.with_timeout(Duration::from_millis(200));
        let (port, release, task) = stalled(identity).await?;
        let request = get_from("127.0.0.1", port, "")?;
        let timed = timeout(Duration::from_secs(10), async {
            match path {
                Path::OneShot => transport.exchange(request).await,
                Path::Prepared => transport.connect(request.uri()).await?.send(request).await,
            }
        })
        .await;
        drop(release);
        let reached = timeout(Duration::from_secs(10), task)
            .await
            .map_err(|_late| "the stalled server outlived its release by 10 s")??;
        let outcome = timed.map_err(|_late| "the exchange outlived the 10 s test limit")?;
        if !reached {
            return Err(format!(
                "the stalled server was never reached; the exchange ended with {outcome:?}"
            )
            .into());
        }
        Ok(outcome)
    }

    /// A silent server ends the exchange at the transport's timeout.
    ///
    /// One that never completes the TLS handshake ends it as undelivered; one
    /// that never answers the request ends it as possibly delivered, for the
    /// one-shot exchange and for a prepared connection.
    #[test]
    fn a_silent_server_ends_the_exchange_at_the_timeout() -> Result<(), Box<dyn StdError>> {
        Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let handshake = against_stalled(None, Path::OneShot).await?;
                assert!(
                    matches!(handshake, Err(ExchangeError::NotDelivered(_))),
                    "{handshake:?}"
                );
                let silent = against_stalled(Some("localhost"), Path::OneShot).await?;
                assert!(
                    matches!(silent, Err(ExchangeError::MaybeDelivered(_))),
                    "{silent:?}"
                );
                let sent = against_stalled(Some("localhost"), Path::Prepared).await?;
                assert!(
                    matches!(sent, Err(ExchangeError::MaybeDelivered(_))),
                    "{sent:?}"
                );
                Ok(())
            })
    }
}
