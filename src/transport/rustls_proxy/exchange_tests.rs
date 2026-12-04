//! The TLS stream seen through hyper's I/O traits ([`super::Io`]).

/// Flushing a stream that still holds records of earlier writes.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use alloc::sync::Arc;
    use core::{
        error::Error,
        future::poll_fn,
        pin::Pin,
        task::{Context, Poll, Waker},
        time::Duration,
    };
    use std::{io, path::PathBuf};

    use hyper::{
        body::{Body as _, Bytes},
        rt::Write as _,
    };
    use rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject as _},
    };
    use tokio::{
        io::{AsyncReadExt as _, duplex},
        time::timeout,
        try_join,
    };
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::super::{Io, Payload};

    /// A fixture of the KDC proxy tests.
    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/kkdcp")
            .join(name)
    }

    /// A TLS client that trusts the test CA.
    fn connector() -> Result<TlsConnector, Box<dyn Error>> {
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_file_iter(fixture("ca.pem"))? {
            roots.add(certificate?)?;
        }
        let config = ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(TlsConnector::from(Arc::new(config)))
    }

    /// A TLS server that presents the certificate of `localhost`.
    fn acceptor() -> Result<TlsAcceptor, Box<dyn Error>> {
        let chain = CertificateDer::pem_file_iter(fixture("localhost.pem"))?
            .collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(fixture("localhost.key"))?;
        let config = ServerConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    /// `poll_flush` sends the TLS records that a write left in the stream.
    ///
    /// Over a pipe that holds 1 KiB, the TLS records of a 32 KiB write cannot all leave in it:
    /// what the stream still holds when the write returns is sent by `poll_flush`, which returns
    /// only when the stream holds nothing, so the peer reads everything that was written. (The
    /// pipe is large enough for the last flight of the handshake, which `connect` leaves unsent
    /// when the pipe is full and `accept` waits for.)
    #[tokio::test(start_paused = true)]
    async fn a_flush_sends_the_records_the_stream_still_holds() -> Result<(), Box<dyn Error>> {
        let (near, far) = duplex(1024);
        let (client, accepted) = tokio::join!(
            connector()?.connect(ServerName::try_from("localhost")?, near),
            acceptor()?.accept(far),
        );
        let mut io = Io::new(client?);
        let mut server = accepted?;
        let payload = vec![0x5a_u8; 32 * 1024];
        let write = async {
            let mut sent = 0_usize;
            while let Some(rest) = payload.get(sent..).filter(|rest| !rest.is_empty()) {
                let count = poll_fn(|cx| Pin::new(&mut io).poll_write(cx, rest)).await?;
                // A write of no bytes is an error: a stream that accepts nothing fails the test
                // at once instead of looping for ever.
                if count == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                sent = sent.saturating_add(count);
            }
            poll_fn(|cx| Pin::new(&mut io).poll_flush(cx)).await
        };
        let read = async {
            let mut received = vec![0_u8; payload.len()];
            let _read: usize = server.read_exact(&mut received).await?;
            Ok::<_, io::Error>(received)
        };
        // `try_join!` ends at the first error, so a write that fails is the error of the test
        // and not a read that waits for the bytes that were never sent.
        let ((), received) =
            timeout(Duration::from_secs(30), async { try_join!(write, read) }).await??;
        assert_eq!(received, payload);
        Ok(())
    }

    /// The request body is one frame: it is not over before the frame is taken, it is over as
    /// soon as it is taken, and then it has no more frames.
    #[test]
    fn the_body_is_over_once_its_one_frame_is_taken() -> Result<(), Box<dyn Error>> {
        // Given a body of one frame.
        let mut body = Payload::new(Bytes::from_static(b"kdc-proxy-message"));
        let mut cx = Context::from_waker(Waker::noop());
        let before = body.is_end_stream();
        // When the frame is taken.
        let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            return Err("the frame is ready".into());
        };
        let after = body.is_end_stream();
        let next = Pin::new(&mut body).poll_frame(&mut cx);
        // Then the body was not over before, is over after, and has no second frame.
        assert!(!before, "over before its frame");
        assert!(after, "not over after its frame");
        assert_eq!(
            frame.into_data().ok(),
            Some(Bytes::from_static(b"kdc-proxy-message"))
        );
        assert!(matches!(next, Poll::Ready(None)), "a second frame");
        Ok(())
    }
}
