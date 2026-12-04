//! A KDC that answers `KDC_ERR_SVC_UNAVAILABLE` is skipped for the next KDC of the realm
//! (MIT `sendto_kdc.c` `check_for_svc_unavailable`).

use rskrb5_ng::iana::error_code::KDC_ERR_SVC_UNAVAILABLE;

use super::*;

/// A stub KDC over TCP: it answers its one request with `reply`.
async fn tcp_kdc(listener: TcpListener, reply: Vec<u8>) -> io::Result<()> {
    let (_request, mut socket) = read_tcp_request(&listener).await?;
    write_tcp_response(&mut socket, &reply).await
}

/// A stub KDC over UDP: it answers its one datagram with `reply`.
async fn udp_kdc(socket: UdpSocket, reply: Vec<u8>) -> io::Result<()> {
    let mut request = [0; 64];
    let (_, peer) = bounded(
        Duration::from_secs(10),
        "UDP request",
        socket.recv_from(&mut request),
    )
    .await??;
    let _: usize = socket.send_to(&reply, peer).await?;
    Ok(())
}

/// Over TCP the next KDC of the realm is asked, and its reply is the answer.
#[test]
fn a_tcp_kdc_that_is_unavailable_is_skipped() -> Result<(), TestError> {
    runtime()?.block_on(async {
        let first = TcpListener::bind("127.0.0.1:0").await?;
        let second = TcpListener::bind("127.0.0.1:0").await?;
        let config = config_with_kdcs([
            first.local_addr()?.to_string(),
            second.local_addr()?.to_string(),
        ])?;
        let unavailable = tokio::spawn(tcp_kdc(first, krb_error(KDC_ERR_SVC_UNAVAILABLE)?));
        let healthy = tokio::spawn(tcp_kdc(second, b"second-kdc-reply".to_vec()));

        let response = Tokio::new()
            .with_timeout(Duration::from_secs(2))
            .send_to_realm(&config, KdcProtocol::Tcp, "TEST.GOKRB5", b"as-req")
            .await?;

        assert_eq!(response, b"second-kdc-reply");
        bounded(Duration::from_secs(10), "first KDC", unavailable).await???;
        bounded(Duration::from_secs(10), "second KDC", healthy).await???;
        Ok::<_, TestError>(())
    })
}

/// Over UDP, explicit or first of `Auto`, the next KDC is asked before any protocol switch.
#[test]
fn a_udp_kdc_that_is_unavailable_is_skipped() -> Result<(), TestError> {
    runtime()?.block_on(async {
        for protocol in [KdcProtocol::Udp, KdcProtocol::Auto] {
            let first = bind_udp_loopback().await?;
            let second = bind_udp_loopback().await?;
            let config = config_with_kdcs([
                first.local_addr()?.to_string(),
                second.local_addr()?.to_string(),
            ])?;
            let unavailable = tokio::spawn(udp_kdc(first, krb_error(KDC_ERR_SVC_UNAVAILABLE)?));
            let healthy = tokio::spawn(udp_kdc(second, b"second-kdc-reply".to_vec()));

            let response = Tokio::new()
                .with_timeout(Duration::from_secs(2))
                .send_to_realm(&config, protocol, "TEST.GOKRB5", b"as-req")
                .await?;

            assert_eq!(response, b"second-kdc-reply", "{protocol:?}");
            bounded(Duration::from_secs(10), "first KDC", unavailable).await???;
            bounded(Duration::from_secs(10), "second KDC", healthy).await???;
        }
        Ok::<_, TestError>(())
    })
}

/// When no KDC answers otherwise, the answer is the KDC's own `KDC_ERR_SVC_UNAVAILABLE`, not a
/// failure to contact a KDC, also when a later KDC cannot be reached at all.
#[test]
fn when_every_kdc_is_unavailable_its_error_is_the_answer() -> Result<(), TestError> {
    runtime()?.block_on(async {
        let first = TcpListener::bind("127.0.0.1:0").await?;
        let refused = reserve_closed_port().await?;
        let config = config_with_kdcs([
            first.local_addr()?.to_string(),
            format!("127.0.0.1:{refused}"),
        ])?;
        let unavailable = tokio::spawn(tcp_kdc(first, krb_error(KDC_ERR_SVC_UNAVAILABLE)?));

        let response = Tokio::new()
            .with_timeout(Duration::from_secs(2))
            .send_to_realm(&config, KdcProtocol::Tcp, "TEST.GOKRB5", b"as-req")
            .await?;

        bounded(Duration::from_secs(10), "first KDC", unavailable).await???;
        assert_eq!(krb_error_code(&response), Some(KDC_ERR_SVC_UNAVAILABLE));
        Ok::<_, TestError>(())
    })
}
