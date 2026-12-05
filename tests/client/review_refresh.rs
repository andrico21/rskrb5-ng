use super::*;

/// Scheduling regressions for unusable primary TGTs.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant as WallInstant;

    use rasn::{der, types::Integer};
    use rskrb5_ng::{
        client::AsRepSession,
        error::Trace as TraceError,
        trace::{Event, Guard, Options, Sink},
    };
    use tokio::{runtime::Builder, sync::Mutex, task::yield_now, time::Instant};

    use super::*;

    /// An INVALID TGT with hours remaining still needs immediate acquisition.
    fn invalid_tgt() -> Result<AsRepSession, TestError> {
        let mut tgt = current_tgt_session(1, 180)?;
        tgt.set_ticket_flags((u32::from_be_bytes(tgt.ticket_flags()) | 0x0100_0000).to_be_bytes());
        Ok(tgt)
    }

    /// A future TGT cannot be used even though expiry is hours away.
    fn future_tgt() -> Result<AsRepSession, TestError> {
        let mut tgt = current_tgt_session(1, 180)?;
        tgt.set_start_time(
            tgt.end_time()
                .checked_sub(Duration::from_hours(1))
                .context("future start")?,
        );
        tgt.set_renew_till(None);
        Ok(tgt)
    }

    /// INVALID is a refresh trigger, not permission to clear the flag.
    #[test]
    fn invalid_primary_is_due_immediately() -> Result<(), TestError> {
        let tgt = invalid_tgt()?;
        let client = Tokio::from_tgt_session(Config::new(), KdcProtocol::Tcp, tgt.clone());
        let due = client.tgt_refresh_due();
        assert!(due);
        assert_eq!(
            client
                .tgt_session()
                .context("primary retained")?
                .ticket_flags(),
            tgt.ticket_flags()
        );
        Ok(())
    }

    /// Future start times trigger refresh before the expiry band.
    #[test]
    fn future_primary_is_due_immediately() -> Result<(), TestError> {
        let client = Tokio::from_tgt_session(Config::new(), KdcProtocol::Tcp, future_tgt()?);
        let due = client.tgt_refresh_due();
        assert!(due);
        Ok(())
    }

    /// Observe the actual AS request without letting virtual time reach the expiry band.
    fn assert_immediate_acquisition(tgt: &AsRepSession) -> Result<(), TestError> {
        Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()?
            .block_on(async {
                // Given: an unusable primary and explicit credentials with a loopback KDC.
                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let client = Arc::new(Mutex::new(
                    Tokio::from_tgt_session(
                        config_with_kdc_server(&listener.local_addr()?.to_string())?,
                        KdcProtocol::Tcp,
                        tgt.clone(),
                    )
                    .with_password_credential(TESTUSER_PASSWORD),
                ));
                let virtual_start = Instant::now();
                let wall_start = WallInstant::now();
                let request = tokio::spawn(async move { read_tcp_kdc_request(&listener).await });

                // When: auto-refresh starts, keep paused time fixed while loopback I/O progresses.
                let renewal = Tokio::spawn_auto_renewal(Arc::clone(&client));
                while !request.is_finished() {
                    if wall_start.elapsed() >= Duration::from_secs(2) {
                        request.abort();
                        return Err(
                            "auto-refresh did not begin acquisition with time paused".into()
                        );
                    }
                    yield_now().await;
                }
                let (encoded, stream) = request.await??;
                drop(renewal);
                drop(stream);

                // Then: acquisition began now, without converting the old ticket into a valid one.
                let as_req: rasn_kerberos::AsReq = der::decode(&encoded)?;
                assert_eq!(as_req.0.msg_type, Integer::from(10_i32));
                assert_eq!(virtual_start.elapsed(), Duration::ZERO);
                let guard = client.lock().await;
                let retained = guard
                    .tgt_session()
                    .context("old primary retained until success")?;
                assert_eq!(retained.ticket_flags(), tgt.ticket_flags());
                assert_eq!(retained.start_time(), tgt.start_time());
                drop(guard);
                Ok(())
            })
    }

    /// A sink that notes a failure event.
    struct NoteFailure(Arc<AtomicBool>);

    impl Sink for NoteFailure {
        fn write(&self, event: &Event<'_>, _text: &str) -> Result<(), TraceError> {
            if matches!(
                event,
                Event::Failed {
                    kind: _,
                    kdc_error: _,
                    reason: _
                }
            ) {
                self.0.store(true, Ordering::SeqCst);
            }
            Ok(())
        }
    }

    /// A refresh that fails is reported through the client's trace guard.
    ///
    /// An operator can then observe a renewal that never succeeds; the task keeps retrying. The
    /// refresh of a cache-only client whose primary TGT is unusable fails with no credential to
    /// log in with, an error no exchange of the client traces.
    #[test]
    fn a_failing_renewal_is_traced() -> Result<(), TestError> {
        Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()?
            .block_on(async {
                // Given a client without credentials, an unusable primary and a trace sink.
                let failed = Arc::new(AtomicBool::new(false));
                let guard = Guard::new(NoteFailure(Arc::clone(&failed)), Options::new());
                let client = Arc::new(Mutex::new(
                    Tokio::from_tgt_session(Config::new(), KdcProtocol::Tcp, invalid_tgt()?)
                        .with_trace(guard),
                ));
                // When the renewal task's refresh fails.
                let renewal = Tokio::spawn_auto_renewal(Arc::clone(&client));
                let wall_start = WallInstant::now();
                while !failed.load(Ordering::SeqCst) {
                    if wall_start.elapsed() >= Duration::from_secs(5) {
                        return Err("the failed refresh was not traced".into());
                    }
                    yield_now().await;
                }
                // Then the failure was traced, and the task is still retrying.
                assert!(!renewal.is_finished());
                drop(renewal);
                Ok(())
            })
    }

    /// The background scheduler immediately starts AS acquisition for INVALID TGTs.
    #[test]
    fn invalid_primary_starts_acquisition_with_time_paused() -> Result<(), TestError> {
        assert_immediate_acquisition(&invalid_tgt()?)
    }

    /// The background scheduler immediately starts AS acquisition for future TGTs.
    #[test]
    fn future_primary_starts_acquisition_with_time_paused() -> Result<(), TestError> {
        assert_immediate_acquisition(&future_tgt()?)
    }
}
