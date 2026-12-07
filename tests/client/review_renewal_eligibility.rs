use super::*;

/// Ineligible cached credentials never trigger renewal traffic.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use rasn::der;
    use rskrb5_ng::{client::AsRepSession, kdc_rep::decrypt_tgs_rep_enc_part};

    use super::*;

    /// Invalid flag and time combinations with a future renewal horizon.
    fn ineligible_sessions() -> Result<Vec<AsRepSession>, TestError> {
        let current = current_tgt_session(1, 60)?;
        let mut missing_flag = current.clone();
        missing_flag.set_ticket_flags(
            (u32::from_be_bytes(current.ticket_flags()) & !KDC_OPTION_RENEWABLE).to_be_bytes(),
        );
        let mut future = current.clone();
        future.set_start_time(
            current
                .end_time()
                .checked_sub(Duration::from_mins(30))
                .context("future start")?,
        );
        let expired = current_tgt_session(120, 0)?;
        let mut invalid = current;
        invalid.set_ticket_flags(
            (u32::from_be_bytes(invalid.ticket_flags()) | 0x0100_0000).to_be_bytes(),
        );
        Ok(vec![missing_flag, future, expired, invalid])
    }

    /// Explicit renewal must reject metadata locally, not merely fail at an absent KDC.
    #[test]
    fn explicit_renewal_rejects_ineligible_sessions_before_transport() -> Result<(), TestError> {
        let mut transport_attempted = Vec::new();
        for session in ineligible_sessions()? {
            // Given: a cached session and DNS disabled with no KDC endpoints.
            let mut client =
                Tokio::from_tgt_session(config_without_kdcs()?, KdcProtocol::Tcp, session);
            // When: explicit renewal is requested.
            let error = runtime()?
                .block_on(client.renew_tgt())
                .err()
                .context("renewal rejected")?;
            // Then: no transport-discovery error may be reached.
            transport_attempted.push(!matches!(error, Error::TicketNotRenewable));
        }
        assert_eq!(transport_attempted, [false; 4]);
        Ok(())
    }

    /// A renewable TGT whose `renew_till` precedes its `end_time` is renewed, as the KDC does.
    #[test]
    fn renewal_is_attempted_when_renew_till_precedes_end_time() -> Result<(), TestError> {
        runtime()?.block_on(async {
            // Given: a valid renewable TGT whose renewal horizon is 30 minutes before its end.
            let mut tgt = current_tgt_session(1, 60)?;
            let renew_till = tgt
                .end_time()
                .checked_sub(Duration::from_mins(30))
                .context("short horizon")?;
            let renew_seconds = renew_till.duration_since(UNIX_EPOCH)?.as_secs();
            tgt.set_renew_till(Some(renew_till));
            let session_key = tgt.session_key().clone();
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .context("bind local KDC listener")?;
            let addr = listener.local_addr().context("local listener address")?;
            let mut client = Tokio::from_tgt_session(
                config_with_kdc_server(&addr.to_string())?,
                KdcProtocol::Tcp,
                tgt.clone(),
            );
            // And: a KDC that answers one TGS-REQ with a renewal ending at the horizon.
            let task = tokio::spawn(async move {
                let (request, mut socket) = read_tcp_kdc_request(&listener).await?;
                let decoded: rasn_kerberos::TgsReq =
                    der::decode(&request).context("TGS-REQ decodes")?;
                let renewal =
                    u32::from_be_bytes(decoded.0.req_body.kdc_options.0.as_raw_slice().try_into()?)
                        & KDC_OPTION_RENEW;
                let built = built_tgs_request_from_der(decoded, &request)?;
                let mut reply: rasn_kerberos::TgsRep =
                    der::decode(&synthetic_tgs_rep(&built, built.nonce(), &session_key)?)?;
                let mut part = decrypt_tgs_rep_enc_part(&reply, &session_key)?;
                let auth_seconds = tgt.auth_time().duration_since(UNIX_EPOCH)?.as_secs();
                let now_seconds = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                part.auth_time = kerberos_time(auth_seconds)?;
                part.start_time = Some(kerberos_time(now_seconds)?);
                part.end_time = kerberos_time(renew_seconds)?;
                part.renew_till = Some(kerberos_time(renew_seconds)?);
                reply.0.enc_part.cipher = encrypt_message(
                    &session_key,
                    &der::encode(&rasn_kerberos::EncTgsRepPart(part))?,
                    TGS_REP_ENCPART_SESSION_KEY_USAGE,
                    TGS_REP_CONFOUNDER,
                )?
                .into();
                write_tcp_kdc_response(&mut socket, &der::encode(&reply)?).await?;
                Ok::<u32, TestError>(renewal)
            });
            // When: explicit renewal is requested.
            let renewed = client
                .renew_tgt()
                .await
                .context("a renewable TGT with a shorter horizon renews")?
                .clone();
            // Then: the KDC saw one renewal request and the cache holds its answer.
            assert_eq!(task.await.context("KDC task finishes")??, KDC_OPTION_RENEW);
            assert_eq!(renewed.end_time(), timestamp(renew_seconds)?);
            Ok::<(), TestError>(())
        })
    }

    /// Pruning removes expired and future tickets even if `renew_till` is in the future.
    #[test]
    fn pruning_drops_expired_and_future_renewable_sessions() -> Result<(), TestError> {
        let mut removed = Vec::new();
        for mut session in [current_tgt_session(120, 0)?, current_tgt_session(1, 60)?] {
            if session.end_time() > SystemTime::now() {
                session.set_start_time(
                    session
                        .end_time()
                        .checked_sub(Duration::from_mins(30))
                        .context("future start")?,
                );
            }
            let mut client = Tokio::from_tgt_session(Config::new(), KdcProtocol::Tcp, session);
            let pruned = client.prune_unusable_sessions();
            removed.push((pruned.primary_tgt, pruned.tgt_sessions));
        }
        assert_eq!(removed, [(true, 1_usize), (true, 1_usize)]);
        Ok(())
    }

    /// A due but unflagged primary is reused by cache-only callers without renewal.
    #[test]
    fn due_unflagged_primary_does_not_attempt_renewal() -> Result<(), TestError> {
        let mut session = current_tgt_session(55, 5)?;
        session.set_ticket_flags(
            (u32::from_be_bytes(session.ticket_flags()) & !KDC_OPTION_RENEWABLE).to_be_bytes(),
        );
        let mut client =
            Tokio::from_tgt_session(config_without_kdcs()?, KdcProtocol::Tcp, session.clone());
        let refreshed = runtime()?.block_on(client.refresh_tgt_if_needed())?;
        assert_eq!(refreshed, &session);
        Ok(())
    }
}
