use super::*;

/// Ccache conversion failures preserve the caller's complete destination.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use std::{fs, io::Write as _, sync::mpsc, thread};

    use rskrb5_ng::error::Ccache;

    use super::*;

    /// Cache updates create missing files but retain an existing directory on read failure.
    #[test]
    fn file_update_distinguishes_missing_from_unreadable() -> Result<(), TestError> {
        let client =
            Tokio::from_tgt_session(Config::new(), KdcProtocol::Tcp, sample_tgt_session()?);
        let path = temp_client_ccache_file("mutation-update")?;
        client.update_ccache_file(&path)?;
        let saved = ccache::CCache::load(&path);
        fs::remove_file(&path)?;
        assert_eq!(saved?, client.to_ccache()?);
        fs::create_dir_all(&path)?;
        let mut invalid = sample_tgt_session()?;
        invalid.set_end_time(
            UNIX_EPOCH
                .checked_sub(Duration::from_secs(1))
                .context("invalid cache timestamp")?,
        );
        let rejected = Tokio::from_tgt_session(Config::new(), KdcProtocol::Tcp, invalid)
            .update_ccache_file(&path);
        let retained = path.is_dir();
        if retained {
            fs::remove_dir(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
        assert!(
            matches!(rejected, Err(Error::CCache(Ccache::Io(_)))),
            "read errors precede cache conversion errors"
        );
        assert!(retained, "failed update must preserve the directory");
        Ok(())
    }

    /// A write-back waits for the exclusive cache lock and keeps what another writer stored.
    #[test]
    fn update_waits_for_the_cache_lock() -> Result<(), TestError> {
        // Given: a cache file that another writer holds locked and is rewriting.
        let client =
            Tokio::from_tgt_session(Config::new(), KdcProtocol::Tcp, sample_tgt_session()?);
        let path = temp_client_ccache_file("update-lock")?;
        client.update_ccache_file(&path)?;
        let mut foreign = sample_tgt_session()?.to_ccache_credential()?;
        foreign.set_client(ccache::Principal::new(
            "OTHER.REALM",
            1,
            vec!["other".to_owned()],
        ));
        let mut stored = ccache::CCache::new(foreign.client().clone());
        stored.credentials_mut().push(foreign);
        let mut holder = fs::OpenOptions::new().read(true).write(true).open(&path)?;
        holder.lock()?;

        // When: the client writes back on another thread while the lock is held.
        let (done, finished) = mpsc::channel();
        let worker_path = path.clone();
        let worker = thread::spawn(move || done.send(client.update_ccache_file(&worker_path)));
        let waited = finished.recv_timeout(Duration::from_millis(200));
        holder.set_len(0)?;
        holder.write_all(&stored.to_bytes()?)?;
        holder.unlock()?;
        let outcome = finished.recv_timeout(Duration::from_secs(10));
        let joined = worker.join();
        let saved = ccache::CCache::load(&path);
        fs::remove_file(&path)?;

        // Then: the write-back waited, then merged into the other writer's contents.
        assert!(
            matches!(waited, Err(mpsc::RecvTimeoutError::Timeout)),
            "the write-back must wait for the lock"
        );
        assert!(matches!(outcome, Ok(Ok(()))), "the write-back completes");
        assert!(joined.is_ok(), "the writer thread does not panic");
        let merged = saved?;
        let clients: Vec<&str> = merged
            .credentials()
            .iter()
            .map(|credential| credential.client().realm.as_str())
            .collect();
        assert!(
            clients.contains(&"OTHER.REALM"),
            "the other writer's credential survives"
        );
        assert!(
            clients.contains(&"TEST.GOKRB5"),
            "the client's credential is stored"
        );
        Ok(())
    }

    /// Invalid session timestamps cannot partially replace an existing cache.
    #[test]
    fn ccache_update_preserves_destination_when_conversion_fails() -> Result<(), TestError> {
        // Given: existing client, metadata and unrelated entries with another default principal.
        let tgt = sample_tgt_session()?;
        let old_ticket = tgt.to_ccache_credential()?;
        let mut unrelated = old_ticket.clone();
        unrelated.set_client(ccache::Principal::new(
            "OTHER.REALM",
            1,
            vec!["other".to_owned()],
        ));
        let mut metadata = old_ticket.clone();
        metadata.set_server(ccache::Principal::new(
            "X-CACHECONF:",
            0,
            vec!["krb5_ccache_conf_data".to_owned(), "fast_avail".to_owned()],
        ));
        let mut destination = ccache::CCache::new(unrelated.client().clone());
        destination
            .credentials_mut()
            .extend([old_ticket, metadata, unrelated]);
        let original = destination.clone();
        let original_bytes = destination.to_bytes()?;
        let invalid_times = [
            UNIX_EPOCH
                .checked_sub(Duration::from_secs(1))
                .context("pre-epoch time")?,
            UNIX_EPOCH
                .checked_add(Duration::from_secs(u64::from(u32::MAX).saturating_add(1)))
                .context("overflow time")?,
            tgt.end_time()
                .checked_add(Duration::from_millis(500))
                .context("fractional time")?,
        ];
        for end_time in invalid_times {
            let mut invalid = tgt.clone();
            invalid.set_end_time(end_time);
            let client = Tokio::from_tgt_session(Config::new(), KdcProtocol::Tcp, invalid);

            // When: conversion fails before a replacement can be committed.
            let failure = client
                .update_ccache(&mut destination)
                .err()
                .context("conversion fails")?;

            // Then: both the value and serialized form remain unchanged.
            assert!(matches!(failure, Error::TimeOverflow));
            assert_eq!(destination, original);
            assert_eq!(destination.to_bytes()?, original_bytes);
        }
        Ok(())
    }
}
