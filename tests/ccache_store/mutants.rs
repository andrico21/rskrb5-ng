//! Survivor-driven store tests (todo 29): exact store names and types, the
//! DIR primary-line boundary, the FILE and MEMORY edge cases.

/// Store mutation-survivor tests.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    extern crate alloc;

    use alloc::sync::Arc;
    use core::error;
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    #[cfg(unix)]
    use std::path::Path;
    use std::{
        env, fs, io,
        path::PathBuf,
        process,
        sync::Mutex,
        time::{SystemTime, UNIX_EPOCH},
    };

    use rskrb5_ng::{
        ccache::{
            CCache, Credential, CredentialTimes, EncryptionKey, HeaderField, Principal,
            dir_store::DirStore,
            file_store::{self, FileStore},
            in_memory::MemoryStore,
            keyring::Keyring,
            selection,
            stores::{CacheCollection as _, CacheVersion, CredentialStore as _},
        },
        config::Config,
        error::Ccache as Error,
        extensions::{
            CacheSelector, Extension, ProviderError, Registry, Selection, SelectionRequest,
        },
    };

    /// A selector that records every server it is asked about and declines.
    struct Recorder(Arc<Mutex<Vec<Principal>>>);

    impl CacheSelector for Recorder {
        fn id(&self) -> &'static str {
            "recorder"
        }

        fn choose(&self, request: &SelectionRequest<'_>) -> Result<Selection, ProviderError> {
            self.0
                .lock()
                .map_err(|_poisoned| ProviderError::from("poisoned"))?
                .push(request.server.clone());
            Ok(Selection::NoHandle)
        }
    }

    /// Error type of the `Result`-returning tests.
    type TestError = Box<dyn error::Error>;

    /// A fresh scratch directory.
    fn scratch(label: &str) -> Result<PathBuf, TestError> {
        let directory = env::temp_dir().join(format!(
            "ccache-mut-{label}-{}-{}",
            process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(&directory)?;
        Ok(directory)
    }

    /// A principal of `realm`.
    fn principal(name: &str, realm: &str) -> Principal {
        Principal::new(realm, 1, vec![name.to_owned()])
    }

    /// A credential of `client` for the service `server` of `realm`.
    fn credential(client: &Principal, server: &str, realm: &str) -> Credential {
        let mut times = CredentialTimes::default();
        times.auth_time = 1;
        times.end_time = 2_000_000_000;
        Credential::new(
            client.clone(),
            Principal::new(realm, 2, vec![server.to_owned(), realm.to_owned()]),
            EncryptionKey::new(18, vec![7; 32]),
            times,
            [0x40, 0, 0, 0],
            vec![7; 24].into(),
        )
    }

    /// The server principal of [`credential`].
    fn server(name: &str, realm: &str) -> Principal {
        Principal::new(realm, 2, vec![name.to_owned(), realm.to_owned()])
    }

    /// Every built-in store reports its MIT cache type name.
    #[test]
    fn stores_report_their_cache_type() {
        assert_eq!(FileStore::default().cache_type(), "FILE");
        assert_eq!(DirStore::default().cache_type(), "DIR");
        assert_eq!(MemoryStore::new().cache_type(), "MEMORY");
        assert_eq!(Keyring::new().cache_type(), "KEYRING");
    }

    /// Switching to version 4 keeps the header; every older version clears it.
    #[test]
    fn set_version_clears_the_header_below_version_four() -> Result<(), TestError> {
        let client = principal("alice", "A.TEST");
        for (number, kept) in [
            (4_i32, true),
            (3_i32, false),
            (2_i32, false),
            (1_i32, false),
        ] {
            let mut cache = CCache::new(client.clone());
            cache
                .header_mut()
                .fields
                .push(HeaderField::new(1, vec![0; 8])?);
            cache.set_version(CacheVersion::new(number)?);
            assert_eq!(
                cache.header().fields.len(),
                usize::from(kept),
                "version {number}"
            );
        }
        Ok(())
    }

    /// A DIR collection names itself `DIR:<directory>`.
    #[test]
    fn dir_collection_name_is_the_prefixed_directory() -> Result<(), TestError> {
        let directory = scratch("dir-name")?;
        let residual = directory.join("collection");
        let collection = DirStore::default().collection(&residual.to_string_lossy())?;
        assert_eq!(collection.name(), format!("DIR:{}", residual.display()));
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A FILE collection names itself by its one cache.
    #[test]
    fn file_collection_name_is_the_cache_name() -> Result<(), TestError> {
        let directory = scratch("file-name")?;
        let path = directory.join("cache");
        let collection =
            file_store::collection(&format!("FILE:{}", path.display()), CacheVersion::V4)?;
        let cache = file_store::resolve(&format!("FILE:{}", path.display()), CacheVersion::V4)?;
        assert_ne!(collection.name(), "");
        assert_eq!(collection.name(), cache.name());
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A file of zero bytes is an uninitialized cache, not a parse error.
    #[test]
    fn empty_cache_file_is_not_initialized() -> Result<(), TestError> {
        let directory = scratch("empty-file")?;
        let path = directory.join("cache");
        let cache = FileStore::default().resolve(&path.to_string_lossy())?;
        cache.initialize(&principal("alice", "A.TEST"))?;
        fs::write(&path, b"")?;
        assert!(matches!(
            cache.load(),
            Err(Error::CacheNotFound { name: _ })
        ));
        assert!(matches!(
            cache.store(credential(&principal("alice", "A.TEST"), "x", "A.TEST")),
            Err(Error::CacheNotFound { name: _ })
        ));
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// Removing a server drops exactly its credentials and reports the count.
    #[test]
    fn remove_drops_only_the_named_server() -> Result<(), TestError> {
        let directory = scratch("remove")?;
        let path = directory.join("cache");
        let cache = FileStore::default().resolve(&path.to_string_lossy())?;
        let alice = principal("alice", "A.TEST");
        cache.initialize(&alice)?;
        // Same realm with another name, another realm with the same name, the target.
        cache.store(credential(&alice, "other", "A.TEST"))?;
        cache.store(credential(&alice, "target", "B.TEST"))?;
        cache.store(credential(&alice, "target", "A.TEST"))?;
        // The same components in another realm: only the realm differs.
        let other_realm = Credential::new(
            principal("alice", "A.TEST"),
            Principal::new("B.TEST", 2, vec!["target".to_owned(), "A.TEST".to_owned()]),
            EncryptionKey::new(18, vec![8; 32]),
            CredentialTimes::default(),
            [0x40, 0, 0, 0],
            vec![8; 24].into(),
        );
        cache.store(other_realm)?;
        assert_eq!(cache.remove(&server("absent", "A.TEST"))?, 0);
        assert_eq!(cache.load()?.entries().len(), 4);
        assert_eq!(cache.remove(&server("target", "A.TEST"))?, 1);
        let left = cache.load()?;
        let mut names: Vec<(String, String)> = left
            .entries()
            .iter()
            .map(|entry| {
                (
                    entry.server().realm.clone(),
                    entry.server().components.join("/"),
                )
            })
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                ("A.TEST".to_owned(), "other/A.TEST".to_owned()),
                ("B.TEST".to_owned(), "target/A.TEST".to_owned()),
                ("B.TEST".to_owned(), "target/B.TEST".to_owned()),
            ]
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// Resolving distinct names keeps one table entry per name.
    #[test]
    fn memory_resolve_registers_each_name_once() -> Result<(), TestError> {
        let store = MemoryStore::new();
        drop(store.resolve("a")?);
        drop(store.resolve("b")?);
        drop(store.resolve("a")?);
        let mut names: Vec<String> = store.caches()?.map(|cache| cache.name()).collect();
        names.sort();
        assert_eq!(names, ["MEMORY:a", "MEMORY:b"]);
        assert_eq!(store.name(), "MEMORY:");
        Ok(())
    }

    /// A MEMORY collection accepts a cache it holds and refuses a destroyed one.
    #[test]
    fn memory_switch_requires_a_live_table_entry() -> Result<(), TestError> {
        let store = MemoryStore::new();
        let alice = principal("alice", "A.TEST");
        let lone = store.resolve("lone")?;
        store.switch(lone.as_ref())?;
        let gone = store.resolve("gone")?;
        gone.initialize(&alice)?;
        lone.initialize(&alice)?;
        gone.destroy()?;
        assert!(matches!(
            store.switch(gone.as_ref()),
            Err(Error::OutsideCollection {
                name: _,
                collection: _
            })
        ));
        Ok(())
    }

    /// Destroying removes exactly the named initialized cache and its primary mark.
    #[test]
    fn memory_destroy_targets_the_named_initialized_cache() -> Result<(), TestError> {
        let store = MemoryStore::new();
        let alice = principal("alice", "A.TEST");
        let (first, second, third, empty) = (
            store.resolve("a")?,
            store.resolve("b")?,
            store.resolve("c")?,
            store.resolve("empty")?,
        );
        for cache in [&first, &second, &third] {
            cache.initialize(&alice)?;
        }
        // An uninitialized cache cannot be destroyed, and nothing else goes.
        assert!(matches!(
            empty.destroy(),
            Err(Error::CacheNotFound { name: _ })
        ));
        assert_eq!(store.caches()?.count(), 4);
        // Destroying a cache that is not primary keeps the primary pointer.
        store.switch(third.as_ref())?;
        first.destroy()?;
        assert_eq!(store.primary()?.name(), "MEMORY:c");
        let mut names: Vec<String> = store.caches()?.map(|cache| cache.name()).collect();
        names.sort();
        assert_eq!(names, ["MEMORY:b", "MEMORY:c", "MEMORY:empty"]);
        // Destroying the primary clears it: the first table entry takes over.
        third.destroy()?;
        assert_eq!(store.primary()?.name(), "MEMORY:b");
        Ok(())
    }

    /// A DIR `switch` accepts a 62-character file name and refuses 63.
    #[test]
    fn dir_switch_limits_the_primary_line_to_63_bytes() -> Result<(), TestError> {
        let directory = scratch("dir-limit")?;
        let residual = directory.join("collection");
        let store = DirStore::default();
        let collection = store.collection(&residual.to_string_lossy())?;
        let alice = principal("alice", "A.TEST");
        let fits = format!("tkt{}", "a".repeat(59));
        let long = format!("tkt{}", "a".repeat(60));
        for (file, accepted) in [(fits, true), (long, false)] {
            let cache = store.resolve(&format!(":{}", residual.join(&file).display()))?;
            cache.initialize(&alice)?;
            let result = collection.switch(cache.as_ref());
            assert_eq!(result.is_ok(), accepted, "{} characters", file.len());
        }
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A `primary` line holds at most 62 name bytes before its newline.
    #[test]
    fn dir_primary_line_boundary() -> Result<(), TestError> {
        let directory = scratch("dir-line")?;
        let residual = directory.join("collection");
        let collection = DirStore::default().collection(&residual.to_string_lossy())?;
        let fits = format!("tkt{}", "b".repeat(59));
        fs::write(residual.join("primary"), format!("{fits}\n"))?;
        assert_eq!(
            collection.primary()?.name(),
            format!("DIR::{}", residual.join(&fits).display())
        );
        let long = format!("tkt{}", "b".repeat(60));
        fs::write(residual.join("primary"), format!("{long}\n"))?;
        assert!(matches!(collection.primary(), Err(Error::InvalidCacheName)));
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A collection directory that cannot be inspected is an error, not a
    /// directory to create: a self-referential link names no directory.
    #[cfg(unix)]
    #[test]
    fn dir_collection_does_not_create_over_an_unreadable_path() -> Result<(), TestError> {
        let directory = scratch("dir-loop")?;
        let looped: &Path = &directory.join("loop");
        symlink(looped, looped)?;
        let result = DirStore::default().collection(&looped.to_string_lossy());
        assert!(
            matches!(&result, Err(Error::Io(error)) if error.kind() != io::ErrorKind::AlreadyExists),
            "{result:?}"
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A primary pointer that cannot be opened is an error, not an absent one.
    #[cfg(unix)]
    #[test]
    fn dir_primary_pointer_open_error_is_not_absence() -> Result<(), TestError> {
        let directory = scratch("dir-denied")?;
        let collection = directory.join("collection");
        fs::create_dir_all(&collection)?;
        let pointer = collection.join("primary");
        fs::write(&pointer, b"tkt\n")?;
        fs::set_permissions(&pointer, fs::Permissions::from_mode(0o000))?;
        let readable = fs::File::open(&pointer).is_ok();
        if readable {
            // The process may read any file (superuser): the open cannot fail.
            fs::remove_dir_all(directory)?;
            return Ok(());
        }
        let result = DirStore::default()
            .collection(&collection.to_string_lossy())?
            .primary();
        assert!(
            matches!(&result, Err(Error::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied),
            "{:?}",
            result.err()
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// A unique cache in a vanished directory reports the creation error.
    #[test]
    fn dir_new_unique_reports_the_creation_error() -> Result<(), TestError> {
        let directory = scratch("dir-vanished")?;
        let residual = directory.join("collection");
        let collection = DirStore::default().collection(&residual.to_string_lossy())?;
        fs::remove_dir_all(&residual)?;
        let result = collection.new_unique();
        assert!(
            matches!(&result, Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound),
            "{:?}",
            result.err()
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// Only a host-based name with an empty realm is moved to the fallback realm.
    #[test]
    fn selection_rewrites_only_realmless_host_based_servers() -> Result<(), TestError> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut registry = Registry::new();
        registry.register(Extension::CacheSelector(Arc::new(Recorder(Arc::clone(
            &seen,
        )))))?;
        let config = Config::parse("[libdefaults]\n default_realm = DEF.TEST\n")?;
        let store = MemoryStore::new();
        store
            .resolve("one")?
            .initialize(&principal("alice", "A.TEST"))?;
        let host = |realm: &str, name_type: i32| {
            Principal::new(
                realm,
                name_type,
                vec!["host".to_owned(), "a.example.com".to_owned()],
            )
        };
        for (asked, realm) in [
            (host("", 3_i32), "DEF.TEST"),
            (host("", 1_i32), ""),
            (host("X.TEST", 3_i32), "X.TEST"),
        ] {
            seen.lock().map_err(|_poisoned| "poisoned")?.clear();
            let chosen = selection::select_cache(&registry, &config, &store, &asked)?;
            assert!(matches!(chosen, selection::Selected::NotFound));
            let asked_about = seen.lock().map_err(|_poisoned| "poisoned")?;
            assert_eq!(asked_about.len(), 1);
            assert_eq!(
                asked_about.first().map(|server| server.realm.as_str()),
                Some(realm)
            );
        }
        Ok(())
    }

    /// A cache file that cannot be opened is an error, not an absent cache; a missing
    /// directory is the creation error, not a name taken.
    #[cfg(unix)]
    #[test]
    fn file_open_failures_are_reported_as_they_are() -> Result<(), TestError> {
        let directory = scratch("open-failures")?;
        let path = directory.join("cache");
        let cache = FileStore::default().resolve(&path.to_string_lossy())?;
        cache.initialize(&principal("alice", "A.TEST"))?;
        // Neither readable nor writable: skipped when the process may open it anyway.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000))?;
        if fs::File::open(&path).is_err() {
            let load = cache.load();
            assert!(
                matches!(&load, Err(Error::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied),
                "{:?}",
                load.err()
            );
        }
        // Readable only: a write is refused with the open error, whatever the retry count.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400))?;
        if fs::OpenOptions::new().write(true).open(&path).is_err() {
            let write = cache.initialize(&principal("bob", "A.TEST"));
            assert!(
                matches!(&write, Err(Error::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied),
                "{:?}",
                write.err()
            );
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        // A directory that does not exist: the creation error itself.
        let orphan = FileStore::default()
            .resolve(&directory.join("absent").join("cache").to_string_lossy())?;
        let created = orphan.initialize(&principal("alice", "A.TEST"));
        assert!(
            matches!(&created, Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound),
            "{:?}",
            created.err()
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// Destroying a cache overwrites its contents with zeros before the name goes.
    #[test]
    fn destroy_wipes_the_file_before_removing_it() -> Result<(), TestError> {
        let directory = scratch("wipe")?;
        let path = directory.join("cache");
        let link = directory.join("kept");
        let cache = FileStore::default().resolve(&path.to_string_lossy())?;
        let alice = principal("alice", "A.TEST");
        cache.initialize(&alice)?;
        cache.store(credential(&alice, "krbtgt", "A.TEST"))?;
        let length = fs::metadata(&path)?.len();
        assert!(length > 0);
        fs::hard_link(&path, &link)?;
        cache.destroy()?;
        assert!(!path.exists());
        let left = fs::read(&link)?;
        assert_eq!(u64::try_from(left.len())?, length);
        assert!(
            left.iter().all(|byte| *byte == 0),
            "the contents were not wiped"
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }
}
