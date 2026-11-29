//! Survivor-driven keytab store tests (todo 29): the highest-kvno lookup and
//! the removal predicate must key on realm, components, kvno and enctype.

/// Keytab store mutation-survivor tests.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error;
    use std::{
        env, fs,
        path::PathBuf,
        process,
        time::{SystemTime, UNIX_EPOCH},
    };

    use rskrb5_ng::keytab::{
        EncryptionKey, Entry, Principal,
        stores::{self, KeyStore},
    };

    /// Error type of the `Result`-returning tests.
    type TestError = Box<dyn error::Error>;

    /// An entry of `principal` with `kvno` and `etype`.
    fn entry(principal: &Principal, kvno: u32, etype: i32) -> Entry {
        Entry::new(
            principal.clone(),
            1,
            0,
            EncryptionKey::new(etype, vec![0x11; 32]),
            kvno,
        )
    }

    /// A fresh file keytab in a scratch directory holding the four entries of
    /// [`fill`]; the directory is returned for removal.
    fn file_keytab(label: &str) -> Result<(PathBuf, Box<dyn KeyStore>), TestError> {
        let directory = env::temp_dir().join(format!(
            "keytab-mut-{label}-{}-{}",
            process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(&directory)?;
        let store = stores::resolve(&directory.join("keytab").to_string_lossy())?;
        Ok((directory, store))
    }

    /// The principals of the fixture: the target, a sibling name in its realm
    /// and the target name in another realm.
    fn principals() -> (Principal, Principal, Principal) {
        (
            Principal::new("A.TEST", 1, ["alice"]),
            Principal::new("A.TEST", 1, ["bob"]),
            Principal::new("B.TEST", 1, ["alice"]),
        )
    }

    /// A kvno of 0 picks the highest kvno of exactly the named principal and enctype.
    #[test]
    fn zero_kvno_takes_the_highest_kvno_of_the_named_key() -> Result<(), TestError> {
        let (directory, store) = file_keytab("find")?;
        let (alice, bob, other_realm) = principals();
        store.add(entry(&alice, 5, 18))?;
        store.add(entry(&alice, 3, 17))?;
        store.add(entry(&alice, 9, 17))?;
        store.add(entry(&bob, 8, 18))?;
        store.add(entry(&other_realm, 7, 18))?;
        assert_eq!(store.find(&alice, 0, 18)?.1, 5);
        assert_eq!(store.find(&alice, 0, 17)?.1, 9);
        assert_eq!(store.find(&bob, 0, 18)?.1, 8);
        assert_eq!(store.find(&other_realm, 0, 18)?.1, 7);
        assert_eq!(
            store.name(),
            format!("FILE:{}", directory.join("keytab").display())
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    /// Removal drops only entries that match the principal, the kvno and the enctype.
    #[test]
    fn removal_matches_every_selector() -> Result<(), TestError> {
        let (directory, store) = file_keytab("remove")?;
        let (alice, bob, other_realm) = principals();
        let populate = || -> Result<(), TestError> {
            for held in [&alice, &bob, &other_realm] {
                store.add(entry(held, 1, 18))?;
                store.add(entry(held, 2, 18))?;
                store.add(entry(held, 2, 17))?;
            }
            Ok(())
        };
        populate()?;
        // A principal selects its own entries only.
        assert_eq!(store.remove(&alice, 0, None)?, 3);
        assert_eq!(store.load()?.entries().len(), 6);
        // A kvno narrows the match.
        assert_eq!(store.remove(&bob, 2, None)?, 2);
        assert_eq!(store.load()?.entries().len(), 4);
        // An enctype narrows it further, in the other realm and kvno 0.
        assert_eq!(store.remove(&other_realm, 0, Some(17_i32))?, 1);
        assert_eq!(store.load()?.entries().len(), 3);
        // Nothing matches an absent kvno or enctype.
        assert_eq!(store.remove(&other_realm, 7, None)?, 0);
        assert_eq!(store.remove(&other_realm, 0, Some(23_i32))?, 0);
        assert_eq!(store.load()?.entries().len(), 3);
        fs::remove_dir_all(directory)?;
        Ok(())
    }
}
