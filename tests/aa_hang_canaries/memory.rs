//! `MemoryStore::new_unique`: a fresh name for each new cache.

use rskrb5_ng::{
    ccache::{in_memory::MemoryStore, stores::CacheCollection as _},
    error::Ccache as Error,
};

use super::bounded::bounded;
use crate::context::TestError;

/// Two new caches of one store get two distinct sixteen-digit names.
#[test]
fn new_unique_reserves_distinct_names() -> Result<(), TestError> {
    let names = bounded("new_unique", || {
        let store = MemoryStore::new();
        let first = store.new_unique()?.name();
        let second = store.new_unique()?.name();
        Ok::<_, Error>((first, second))
    })??;
    for name in [&names.0, &names.1] {
        let digits = name.strip_prefix("MEMORY:").ok_or("the MEMORY: prefix")?;
        assert_eq!(digits.len(), 16, "{name}");
        assert!(
            digits.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{name}"
        );
    }
    assert_ne!(names.0, names.1);
    Ok(())
}
