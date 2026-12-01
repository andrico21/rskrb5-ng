//! `locked::wipe`: destroying a `FILE:` credential cache overwrites it first.

use std::{env, fs, process};

use rskrb5_ng::{
    ccache::{Principal, file_store, stores::CacheVersion},
    error::Ccache as Error,
};

use super::bounded::bounded;
use crate::context::TestError;

/// A cache is destroyed: its file is gone and the call returns.
///
/// The overwrite counts the bytes left down to zero; a loop that never reaches
/// zero would write nothing for ever.
#[test]
fn destroying_a_file_cache_removes_the_file() -> Result<(), TestError> {
    let directory = env::temp_dir().join(format!("rskrb5-hang-file-{}", process::id()));
    fs::create_dir_all(&directory)?;
    let path = directory.join("cache");
    let name = format!("FILE:{}", path.display());
    let gone = bounded("destroy", move || {
        let cache = file_store::resolve(&name, CacheVersion::V4)?;
        cache.initialize(&Principal::new("EXAMPLE.COM", 1, vec!["alice".to_owned()]))?;
        cache.destroy()?;
        Ok::<_, Error>(())
    })?;
    gone?;
    assert!(!path.exists());
    fs::remove_dir_all(&directory)?;
    Ok(())
}
