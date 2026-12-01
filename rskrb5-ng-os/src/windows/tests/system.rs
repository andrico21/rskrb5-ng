//! Read-only LSA calls.
//!
//! They query the runner's own logon session, so they run in every Windows
//! test job.

use rskrb5_ng::ccache::Principal;

use super::{REALM, credential};
use crate::{
    error::Platform,
    lsa_wire::CacheInfo,
    windows::{Lsa as _, lsa::System},
};

/// A cache-only retrieval of a ticket the session does not hold is the
/// LSA's failure, not an empty answer.
#[test]
fn an_absent_ticket_is_an_lsa_failure() -> Result<(), Platform> {
    // Given the identity of a ticket for a server no one asked for.
    let mut absent = credential(&[1; 32], 1000);
    absent.set_server(Principal::new(
        REALM,
        2,
        vec!["HTTP".to_owned(), "absent.rskrb5-ng.test".to_owned()],
    ));
    // When the session's cache is listed and its LSA is asked for the ticket
    // from its cache only.
    let _listed: Vec<CacheInfo> = System.entries()?;
    let retrieved = System.retrieve(&CacheInfo::of(&absent));
    // Then the call reports the Kerberos package's failure status.
    assert!(
        matches!(
            retrieved,
            Err(Platform::Lsa {
                status: _,
                sub_status: _
            })
        ),
        "{retrieved:?}"
    );
    Ok(())
}
