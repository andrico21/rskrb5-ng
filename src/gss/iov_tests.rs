//! The integrity tag of IOV tokens ([`super::keyed`]).

use super::{Error, Hmac, Sha1, keyed};

/// A tag verifies only whole: the right tag does, and so does no shorter prefix of it.
#[test]
fn a_truncated_tag_is_refused() -> Result<(), Error> {
    let key = [7_u8; 20];
    let parts: [&[u8]; 1] = [b"message"];
    let tag = keyed::<Hmac<Sha1>>(&key, &parts, 12, None)?;
    assert_eq!(tag.len(), 12);
    let whole = keyed::<Hmac<Sha1>>(&key, &parts, 12, Some(&tag))?;
    assert!(whole.is_empty(), "a verification returns no tag");
    for cut in 1..tag.len() {
        let prefix = tag.get(..cut).ok_or(Error::BadSignature)?;
        let verified = keyed::<Hmac<Sha1>>(&key, &parts, 12, Some(prefix));
        assert!(
            matches!(verified, Err(Error::BadSignature)),
            "a prefix of {cut} bytes was accepted"
        );
    }
    Ok(())
}
