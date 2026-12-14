//! The key-derivation seeds of [`super`] are staged in blocks sized once.
//!
//! A seed holds key material: a block that a write outgrows would be freed with a prefix of it,
//! unerased, and the final capacity alone cannot show that.

use super::{Inputs, Kdf, derive, octetstring2key};
use crate::{
    capacity_observer_tests::{assert_never_reallocated, forget},
    client::principal::Principal,
    error::Pkinit as Error,
};

/// The enctypes of the seeds: the id, the seed length and the key length.
const ETYPES: [(i32, usize, usize); 4] = [(17, 16, 16), (18, 32, 32), (16, 21, 24), (23, 16, 16)];

/// The `octetstring2key` seed has room for its length and the last hash block, whatever the
/// enctype.
#[test]
fn the_octetstring2key_seed_is_never_reallocated() -> Result<(), Error> {
    for (etype, length, key_length) in ETYPES {
        forget();
        let key = octetstring2key(b"pkinit shared secret", etype)?;
        assert_eq!(key.value().len(), key_length);
        assert_never_reallocated(
            "pkinit octetstring2key seed",
            &format!("etype {etype}"),
            length + 20,
        );
    }
    Ok(())
}

/// The RFC 8636 seed has room for its length and the last hash block of the largest hash,
/// whatever the hash and the enctype.
#[test]
fn the_rfc8636_seed_is_never_reallocated() -> Result<(), Error> {
    let client = Principal::new("SU.SE".to_owned(), 1, vec!["lha".to_owned()]);
    let server = Principal::new(
        "SU.SE".to_owned(),
        1,
        vec!["krbtgt".to_owned(), "SU.SE".to_owned()],
    );
    for algorithm in [Kdf::Sha1, Kdf::Sha256, Kdf::Sha512] {
        for (etype, length, key_length) in ETYPES {
            forget();
            let key = derive(
                algorithm,
                &Inputs {
                    secret: &[0_u8; 256],
                    etype,
                    client: &client,
                    server: &server,
                    as_req: &[0xaa; 10],
                    pk_as_rep: &[0xbb; 9],
                },
            )?;
            assert_eq!(key.value().len(), key_length);
            assert_never_reallocated(
                "pkinit rfc8636 seed",
                &format!("{algorithm:?} etype {etype}"),
                length + 64,
            );
        }
    }
    Ok(())
}
