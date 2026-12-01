//! The bounds and branches of the RPC codec at their edges.
//!
//! Every `accept_stat`, a verifier of exactly `MAX_AUTH_BYTES`, an array of
//! exactly its maximum count, and the size an oversized record reports (RFC 5531
//! sections 8.2, 9 and 11; todo 29 mutation triage, lane B).

use rskrb5_ng::{
    error::{Kadm5, Rpc},
    kadm5::{ApiVersion, Procedure, Response},
    rpcsec_gss::{self, Outcome, Reply},
};

use super::{context::TestError, wire::Writer};

/// The kadm5 v4 API version on the wire (`admin.h:185-188`).
const V4: u32 = 0x1234_5704;

/// The most key-data entries a record may carry (`kadm5/wire.rs`).
const MAX_KEYS: u32 = 4096;

/// An accepted reply with `accept_stat` `status` and `tail` after it.
fn accepted(status: u32, verifier: &[u8], tail: &[u8]) -> Vec<u8> {
    Writer::new()
        .u32(5)
        .u32(1)
        .u32(0)
        .u32(6)
        .opaque(verifier)
        .u32(status)
        .raw(tail)
        .finish()
}

/// Each `accept_stat` but success is its own outcome.
#[test]
fn every_accept_status_has_its_outcome() -> Result<(), TestError> {
    let versions = Writer::new().u32(2).u32(3).finish();
    let cases = [
        (1, Outcome::ProgramUnavailable),
        (2, Outcome::ProgramMismatch { low: 2, high: 3 }),
        (3, Outcome::ProcedureUnavailable),
        (4, Outcome::GarbageArguments),
        (5, Outcome::SystemError),
    ];
    for (status, outcome) in cases {
        let tail: &[u8] = if status == 2 { &versions } else { &[] };
        let reply = Reply::decode(&accepted(status, b"mic", tail))?;
        assert_eq!(*reply.outcome(), outcome, "accept_stat {status}");
    }
    Ok(())
}

/// A verifier of exactly `MAX_AUTH_BYTES` (400) is accepted.
#[test]
fn verifier_of_the_maximum_size_is_accepted() -> Result<(), TestError> {
    let body = [7_u8; rpcsec_gss::MAX_AUTH_BYTES];
    let reply = Reply::decode(&accepted(0, &body, &[]))?;
    assert_eq!(
        reply.verifier().map(|verifier| verifier.body().len()),
        Some(400)
    );
    Ok(())
}

/// An oversized record reports the length its header announced.
#[test]
fn oversized_record_reports_the_announced_length() -> Result<(), TestError> {
    let announced = u32::try_from(rpcsec_gss::MAX_RECORD_SIZE)? + 1;
    let header = (announced | 0x8000_0000).to_be_bytes();
    let result = rpcsec_gss::decode_record(&header);
    assert!(
        matches!(
            result,
            Err(Rpc::RecordTooLarge {
                maximum: 0x0100_0000,
                actual: 0x0100_0001
            })
        ),
        "{result:?}"
    );
    Ok(())
}

/// A `gprinc_ret` whose record carries `keys` version 1 key-data entries.
fn principal_with_keys(keys: u32) -> Result<Vec<u8>, TestError> {
    let mut record = Writer::new()
        .u32(V4)
        .u32(0)
        .nullstring(Some("alice@EXAMPLE.COM"))
        .raw(&[0; 16])
        .u32(1)
        .raw(&[0; 16])
        .u32(0)
        .raw(&[0; 20])
        .i32(i32::try_from(keys)?)
        .i32(0)
        .u32(1)
        .u32(keys);
    for _ in 0..keys {
        record = record.i32(1).u32(2).i32(18);
    }
    Ok(record.finish())
}

/// A record may carry exactly the maximum number of keys, not one more.
#[test]
fn key_data_count_is_bounded_at_its_maximum() -> Result<(), TestError> {
    // Given a record with the maximum count, When decoded, Then every key is read.
    let bytes = principal_with_keys(MAX_KEYS)?;
    let Response::Principal(record) =
        Response::decode(Procedure::GetPrincipal, ApiVersion::V4, &bytes)?
    else {
        return Err("a principal record".into());
    };
    assert_eq!(record.key_data().len(), 4096);
    // Given one key more, When decoded, Then the count is refused as too large.
    let one_more = principal_with_keys(MAX_KEYS + 1)?;
    let result = Response::decode(Procedure::GetPrincipal, ApiVersion::V4, &one_more);
    assert!(
        matches!(
            result,
            Err(Kadm5::TooLarge {
                field: _,
                maximum: 4096,
                actual: 4097
            })
        ),
        "{result:?}"
    );
    Ok(())
}
