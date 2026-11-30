//! Record fields, setter masks, mask algebra and the tagged-data and
//! key/salt array layouts (todo 29 mutation triage, lane B).
//!
//! Every value below differs from 0, 1 and -1 and from every other field,
//! so a getter that returned another field or a constant fails.

use rskrb5_ng::{
    client::{Password, principal::Principal},
    error::Kadm5,
    kadm5::{
        ApiVersion, KeyData, KeyOptions, KeySaltTuple, Options, PolicyMask, PolicyRecord,
        PrincipalMask, PrincipalRecord, Privileges, Procedure, RemoteAdminClient, Response,
        SaltType, TlData,
    },
    keytab::EncryptionKey,
};

use super::{
    context::{Context as _, TestError},
    operations::canned,
    server::{self, Script},
    support::{self, REALM},
    wire::Writer,
};

/// The kadm5 v4 API version on the wire (`admin.h:185-188`).
const V4: u32 = 0x1234_5704;

/// A `gprinc_ret` for `name` whose fields are all distinct: a version 2 key
/// with salt type 3, then a version 1 key, which carries no salt type
/// (`kadm_rpc_xdr.c` `xdr_krb5_key_data`).
fn principal_reply(name: &str) -> Vec<u8> {
    Writer::new()
        .u32(V4)
        .u32(0)
        .nullstring(Some(name))
        .i32(1_900_000_011)
        .i32(1_700_000_013)
        .i32(1_800_000_017)
        .i32(36_019)
        .u32(0)
        .nullstring(Some("admin/admin@EXAMPLE.COM"))
        .i32(1_700_000_023)
        .i32(0x80)
        .u32(3)
        .u32(5)
        .nullstring(Some("default"))
        .i32(0x800)
        .i32(604_829)
        .i32(1_700_000_031)
        .i32(1_700_000_037)
        .u32(2)
        .i32(2)
        .i32(0)
        .u32(1)
        .u32(2)
        .i32(2)
        .u32(3)
        .i32(18)
        .i32(3)
        .i32(1)
        .u32(3)
        .i32(17)
        .finish()
}

/// Every principal field the server sent is the one its getter returns.
#[test]
fn principal_record_reports_every_decoded_field() -> Result<(), TestError> {
    // Given a record whose time and version fields all differ.
    let bytes = principal_reply("alice@EXAMPLE.COM");
    // When it is decoded.
    let Response::Principal(record) =
        Response::decode(Procedure::GetPrincipal, ApiVersion::V4, &bytes)?
    else {
        return Err("a principal record".into());
    };
    // Then each getter returns its own field.
    assert_eq!(
        (
            record.princ_expire_time(),
            record.last_pwd_change(),
            record.pw_expiration(),
            record.max_life(),
        ),
        (
            1_900_000_011_i32,
            1_700_000_013_i32,
            1_800_000_017_i32,
            36_019_i32
        )
    );
    assert_eq!(
        (record.mod_date(), record.kvno(), record.mkvno()),
        (1_700_000_023_i32, 3_u32, 5_u32)
    );
    assert_eq!(
        (
            record.max_renewable_life(),
            record.last_success(),
            record.last_failed()
        ),
        (604_829_i32, 1_700_000_031_i32, 1_700_000_037_i32)
    );
    // And the version 2 key has its salt type, the version 1 key none.
    let keys: Vec<_> = record
        .key_data()
        .iter()
        .map(|key| (key.version(), key.kvno(), key.enctype(), key.salt_type()))
        .collect();
    assert_eq!(keys, [(2, 3, 18, 3), (1, 3, 17, 0)]);
    Ok(())
}

/// A `/` or an `@` after the realm separator is refused, not read as a new
/// component or a new realm.
#[test]
fn separators_inside_a_realm_are_refused() -> Result<(), TestError> {
    for name in ["alice@EX/AMPLE.COM", "alice@EX@AMPLE.COM"] {
        // Given an otherwise valid record whose principal has a separator in its realm.
        let bytes = principal_reply(name);
        // When it is decoded, Then the record is malformed.
        let failure = Response::decode(Procedure::GetPrincipal, ApiVersion::V4, &bytes)
            .err()
            .ok_or("a separator inside the realm decoded")?;
        assert!(
            matches!(failure, Kadm5::Malformed(_)),
            "{name}: {failure:?}"
        );
    }
    Ok(())
}

/// Every policy field the server sent is the one its getter returns.
#[test]
fn policy_record_reports_every_decoded_field() -> Result<(), TestError> {
    // Given a v4 policy whose fields all differ, with one tagged-data entry.
    let bytes = Writer::new()
        .u32(V4)
        .u32(0)
        .nullstring(Some("strict"))
        .i32(3_607)
        .i32(86_413)
        .i32(12)
        .i32(3)
        .i32(5)
        .i32(9)
        .u32(4)
        .i32(61)
        .i32(607)
        .i32(0x20)
        .i32(36_011)
        .i32(72_013)
        .nullstring(None)
        .i32(1)
        .u32(0)
        .u32(1)
        .i32(7)
        .opaque(&[4, 5])
        .u32(0)
        .finish();
    // When it is decoded under v4.
    let Response::Policy(policy) = Response::decode(Procedure::GetPolicy, ApiVersion::V4, &bytes)?
    else {
        return Err("a policy record".into());
    };
    // Then each getter returns its own field.
    assert_eq!(
        (
            policy.pw_min_life(),
            policy.pw_max_life(),
            policy.pw_history_num(),
            policy.policy_refcnt()
        ),
        (3_607_i32, 86_413_i32, 5_i32, 9_i32)
    );
    assert_eq!(
        (
            policy.pw_failcnt_interval(),
            policy.attributes(),
            policy.max_life()
        ),
        (61_i32, 0x20_i32, 36_011_i32)
    );
    let entry = policy.tl_data().first().context("a tagged-data entry")?;
    assert_eq!((entry.kind(), entry.contents()), (7_i16, &[4_u8, 5][..]));
    Ok(())
}

/// A principal setter.
type PrincipalSetter = fn(PrincipalRecord) -> PrincipalRecord;

/// A policy setter.
type PolicySetter = fn(PolicyRecord) -> PolicyRecord;

/// Each principal setter with the mask bit it sets.
const PRINCIPAL_SETTERS: [(PrincipalSetter, PrincipalMask); 7] = [
    (
        |record| record.with_princ_expire_time(7),
        PrincipalMask::PRINC_EXPIRE_TIME,
    ),
    (
        |record| record.with_pw_expiration(7),
        PrincipalMask::PW_EXPIRATION,
    ),
    (|record| record.with_max_life(7), PrincipalMask::MAX_LIFE),
    (
        |record| record.with_max_renewable_life(7),
        PrincipalMask::MAX_RLIFE,
    ),
    (
        |record| record.with_attributes(7),
        PrincipalMask::ATTRIBUTES,
    ),
    (|record| record.with_kvno(7), PrincipalMask::KVNO),
    (
        |record| record.with_fail_auth_count(7),
        PrincipalMask::FAIL_AUTH_COUNT,
    ),
];

/// Each policy setter with the mask bit it sets.
const POLICY_SETTERS: [(PolicySetter, PolicyMask); 10] = [
    (|record| record.with_pw_min_life(7), PolicyMask::PW_MIN_LIFE),
    (|record| record.with_pw_max_life(7), PolicyMask::PW_MAX_LIFE),
    (
        |record| record.with_pw_min_length(7),
        PolicyMask::PW_MIN_LENGTH,
    ),
    (
        |record| record.with_pw_history_num(7),
        PolicyMask::PW_HISTORY_NUM,
    ),
    (
        |record| record.with_pw_max_fail(7),
        PolicyMask::PW_MAX_FAILURE,
    ),
    (
        |record| record.with_pw_failcnt_interval(7),
        PolicyMask::PW_FAILURE_COUNT_INTERVAL,
    ),
    (
        |record| record.with_pw_lockout_duration(7),
        PolicyMask::PW_LOCKOUT_DURATION,
    ),
    (|record| record.with_attributes(7), PolicyMask::ATTRIBUTES),
    (|record| record.with_max_life(7), PolicyMask::MAX_LIFE),
    (
        |record| record.with_max_renewable_life(7),
        PolicyMask::MAX_RLIFE,
    ),
];

/// A setter adds exactly its own bit, and setting a field again keeps it.
#[test]
fn setters_mark_their_bit_once_and_again() {
    for setter in PRINCIPAL_SETTERS {
        // Given a fresh record, When the field is set once and then again,
        // Then the mask is the field's bit both times.
        assert_eq!(
            (setter.0)(PrincipalRecord::new(support::admin()))
                .mask()
                .bits(),
            setter.1.bits(),
            "principal setter of {:?}",
            setter.1
        );
        assert_eq!(
            (setter.0)((setter.0)(PrincipalRecord::new(support::admin())))
                .mask()
                .bits(),
            setter.1.bits(),
            "principal setter of {:?}, twice",
            setter.1
        );
    }
    for setter in POLICY_SETTERS {
        assert_eq!(
            (setter.0)(PolicyRecord::new("p")).mask().bits(),
            setter.1.bits(),
            "policy setter of {:?}",
            setter.1
        );
        assert_eq!(
            (setter.0)((setter.0)(PolicyRecord::new("p"))).mask().bits(),
            setter.1.bits(),
            "policy setter of {:?}, twice",
            setter.1
        );
    }
}

/// `contains` needs every bit of its argument, `|` joins overlapping masks
/// and `without` clears only the named bits.
#[test]
fn masks_contain_join_and_clear_bits() {
    // Principal masks.
    let kvno_policy = PrincipalMask::KVNO | PrincipalMask::POLICY;
    assert!(!PrincipalMask::KVNO.contains(PrincipalMask::POLICY));
    assert_eq!((kvno_policy | PrincipalMask::KVNO).bits(), 0x900);
    // Policy masks.
    let lengths = PolicyMask::PW_MIN_LENGTH | PolicyMask::PW_MIN_CLASSES;
    assert!(lengths.contains(PolicyMask::PW_MIN_LENGTH));
    assert!(!PolicyMask::PW_MIN_LENGTH.contains(PolicyMask::PW_MIN_CLASSES));
    assert!(!PolicyMask::PW_MIN_LENGTH.contains(lengths));
    assert_eq!((lengths | PolicyMask::PW_MIN_LENGTH).bits(), 0x3_0000);
    // Privileges.
    let get_add = Privileges::GET | Privileges::ADD;
    assert_eq!(get_add.bits(), 0x03);
    assert_eq!((get_add | Privileges::GET).bits(), 0x03);
    assert!(!Privileges::GET.contains(Privileges::ADD));
    assert!(!Privileges::GET.contains(get_add));
    assert_eq!(get_add.without(Privileges::GET), Privileges::ADD);
}

/// The AES128 key/salt tuple with the normal salt.
const AES128: KeySaltTuple = KeySaltTuple::new(17, SaltType::Normal);

/// The plain value types return what they were built with.
#[test]
fn value_types_return_their_fields() {
    assert_eq!(AES128.enctype(), 17_i32);
    assert!(
        KeyOptions::new()
            .keep_old(true)
            .with_keysalts(vec![AES128])
            .keeps_old()
    );
    assert_eq!(
        KeyOptions::new()
            .keep_old(true)
            .with_keysalts(vec![AES128])
            .keysalts(),
        [AES128]
    );
    assert!(!KeyOptions::new().keep_old(true).keep_old(false).keeps_old());
    assert_eq!(
        KeyData::new(7, EncryptionKey::new(18, vec![0x33; 32]))
            .with_salt(4, b"salt".to_vec())
            .salt_type(),
        4
    );
    assert_eq!(
        KeyData::new(7, EncryptionKey::new(18, vec![0x33; 32]))
            .with_salt(4, b"salt".to_vec())
            .salt(),
        b"salt"
    );
    assert_eq!(Options::new(REALM).realm(), REALM);
}

/// Tagged data is a present list with each entry flagged, then the end; the
/// record counts its entries; a key/salt array counts its tuples.
#[tokio::test]
async fn tagged_data_and_keysalt_arrays_are_counted() -> Result<(), TestError> {
    // Given a client connected to the canned server.
    let (stream, server) = server::spawn(canned(), Script::plain());
    let credential = support::credential()?;
    let mut client =
        RemoteAdminClient::over_stream(stream, &credential, support::options()).await?;
    let bob = Principal::new(REALM, 1, ["bob".to_owned()]);
    let record = PrincipalRecord::new(bob.clone())
        .with_tl_data(vec![TlData::new(7, vec![4, 5]), TlData::new(9, vec![6])]);
    let tuples = vec![
        KeySaltTuple::new(18, SaltType::Normal),
        KeySaltTuple::new(17, SaltType::Normal),
    ];
    // When a record with two entries is created and keys are randomized
    // for two tuples.
    client
        .create_principal(&record, Some(&Password::copy_from_str("pw")), &[])
        .await?;
    drop(
        client
            .randomize_keys(&bob, &KeyOptions::new().with_keysalts(tuples))
            .await?,
    );
    client.destroy().await?;
    // Then the record carries the count 2, a present list and both entries.
    let seen = server.await??;
    let calls = seen.calls.get(1..).context("calls after INIT")?;
    let create = Writer::new()
        .u32(V4)
        .nullstring(Some("bob@EXAMPLE.COM"))
        .raw(&[0; 16])
        .u32(1)
        .raw(&[0; 16])
        .u32(0)
        .raw(&[0; 20])
        .i32(0)
        .i32(2)
        .u32(0)
        .u32(1)
        .i32(7)
        .opaque(&[4, 5])
        .u32(1)
        .i32(9)
        .opaque(&[6])
        .u32(0)
        .u32(0)
        .i32(0x4_0001)
        .nullstring(Some("pw"))
        .finish();
    // And the randomization sends both tuples under the count 2.
    let randomize = Writer::new()
        .u32(V4)
        .nullstring(Some("bob@EXAMPLE.COM"))
        .u32(0)
        .u32(2)
        .i32(18)
        .i32(0)
        .i32(17)
        .i32(0)
        .finish();
    assert_eq!(calls, [(1, create), (20, randomize)]);
    Ok(())
}
