//! A byte after the one DER value of a FAST reply refuses it.
//!
//! `rasn::der::decode` reads exactly one value since rasn 0.30 (X.690 8.1.1.1); 0.29 ignored what
//! followed. Each case decodes a well-formed KRB-ERROR, then the same message with one more byte,
//! and compares the two outcomes.

use core::error::Error;

use rasn::{
    der,
    types::{Integer, OctetString},
};
use rasn_kerberos::{KerberosString, KrbError, PaData, PrincipalName};

use crate::{
    error::Fast,
    keytab::EncryptionKey,
    preauth::fast::{PA_FX_FAST, reply, tgs},
};

/// The code of the KRB-ERRORs below.
const CODE: i32 = 25;

/// The armor key; no message below is decrypted with it.
fn armor() -> EncryptionKey {
    EncryptionKey::new(18, vec![0x31; 32])
}

/// A KRB-ERROR with `e_data`, as DER.
fn krb_error(e_data: Option<OctetString>) -> Result<Vec<u8>, Box<dyn Error>> {
    let realm = KerberosString::try_from("FAST.TEST".to_owned())?;
    Ok(der::encode(&KrbError {
        pvno: Integer::from(5_i32),
        msg_type: Integer::from(30_i32),
        ctime: None,
        cusec: None,
        stime: rasn_kerberos::KerberosTime(chrono::DateTime::<chrono::Utc>::UNIX_EPOCH.into()),
        susec: Integer::from(0_i32),
        error_code: CODE,
        crealm: None,
        cname: None,
        realm: realm.clone(),
        sname: PrincipalName {
            r#type: 2,
            string: vec![KerberosString::try_from("krbtgt".to_owned())?, realm],
        },
        e_text: None,
        e_data,
    })?)
}

/// `message` and the same bytes with a zero byte after them.
fn with_suffix(message: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    let mut longer = message.clone();
    longer.push(0);
    (message, longer)
}

/// An AS reply that is a KRB-ERROR without `PA-FX-FAST` is an unarmored error; with a byte after
/// it the message is no KRB-ERROR, and is refused as the AS-REP it cannot be.
#[test]
fn as_reply_refuses_a_trailing_byte_after_an_error() -> Result<(), Box<dyn Error>> {
    let (exact, longer) = with_suffix(krb_error(None)?);
    assert!(matches!(
        reply::unwrap(&armor(), 7, &exact),
        Err(Fast::UnarmoredError { code: CODE })
    ));
    assert!(matches!(
        reply::unwrap(&armor(), 7, &longer),
        Err(Fast::Codec {
            action: "decode",
            target: "AS-REP",
            message: _
        })
    ));
    Ok(())
}

/// A TGS reply that is a KRB-ERROR without `PA-FX-FAST` is `Unarmored` when FAST is optional; with
/// a byte after it the message is refused as the TGS-REP it cannot be.
#[test]
fn tgs_reply_refuses_a_trailing_byte_after_an_error() -> Result<(), Box<dyn Error>> {
    let armor = (armor(), armor(), 7);
    let (exact, longer) = with_suffix(krb_error(None)?);
    assert!(matches!(
        tgs::unwrap(&armor, &exact, false),
        Ok(tgs::Reply::Unarmored)
    ));
    assert!(matches!(
        tgs::unwrap(&armor, &longer, false),
        Err(Fast::Codec {
            action: "decode",
            target: "TGS-REP",
            message: _
        })
    ));
    Ok(())
}

/// The METHOD-DATA in the e-data of a KRB-ERROR names `PA-FX-FAST` only when nothing follows it;
/// with a byte after it the error is an unarmored one and the padata are not read.
#[test]
fn error_data_refuses_a_trailing_byte_after_the_method_data() -> Result<(), Box<dyn Error>> {
    let method_data = der::encode(&vec![PaData {
        r#type: PA_FX_FAST,
        value: vec![0].into(),
    }])?;
    let (exact, longer) = with_suffix(method_data);
    let outcome = |e_data: Vec<u8>| -> Result<_, Box<dyn Error>> {
        Ok(reply::unwrap(&armor(), 7, &krb_error(Some(e_data.into()))?))
    };
    assert!(
        !matches!(outcome(exact)?, Err(Fast::UnarmoredError { code: _ })),
        "the exact METHOD-DATA names PA-FX-FAST, so the error is read as an armored one"
    );
    assert!(matches!(
        outcome(longer)?,
        Err(Fast::UnarmoredError { code: CODE })
    ));
    Ok(())
}
