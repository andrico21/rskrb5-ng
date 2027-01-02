use core::error::Error;

use rasn::{der, types::Integer};
use rasn_kerberos::{
    EncKrbCredPart, EncryptedData, EncryptionKey as WireKey, KrbCred, KrbCredInfo,
};
use rskrb5_ng::{
    Config,
    crypto::{CryptoPolicy, Use},
    error::{Crypto, KrbCred as ImportError, Policy, RejectedFeature},
    keytab::EncryptionKey,
    krb_cred::import,
};

/// Raw conversion preserves legacy wire records while checked import refuses admission.
#[test]
fn raw_conversion_preserves_records_without_granting_permission() -> Result<(), Box<dyn Error>> {
    use rasn::types::GeneralString;
    use rasn_kerberos::{PrincipalName, Ticket};
    use rskrb5_ng::krb_cred::decrypted_krb_cred_to_ccache_credentials;
    // Given a historical single-DES record with representable identities and times.
    let realm = GeneralString::try_from("EXAMPLE.COM")?;
    let name = PrincipalName {
        r#type: 1,
        string: vec![GeneralString::try_from("alice")?],
    };
    let info = KrbCredInfo {
        key: WireKey {
            r#type: 1,
            value: vec![0_u8; 8].into(),
        },
        prealm: Some(realm.clone()),
        pname: Some(name.clone()),
        flags: None,
        auth_time: None,
        start_time: None,
        end_time: None,
        renew_till: None,
        srealm: Some(realm.clone()),
        sname: Some(name.clone()),
        caddr: None,
    };
    let part = EncKrbCredPart {
        ticket_info: vec![info],
        nonce: None,
        timestamp: None,
        usec: None,
        sender_address: None,
        recipient_address: None,
    };
    let ticket = Ticket {
        tkt_vno: Integer::from(5_i32),
        realm,
        sname: name,
        enc_part: EncryptedData {
            etype: 1,
            kvno: None,
            cipher: vec![0_u8; 8].into(),
        },
    };
    let cred = KrbCred {
        pvno: Integer::from(5_i32),
        msg_type: Integer::from(22_i32),
        tickets: vec![ticket],
        enc_part: EncryptedData {
            etype: 0,
            kvno: None,
            cipher: Vec::new().into(),
        },
    };
    // When using explicit representation conversion versus checked import.
    let raw = decrypted_krb_cred_to_ccache_credentials(&cred, &part)?;
    let failure = import::decrypted(&CryptoPolicy::default(), &cred, &part)
        .err()
        .ok_or("insecure import admitted")?;
    // Then preservation grants no permission; checked import retains the D2 cause.
    assert_eq!(raw.first().ok_or("raw record")?.key().etype(), 1_i32);
    let crypto = failure.source().ok_or("crypto cause")?;
    assert!(matches!(
        crypto
            .source()
            .and_then(|source| source.downcast_ref::<Policy>()),
        Some(Policy::RejectedFeature {
            feature: RejectedFeature::SingleDes,
            reason: _
        })
    ));
    Ok(())
}

/// Semantic import refuses an excluded wrapping key before ciphertext processing.
#[test]
fn imported_wrapping_key_is_checked_before_decryption() -> Result<(), Box<dyn Error>> {
    // Given malformed ciphertext under an excluded AES256 key.
    let config = Config::parse("[libdefaults]\npermitted_enctypes = aes128-cts")?;
    let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
    let cred = KrbCred {
        pvno: Integer::from(5_i32),
        msg_type: Integer::from(22_i32),
        tickets: Vec::new(),
        enc_part: EncryptedData {
            etype: 18,
            kvno: None,
            cipher: vec![0_u8].into(),
        },
    };
    // When importing rather than calling a raw RFC decoder.
    let failure = import::decrypt(&policy, &cred, &EncryptionKey::new(18, Vec::new()))
        .err()
        .ok_or("excluded import accepted")?;
    // Then rejection precedes key-length/decryption failures.
    assert!(matches!(
        failure
            .source()
            .and_then(|source| source.downcast_ref::<Crypto>())
            .and_then(Error::source)
            .and_then(|source| source.downcast_ref::<Policy>()),
        Some(Policy::EnctypeNotPermitted {
            etype: 18_i32,
            usage: Use::ImportedCredential
        })
    ));
    Ok(())
}

/// Decrypted credential session keys are checked before semantic conversion.
#[test]
fn imported_session_key_is_checked_before_conversion() -> Result<(), Box<dyn Error>> {
    // Given an excluded session key and missing identity metadata.
    let config = Config::parse("[libdefaults]\npermitted_enctypes = aes128-cts")?;
    let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
    let info = KrbCredInfo {
        key: WireKey {
            r#type: 18,
            value: vec![0_u8; 32].into(),
        },
        prealm: None,
        pname: None,
        flags: None,
        auth_time: None,
        start_time: None,
        end_time: None,
        renew_till: None,
        srealm: None,
        sname: None,
        caddr: None,
    };
    let part = EncKrbCredPart {
        ticket_info: vec![info],
        nonce: None,
        timestamp: None,
        usec: None,
        sender_address: None,
        recipient_address: None,
    };
    let cred = KrbCred {
        pvno: Integer::from(5_i32),
        msg_type: Integer::from(22_i32),
        tickets: Vec::new(),
        enc_part: EncryptedData {
            etype: 17,
            kvno: None,
            cipher: Vec::new().into(),
        },
    };
    // When checking the decrypted import.
    let failure = import::decrypted(&policy, &cred, &part)
        .err()
        .ok_or("excluded imported key accepted")?;
    // Then policy precedes missing-field/count conversion failures.
    let crypto = failure.source().ok_or("missing crypto source")?;
    assert!(matches!(
        crypto
            .source()
            .and_then(|source| source.downcast_ref::<Policy>()),
        Some(Policy::EnctypeNotPermitted {
            etype: 18_i32,
            usage: Use::ImportedCredential
        })
    ));
    Ok(())
}

/// The checked policy of the import tests below: AES128 only.
fn aes128_only() -> Result<CryptoPolicy, Box<dyn Error>> {
    let config = Config::parse("[libdefaults]\npermitted_enctypes = aes128-cts")?;
    Ok(CryptoPolicy::from_libdefaults(&config.libdefaults)?)
}

/// A KRB-CRED holding one ticket whose encrypted part has `ticket_etype`, wrapped in `wrapper_etype`.
fn credential_with_ticket(
    wrapper_etype: i32,
    ticket_etype: i32,
) -> Result<KrbCred, Box<dyn Error>> {
    use rasn::types::GeneralString;
    Ok(KrbCred {
        pvno: Integer::from(5_i32),
        msg_type: Integer::from(22_i32),
        tickets: vec![rasn_kerberos::Ticket {
            tkt_vno: Integer::from(5_i32),
            realm: GeneralString::try_from("EXAMPLE.COM")?,
            sname: rasn_kerberos::PrincipalName {
                r#type: 1,
                string: vec![GeneralString::try_from("alice")?],
            },
            enc_part: EncryptedData {
                etype: ticket_etype,
                kvno: None,
                cipher: vec![0_u8; 16].into(),
            },
        }],
        enc_part: EncryptedData {
            etype: wrapper_etype,
            kvno: None,
            cipher: vec![0_u8; 16].into(),
        },
    })
}

/// A KRB-CRED of one forwarded credential whose ticket has the version `tkt_vno`, its encrypted
/// part sealed under `key` (key usage 14, zero confounder), and that encrypted part.
fn credential_of_version(
    tkt_vno: i32,
    key: &EncryptionKey,
) -> Result<(KrbCred, EncKrbCredPart), Box<dyn Error>> {
    use rasn::types::GeneralString;
    use rskrb5_ng::crypto::KerberosEtype;
    let name = rasn_kerberos::PrincipalName {
        r#type: 1,
        string: vec![GeneralString::try_from("alice")?],
    };
    let part = EncKrbCredPart {
        ticket_info: vec![KrbCredInfo {
            key: WireKey {
                r#type: 18,
                value: vec![0x31_u8; 32].into(),
            },
            prealm: Some(GeneralString::try_from("EXAMPLE.COM")?),
            pname: Some(name.clone()),
            flags: None,
            auth_time: None,
            start_time: None,
            end_time: None,
            renew_till: None,
            srealm: Some(GeneralString::try_from("EXAMPLE.COM")?),
            sname: Some(name),
            caddr: None,
        }],
        nonce: None,
        timestamp: None,
        usec: None,
        sender_address: None,
        recipient_address: None,
    };
    let mut cred = credential_with_ticket(key.etype(), 18)?;
    for ticket in &mut cred.tickets {
        ticket.tkt_vno = Integer::from(tkt_vno);
    }
    let cipher = KerberosEtype::from_etype_id(key.etype())
        .ok_or("the etype of the key")?
        .encrypt_message_with_confounder(key.value(), &der::encode(&part)?, 14, &[0; 16])?;
    cred.enc_part.cipher = cipher.into();
    Ok((cred, part))
}

/// Every checked import refuses a ticket whose `tkt-vno` is not 5 and takes version 5.
///
/// MIT refuses such a ticket while it decodes the KRB-CRED (`asn1_k_encode.c:30`, `:360`,
/// `asn1_encode.c:1229-1230`, `rd_cred.c:161-163`).
#[test]
fn imported_tickets_of_another_version_are_refused() -> Result<(), Box<dyn Error>> {
    let key = EncryptionKey::new(18, vec![0x42_u8; 32]);
    let policy = CryptoPolicy::default();
    for (tkt_vno, refused) in [(5_i32, false), (4_i32, true), (6_i32, true)] {
        let (cred, part) = credential_of_version(tkt_vno, &key)?;
        let wire = der::encode(&cred)?;
        for (door, outcome) in [
            ("decrypted", import::decrypted(&policy, &cred, &part)),
            ("decrypt", import::decrypt(&policy, &cred, &key)),
            (
                "decode_decrypt",
                import::decode_decrypt(&policy, &wire, &key),
            ),
        ] {
            if refused {
                assert!(
                    matches!(
                        &outcome,
                        Err(ImportError::InvalidMessage {
                            field: "tkt-vno",
                            expected: 5_i32,
                            actual
                        }) if *actual == tkt_vno.to_string()
                    ),
                    "{door}, tkt-vno {tkt_vno}: {outcome:?}"
                );
            } else {
                assert_eq!(outcome?.len(), 1, "{door}, tkt-vno {tkt_vno}");
            }
        }
    }
    Ok(())
}

/// Whether `failure` is the policy refusal of AES256 for an imported credential.
fn refuses_aes256(failure: &ImportError) -> bool {
    matches!(
        failure
            .source()
            .and_then(|source| source.downcast_ref::<Crypto>())
            .and_then(Error::source)
            .and_then(|source| source.downcast_ref::<Policy>()),
        Some(Policy::EnctypeNotPermitted {
            etype: 18_i32,
            usage: Use::ImportedCredential
        })
    )
}

/// A ticket of an excluded enctype is refused before the ciphertext is processed.
#[test]
fn decrypt_refuses_a_forbidden_ticket_etype_before_decryption() -> Result<(), Box<dyn Error>> {
    // Given an AES256 ticket, a permitted AES128 wrapper and a wrong AES128 key.
    let cred = credential_with_ticket(17, 18)?;
    let key = EncryptionKey::new(17, vec![0_u8; 16]);
    // When importing rather than decrypting raw.
    let failure = import::decrypt(&aes128_only()?, &cred, &key)
        .err()
        .ok_or("excluded ticket accepted")?;
    // Then the policy refusal precedes the integrity failure of the wrong key.
    assert!(refuses_aes256(&failure), "{failure}");
    Ok(())
}

/// A wrapper of an excluded enctype is refused before the ciphertext is processed.
#[test]
fn decrypt_refuses_a_forbidden_wrapper_etype_before_decryption() -> Result<(), Box<dyn Error>> {
    // Given an AES256 wrapper opened by a permitted AES128 key.
    let cred = credential_with_ticket(18, 17)?;
    let key = EncryptionKey::new(17, vec![0_u8; 16]);
    // When importing.
    let failure = import::decrypt(&aes128_only()?, &cred, &key)
        .err()
        .ok_or("excluded wrapper accepted")?;
    // Then the policy refusal precedes the key/wrapper etype mismatch.
    assert!(refuses_aes256(&failure), "{failure}");
    Ok(())
}

/// A key of an excluded enctype is refused before the wrapper and tickets, which are permitted, are read.
#[test]
fn decrypt_refuses_a_forbidden_key_etype_on_its_own() -> Result<(), Box<dyn Error>> {
    // Given a permitted AES128 wrapper and ticket, opened by an AES256 key.
    let cred = credential_with_ticket(17, 17)?;
    let key = EncryptionKey::new(18, vec![0_u8; 32]);
    // When importing.
    let failure = import::decrypt(&aes128_only()?, &cred, &key)
        .err()
        .ok_or("excluded key accepted")?;
    // Then the policy refusal precedes the key/wrapper etype mismatch.
    assert!(refuses_aes256(&failure), "{failure}");
    Ok(())
}

/// A key of an excluded enctype is refused before the bytes are decoded.
#[test]
fn decode_decrypt_refuses_a_forbidden_key_etype_before_decoding() -> Result<(), Box<dyn Error>> {
    // Given bytes that are no KRB-CRED and an AES256 key.
    let key = EncryptionKey::new(18, vec![0_u8; 32]);
    // When decoding and importing.
    let failure = import::decode_decrypt(&aes128_only()?, &[0_u8], &key)
        .err()
        .ok_or("excluded key accepted")?;
    // Then the policy refusal precedes the decode failure.
    assert!(refuses_aes256(&failure), "{failure}");
    Ok(())
}

/// The ticket enctypes of a decrypted KRB-CRED are checked, with no ticket information to read.
#[test]
fn decrypted_refuses_a_forbidden_ticket_etype() -> Result<(), Box<dyn Error>> {
    // Given an AES256 ticket and no ticket information.
    let cred = credential_with_ticket(17, 18)?;
    let part = EncKrbCredPart {
        ticket_info: Vec::new(),
        nonce: None,
        timestamp: None,
        usec: None,
        sender_address: None,
        recipient_address: None,
    };
    // When checking the decrypted import.
    let failure = import::decrypted(&aes128_only()?, &cred, &part)
        .err()
        .ok_or("excluded ticket accepted")?;
    // Then the policy refusal precedes the ticket-count mismatch.
    assert!(refuses_aes256(&failure), "{failure}");
    Ok(())
}
