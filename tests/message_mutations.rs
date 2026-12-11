//! RFC 4120 message header and encoded-builder boundary contracts.
#![cfg(feature = "messages")]

#[path = "support/wide_integer.rs"]
mod wide_integer;

/// Message boundary tests over RFC 4120 section 5 ASN.1 values.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;

    use rasn::{der, types::Integer};
    use rasn_kerberos::{AsRep, AsReq, EncryptedData, KdcRep, KdcReq, TgsRep, TgsReq};
    use rskrb5_ng::{
        ap_rep, ap_req,
        error::{
            ApRep as ApRepError, ApReq as ApReqError, Kadmin as KadminError, KdcRep as KdcRepError,
            KdcReq as KdcReqError, KrbCred as CredError, KrbErrorCodec as ErrorCodecError,
            KrbPriv as PrivError, KrbSafe as SafeError, Ticket as TicketError,
        },
        kadmin, kdc_rep, kdc_req,
        keytab::EncryptionKey,
        krb_cred, krb_error, krb_priv, krb_safe,
        messages::EncryptedData as WrapperData,
        ticket,
    };

    use super::wide_integer::{MAX_INTEGER_TEXT, wide_integer};

    /// RFC 4120 section 5.3 Ticket with the existing gokrb5 interoperability values.
    fn ticket_value() -> Result<rasn_kerberos::Ticket, Box<dyn Error>> {
        Ok(ticket::decode(&hex::decode(concat!(
            "615C305AA003020105A1101B0E415448454E412E4D49542E454455A21A",
            "3018A003020101A111300F1B066866747361691B056578747261A32530",
            "23A003020100A103020105A21704156B726241534E2E31207465737420",
            "6D657373616765"
        ))?)?)
    }

    /// RFC 4120 section 5.2.9 opaque encrypted data, without a key version.
    fn encrypted_data() -> EncryptedData {
        EncryptedData {
            etype: 18_i32,
            kvno: None,
            cipher: vec![1_u8].into(),
        }
    }

    /// RFC 4120 section 5.4.1 minimal request body with an additional ticket.
    fn request_body() -> Result<rasn_kerberos::KdcReqBody, Box<dyn Error>> {
        let mut body = kdc_req::decode_kdc_req_body(&hex::decode(concat!(
            "3059A007030500FEDCBA90A2101B0E415448454E412E4D49542E454455",
            "A31A3018A003020101A111300F1B066866747361691B056578747261",
            "A511180F31393934303631303036303331375AA70302012AA8083006020100020101"
        ))?)?;
        body.additional_tickets = Some(vec![ticket_value()?]);
        Ok(body)
    }

    /// Direct AP validators reject each independently invalid RFC header field.
    #[test]
    fn ap_validators_reject_wrong_headers() -> Result<(), Box<dyn Error>> {
        for (pvno, msg_type) in [(4_i32, 15_i32), (5_i32, 14_i32)] {
            let reply = rasn_kerberos::ApRep {
                pvno: Integer::from(pvno),
                msg_type: Integer::from(msg_type),
                enc_part: encrypted_data(),
            };
            assert!(matches!(
                ap_rep::validate(&reply),
                Err(ApRepError::InvalidMessage {
                    field: _,
                    expected: _,
                    actual: _
                })
            ));
        }
        for (pvno, msg_type) in [(4_i32, 14_i32), (5_i32, 15_i32)] {
            let request = rasn_kerberos::ApReq {
                pvno: Integer::from(pvno),
                msg_type: Integer::from(msg_type),
                ap_options: ap_req::ap_options_from_bits(0),
                ticket: ticket_value()?,
                authenticator: encrypted_data(),
            };
            assert!(matches!(
                ap_req::validate(&request),
                Err(ApReqError::InvalidMessage {
                    field: _,
                    expected: _,
                    actual: _
                })
            ));
        }
        Ok(())
    }

    /// AS and TGS reply validators enforce protocol headers independently of DER decoding.
    #[test]
    fn kdc_reply_validators_reject_wrong_headers() -> Result<(), Box<dyn Error>> {
        for expected in [11_i32, 13_i32] {
            for (pvno, msg_type) in [(4_i32, expected), (5_i32, 0_i32)] {
                let reply = KdcRep {
                    pvno: Integer::from(pvno),
                    msg_type: Integer::from(msg_type),
                    padata: None,
                    crealm: rasn_kerberos::KerberosString::from_bytes(b"EXAMPLE.COM")?,
                    cname: ticket_value()?.sname,
                    ticket: ticket_value()?,
                    enc_part: encrypted_data(),
                };
                let result = match expected {
                    11_i32 => kdc_rep::validate_as_rep(&AsRep(reply)),
                    _ => kdc_rep::validate_tgs_rep(&TgsRep(reply)),
                };
                assert!(matches!(
                    result,
                    Err(KdcRepError::InvalidMessage {
                        field: _,
                        expected: _,
                        actual: _
                    })
                ));
            }
        }
        Ok(())
    }

    /// AS and TGS request validators enforce headers and nested ticket versions.
    #[test]
    fn kdc_request_validators_reject_wrong_headers_and_tickets() -> Result<(), Box<dyn Error>> {
        for expected in [10_i32, 12_i32] {
            for (pvno, msg_type) in [(4_i32, expected), (5_i32, 0_i32)] {
                let request = KdcReq {
                    pvno: Integer::from(pvno),
                    msg_type: Integer::from(msg_type),
                    padata: None,
                    req_body: request_body()?,
                };
                let result = match expected {
                    10_i32 => kdc_req::validate_as_req(&AsReq(request)),
                    _ => kdc_req::validate_tgs_req(&TgsReq(request)),
                };
                assert!(matches!(
                    result,
                    Err(KdcReqError::InvalidMessage {
                        field: _,
                        expected: _,
                        actual: _
                    })
                ));
            }
        }
        let mut body = request_body()?;
        body.additional_tickets
            .as_mut()
            .ok_or("tickets")?
            .first_mut()
            .ok_or("ticket")?
            .tkt_vno = Integer::from(4_i32);
        assert!(matches!(
            kdc_req::validate_kdc_req_body(&body),
            Err(KdcReqError::InvalidMessage {
                field: _,
                expected: _,
                actual: _
            })
        ));
        Ok(())
    }

    /// KRB-CRED, KRB-PRIV and KRB-SAFE reject invalid protocol integers on the wire.
    #[test]
    fn protected_message_decoders_reject_wrong_headers() -> Result<(), Box<dyn Error>> {
        for (pvno, msg_type) in [(4_i32, 22_i32), (5_i32, 0_i32)] {
            let credential = rasn_kerberos::KrbCred {
                pvno: Integer::from(pvno),
                msg_type: Integer::from(msg_type),
                tickets: vec![ticket_value()?],
                enc_part: encrypted_data(),
            };
            assert!(matches!(
                krb_cred::decode(&der::encode(&credential)?),
                Err(CredError::InvalidMessage {
                    field: _,
                    expected: _,
                    actual: _
                })
            ));
        }
        for pvno in [4_i32, 5_i32] {
            let private = rasn_kerberos::KrbPriv {
                pvno: Integer::from(pvno),
                msg_type: Integer::from(0_i32),
                enc_part: encrypted_data(),
            };
            assert!(matches!(
                krb_priv::validate(&private),
                Err(PrivError::InvalidMessage {
                    field: _,
                    expected: _,
                    actual: _
                })
            ));
        }
        let mut safe = hex::decode(
            "743E303CA003020104A103020114A21F301DA00A04086B72623564617461A40F300DA003020102A106040412D00023A30F300DA003020101A106040431323334",
        )?;
        assert!(matches!(
            krb_safe::decode(&safe),
            Err(SafeError::InvalidMessage {
                field: _,
                expected: _,
                actual: _
            })
        ));
        *safe.get_mut(8).ok_or("version byte")? = 5;
        *safe.get_mut(13).ok_or("message byte")? = 0;
        assert!(matches!(
            krb_safe::decode(&safe),
            Err(SafeError::InvalidMessage {
                field: _,
                expected: _,
                actual: _
            })
        ));
        Ok(())
    }

    /// The quoted INTEGER of an `InvalidMessage` error, or `None` for any other result.
    macro_rules! quoted {
        ($result:expr, $error:ident) => {
            match $result {
                Err($error::InvalidMessage { actual, .. }) => Some(actual),
                _ => None,
            }
        };
    }

    /// A decoder name and the INTEGER text its error quoted.
    type Quoted = (&'static str, Option<String>);

    /// The AP-REQ, AP-REP, Authenticator and Ticket validators on a wide header INTEGER.
    fn ap_and_ticket_texts() -> Result<Vec<Quoted>, Box<dyn Error>> {
        let mut wide_ticket = ticket_value()?;
        wide_ticket.tkt_vno = wide_integer()?;
        let mut authenticator = ap_req::decode_authenticator(&hex::decode(concat!(
            "623E303CA003020105A10D1B0B4558414D504C452E434F4DA20E300C",
            "A003020101A10530031B0161A403020100A511180F31393934303631303036303331375A"
        ))?)?;
        authenticator.authenticator_vno = wide_integer()?;
        Ok(vec![
            (
                "ap-rep",
                quoted!(
                    ap_rep::validate(&rasn_kerberos::ApRep {
                        pvno: wide_integer()?,
                        msg_type: Integer::from(15_i32),
                        enc_part: encrypted_data(),
                    }),
                    ApRepError
                ),
            ),
            (
                "ap-req",
                quoted!(
                    ap_req::validate(&rasn_kerberos::ApReq {
                        pvno: wide_integer()?,
                        msg_type: Integer::from(14_i32),
                        ap_options: ap_req::ap_options_from_bits(0),
                        ticket: ticket_value()?,
                        authenticator: encrypted_data(),
                    }),
                    ApReqError
                ),
            ),
            (
                "authenticator",
                quoted!(
                    ap_req::decode_authenticator(&der::encode(&authenticator)?),
                    ApReqError
                ),
            ),
            (
                "ticket",
                quoted!(ticket::validate(&wide_ticket), TicketError),
            ),
        ])
    }

    /// The AS and TGS reply and request validators on a wide header INTEGER.
    fn kdc_texts() -> Result<Vec<Quoted>, Box<dyn Error>> {
        let reply = |msg_type: i32| -> Result<KdcRep, Box<dyn Error>> {
            Ok(KdcRep {
                pvno: wide_integer()?,
                msg_type: Integer::from(msg_type),
                padata: None,
                crealm: rasn_kerberos::KerberosString::from_bytes(b"EXAMPLE.COM")?,
                cname: ticket_value()?.sname,
                ticket: ticket_value()?,
                enc_part: encrypted_data(),
            })
        };
        let request = |msg_type: i32| -> Result<KdcReq, Box<dyn Error>> {
            Ok(KdcReq {
                pvno: wide_integer()?,
                msg_type: Integer::from(msg_type),
                padata: None,
                req_body: request_body()?,
            })
        };
        let mut body = request_body()?;
        let mut wide_ticket = ticket_value()?;
        wide_ticket.tkt_vno = wide_integer()?;
        body.additional_tickets = Some(vec![wide_ticket]);
        Ok(vec![
            (
                "as-rep",
                quoted!(
                    kdc_rep::validate_as_rep(&AsRep(reply(11_i32)?)),
                    KdcRepError
                ),
            ),
            (
                "tgs-rep",
                quoted!(
                    kdc_rep::validate_tgs_rep(&TgsRep(reply(13_i32)?)),
                    KdcRepError
                ),
            ),
            (
                "as-req",
                quoted!(
                    kdc_req::validate_as_req(&AsReq(request(10_i32)?)),
                    KdcReqError
                ),
            ),
            (
                "tgs-req",
                quoted!(
                    kdc_req::validate_tgs_req(&TgsReq(request(12_i32)?)),
                    KdcReqError
                ),
            ),
            (
                "kdc-req additional ticket",
                quoted!(kdc_req::validate_kdc_req_body(&body), KdcReqError),
            ),
        ])
    }

    /// The KRB-PRIV, KRB-SAFE, KRB-CRED and KRB-ERROR checks on a wide header INTEGER.
    fn protected_texts() -> Result<Vec<Quoted>, Box<dyn Error>> {
        let credential = rasn_kerberos::KrbCred {
            pvno: wide_integer()?,
            msg_type: Integer::from(22_i32),
            tickets: vec![ticket_value()?],
            enc_part: encrypted_data(),
        };
        let mut safe = der::decode::<rasn_kerberos::KrbSafe>(&hex::decode(
            "743E303CA003020105A103020114A21F301DA00A04086B72623564617461A40F300DA003020102A106040412D00023A30F300DA003020101A106040431323334",
        )?)?;
        safe.pvno = wide_integer()?;
        let mut krb_error_value = der::decode::<rasn_kerberos::KrbError>(&hex::decode(concat!(
            "7E60305EA003020105A10302011EA305020301E240A411180F3139393430363130303630",
            "3331375AA505020301E240A60302013CA9101B0E415448454E412E4D49542E454455AA1A",
            "3018A003020101A111300F1B066866747361691B056578747261",
        ))?)?;
        krb_error_value.pvno = wide_integer()?;
        Ok(vec![
            (
                "krb-priv",
                quoted!(
                    krb_priv::validate(&rasn_kerberos::KrbPriv {
                        pvno: wide_integer()?,
                        msg_type: Integer::from(21_i32),
                        enc_part: encrypted_data(),
                    }),
                    PrivError
                ),
            ),
            (
                "krb-safe",
                quoted!(krb_safe::decode(&der::encode(&safe)?), SafeError),
            ),
            (
                "krb-cred",
                quoted!(krb_cred::decode(&der::encode(&credential)?), CredError),
            ),
            (
                "krb-error",
                quoted!(krb_error::validate(&krb_error_value), ErrorCodecError),
            ),
        ])
    }

    /// The `(field, expected, actual)` of an `InvalidMessage`-style error.
    type Refusal = (&'static str, i32, String);

    /// What a raw decoder did with a part: `Ok` accepted it, `Err(Some(refusal))` refused it
    /// with an `InvalidMessage`-style error, `Err(None)` failed otherwise.
    type Outcome = Result<(), Option<Refusal>>;

    /// The decoder error carrying the field and the quoted INTEGER, as an [`Outcome`].
    macro_rules! outcome {
        ($result:expr, $error:ident :: $variant:ident) => {
            match $result {
                Ok(_) => Ok(()),
                Err($error::$variant {
                    field,
                    expected,
                    actual,
                }) => Err(Some((field, expected, actual))),
                Err(_) => Err(None),
            }
        };
    }

    /// One decoder (or builder) run on a part with a Microseconds field: its name, the name
    /// of the field it must report, and what it did.
    type Run = (&'static str, &'static str, Outcome);

    /// Every raw decoder of a part with a Microseconds field, and the KRB-PRIV builder, run on
    /// a part whose `cusec` or `usec` is `value` (RFC 4120 `Microseconds ::= INTEGER (0..999999)`).
    ///
    /// Each run carries the field its own message calls the value: `cusec` in an authenticator
    /// and an AP-REP part, `usec` in the KRB-PRIV, KRB-CRED and KRB-SAFE parts.
    fn microseconds_outcomes(value: &Integer) -> Result<Vec<Run>, Box<dyn Error>> {
        let mut authenticator = ap_req::decode_authenticator(&hex::decode(concat!(
            "623E303CA003020105A10D1B0B4558414D504C452E434F4DA20E300C",
            "A003020101A10530031B0161A403020100A511180F31393934303631303036303331375A"
        ))?)?;
        authenticator.cusec = value.clone();
        let mut reply_part = ap_rep::decode_enc_ap_rep_part(&hex::decode(
            "7B1C301AA011180F31393934303631303036303331375AA105020301E240",
        )?)?;
        reply_part.cusec = value.clone();
        let private_part = rasn_kerberos::EncKrbPrivPart {
            user_data: vec![1_u8].into(),
            timestamp: None,
            usec: Some(value.clone()),
            seq_number: None,
            sender_address: krb_priv::ipv4_host_address([127, 0, 0, 1]),
            recipient_address: None,
        };
        let credential_part = rasn_kerberos::EncKrbCredPart {
            ticket_info: Vec::new(),
            nonce: None,
            timestamp: None,
            usec: Some(value.clone()),
            sender_address: None,
            recipient_address: None,
        };
        let mut safe = der::decode::<rasn_kerberos::KrbSafe>(&hex::decode(
            "743E303CA003020105A103020114A21F301DA00A04086B72623564617461A40F300DA003020102A106040412D00023A30F300DA003020101A106040431323334",
        )?)?;
        safe.body.usec = Some(value.clone());
        let mut built =
            krb_priv::EncKrbPrivPartOptions::new(krb_priv::ipv4_host_address([127, 0, 0, 1]));
        built.usec = Some(value.clone());
        Ok(vec![
            (
                "authenticator cusec",
                "cusec",
                outcome!(
                    ap_req::decode_authenticator(&der::encode(&authenticator)?),
                    ApReqError::InvalidMessage
                ),
            ),
            (
                "enc-ap-rep-part cusec",
                "cusec",
                outcome!(
                    ap_rep::decode_enc_ap_rep_part(&der::encode(&reply_part)?),
                    ApRepError::InvalidMessage
                ),
            ),
            (
                "enc-krb-priv-part usec",
                "usec",
                outcome!(
                    krb_priv::decode_enc_krb_priv_part(&der::encode(&private_part)?),
                    PrivError::InvalidMessage
                ),
            ),
            (
                "kadmin enc-krb-priv-part usec",
                "usec",
                outcome!(
                    kadmin::decode_enc_krb_priv_part(&der::encode(&private_part)?),
                    KadminError::InvalidKerberosMessage
                ),
            ),
            (
                "enc-krb-cred-part usec",
                "usec",
                outcome!(
                    krb_cred::decode_enc_krb_cred_part(&der::encode(&credential_part)?),
                    CredError::InvalidMessage
                ),
            ),
            (
                "krb-safe usec",
                "usec",
                outcome!(
                    krb_safe::decode(&der::encode(&safe)?),
                    SafeError::InvalidMessage
                ),
            ),
            (
                "krb-priv builder usec",
                "usec",
                outcome!(
                    krb_priv::build_krb_priv_with_confounder(
                        b"x",
                        built,
                        &EncryptionKey::new(18, vec![0x11; 32]),
                        None,
                        &[0; 16]
                    ),
                    PrivError::InvalidMessage
                ),
            ),
        ])
    }

    /// The raw decoders refuse a Microseconds INTEGER outside 0..=999999 at decode and
    /// accept both ends of the range (FU-MSG-P04).
    #[test]
    fn raw_decoders_enforce_the_microseconds_range() -> Result<(), Box<dyn Error>> {
        let mut wrong = Vec::new();
        for (value, accepted) in [
            (-1_i32, false),
            (0_i32, true),
            (999_999_i32, true),
            (1_000_000_i32, false),
        ] {
            for (name, _field, outcome) in microseconds_outcomes(&Integer::from(value))? {
                if outcome.is_ok() != accepted {
                    wrong.push((name, value, outcome));
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "decoders that disagree with RFC 4120 Microseconds: {wrong:?}"
        );
        Ok(())
    }

    /// A refused Microseconds INTEGER has one shape wherever it is refused, at decode and at
    /// build (FU-MSG-P06, FU-MSG-P10).
    ///
    /// `field` is the name its own message gives the value (`cusec` or `usec`, not the other),
    /// `expected` is the upper bound and `actual` the value.
    #[test]
    fn microseconds_refusals_have_one_shape() -> Result<(), Box<dyn Error>> {
        let mut shapes = Vec::new();
        for value in [-1_i32, 1_000_000_i32] {
            for (name, own_field, outcome) in microseconds_outcomes(&Integer::from(value))? {
                let (field, expected, actual) = outcome
                    .err()
                    .flatten()
                    .ok_or_else(|| format!("{name}: no InvalidMessage for {value}"))?;
                shapes.push((
                    name,
                    field == own_field,
                    expected,
                    actual == value.to_string(),
                ));
            }
        }
        let wrong: Vec<_> = shapes
            .iter()
            .filter(|(_name, named, expected, quoted)| {
                !named || *expected != 999_999_i32 || !quoted
            })
            .collect();
        assert!(wrong.is_empty(), "refusals of another shape: {wrong:?}");
        Ok(())
    }

    /// Every decoder that quotes a peer's header INTEGER in its error quotes at most
    /// `MAX_INTEGER_TEXT` characters of a 64 KiB value (FU-MSG-P02).
    #[test]
    fn wide_header_integers_are_quoted_with_bounded_text() -> Result<(), Box<dyn Error>> {
        let mut too_long = Vec::new();
        let microseconds = microseconds_outcomes(&wide_integer()?)?
            .into_iter()
            .map(|(name, _own_field, outcome)| {
                (
                    name,
                    outcome
                        .err()
                        .flatten()
                        .map(|(_field, _expected, actual)| actual),
                )
            })
            .collect();
        for (name, found) in [
            ap_and_ticket_texts()?,
            kdc_texts()?,
            protected_texts()?,
            microseconds,
        ]
        .into_iter()
        .flatten()
        {
            let quoted_text =
                found.ok_or_else(|| format!("{name}: no InvalidMessage for a wide INTEGER"))?;
            if quoted_text.len() > MAX_INTEGER_TEXT {
                too_long.push((name, quoted_text.len()));
            }
        }
        assert!(
            too_long.is_empty(),
            "decoders that quoted the whole INTEGER: {too_long:?}"
        );
        Ok(())
    }

    /// `Debug` of the encrypted-data wrapper prints a peer's 64 KiB key version as at
    /// most `MAX_INTEGER_TEXT` characters (FU-MSG-P03).
    #[test]
    fn a_wide_kvno_is_debug_printed_with_bounded_text() -> Result<(), Box<dyn Error>> {
        let data = WrapperData::new(18, vec![0_u8; 16].into()).with_kvno(Some(wide_integer()?));
        let text = format!("{data:?}");
        assert!(
            text.len() <= 3 * MAX_INTEGER_TEXT,
            "Debug printed {} characters",
            text.len()
        );
        let small =
            WrapperData::new(18, vec![0_u8; 16].into()).with_kvno(Some(Integer::from(23_130_i32)));
        assert!(
            format!("{small:?}").contains("23130"),
            "Debug dropped the key version"
        );
        Ok(())
    }

    /// Random-confounder encoded AP replies retain the RFC encrypted-part value.
    #[test]
    fn encoded_ap_reply_decrypts_to_known_answer() -> Result<(), Box<dyn Error>> {
        let wire = hex::decode("7B1C301AA011180F31393934303631303036303331375AA105020301E240")?;
        let part = ap_rep::decode_enc_ap_rep_part(&wire)?;
        let key = EncryptionKey::new(18, vec![0x11; 32]);
        let encoded = ap_rep::build_encoded(&part, &key, Some(7))?;
        let reply = ap_rep::decode(&encoded)?;
        assert_eq!(reply.enc_part.kvno, Some(7));
        assert_eq!(
            der::encode(&ap_rep::decrypt_ap_rep_enc_part(&reply, &key)?)?,
            wire
        );
        Ok(())
    }

    /// Random-confounder encoded AP requests retain the RFC authenticator value.
    #[test]
    fn encoded_ap_request_decrypts_to_known_answer() -> Result<(), Box<dyn Error>> {
        let wire = hex::decode(concat!(
            "623E303CA003020105A10D1B0B4558414D504C452E434F4DA20E300C",
            "A003020101A10530031B0161A403020100A511180F31393934303631303036303331375A"
        ))?;
        let authenticator = ap_req::decode_authenticator(&wire)?;
        let key = EncryptionKey::new(18, vec![0x11; 32]);
        let encoded = ap_req::build_encoded(
            ticket_value()?,
            ap_req::ap_options_from_bits(0),
            &authenticator,
            &key,
            11,
            None,
        )?;
        let request = ap_req::decode(&encoded)?;
        assert_eq!(
            der::encode(&ap_req::decrypt_ap_req_authenticator(&request, &key, 11)?)?,
            wire
        );
        Ok(())
    }

    /// Random-confounder encoded tickets retain a known RFC encrypted ticket part.
    #[test]
    fn encoded_ticket_decrypts_to_known_answer() -> Result<(), Box<dyn Error>> {
        let wire = hex::decode(concat!(
            "6381A53081A2A007030500FEDCBA98A1133011A003020101A10A04",
            "083132333435363738A2101B0E415448454E412E4D49542E454455A31A",
            "3018A003020101A111300F1B066866747361691B056578747261A42E",
            "302CA003020101A12504234544552C4D49542E2C415448454E412E2C",
            "57415348494E47544F4E2E4544552C43532EA511180F313939343036",
            "31303036303331375AA711180F31393934303631303036303331375A"
        ))?;
        let part = ticket::decode_enc_ticket_part(&wire)?;
        let fixture = ticket_value()?;
        let key = EncryptionKey::new(18, vec![0x11; 32]);
        let encoded = ticket::build_encoded(fixture.realm, fixture.sname, &part, &key, None)?;
        assert_eq!(
            der::encode(&ticket::decrypt_ticket_enc_part(
                &ticket::decode(&encoded)?,
                &key
            )?)?,
            wire
        );
        Ok(())
    }
}
