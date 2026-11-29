use super::*;

/// Survivor-driven client tests (todo 29): option bits, renewal bits, the nonce
/// and the stepwise option accessors.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use rskrb5_ng::{
        client::{
            build_preauthenticated_tgt_as_req, build_s4u2self_req,
            stepwise::{InitCredsOptions, TicketOptions},
        },
        preauth::{pkinit::AnonymousOptions, spake::Policy},
    };

    use super::*;

    /// The forwardable bit.
    const FORWARDABLE: u32 = 0x4000_0000;
    /// The proxiable bit.
    const PROXIABLE: u32 = 0x1000_0000;
    /// A padata type no policy inspects.
    const UNKNOWN_PADATA: i32 = 9999;

    /// Setting a flag is idempotent, clearing it is idempotent, and no other bit moves.
    #[test]
    fn stepwise_flags_set_and_clear_only_their_bit() -> Result<(), TestError> {
        let now = timestamp(1_893_553_452)?;
        let initial = InitCredsOptions::new(AsReq::new(now, 1));
        let base = initial.request().kdc_option_bits() & !(FORWARDABLE | PROXIABLE);
        let bits = |options: &InitCredsOptions| options.request().kdc_option_bits();
        let options = initial.with_forwardable(true).with_forwardable(true);
        assert_eq!(bits(&options), base | FORWARDABLE);
        let options = options.with_proxiable(true);
        assert_eq!(bits(&options), base | FORWARDABLE | PROXIABLE);
        let options = options.with_forwardable(false).with_forwardable(false);
        assert_eq!(bits(&options), base | PROXIABLE);
        let options = options.with_proxiable(false);
        assert_eq!(bits(&options), base);

        let initial = TicketOptions::new(TgsReq::new(now, 2));
        let base = initial.request().kdc_option_bits() & !(FORWARDABLE | PROXIABLE);
        let bits = |options: &TicketOptions| options.request().kdc_option_bits();
        let options = initial.with_forwardable(true).with_forwardable(true);
        assert_eq!(bits(&options), base | FORWARDABLE);
        let options = options.with_proxiable(true);
        assert_eq!(bits(&options), base | FORWARDABLE | PROXIABLE);
        let options = options.with_forwardable(false).with_forwardable(false);
        assert_eq!(bits(&options), base | PROXIABLE);
        let options = options.with_proxiable(false);
        assert_eq!(bits(&options), base);
        Ok(())
    }

    /// A renewal request keeps the bits the caller set and adds renewable and renew.
    #[test]
    fn renewal_adds_its_bits_and_keeps_the_callers() -> Result<(), TestError> {
        let now = timestamp(1_893_553_452)?;
        let mut request = TgsReq::new(now, 1);
        request.set_kdc_option_bits(0);
        assert_eq!(
            request.clone().with_renewal().kdc_option_bits(),
            KDC_OPTION_RENEWABLE | KDC_OPTION_RENEW
        );
        request.set_kdc_option_bits(KDC_OPTION_RENEWABLE | KDC_OPTION_RENEW);
        assert_eq!(
            request.with_renewal().kdc_option_bits(),
            KDC_OPTION_RENEWABLE | KDC_OPTION_RENEW
        );
        Ok(())
    }

    /// The nonce can be replaced.
    #[test]
    fn the_nonce_can_be_replaced() -> Result<(), TestError> {
        let mut request = TgsReq::new(timestamp(1_893_553_452)?, 1);
        request.set_nonce(0x0102_0304);
        assert_eq!(request.nonce(), 0x0102_0304);
        Ok(())
    }

    /// The SPAKE policy and the anonymous request read back as they were set.
    #[test]
    fn stepwise_options_report_spake_and_anonymous_settings() -> Result<(), TestError> {
        let options = InitCredsOptions::new(AsReq::new(timestamp(1_893_553_452)?, 1));
        assert!(options.spake_policy().is_none());
        assert!(options.anonymous().is_none());
        let options = options
            .with_spake_policy(Policy::default())
            .with_anonymous(AnonymousOptions::Full);
        assert!(options.spake_policy().is_some());
        assert_eq!(options.anonymous(), Some(AnonymousOptions::Full));
        Ok(())
    }

    /// The subkey of a verified kpasswd AP-REP is the server's, when it sent one.
    #[test]
    fn a_kpasswd_ap_rep_subkey_is_reported() -> Result<(), TestError> {
        use rasn::{der, types::Integer};

        let built = sample_built_kpasswd_request()?;
        let enc_part = rasn_kerberos::EncApRepPart {
            ctime: kerberos_time(1_893_553_452)?,
            cusec: Integer::from(456_789_u32),
            subkey: Some(rasn_kerberos::EncryptionKey {
                r#type: 18,
                value: vec![0x33; 32].into(),
            }),
            seq_number: Some(99),
        };
        let cipher = AesSha1Etype::Aes256
            .encrypt_message_with_confounder(
                built.ap_req().session_key().value(),
                &der::encode(&enc_part).context("EncApRepPart encodes")?,
                AP_REP_ENCPART_USAGE,
                &decode_hex(AS_REP_CONFOUNDER)?,
            )
            .context("AP-REP encrypts")?;
        let ap_rep = der::encode(&rasn_kerberos::ApRep {
            pvno: Integer::from(5_i32),
            msg_type: Integer::from(15_i32),
            enc_part: rasn_kerberos::EncryptedData {
                etype: built.ap_req().session_key().etype(),
                kvno: None,
                cipher: cipher.into(),
            },
        })
        .context("AP-REP encodes")?;
        let reply = KpasswdReply::parse(&kpasswd_reply_with_ap_rep(&built, &ap_rep)?)
            .context("kpasswd reply parses")?;
        let verified = verify_kpasswd_ap_rep(&reply, &built)
            .context("AP-REP verifies")?
            .context("successful reply has AP-REP")?;
        let subkey = verified.subkey().context("the subkey is reported")?;
        assert_eq!(subkey.etype(), 18);
        assert_eq!(subkey.value().as_ref(), &[0x33_u8; 32][..]);
        Ok(())
    }

    /// A built request replaces its own padata type and keeps every other one.
    #[test]
    fn builders_replace_only_their_own_padata() -> Result<(), TestError> {
        use rasn::der;

        let marker = |kind: i32, byte: u8| rasn_kerberos::PaData {
            r#type: kind,
            value: vec![byte].into(),
        };
        let values = |padata: &[rasn_kerberos::PaData], kind: i32| -> Vec<Vec<u8>> {
            padata
                .iter()
                .filter(|entry| entry.r#type == kind)
                .map(|entry| entry.value.to_vec())
                .collect()
        };
        let now = timestamp(1_893_553_452)?;
        // AS-REQ: the caller's PA-ENC-TIMESTAMP is replaced by the built one.
        let key = EncryptionKey::new(18, vec![0x11; 32]);
        let stale = pa_enc_timestamp_with_confounder(
            &key,
            timestamp(1_893_553_000)?,
            1,
            &decode_hex(AS_REP_CONFOUNDER)?,
            None,
        )?;
        let stale_value = stale.value.to_vec();
        let options = AsReq::new(now, 5)
            .with_etypes(vec![18_i32])
            .with_padata(vec![stale, marker(UNKNOWN_PADATA, 2)]);
        let built = build_preauthenticated_tgt_as_req(
            Principal::user("TEST.GOKRB5", "testuser1"),
            options,
            &key,
            None,
        )?;
        let rasn_kerberos::AsReq(request) = der::decode(built.der())?;
        let padata = request.padata.unwrap_or_default();
        let stamps = values(&padata, PA_ENC_TIMESTAMP);
        assert_eq!(stamps.len(), 1);
        assert_ne!(stamps.first(), Some(&stale_value));
        assert_eq!(values(&padata, UNKNOWN_PADATA), [vec![2_u8]]);
        // S4U2Self: the caller's PA-FOR-USER is replaced by the built one.
        let tgt = sample_tgt_session()?;
        let options = TgsReq::new(now, 6)
            .with_etypes(vec![18_i32])
            .with_padata(vec![marker(PA_FOR_USER, 1), marker(UNKNOWN_PADATA, 2)]);
        let built = build_s4u2self_req(&tgt, Principal::user("TEST.GOKRB5", "bob"), options)?;
        let rasn_kerberos::TgsReq(request) = der::decode(built.der())?;
        let padata = request.padata.unwrap_or_default();
        let for_user = values(&padata, PA_FOR_USER);
        assert_eq!(for_user.len(), 1);
        assert_ne!(for_user.first(), Some(&vec![1_u8]));
        assert_eq!(values(&padata, UNKNOWN_PADATA), [vec![2_u8]]);
        Ok(())
    }
}
