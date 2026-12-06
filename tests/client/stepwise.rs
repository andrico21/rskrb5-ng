use super::*;

/// The stepwise exchange engine against deterministic fake KDCs (WP-04).
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    extern crate alloc;

    use alloc::sync::Arc;
    use core::net::{IpAddr, Ipv4Addr};
    use std::{sync::Mutex, thread::sleep};

    use rasn::der;
    use rskrb5_ng::{
        client::{
            AsRepSession,
            stepwise::{
                Answer, ArmorRequest, ArmoredExchange, ArmoredReply, Exchange, ExchangeStep,
                InitCreds, InitCredsOptions, Prompt, Responder, StepInput, TicketCreds,
                TicketOptions, drive,
            },
        },
        crypto::CryptoPolicy,
        extensions::{
            ClientPreauth, Extension, PreauthInput, PreauthState, ProviderError, Registry,
        },
        ticket::encode as encode_ticket,
    };
    use zeroize::Zeroizing;

    use super::*;

    /// A responder that answers every password prompt and counts the prompts.
    struct CountingResponder {
        /// Prompts seen, in order.
        prompts: Vec<Prompt>,
    }

    impl Responder for CountingResponder {
        fn respond(&mut self, prompt: &Prompt) -> Result<Answer, ProviderError> {
            self.prompts.push(prompt.clone());
            Ok(Answer::Password(Password::from_vec(
                TESTUSER_PASSWORD.to_vec(),
            )))
        }
    }

    /// The AS template of the fake-KDC tests.
    fn as_options() -> Result<AsReq, TestError> {
        Ok(AsReq::new(timestamp(1_893_553_447)?, 0x1122_3344).with_etypes(vec![18_i32]))
    }

    /// The outbound request of `step`, or a test failure.
    fn outbound(step: ExchangeStep) -> Result<(String, Vec<u8>, bool), TestError> {
        if let ExchangeStep::Outbound(outbound) = step {
            return Ok((
                outbound.realm().to_owned(),
                outbound.message().to_vec(),
                outbound.follow_up(),
            ));
        }
        Err(format!("expected an outbound request, got {step:?}").into())
    }

    /// Every request of an exchange carries a new nonce.
    ///
    /// A reply to one request then cannot be replayed to another of the conversation (RFC 6113
    /// section 5.4.3; MIT draws one per try, `get_in_tkt.c` `init_creds_step_request`).
    #[test]
    fn each_request_of_an_exchange_carries_a_fresh_nonce() -> Result<(), TestError> {
        // Given an exchange whose first request met a PREAUTH_REQUIRED.
        let mut exchange = InitCreds::with_password(
            Principal::user("TEST.GOKRB5", "testuser1"),
            Some(Password::from_vec(TESTUSER_PASSWORD.to_vec())),
            InitCredsOptions::new(as_options()?),
        );
        let (_, first, _) = outbound(exchange.step(StepInput::Start)?)?;
        // When the preauthenticated retry is built.
        let (_, retry, _) =
            outbound(exchange.step(StepInput::Reply(&synthetic_preauth_required_error()?))?)?;
        // Then the first request keeps the caller's nonce and the retry has another.
        let nonce = |bytes: &[u8]| -> Result<u32, TestError> {
            let rasn_kerberos::AsReq(message) = der::decode(bytes)?;
            Ok(message.req_body.nonce)
        };
        assert_eq!(nonce(&first)?, 0x1122_3344);
        assert_ne!(nonce(&retry)?, nonce(&first)?);
        Ok(())
    }

    /// An exchange of the password-less client that has reached its password prompt: with
    /// `assume` the first request waits for the password, else the challenge's retry does.
    fn at_password_prompt(
        assume: bool,
        origin: SystemTime,
    ) -> Result<InitCreds<'static>, TestError> {
        let request = AsReq::new(origin, 0x1122_3344)
            .with_etypes(vec![18_i32])
            .with_assume_preauthentication(assume);
        let mut exchange = InitCreds::with_password(
            Principal::user("TEST.GOKRB5", "testuser1"),
            None,
            InitCredsOptions::new(request),
        );
        let mut step = exchange.step(StepInput::Start)?;
        if !assume {
            drop(outbound(step)?);
            step = exchange.step(StepInput::Reply(&synthetic_preauth_required_error()?))?;
        }
        assert!(matches!(step, ExchangeStep::Prompt(_)), "{step:?}");
        Ok(exchange)
    }

    /// The requested end time (`till`) of the request built from the password answer.
    fn till_after_the_answer(exchange: &mut InitCreds<'static>) -> Result<i64, TestError> {
        let answer = Answer::Password(Password::from_vec(TESTUSER_PASSWORD.to_vec()));
        let (_, request, _) = outbound(exchange.step(StepInput::Answer(answer))?)?;
        let rasn_kerberos::AsReq(message) = der::decode(&request)?;
        Ok(message.req_body.till.0.timestamp())
    }

    /// A password prompt that takes time does not age the request.
    ///
    /// The request clock follows the monotonic time elapsed since the exchange was created, so
    /// the lifetime asked for and the reply start-time check count from the request, not from
    /// the options (MIT `set_request_times` runs at the top of every `init_creds_step_request`).
    /// Time is under test here, hence the one bounded wait.
    #[test]
    fn a_slow_prompt_does_not_age_the_request() -> Result<(), TestError> {
        let origin = UNIX_EPOCH
            + Duration::from_secs(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs());
        // Given exchanges that answer at once (the control) and exchanges still at the prompt.
        let mut control = Vec::new();
        let mut waiting = Vec::new();
        for assume in [false, true] {
            control.push(till_after_the_answer(&mut at_password_prompt(
                assume, origin,
            )?)?);
            waiting.push(at_password_prompt(assume, origin)?);
        }
        // When the prompts are answered after more than a second.
        sleep(Duration::from_millis(1_100));
        // Then each request asks for an end time at least a second later than the control's.
        for (exchange, baseline) in waiting.iter_mut().zip(control) {
            let till = till_after_the_answer(exchange)?;
            assert!(
                (baseline + 1..baseline + 5).contains(&till),
                "till {till} against the control {baseline}"
            );
        }
        Ok(())
    }

    /// A `KDC_ERR_PREAUTH_EXPIRED` starts the exchange over once with a new first request.
    ///
    /// The error means a cookie or freshness token outlived its lifetime; a second one ends the
    /// exchange with the KDC's error (MIT `get_in_tkt.c` restarts the init-creds loop on it).
    #[test]
    fn an_expired_preauthentication_restarts_the_exchange_once() -> Result<(), TestError> {
        let mut template: rasn_kerberos::KrbError =
            der::decode(&synthetic_preauth_required_error()?)?;
        template.error_code = 90_i32;
        let expired = der::encode(&template)?;
        let mut exchange = InitCreds::with_password(
            Principal::user("TEST.GOKRB5", "testuser1"),
            Some(Password::from_vec(TESTUSER_PASSWORD.to_vec())),
            InitCredsOptions::new(as_options()?),
        );
        let (_, first, _) = outbound(exchange.step(StepInput::Start)?)?;
        let (_, retry, _) =
            outbound(exchange.step(StepInput::Reply(&synthetic_preauth_required_error()?))?)?;
        let request = |bytes: &[u8]| -> Result<rasn_kerberos::KdcReqBody, TestError> {
            let rasn_kerberos::AsReq(message) = der::decode(bytes)?;
            Ok(message.req_body)
        };
        // When the KDC answers the preauthenticated retry with PREAUTH_EXPIRED.
        let (_, restarted, _) = outbound(
            exchange
                .step(StepInput::Reply(&expired))
                .map_err(|error| error.to_string())?,
        )?;
        // Then the exchange starts over: a new first request, with a nonce of its own.
        let nonces =
            [&first, &retry, &restarted].map(|bytes| request(bytes).map(|body| body.nonce));
        assert_eq!(nonces[0].as_ref().ok(), Some(&0x1122_3344));
        assert_ne!(nonces[2].as_ref().ok(), nonces[1].as_ref().ok());
        assert_ne!(nonces[2].as_ref().ok(), nonces[0].as_ref().ok());
        let padata = |bytes: &[u8]| -> Result<Vec<i32>, TestError> {
            let rasn_kerberos::AsReq(message) = der::decode(bytes)?;
            Ok(message
                .padata
                .unwrap_or_default()
                .iter()
                .map(|entry| entry.r#type)
                .collect())
        };
        assert!(padata(&retry)?.contains(&PA_ENC_TIMESTAMP));
        assert!(!padata(&restarted)?.contains(&PA_ENC_TIMESTAMP));
        // And a second PREAUTH_EXPIRED ends it with the KDC's error.
        let refusal = exchange.step(StepInput::Reply(&expired));
        assert!(
            matches!(&refusal, Err(Error::Kdc(error)) if error.error_code() == 90_i32),
            "{:?}",
            refusal.map(|_step| ())
        );
        Ok(())
    }

    /// Multi-round password exchange: probe, prompt, preauthenticated request, AS-REP.
    #[test]
    fn password_exchange_prompts_once_and_completes() -> Result<(), TestError> {
        let client = Principal::user("TEST.GOKRB5", "testuser1");
        let reply_key =
            derive_password_reply_key(&client, TESTUSER_PASSWORD, &password_key_info())?;
        let mut kdc = PreauthTransport::new(reply_key, None);
        let mut exchange =
            InitCreds::with_password(client.clone(), None, InitCredsOptions::new(as_options()?));

        let (realm, first, follow_up) = outbound(exchange.step(StepInput::Start)?)?;
        assert_eq!((realm.as_str(), follow_up), ("TEST.GOKRB5", false));
        let challenge = kdc.send(&realm, &first)?;
        let prompt = exchange.step(StepInput::Reply(&challenge))?;
        let ExchangeStep::Prompt(Prompt::Password { client: asked }) = prompt else {
            return Err(format!("expected a password prompt, got {prompt:?}").into());
        };
        assert_eq!(asked, client);
        let answer = Answer::Password(Password::from_vec(TESTUSER_PASSWORD.to_vec()));
        assert_eq!(format!("{answer:?}"), "Answer::Password([REDACTED])");
        let (second_realm, second, continued) =
            outbound(exchange.step(StepInput::Answer(answer))?)?;
        assert!(
            continued,
            "the preauthenticated request continues the exchange"
        );
        let reply = kdc.send(&second_realm, &second)?;
        let ExchangeStep::Complete(session) = exchange.step(StepInput::Reply(&reply))? else {
            return Err("expected the finished credential".into());
        };

        assert_eq!(kdc.calls, 2);
        assert_eq!(session.client(), &client);
        assert_eq!(session.service(), &Principal::tgt_service("TEST.GOKRB5"));
        assert!(matches!(
            exchange.step(StepInput::Start),
            Err(Error::UnexpectedStepInput { expected: _ })
        ));
        Ok(())
    }

    /// The blocking driver answers prompts through the responder.
    #[test]
    fn drive_answers_prompts_through_the_responder() -> Result<(), TestError> {
        let client = Principal::user("TEST.GOKRB5", "testuser1");
        let reply_key =
            derive_password_reply_key(&client, TESTUSER_PASSWORD, &password_key_info())?;
        let mut kdc = PreauthTransport::new(reply_key, None);
        let mut responder = CountingResponder {
            prompts: Vec::new(),
        };
        let mut exchange =
            InitCreds::with_password(client.clone(), None, InitCredsOptions::new(as_options()?));

        let session = drive(&mut kdc, &mut exchange, &mut responder)?;

        assert_eq!(session.client(), &client);
        assert_eq!(responder.prompts, [Prompt::Password { client }]);
        Ok(())
    }

    /// QA failure scenario: an AS-REP that answers another nonce is rejected.
    #[test]
    fn replayed_as_rep_with_another_nonce_is_rejected() -> Result<(), TestError> {
        let client = Principal::user("TEST.GOKRB5", "testuser1");
        let keytab = keytab_with_reply_key(3)?;
        let mut exchange =
            InitCreds::with_keytab(client, keytab, InitCredsOptions::new(as_options()?));
        let (_, request, _) = outbound(exchange.step(StepInput::Start)?)?;
        let decoded: rasn_kerberos::AsReq = der::decode(&request)?;
        let built = built_request_from_der(decoded, &request)?;
        let replayed = synthetic_as_rep(&built, built.nonce().wrapping_add(1))?;

        let result = exchange.step(StepInput::Reply(&replayed));

        assert!(
            matches!(result, Err(Error::NonceMismatch { expected, actual }) if actual == expected.wrapping_add(1)),
            "{result:?}"
        );
        Ok(())
    }

    /// An input the exchange does not expect is refused and the state is kept.
    #[test]
    fn unexpected_input_keeps_the_exchange() -> Result<(), TestError> {
        let client = Principal::user("TEST.GOKRB5", "testuser1");
        let mut exchange = InitCreds::with_keytab(
            client,
            keytab_with_reply_key(3)?,
            InitCredsOptions::new(as_options()?),
        );
        assert!(matches!(
            exchange.step(StepInput::Reply(b"early")),
            Err(Error::UnexpectedStepInput { expected: "start" })
        ));
        assert!(matches!(
            exchange.step(StepInput::Start)?,
            ExchangeStep::Outbound(_)
        ));
        Ok(())
    }

    /// Request addresses come from the options; none by default.
    #[test]
    fn addresses_follow_the_options() -> Result<(), TestError> {
        let client = Principal::user("TEST.GOKRB5", "testuser1");
        for (addresses, expected) in [
            (Vec::new(), None),
            (
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                Some(vec![(2_i32, vec![127_u8, 0, 0, 1])]),
            ),
        ] {
            let options = InitCredsOptions::new(as_options()?).with_addresses(addresses);
            let mut exchange =
                InitCreds::with_keytab(client.clone(), keytab_with_reply_key(3)?, options);
            let (_, request, _) = outbound(exchange.step(StepInput::Start)?)?;
            let decoded: rasn_kerberos::AsReq = der::decode(&request)?;
            let actual = decoded.0.req_body.addresses.map(|list| {
                list.iter()
                    .map(|address| (address.addr_type, address.address.to_vec()))
                    .collect::<Vec<_>>()
            });
            assert_eq!(actual, expected);
        }
        Ok(())
    }

    /// `noaddresses = false` binds requests to `extra_addresses` and fails without them.
    #[test]
    fn extra_addresses() -> Result<(), TestError> {
        let bound =
            Config::parse("[libdefaults]\n noaddresses = false\n extra_addresses = 192.0.2.7\n")?;
        let options = InitCredsOptions::from_config(&bound, timestamp(1_893_553_447)?, 7)?;
        assert_eq!(
            options.request().addresses(),
            [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]
        );
        let unbound = Config::parse("[libdefaults]\n noaddresses = false\n")?;
        assert!(matches!(
            InitCredsOptions::from_config(&unbound, timestamp(1_893_553_447)?, 7),
            Err(Error::NoRequestAddresses)
        ));
        let default = InitCredsOptions::from_config(&Config::new(), timestamp(1_893_553_447)?, 7)?;
        assert_eq!(
            default.request().addresses(),
            [IpAddr::V4(Ipv4Addr::UNSPECIFIED); 0]
        );
        Ok(())
    }

    /// The forwardable and proxiable options set and clear their request bits.
    #[test]
    fn flag_options_set_request_bits() -> Result<(), TestError> {
        let options = InitCredsOptions::new(as_options()?)
            .with_forwardable(true)
            .with_proxiable(true);
        assert_eq!(
            options.request().kdc_option_bits() & 0x5000_0000,
            0x5000_0000
        );
        let cleared = options.with_forwardable(false).with_proxiable(false);
        assert_eq!(cleared.request().kdc_option_bits() & 0x5000_0000, 0);
        Ok(())
    }

    /// Under `kdc_timesync` a reply from a skewed KDC is accepted and its offset kept;
    /// without it the reply start time must be within the clock skew.
    #[test]
    fn kdc_timesync() -> Result<(), TestError> {
        let now = timestamp(1_893_553_447)?;
        assert!(InitCredsOptions::from_config(&Config::new(), now, 1)?.kdc_timesync());
        let off = Config::parse("[libdefaults]\n kdc_timesync = 0\n")?;
        assert!(!InitCredsOptions::from_config(&off, now, 1)?.kdc_timesync());
        let client = Principal::user("TEST.GOKRB5", "testuser1");
        for timesync in [false, true] {
            let options = InitCredsOptions::new(as_options()?).with_kdc_timesync(timesync);
            let mut exchange =
                InitCreds::with_keytab(client.clone(), keytab_with_reply_key(3)?, options);
            let (_, request, _) = outbound(exchange.step(StepInput::Start)?)?;
            let decoded: rasn_kerberos::AsReq = der::decode(&request)?;
            let mut built = built_request_from_der(decoded, &request)?;
            let kdc_clock = timestamp(1_893_553_447 + 3_600)?;
            built.set_reply_clock((kdc_clock, built.reply_clock().1));
            let reply = synthetic_as_rep(&built, built.nonce())?;

            let result = exchange.step(StepInput::Reply(&reply));

            if timesync {
                assert!(matches!(result?, ExchangeStep::Complete(_)));
                let offset = exchange.kdc_time_offset().ok_or("offset")?;
                assert!((3_300..=3_900).contains(&offset), "offset {offset}");
            } else {
                assert!(
                    matches!(result, Err(Error::ReplyTimeConstraint)),
                    "{result:?}"
                );
                assert_eq!(exchange.kdc_time_offset(), None);
            }
        }
        Ok(())
    }

    /// The bound is exact: `max` referrals are followed and the next one is refused with the
    /// limit that was set (FU-DSC-P08).
    #[test]
    fn the_referral_limit_is_exact_at_every_depth() -> Result<(), TestError> {
        let service = Principal::new("FINAL.GOKRB5", 2, ["HTTP", "host.final.gokrb5"]);
        let referral_key = EncryptionKey::new(18, decode_hex(SERVICE_SESSION_KEY)?);
        for max in [1_usize, 2, 3] {
            let tgt = sample_tgt_session()?;
            let options = TicketOptions::new(
                TgsReq::new(timestamp(1_893_553_450)?, 0x7766_5544).with_etypes(vec![18_i32]),
            )
            .with_max_referrals(max);
            let mut exchange = TicketCreds::new(tgt.clone(), service.clone(), options)
                .map_err(|error| error.to_string())?;
            let mut step = exchange
                .step(StepInput::Start)
                .map_err(|error| error.to_string())?;
            let mut current = "TEST.GOKRB5".to_owned();
            let mut key = tgt.session_key().clone();
            // Each hop is answered with a referral TGT to the next realm.
            for hop in 1..=max.saturating_add(1) {
                let (_realm, wire, _) = outbound(step)?;
                let decoded: rasn_kerberos::TgsReq = der::decode(&wire)?;
                let mut built = built_tgs_request_from_der(decoded, &wire)?;
                built.set_client(tgt.client().clone());
                let next = format!("HOP{hop}.GOKRB5");
                let referral = Principal::new(&current, 2, ["krbtgt".to_owned(), next.clone()]);
                let reply = synthetic_tgs_rep_with_service(&built, built.nonce(), &key, &referral)?;
                let outcome = exchange.step(StepInput::Reply(&reply));
                if hop > max {
                    assert!(
                        matches!(outcome, Err(Error::MaxReferralDepth { max: limit }) if limit == max),
                        "max {max}, hop {hop}: {outcome:?}"
                    );
                    assert_eq!(exchange.referral_tgts().len(), max);
                    break;
                }
                step = outcome.map_err(|error| error.to_string())?;
                current = next;
                key = referral_key.clone();
            }
        }
        Ok(())
    }

    /// A service ticket exchange that asked for `canonicalize` completes with the canonical
    /// service name the KDC answers with (MIT `gc_via_tkt.c` `check_reply_server`).
    #[test]
    fn a_canonicalized_service_name_completes_the_ticket_exchange() -> Result<(), TestError> {
        let tgt = sample_tgt_session()?;
        let requested = Principal::new("TEST.GOKRB5", 2, ["HTTP", "web"]);
        let canonical = Principal::new("TEST.GOKRB5", 2, ["HTTP", "web.test.gokrb5"]);
        let options = TicketOptions::new(
            TgsReq::new(timestamp(1_893_553_450)?, 0x7766_5544)
                .with_etypes(vec![18_i32])
                .with_kdc_option_bits(KDC_OPTION_CANONICALIZE),
        );
        let mut exchange = TicketCreds::new(tgt.clone(), requested, options)?;
        let (_, wire, _) = outbound(exchange.step(StepInput::Start)?)?;
        let decoded: rasn_kerberos::TgsReq = der::decode(&wire)?;
        let mut built = built_tgs_request_from_der(decoded, &wire)?;
        built.set_client(tgt.client().clone());
        let reply =
            synthetic_tgs_rep_with_service(&built, built.nonce(), tgt.session_key(), &canonical)?;
        let step = exchange
            .step(StepInput::Reply(&reply))
            .map_err(|error| error.to_string())?;
        let ExchangeStep::Complete(ticket) = step else {
            return Err(format!("expected the ticket, got {step:?}").into());
        };
        assert_eq!(ticket.service(), &canonical);
        Ok(())
    }

    /// A referral chain is followed within its bound and stops beyond it.
    #[test]
    fn referrals_are_followed_within_their_bound() -> Result<(), TestError> {
        let service = Principal::new("OTHER.GOKRB5", 2, ["HTTP", "host.other.gokrb5"]);
        let referral_key = EncryptionKey::new(18, decode_hex(SERVICE_SESSION_KEY)?);
        for max in [0_usize, 1] {
            let tgt = sample_tgt_session()?;
            let options = TicketOptions::new(
                TgsReq::new(timestamp(1_893_553_450)?, 0x7766_5544).with_etypes(vec![18_i32]),
            )
            .with_max_referrals(max);
            let mut exchange = TicketCreds::new(tgt.clone(), service.clone(), options)
                .map_err(|error| error.to_string())?;
            let (realm, first, _) = outbound(
                exchange
                    .step(StepInput::Start)
                    .map_err(|error| error.to_string())?,
            )?;
            assert_eq!(realm, "TEST.GOKRB5");
            let decoded: rasn_kerberos::TgsReq = der::decode(&first)?;
            let built = built_tgs_request_from_der(decoded, &first)?;
            assert_eq!(
                built.service(),
                &Principal::new("TEST.GOKRB5", 2, ["krbtgt", "OTHER.GOKRB5"])
            );
            let referral = synthetic_tgs_rep(&built, built.nonce(), tgt.session_key())?;
            let next = exchange.step(StepInput::Reply(&referral));
            if max == 0 {
                assert!(
                    matches!(next, Err(Error::MaxReferralDepth { max: 0 })),
                    "{next:?}"
                );
                continue;
            }
            let (referred_realm, second, _) = outbound(next.map_err(|error| error.to_string())?)?;
            assert_eq!(referred_realm, "OTHER.GOKRB5");
            let referred: rasn_kerberos::TgsReq = der::decode(&second)?;
            let mut referred_built = built_tgs_request_from_der(referred, &second)?;
            referred_built.set_client(tgt.client().clone());
            let reply = synthetic_tgs_rep(&referred_built, referred_built.nonce(), &referral_key)?;
            let ExchangeStep::Complete(ticket) = exchange
                .step(StepInput::Reply(&reply))
                .map_err(|error| error.to_string())?
            else {
                return Err("expected the service ticket".into());
            };
            assert_eq!(ticket.service(), &service);
            assert_eq!(exchange.referral_tgts().len(), 1);
        }
        Ok(())
    }

    /// A user-to-user request names the second ticket and sets ENC-TKT-IN-SKEY.
    #[test]
    fn user_to_user_request_carries_the_second_ticket() -> Result<(), TestError> {
        let tgt = sample_tgt_session()?;
        let server_tgt = sample_tgt_session()?;
        let service = Principal::user("TEST.GOKRB5", "u2u-server");
        let options = TicketOptions::new(
            TgsReq::new(timestamp(1_893_553_450)?, 0x7766_5544).with_etypes(vec![18_i32]),
        )
        .with_user_to_user(server_tgt.ticket())?;
        let mut exchange = TicketCreds::new(tgt, service, options)?;

        let (_, request, _) = outbound(exchange.step(StepInput::Start)?)?;

        let decoded: rasn_kerberos::TgsReq = der::decode(&request)?;
        let body = &decoded.0.req_body;
        let bits = u32::from_be_bytes(body.kdc_options.0.as_raw_slice().try_into()?);
        assert_eq!(bits & 0x0000_0008, 0x0000_0008, "ENC-TKT-IN-SKEY");
        let tickets = body
            .additional_tickets
            .as_ref()
            .ok_or("additional tickets")?;
        assert_eq!(tickets.len(), 1);
        assert_eq!(
            encode_ticket(tickets.first().ok_or("ticket")?)?,
            server_tgt.ticket().as_slice()
        );
        assert!(matches!(
            TicketOptions::new(TgsReq::new(UNIX_EPOCH, 1)).with_user_to_user(b"not a ticket"),
            Err(Error::Decode {
                target: _,
                message: _
            })
        ));
        Ok(())
    }

    /// A registered mechanism for PA type 1000 that answers with a marker.
    struct Marker;

    impl PreauthState for Marker {
        fn process(
            &mut self,
            input: &PreauthInput<'_>,
        ) -> Result<Vec<rasn_kerberos::PaData>, ProviderError> {
            Ok(vec![rasn_kerberos::PaData {
                r#type: input.pa_type,
                value: b"marker".to_vec().into(),
            }])
        }
    }

    impl ClientPreauth for Marker {
        fn id(&self) -> &'static str {
            "marker"
        }

        fn pa_types(&self) -> &[i32] {
            &[1000]
        }

        fn start(&self) -> Box<dyn PreauthState> {
            Box::new(Self)
        }
    }

    /// A `PREAUTH_REQUIRED` error offering encrypted timestamp, ETYPE-INFO2 and PA type 1000.
    fn challenge_offering_the_marker() -> Result<Vec<u8>, TestError> {
        let mut error: rasn_kerberos::KrbError = der::decode(&synthetic_preauth_required_error()?)?;
        let mut offers: rasn_kerberos::MethodData =
            der::decode(error.e_data.as_ref().ok_or("METHOD-DATA")?)?;
        offers.insert(
            0,
            rasn_kerberos::PaData {
                r#type: 2,
                value: Vec::new().into(),
            },
        );
        offers.push(rasn_kerberos::PaData {
            r#type: 1000,
            value: Vec::new().into(),
        });
        error.e_data = Some(der::encode(&offers)?.into());
        Ok(der::encode(&error)?)
    }

    /// What a [`Counting`] mechanism saw: how often it was started and the round of each call.
    type Seen = Arc<Mutex<(usize, Vec<usize>)>>;

    /// A registered mechanism for PA type 1000 that counts its starts and records its rounds.
    struct Counting(Seen);

    impl PreauthState for Counting {
        fn process(
            &mut self,
            input: &PreauthInput<'_>,
        ) -> Result<Vec<rasn_kerberos::PaData>, ProviderError> {
            self.0
                .lock()
                .map_err(|_poisoned| ProviderError::from("the counter is poisoned"))?
                .1
                .push(input.round);
            Ok(vec![rasn_kerberos::PaData {
                r#type: input.pa_type,
                value: b"counted".to_vec().into(),
            }])
        }
    }

    impl ClientPreauth for Counting {
        fn id(&self) -> &'static str {
            "counting"
        }

        fn pa_types(&self) -> &[i32] {
            &[1000]
        }

        fn start(&self) -> Box<dyn PreauthState> {
            if let Ok(mut seen) = self.0.lock() {
                seen.0 = seen.0.saturating_add(1);
            }
            Box::new(Self(Arc::clone(&self.0)))
        }
    }

    /// A `KDC_ERR_PREAUTH_EXPIRED` starts the registered mechanisms afresh.
    ///
    /// MIT frees and re-creates the per-request module state on the restart
    /// (`get_in_tkt.c:803-804`, `k5_preauth_request_context_fini` and `_init`), so a mechanism
    /// is started again and its rounds count from one.
    #[test]
    fn an_expired_preauthentication_restarts_the_registered_mechanisms() -> Result<(), TestError> {
        let seen = Seen::default();
        let config = Config::new();
        let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
        let mut registry = Registry::new();
        registry.register(Extension::ClientPreauth(Arc::new(Counting(Arc::clone(
            &seen,
        )))))?;
        let options =
            InitCredsOptions::new(as_options()?).with_preferred_preauth_types(vec![1000_i32]);
        let password = Password::from_vec(TESTUSER_PASSWORD.to_vec());
        let mut exchange = InitCreds::with_password(
            Principal::user("TEST.GOKRB5", "testuser1"),
            Some(password),
            options,
        )
        .with_preauth(registry.preauth_session(&config, &policy));
        let mut template: rasn_kerberos::KrbError =
            der::decode(&synthetic_preauth_required_error()?)?;
        template.error_code = 90_i32;
        let expired = der::encode(&template)?;
        drop(outbound(exchange.step(StepInput::Start)?)?);
        // When the mechanism answers, the preauthenticated request is refused as expired, and
        // the restarted exchange is challenged again.
        drop(outbound(exchange.step(StepInput::Reply(
            &challenge_offering_the_marker()?,
        ))?)?);
        drop(outbound(exchange.step(StepInput::Reply(&expired))?)?);
        drop(outbound(exchange.step(StepInput::Reply(
            &challenge_offering_the_marker()?,
        ))?)?);
        // Then the mechanism was started twice and counted its rounds from one each time.
        let counted = seen
            .lock()
            .map_err(|_poisoned| "the counter is poisoned")?
            .clone();
        assert_eq!(counted, (2, vec![1, 1]));
        Ok(())
    }

    /// `preferred_preauth_types` decides between a registered mechanism and
    /// encrypted timestamp: the preferred mechanism answers, else the built-in one.
    #[test]
    fn preferred_preauth_types() -> Result<(), TestError> {
        let profile = Config::parse("[libdefaults]\n preferred_preauth_types = 1000, 2\n")?;
        let configured = InitCredsOptions::from_config(&profile, timestamp(1_893_553_447)?, 1)?;
        assert_eq!(configured.preferred_preauth_types(), [1000_i32, 2_i32]);
        let client = Principal::user("TEST.GOKRB5", "testuser1");
        let config = Config::new();
        let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
        let mut registry = Registry::new();
        registry.register(Extension::ClientPreauth(Arc::new(Marker)))?;
        for (preferred, expected) in [(vec![1000_i32], 1000_i32), (Vec::new(), 2_i32)] {
            let options =
                InitCredsOptions::new(as_options()?).with_preferred_preauth_types(preferred);
            let password = Password::from_vec(TESTUSER_PASSWORD.to_vec());
            let mut exchange = InitCreds::with_password(client.clone(), Some(password), options)
                .with_preauth(registry.preauth_session(&config, &policy));
            drop(outbound(exchange.step(StepInput::Start)?)?);

            let (_, request, _) =
                outbound(exchange.step(StepInput::Reply(&challenge_offering_the_marker()?))?)?;

            let decoded: rasn_kerberos::AsReq = der::decode(&request)?;
            let types: Vec<i32> = decoded
                .0
                .padata
                .iter()
                .flatten()
                .map(|entry| entry.r#type)
                .filter(|pa_type| [2_i32, 1000_i32].contains(pa_type))
                .collect();
            assert_eq!(types, [expected]);
        }
        Ok(())
    }

    /// Under `kdc_timesync` the encrypted-timestamp answer replaces the caller's own
    /// PA-ENC-TIMESTAMP and keeps every other caller-supplied padata.
    #[test]
    fn the_timesync_answer_keeps_the_callers_other_padata() -> Result<(), TestError> {
        let stale = pa_enc_timestamp_with_confounder(
            &EncryptionKey::new(18, vec![0x11; 32]),
            timestamp(1_893_553_000)?,
            1,
            &decode_hex(AS_REP_CONFOUNDER)?,
            None,
        )?;
        let stale_value = stale.value.to_vec();
        let marker = rasn_kerberos::PaData {
            r#type: 9999,
            value: vec![2_u8].into(),
        };
        let options = InitCredsOptions::new(as_options()?.with_padata(vec![stale, marker]))
            .with_kdc_timesync(true);
        let password = Password::from_vec(TESTUSER_PASSWORD.to_vec());
        let mut exchange = InitCreds::with_password(
            Principal::user("TEST.GOKRB5", "testuser1"),
            Some(password),
            options,
        );
        drop(outbound(exchange.step(StepInput::Start)?)?);

        let (_, request, _) =
            outbound(exchange.step(StepInput::Reply(&synthetic_preauth_required_error()?))?)?;

        assert!(exchange.kdc_time_offset().is_some());
        let decoded: rasn_kerberos::AsReq = der::decode(&request)?;
        let padata = decoded.0.padata.unwrap_or_default();
        let values = |kind: i32| -> Vec<Vec<u8>> {
            padata
                .iter()
                .filter(|entry| entry.r#type == kind)
                .map(|entry| entry.value.to_vec())
                .collect()
        };
        let stamps = values(PA_ENC_TIMESTAMP);
        assert_eq!(stamps.len(), 1);
        assert_ne!(stamps.first(), Some(&stale_value));
        assert_eq!(values(9_999_i32), [vec![2_u8]]);
        Ok(())
    }

    /// An armor that records what the engine hands it, then refuses.
    struct Recording(Arc<Mutex<Vec<(String, usize, usize)>>>);

    impl ArmoredExchange for Recording {
        fn armor_request(
            &mut self,
            request: &ArmorRequest<'_>,
        ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
            self.0
                .lock()
                .map_err(|_poisoned| ProviderError::from("poisoned"))?
                .push((
                    format!("{request:?}"),
                    request.request.len(),
                    request.body.len(),
                ));
            Err("recorded".into())
        }

        fn unwrap_reply(&mut self, _reply: &[u8]) -> Result<ArmoredReply, ProviderError> {
            Err("no reply expected".into())
        }
    }

    /// The `Debug` of an armor request names its sizes and flags and carries no bytes.
    #[test]
    fn an_armor_request_prints_its_sizes_and_flags() -> Result<(), TestError> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut exchange = InitCreds::with_password(
            Principal::user("TEST.GOKRB5", "testuser1"),
            Some(Password::from_vec(TESTUSER_PASSWORD.to_vec())),
            InitCredsOptions::new(as_options()?),
        )
        .with_armor(Recording(Arc::clone(&seen)));
        let started = exchange.step(StepInput::Start);
        assert!(matches!(started, Err(Error::Armor(_))), "{started:?}");
        let recorded = seen.lock().map_err(|_poisoned| "poisoned")?.clone();
        let [(printed, request_bytes, body_bytes)] = recorded.as_slice() else {
            return Err("the armor is asked once".into());
        };
        assert_eq!(
            *printed,
            format!(
                "ArmorRequest {{ request_bytes: {request_bytes}, body_bytes: {body_bytes}, cookie: false, canonicalize: false }}"
            )
        );
        Ok(())
    }

    /// The bodies a [`BodyRecorder`] was asked to bind to.
    type Bodies = Arc<Mutex<Vec<Vec<u8>>>>;

    /// A registered mechanism for PA type 1000 that records the request body it is given.
    struct BodyRecorder(Bodies);

    impl PreauthState for BodyRecorder {
        fn process(
            &mut self,
            input: &PreauthInput<'_>,
        ) -> Result<Vec<rasn_kerberos::PaData>, ProviderError> {
            self.0
                .lock()
                .map_err(|_poisoned| ProviderError::from("the recorder is poisoned"))?
                .push(input.request_body.to_vec());
            Ok(vec![rasn_kerberos::PaData {
                r#type: input.pa_type,
                value: b"recorded".to_vec().into(),
            }])
        }
    }

    impl ClientPreauth for BodyRecorder {
        fn id(&self) -> &'static str {
            "body-recorder"
        }

        fn pa_types(&self) -> &[i32] {
            &[1000]
        }

        fn start(&self) -> Box<dyn PreauthState> {
            Box::new(Self(Arc::clone(&self.0)))
        }
    }

    /// An armor that sends the request as it is and unwraps nothing.
    struct PassThrough;

    impl ArmoredExchange for PassThrough {
        fn armor_request(
            &mut self,
            request: &ArmorRequest<'_>,
        ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
            Ok(Zeroizing::new(request.request.to_vec()))
        }

        fn unwrap_reply(&mut self, reply: &[u8]) -> Result<ArmoredReply, ProviderError> {
            Ok(ArmoredReply::new(
                Zeroizing::new(reply.to_vec()),
                None,
                None,
            ))
        }
    }

    /// An armor that sends no `canonicalize` option leaves the bound body without it.
    ///
    /// The caller asked for canonicalization, but the engine binds to the body the armor sent,
    /// and this armor sent the request unchanged.
    #[test]
    fn a_pass_through_armor_binds_to_the_body_without_canonicalize() -> Result<(), TestError> {
        let bodies = Bodies::default();
        let config = Config::new();
        let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
        let mut registry = Registry::new();
        registry.register(Extension::ClientPreauth(Arc::new(BodyRecorder(
            Arc::clone(&bodies),
        ))))?;
        let options =
            InitCredsOptions::new(as_options()?.with_kdc_option_bits(KDC_OPTION_CANONICALIZE))
                .with_preferred_preauth_types(vec![1000_i32]);
        let password = Password::from_vec(TESTUSER_PASSWORD.to_vec());
        let mut exchange = InitCreds::with_password(
            Principal::user("TEST.GOKRB5", "testuser1"),
            Some(password),
            options,
        )
        .with_armor(PassThrough)
        .with_preauth(registry.preauth_session(&config, &policy));
        drop(outbound(exchange.step(StepInput::Start)?)?);

        drop(outbound(exchange.step(StepInput::Reply(
            &challenge_offering_the_marker()?,
        ))?)?);

        let recorded = bodies
            .lock()
            .map_err(|_poisoned| "the recorder is poisoned")?
            .clone();
        let [bound] = recorded.as_slice() else {
            return Err("the mechanism answers once".into());
        };
        let body: rasn_kerberos::KdcReqBody = der::decode(bound)?;
        assert_eq!(body.kdc_options.0.get(15).as_deref(), Some(&false));
        Ok(())
    }

    /// After a referral along the configured path, a refused TGT backs off to the realm
    /// just before the target and no further than the realm of the referral.
    #[test]
    fn a_refused_tgt_backs_off_from_the_realm_of_the_referral() -> Result<(), TestError> {
        use rasn::types::Integer;
        use rskrb5_ng::{config::Config, routing::RealmPath};

        let config = Config::parse(
            "[capaths]\nTEST.GOKRB5 = {\nFINAL.GOKRB5 = MID1.GOKRB5\nFINAL.GOKRB5 = MID2.GOKRB5\n}\n",
        )?;
        let path = RealmPath::client(&config.capaths, "TEST.GOKRB5", "FINAL.GOKRB5")?;
        let [_, near, far, end] = path.realms() else {
            return Err(format!("a path of four realms, got {:?}", path.realms()).into());
        };
        let (first_hop, second_hop, last) = (near.clone(), far.clone(), end.clone());
        let tgt = sample_tgt_session()?;
        let service = Principal::new("FINAL.GOKRB5", 2, ["HTTP", "host.final.gokrb5"]);
        let options = TicketOptions::new(
            TgsReq::new(timestamp(1_893_553_450)?, 0x7766_5544).with_etypes(vec![18_i32]),
        )
        .with_realm_path(path);
        let mut exchange = TicketCreds::new(tgt.clone(), service, options)?;
        let target_of = |wire: &[u8]| -> Result<String, TestError> {
            let decoded: rasn_kerberos::TgsReq = der::decode(wire)?;
            let name = decoded.0.req_body.sname.ok_or("sname")?;
            Ok(name
                .string
                .iter()
                .map(|part| String::from_utf8_lossy(part.as_bytes()).into_owned())
                .collect::<Vec<_>>()
                .join("/"))
        };
        let (_, first, _) = outbound(exchange.step(StepInput::Start)?)?;
        assert_eq!(target_of(&first)?, format!("krbtgt/{last}"));
        let decoded: rasn_kerberos::TgsReq = der::decode(&first)?;
        let built = built_tgs_request_from_der(decoded, &first)?;
        let referral = synthetic_tgs_rep_with_service(
            &built,
            built.nonce(),
            tgt.session_key(),
            &Principal::new("TEST.GOKRB5", 2, ["krbtgt", first_hop.as_str()]),
        )?;
        let (hop_realm, second, _) = outbound(exchange.step(StepInput::Reply(&referral))?)?;
        assert_eq!(
            (hop_realm.as_str(), target_of(&second)?),
            (first_hop.as_str(), format!("krbtgt/{last}"))
        );
        let refusal = der::encode(&rasn_kerberos::KrbError {
            pvno: Integer::from(5_i32),
            msg_type: Integer::from(30_i32),
            ctime: None,
            cusec: None,
            stime: kerberos_time(1_893_553_440)?,
            susec: Integer::from(0_i32),
            error_code: 7,
            crealm: None,
            cname: None,
            realm: realm(&first_hop)?,
            sname: rasn_principal(&Principal::new(
                first_hop.as_str(),
                2,
                ["krbtgt", last.as_str()],
            ))?,
            e_text: None,
            e_data: None,
        })?;

        let (_, third, _) = outbound(exchange.step(StepInput::Reply(&refusal))?)?;

        assert_eq!(target_of(&third)?, format!("krbtgt/{second_hop}"));
        Ok(())
    }

    /// A reply that names another server is not the result of a realm-path hop.
    ///
    /// `canonicalize` lets the authenticated reply name another server than the one asked for,
    /// but the request for a TGT of the configured path is no request for the service: a
    /// service ticket in its place is an error, not the exchange's ticket.
    #[test]
    fn a_service_ticket_answering_a_path_hop_is_refused() -> Result<(), TestError> {
        use rskrb5_ng::{config::Config, routing::RealmPath};

        let config = Config::parse("[capaths]\nTEST.GOKRB5 = {\nFINAL.GOKRB5 = MID1.GOKRB5\n}\n")?;
        let path = RealmPath::client(&config.capaths, "TEST.GOKRB5", "FINAL.GOKRB5")?;
        let tgt = sample_tgt_session()?;
        let service = Principal::new("FINAL.GOKRB5", 2, ["HTTP", "host.final.gokrb5"]);
        let options = TicketOptions::new(
            TgsReq::new(timestamp(1_893_553_450)?, 0x7766_5544)
                .with_etypes(vec![18_i32])
                .with_kdc_option_bits(KDC_OPTION_CANONICALIZE),
        )
        .with_realm_path(path);
        let mut exchange = TicketCreds::new(tgt.clone(), service, options)?;
        let (_, first, _) = outbound(exchange.step(StepInput::Start)?)?;
        let decoded: rasn_kerberos::TgsReq = der::decode(&first)?;
        let built = built_tgs_request_from_der(decoded, &first)?;
        let answer = synthetic_tgs_rep_with_service(
            &built,
            built.nonce(),
            tgt.session_key(),
            &Principal::new("TEST.GOKRB5", 2, ["HTTP", "other.test.gokrb5"]),
        )?;
        let outcome = exchange.step(StepInput::Reply(&answer));
        assert!(
            matches!(
                outcome,
                Err(Error::ServicePrincipalMismatch {
                    expected: _,
                    actual: _
                })
            ),
            "{outcome:?}"
        );
        Ok(())
    }

    /// A KDC reply that arrives out of turn never restarts the exchange.
    ///
    /// Not even a `KDC_ERR_PREAUTH_EXPIRED` does: only a reply to a request that is out can.
    #[test]
    fn an_out_of_turn_reply_does_not_restart_the_exchange() -> Result<(), TestError> {
        let mut template: rasn_kerberos::KrbError =
            der::decode(&synthetic_preauth_required_error()?)?;
        template.error_code = 90_i32;
        let expired = der::encode(&template)?;
        let mut exchange = InitCreds::with_password(
            Principal::user("TEST.GOKRB5", "testuser1"),
            Some(Password::from_vec(TESTUSER_PASSWORD.to_vec())),
            InitCredsOptions::new(as_options()?),
        );
        let outcome = exchange.step(StepInput::Reply(&expired));
        assert!(
            matches!(outcome, Err(Error::UnexpectedStepInput { expected: _ })),
            "{outcome:?}"
        );
        Ok(())
    }

    /// A client referral is followed only when the KDC error was authenticated by FAST: an
    /// unarmored exchange that asked for canonicalization gets the KDC's error instead.
    #[test]
    fn an_unarmored_exchange_does_not_follow_a_referral() -> Result<(), TestError> {
        use rasn::types::Integer;

        let client = Principal::user("TEST.GOKRB5", "testuser1");
        let options =
            InitCredsOptions::new(as_options()?.with_kdc_option_bits(KDC_OPTION_CANONICALIZE));
        let mut exchange =
            InitCreds::with_keytab(client.clone(), keytab_with_reply_key(3)?, options);
        drop(outbound(exchange.step(StepInput::Start)?)?);
        let referral = der::encode(&rasn_kerberos::KrbError {
            pvno: Integer::from(5_i32),
            msg_type: Integer::from(30_i32),
            ctime: None,
            cusec: None,
            stime: kerberos_time(1_893_553_440)?,
            susec: Integer::from(0_i32),
            error_code: 68,
            crealm: Some(realm("OTHER.GOKRB5")?),
            cname: Some(rasn_principal(&client)?),
            realm: realm("TEST.GOKRB5")?,
            sname: rasn_principal(&Principal::tgt_service("TEST.GOKRB5"))?,
            e_text: None,
            e_data: None,
        })?;

        let result = exchange.step(StepInput::Reply(&referral));

        assert!(
            matches!(&result, Err(Error::Kdc(error)) if error.error_code() == 68_i32),
            "{result:?}"
        );
        Ok(())
    }

    /// An exchange that completes at once and reports a key expiration.
    struct Expiring(Option<AsRepSession>);

    impl Exchange for Expiring {
        fn advance(&mut self, _input: StepInput<'_>) -> Result<ExchangeStep, Error> {
            let session = self
                .0
                .take()
                .ok_or(Error::UnexpectedStepInput { expected: "start" })?;
            Ok(ExchangeStep::Complete(Box::new(session)))
        }

        fn key_expiration(&self) -> Option<SystemTime> {
            timestamp(1_893_600_000).ok()
        }
    }

    /// A responder that records password-expiry notices.
    struct ExpiryResponder(Vec<SystemTime>);

    impl Responder for ExpiryResponder {
        fn respond(&mut self, prompt: &Prompt) -> Result<Answer, ProviderError> {
            Err(format!("unexpected {prompt:?}").into())
        }

        fn password_expiry(&mut self, expires: SystemTime) {
            self.0.push(expires);
        }
    }

    /// The driver hands a finished exchange's key expiration to the responder
    /// (MIT `krb5_get_init_creds_opt_set_expire_callback`).
    #[test]
    fn drive_reports_the_password_expiry() -> Result<(), TestError> {
        let mut responder = ExpiryResponder(Vec::new());
        let mut exchange = Expiring(Some(sample_tgt_session()?));
        let mut kdc = PreauthTransport::new(EncryptionKey::new(18, vec![0_u8; 32]), None);

        drop(drive(&mut kdc, &mut exchange, &mut responder)?);

        assert_eq!(responder.0, [timestamp(1_893_600_000)?]);
        assert_eq!(kdc.calls, 0, "a finished exchange sends nothing");
        Ok(())
    }

    /// A user-to-user request keeps an ENC-TKT-IN-SKEY bit the caller already set.
    #[test]
    fn user_to_user_keeps_a_preset_enc_tkt_in_skey_bit() -> Result<(), TestError> {
        let tgt = sample_tgt_session()?;
        let server_tgt = sample_tgt_session()?;
        let service = Principal::user("TEST.GOKRB5", "u2u-server");
        let options = TicketOptions::new(
            TgsReq::new(timestamp(1_893_553_450)?, 0x7766_5544)
                .with_etypes(vec![18_i32])
                .with_kdc_option_bits(0x0000_0008),
        )
        .with_user_to_user(server_tgt.ticket())?;
        let mut exchange = TicketCreds::new(tgt, service, options)?;
        let (_, request, _) = outbound(exchange.step(StepInput::Start)?)?;
        let decoded: rasn_kerberos::TgsReq = der::decode(&request)?;
        let bits = u32::from_be_bytes(decoded.0.req_body.kdc_options.0.as_raw_slice().try_into()?);
        assert_eq!(bits & 0x0000_0008, 0x0000_0008, "ENC-TKT-IN-SKEY");
        Ok(())
    }

    /// A realm path is used only when it runs from the TGT's realm to the service's.
    #[test]
    fn a_realm_path_must_end_at_the_service_realm() -> Result<(), TestError> {
        use rskrb5_ng::{config::Config, routing::RealmPath};

        let config = Config::parse(
            "[capaths]\nTEST.GOKRB5 = {\nOTHER.GOKRB5 = MID.GOKRB5\nFINAL.GOKRB5 = MID.GOKRB5\n}\n",
        )?;
        let first_target = |server: &str| -> Result<String, TestError> {
            let tgt = sample_tgt_session()?;
            let path = RealmPath::client(&config.capaths, "TEST.GOKRB5", server)?;
            let service = Principal::new("FINAL.GOKRB5", 2, ["HTTP", "host.final.gokrb5"]);
            let options = TicketOptions::new(
                TgsReq::new(timestamp(1_893_553_450)?, 0x7766_5544).with_etypes(vec![18_i32]),
            )
            .with_realm_path(path);
            let mut exchange = TicketCreds::new(tgt, service, options)?;
            let (_, request, _) = outbound(exchange.step(StepInput::Start)?)?;
            let decoded: rasn_kerberos::TgsReq = der::decode(&request)?;
            let name = decoded.0.req_body.sname.ok_or("sname")?;
            Ok(name
                .string
                .iter()
                .map(|part| String::from_utf8_lossy(part.as_bytes()).into_owned())
                .collect::<Vec<_>>()
                .join("/"))
        };
        // The path ends at the service's realm: its farthest realm is asked first.
        assert_eq!(first_target("FINAL.GOKRB5")?, "krbtgt/FINAL.GOKRB5");
        // The path ends elsewhere: it is ignored and the service's realm is asked.
        assert_eq!(first_target("OTHER.GOKRB5")?, "krbtgt/FINAL.GOKRB5");
        Ok(())
    }
}
