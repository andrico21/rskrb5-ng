//! Downstream API tests for crate-wide domain error propagation (no external services).

/// Causal-chain coverage for every retained error payload.
#[cfg(test)]
#[path = "error_api/sources.rs"]
#[expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
#[cfg_attr(
    feature = "tokio",
    expect(
        clippy::missing_panics_doc,
        reason = "test code is not rendered API documentation"
    )
)]
#[cfg_attr(
    feature = "tokio",
    expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")
)]
mod sources;

/// The GSS major status of NegoEx errors.
#[cfg(test)]
#[cfg(feature = "spnego")]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[path = "error_api/negoex_status.rs"]
mod negoex_status;

/// Peer-controlled text in error messages is escaped or withheld.
#[cfg(test)]
#[cfg(feature = "messages")]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "error_api/peer_text.rs"]
mod peer_text;

/// Domain failures retain their concrete cause through the crate-wide result alias.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    #[cfg(feature = "http")]
    use core::convert::identity;
    use core::error::Error as _;

    #[cfg(feature = "http")]
    use http_types::Request;
    #[cfg(feature = "http")]
    use rskrb5_ng::http;
    #[cfg(all(feature = "spnego", feature = "tokio"))]
    use rskrb5_ng::kadm5;
    use rskrb5_ng::{
        Result, asn1, ccache::CCache, config, crypto::AesSha1Etype, error, keytab::Keytab,
        pac::Pac, replay, routing::RealmPath, trace::Options,
    };
    #[cfg(feature = "messages")]
    use rskrb5_ng::{
        ap_rep, ap_req, authdata, client::principal::Principal, kadmin, kdc_rep, kdc_req, messages,
    };
    #[cfg(feature = "spnego")]
    use rskrb5_ng::{gss, rpcsec_gss, spnego};
    #[cfg(feature = "messages")]
    use rskrb5_ng::{krb_cred, krb_error, krb_priv, krb_safe, messages::PaForUser, ticket};

    /// Exercise `?` in a downstream crate and require the original domain as its source.
    macro_rules! propagates_domain {
        ($name:ident, $domain:ty, $operation:expr) => {
            /// A public domain operation propagates without erasing its cause.
            #[test]
            fn $name() -> core::result::Result<(), Box<dyn core::error::Error>> {
                // Given a real domain operation that rejects its input.
                let operation = || -> Result<()> {
                    // When a downstream caller propagates through the crate alias.
                    let _value = $operation?;
                    Ok(())
                };
                let failure = operation().err().ok_or("expected domain failure")?;
                // Then the concrete domain cause remains inspectable.
                assert!(failure.source().is_some_and(|cause| cause.is::<$domain>()));
                Ok(())
            }
        };
    }

    propagates_domain!(keytab_when_truncated, error::Keytab, Keytab::parse(&[]));
    propagates_domain!(ccache_when_truncated, error::Ccache, CCache::parse(&[]));
    propagates_domain!(
        config_when_boolean_invalid,
        error::Config,
        config::parse_boolean("invalid")
    );
    propagates_domain!(
        crypto_when_key_invalid,
        error::Crypto,
        AesSha1Etype::Aes128.derive_key(&[], &[])
    );
    propagates_domain!(pac_when_truncated, error::Pac, Pac::parse(&[]));
    propagates_domain!(
        trace_when_destination_empty,
        error::Trace,
        Options::new().with_file("")
    );
    propagates_domain!(
        routing_when_same_realm,
        error::Routing,
        RealmPath::hierarchical("A.TEST", "A.TEST")
    );

    propagates_domain!(
        local_auth_when_no_translation,
        error::LocalAuth,
        None::<()>.ok_or(error::LocalAuth::NoTranslation)
    );
    propagates_domain!(
        replay_when_name_has_no_type,
        error::Replay,
        replay::RcacheName::parse("no-type-prefix")
    );
    propagates_domain!(
        der_when_length_truncated,
        error::Der,
        asn1::decode_length(&[], &asn1::Limits::new())
    );
    #[cfg(feature = "messages")]
    propagates_domain!(
        auth_context_when_keyless,
        error::AuthMessage,
        messages::AuthContext::without_key(messages::MessagePolicy::new()).mk_priv(b"")
    );
    #[cfg(feature = "messages")]
    propagates_domain!(
        auth_data_when_truncated,
        error::AuthData,
        authdata::decode_kdc_issued(&[])
    );
    #[cfg(feature = "messages")]
    propagates_domain!(
        client_when_principal_invalid,
        error::Client,
        Principal::parse_user("")
    );
    #[cfg(feature = "messages")]
    propagates_domain!(ap_req_when_truncated, error::ApReq, ap_req::decode(&[]));
    #[cfg(feature = "messages")]
    propagates_domain!(ap_rep_when_truncated, error::ApRep, ap_rep::decode(&[]));
    #[cfg(feature = "messages")]
    propagates_domain!(
        kadmin_when_truncated,
        error::Kadmin,
        kadmin::decode_krb_priv(&[])
    );
    #[cfg(feature = "messages")]
    propagates_domain!(
        kdc_req_when_truncated,
        error::KdcReq,
        kdc_req::decode_as_req(&[])
    );
    #[cfg(feature = "messages")]
    propagates_domain!(
        kdc_rep_when_truncated,
        error::KdcRep,
        kdc_rep::decode_as_rep(&[])
    );
    #[cfg(feature = "messages")]
    propagates_domain!(
        krb_error_when_truncated,
        error::KrbErrorCodec,
        krb_error::decode(&[])
    );
    #[cfg(feature = "messages")]
    propagates_domain!(
        krb_priv_when_truncated,
        error::KrbPriv,
        krb_priv::decode(&[])
    );
    #[cfg(feature = "messages")]
    propagates_domain!(
        krb_cred_when_truncated,
        error::KrbCred,
        krb_cred::decode(&[])
    );
    #[cfg(feature = "messages")]
    propagates_domain!(
        krb_safe_when_truncated,
        error::KrbSafe,
        krb_safe::decode(&[])
    );
    #[cfg(feature = "messages")]
    propagates_domain!(ticket_when_truncated, error::Ticket, ticket::decode(&[]));
    #[cfg(feature = "messages")]
    propagates_domain!(
        messages_when_truncated,
        error::Messages,
        PaForUser::decode_der(&[])
    );
    #[cfg(feature = "messages")]
    propagates_domain!(
        service_when_ap_req_truncated,
        error::Service,
        rskrb5_ng::service::Validator::new(&Keytab::new()).validate_ap_req(&[])
    );
    #[cfg(feature = "spnego")]
    propagates_domain!(
        spnego_when_header_invalid,
        error::Spnego,
        spnego::parse_negotiate_header("invalid")
    );
    #[cfg(feature = "spnego")]
    propagates_domain!(
        gss_when_exported_name_truncated,
        error::Gss,
        gss::Name::import(&[], gss::NameType::Export)
    );
    #[cfg(feature = "spnego")]
    propagates_domain!(
        iakerb_when_token_malformed,
        error::Iakerb,
        gss::iakerb::token::Token::decode(&[])
    );
    #[cfg(feature = "spnego")]
    propagates_domain!(
        negoex_when_token_empty,
        error::Negoex,
        gss::negoex::Conversation::accepting().parse(&[])
    );
    #[cfg(all(feature = "spnego", feature = "tokio"))]
    propagates_domain!(
        kadm5_when_result_truncated,
        error::Kadm5,
        kadm5::Response::decode(kadm5::Procedure::Init, kadm5::ApiVersion::V4, &[])
    );
    #[cfg(feature = "spnego")]
    propagates_domain!(
        rpc_when_reply_truncated,
        error::Rpc,
        rpcsec_gss::Reply::decode(&[])
    );
    #[cfg(feature = "http")]
    propagates_domain!(
        http_when_authorization_missing,
        error::Http,
        http::authorization_header(&Request::new(()))
    );
    #[cfg(feature = "http")]
    propagates_domain!(
        http_client_when_location_is_empty,
        error::HttpClient,
        http::origin::resolve_location(&http_types::Uri::from_static("https://example.com/"), "")
    );
    #[cfg(feature = "http")]
    propagates_domain!(
        http_session_when_value_is_empty,
        error::HttpSession,
        http::sessions::SessionManager::new(gss::TransferKey::new([0; 32])).resume("")
    );
    #[cfg(feature = "http")]
    propagates_domain!(
        http_exchange_when_no_anchor_is_configured,
        error::HttpExchange,
        identity(Err::<(), _>(error::HttpExchange::NoAnchors))
    );
    #[cfg(feature = "http")]
    propagates_domain!(
        http_cookie_when_url_is_not_http,
        error::HttpCookie,
        identity(Err::<(), _>(error::HttpCookie::InvalidUrl))
    );
}
