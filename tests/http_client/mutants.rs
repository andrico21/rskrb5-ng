//! Survivor-driven HTTP client tests (todo 29).
//!
//! Redirect rules, bounds, the cookie jar, session cookies and PSS hashes.

use alloc::sync::Arc;
use core::time::Duration;
use std::{thread, time::UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http_types::{
    HeaderValue, Method, Request, StatusCode, Uri,
    header::{AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION, WWW_AUTHENTICATE},
};
use pretty_assertions::assert_eq;
use rskrb5_ng::{
    cryptography::AesSha2Etype,
    error::{
        HttpClient as ClientError, HttpCookie as CookieError, HttpExchange as ExchangeError,
        HttpSession as SessionError,
    },
    gss::{ChannelBindings, TransferKey},
    http::{
        agent::{NegotiateHttpClient, RedirectPolicy},
        challenge_response,
        cookies::CookieStore,
        origin,
        sessions::SessionManager,
        wire::{CookieJar as _, PreparedConnection, TlsChannel},
    },
    service::Principal,
};
use sha2::{Digest as _, Sha224, Sha256, Sha512};

use super::{
    context::{Context as _, TestError},
    support::{Kerberos, Network, negotiate_client, redirect, run, status},
};

/// The host of the origin the caller asks for.
const HOST_A: &str = "a.example.com";

/// A client for `network` holding a ticket for `HOST_A`.
fn client(network: &Network) -> Result<NegotiateHttpClient<Network>, TestError> {
    Ok(NegotiateHttpClient::new(
        negotiate_client(&[HOST_A, "b.example.com"])?,
        network.clone(),
    )
    .with_service_realm(super::support::REALM))
}

/// A `200` response.
fn ok() -> http_types::Response<Vec<u8>> {
    http_types::Response::new(b"done".to_vec())
}

/// A request for `uri` with `method`, `body` and the given extra headers.
fn request(
    uri: &str,
    method: Method,
    body: &[u8],
    headers: &[(http_types::HeaderName, &'static str)],
) -> Result<Request<Vec<u8>>, TestError> {
    let mut built = Request::new(body.to_vec());
    *built.method_mut() = method;
    *built.uri_mut() = uri.parse::<Uri>()?;
    for (name, value) in headers.iter().cloned() {
        drop(
            built
                .headers_mut()
                .insert(name, HeaderValue::from_static(value)),
        );
    }
    Ok(built)
}

/// The documented default limits of the client.
#[test]
fn the_client_limits_default_to_their_documented_values() {
    assert_eq!(NegotiateHttpClient::<Network>::DEFAULT_MAX_CHALLENGES, 2);
    assert_eq!(
        NegotiateHttpClient::<Network>::DEFAULT_MAX_CHALLENGE_BYTES,
        0x4000
    );
    assert_eq!(
        NegotiateHttpClient::<Network>::DEFAULT_MAX_BODY_BYTES,
        0x0010_0000
    );
    assert_eq!(TlsChannel::MAX_CERTIFICATE_BYTES, 0x0001_0000);
    assert_eq!(origin::MAX_LOCATION_BYTES, 8192);
}

/// Only a POST changes to GET on 301 and 302; 303 changes every method but HEAD.
#[test]
fn redirects_change_the_method_by_status() -> Result<(), TestError> {
    for (code, method, expected) in [
        (StatusCode::MOVED_PERMANENTLY, Method::POST, Method::GET),
        (StatusCode::FOUND, Method::POST, Method::GET),
        (StatusCode::MOVED_PERMANENTLY, Method::PUT, Method::PUT),
        (StatusCode::FOUND, Method::PUT, Method::PUT),
        (StatusCode::SEE_OTHER, Method::PUT, Method::GET),
        (StatusCode::TEMPORARY_REDIRECT, Method::POST, Method::POST),
    ] {
        let network = Network::new().serve("https://a.example.com/", move |request| {
            if request.uri().path() == "/start" {
                redirect(code, "/next").unwrap_or_else(|_refused| status(StatusCode::BAD_GATEWAY))
            } else {
                ok()
            }
        })?;
        let mut client = client(&network)?;
        let sent = request(
            "https://a.example.com/start",
            method.clone(),
            b"payload",
            &[],
        )?;
        let result = run(async { client.send(sent).await })??;
        assert_eq!(result.redirects(), 1);
        let seen = network.seen_by("https://a.example.com/")?;
        let second = seen.get(1).context("the redirect target was asked")?;
        assert_eq!(second.method, expected, "{code} {method}");
        let carried: &[u8] = if expected == Method::GET {
            b""
        } else {
            b"payload"
        };
        assert_eq!(second.body.as_slice(), carried, "{code} {method}");
    }
    Ok(())
}

/// A caller's `Authorization` survives a same-origin redirect and goes no further.
#[test]
fn caller_credentials_stay_on_their_origin() -> Result<(), TestError> {
    for (target, same_origin) in [("/next", true), ("https://b.example.com/next", false)] {
        let location = target.to_owned();
        let network = Network::new()
            .serve("https://a.example.com/", move |request| {
                if request.uri().path() == "/start" {
                    redirect(StatusCode::FOUND, &location)
                        .unwrap_or_else(|_refused| status(StatusCode::BAD_GATEWAY))
                } else {
                    ok()
                }
            })?
            .serve("https://b.example.com/", |_request| ok())?;
        let mut client =
            client(&network)?.with_redirect_policy(RedirectPolicy::AnyOrigin { max: 3 });
        let sent = request(
            "https://a.example.com/start",
            Method::GET,
            b"",
            &[
                (AUTHORIZATION, "Basic YWxpY2U6c2VjcmV0"),
                (COOKIE, "caller=secret"),
                (PROXY_AUTHORIZATION, "Basic cHJveHk="),
            ],
        )?;
        drop(run(async { client.send(sent).await })??);
        let landed = if same_origin {
            network.seen_by("https://a.example.com/")?.get(1).cloned()
        } else {
            network.seen_by("https://b.example.com/")?.first().cloned()
        }
        .context("the redirect target was asked")?;
        for header in [AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION] {
            assert_eq!(
                landed.headers.contains_key(&header),
                same_origin,
                "{header} to {target}"
            );
        }
    }
    Ok(())
}

/// A redirect on the authenticated origin carries a token on its first request.
#[test]
fn an_authenticated_origin_sends_its_next_hop_with_a_token() -> Result<(), TestError> {
    let server = Arc::new(Kerberos::new(&[HOST_A]));
    let network = Network::new().serve("https://a.example.com/", move |request| {
        server.respond(request, &|inner| {
            if inner.uri().path() == "/start" {
                redirect(StatusCode::FOUND, "/final")
                    .unwrap_or_else(|_refused| status(StatusCode::BAD_GATEWAY))
            } else {
                ok()
            }
        })
    })?;
    let mut client = client(&network)?;
    drop(run(async {
        client.get("https://a.example.com/start").await
    })??);
    let seen = network.seen_by("https://a.example.com/")?;
    assert_eq!(seen.len(), 3, "challenge, authenticated start, final");
    assert!(seen.get(2).context("final")?.authorization().is_some());
    Ok(())
}

/// A Basic challenge is not a Negotiate challenge: it is returned unanswered.
#[test]
fn a_basic_challenge_gets_no_token() -> Result<(), TestError> {
    let network = Network::new().serve("https://a.example.com/", |_request| {
        let mut response = status(StatusCode::UNAUTHORIZED);
        drop(response.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"x\""),
        ));
        response
    })?;
    let mut client = client(&network)?;
    let result = run(async { client.get("https://a.example.com/").await })??;
    assert_eq!(result.response().status(), StatusCode::UNAUTHORIZED);
    assert_eq!(network.seen_by("https://a.example.com/")?.len(), 1);
    Ok(())
}

/// The body limit and the challenge limit accept their exact size.
#[test]
fn request_and_challenge_bounds_are_inclusive() -> Result<(), TestError> {
    let network = Network::new().serve("https://a.example.com/", |_request| {
        let mut response = challenge_response();
        let _added = response.headers_mut().append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"xx\""),
        );
        response
    })?;
    let total: usize = challenge_response::<Vec<u8>>()
        .headers()
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .map(|value| value.as_bytes().len())
        .sum::<usize>()
        + "Basic realm=\"xx\"".len();
    let mut exact = client(&network)?.with_max_challenge_bytes(total);
    let exact_outcome = run(async { exact.get("https://a.example.com/").await })?;
    assert!(
        !matches!(
            exact_outcome,
            Err(ClientError::ChallengeTooLarge {
                limit: _,
                actual: _
            })
        ),
        "{exact_outcome:?}"
    );
    let mut short = client(&network)?.with_max_challenge_bytes(total - 1);
    let refused = run(async { short.get("https://a.example.com/").await })?;
    assert!(
        matches!(
            refused,
            Err(ClientError::ChallengeTooLarge {
                limit: _,
                actual: _
            })
        ),
        "{refused:?}"
    );
    let mut small = client(&network)?.with_max_body_bytes(7);
    let eight = run(async {
        small
            .post("https://a.example.com/", "text/plain", b"12345678".to_vec())
            .await
    })?;
    assert!(matches!(
        eight,
        Err(ClientError::BodyTooLarge {
            limit: 7,
            actual: 8
        })
    ));
    let mut fits = client(&network)?.with_max_body_bytes(8);
    let fitting = run(async {
        fits.post("https://a.example.com/", "text/plain", b"12345678".to_vec())
            .await
    })?;
    assert!(!matches!(
        fitting,
        Err(ClientError::BodyTooLarge {
            limit: _,
            actual: _
        })
    ));
    Ok(())
}

/// A `Location` of 8192 bytes resolves, 8193 does not, and a scheme needs a letter first.
#[test]
fn location_bounds_and_scheme_shape() -> Result<(), TestError> {
    let base: Uri = "https://a.example.com/dir/page".parse()?;
    let prefix = "/p";
    let fits = format!(
        "{prefix}{}",
        "a".repeat(origin::MAX_LOCATION_BYTES - prefix.len())
    );
    drop(origin::resolve_location(&base, &fits)?);
    assert!(matches!(
        origin::resolve_location(&base, &format!("{fits}a")),
        Err(ClientError::InvalidLocation { reason: _ })
    ));
    // Not schemes: the first byte is no letter, or a byte outside the scheme set.
    for relative in ["1a:b", "a_b:c", "a$b:c"] {
        let resolved = origin::resolve_location(&base, relative)?;
        assert_eq!(resolved.path(), format!("/dir/{relative}"), "{relative}");
    }
    assert!(matches!(
        origin::resolve_location(&base, "ftp:x"),
        Err(ClientError::InvalidLocation { reason: _ })
    ));
    Ok(())
}

/// The jar limits: suffix list size, `Set-Cookie` size, and eviction at capacity.
#[test]
fn cookie_jar_limits_are_exact() -> Result<(), TestError> {
    // A valid list (one rule) padded with comment lines to exactly 1 MiB.
    let rules = "// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n";
    let rest = 0x0010_0000_usize.saturating_sub(rules.len());
    let odd = rest.checked_rem(4).unwrap_or(0);
    let first = if odd == 0 {
        String::new()
    } else {
        format!("//{}\n", "x".repeat(odd.saturating_add(1)))
    };
    let lines = rest.saturating_sub(first.len()).checked_div(4).unwrap_or(0);
    let list = format!("{rules}{first}{}", "//x\n".repeat(lines));
    assert_eq!(list.len(), 0x0010_0000);
    drop(CookieStore::new().with_public_suffix_list(&list)?);
    assert!(matches!(
        CookieStore::new().with_public_suffix_list(&format!("{list}\n")),
        Err(CookieError::SuffixList)
    ));
    let target: Uri = "https://www.example.com/".parse()?;
    let mut jar = CookieStore::new();
    let name = "n=";
    let fits = format!(
        "{name}{}",
        "v".repeat(CookieStore::MAX_SET_COOKIE_BYTES - name.len())
    );
    jar.store_set_cookie(&target, &fits)?;
    assert!(matches!(
        jar.store_set_cookie(&target, &format!("{fits}v")),
        Err(CookieError::TooLarge {
            limit: 4096,
            actual: 4097
        })
    ));
    assert!(!jar.is_empty(), "one cookie is held");
    assert_eq!(jar.len(), 1);
    assert!(format!("{jar:?}").contains("CookieStore"));
    Ok(())
}

/// A full jar refuses a new cookie and keeps the old ones.
#[test]
fn a_full_jar_keeps_what_it_holds() -> Result<(), TestError> {
    let target: Uri = "https://www.example.com/".parse()?;
    let mut jar = CookieStore::new().with_max_cookies(2);
    jar.store_set_cookie(&target, "a=1")?;
    jar.store_set_cookie(&target, "b=2")?;
    assert!(matches!(
        jar.store_set_cookie(&target, "c=3"),
        Err(CookieError::JarFull { limit: 2 })
    ));
    assert_eq!(jar.len(), 2);
    let header = jar.cookie_header(&target).context("cookies are sent")?;
    let sent = header.to_str()?;
    assert!(
        sent.contains("a=1") && sent.contains("b=2") && !sent.contains("c=3"),
        "{sent}"
    );
    Ok(())
}

/// An expired cookie is evicted when the jar is full, and only then (time is under test).
#[test]
fn expired_cookies_are_evicted_only_when_the_jar_is_full() -> Result<(), TestError> {
    let target: Uri = "https://www.example.com/".parse()?;
    let mut full = CookieStore::new().with_max_cookies(2);
    full.store_set_cookie(&target, "short=1; Max-Age=1")?;
    full.store_set_cookie(&target, "keep=2")?;
    let mut roomy = CookieStore::new().with_max_cookies(5);
    roomy.store_set_cookie(&target, "short=1; Max-Age=1")?;
    thread::sleep(Duration::from_millis(1100));
    // Full: the expired cookie makes room.
    full.store_set_cookie(&target, "new=3")?;
    assert_eq!(full.len(), 2);
    // Not full: nothing is evicted, so the expired cookie is still counted.
    roomy.store_set_cookie(&target, "other=4")?;
    assert_eq!(roomy.len(), 2);
    Ok(())
}

/// Two refusal reasons are distinct, non-empty texts.
#[test]
fn cookie_refusals_carry_distinct_reasons() -> Result<(), TestError> {
    let list = "// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n";
    let target: Uri = "https://www.example.com/".parse()?;
    let mut jar = CookieStore::new().with_public_suffix_list(list)?;
    let mut reasons = Vec::new();
    for value in ["a=1; Domain=com", "b=2; Domain=other.example"] {
        match jar.store_set_cookie(&target, value) {
            Err(CookieError::Rejected { reason }) => reasons.push(reason),
            other => return Err(format!("{value}: {other:?}").into()),
        }
    }
    assert!(reasons.iter().all(|reason| !reason.is_empty()));
    assert_ne!(reasons.first(), reasons.get(1));
    Ok(())
}

/// The session manager with its fixed key, and the clock it was built with.
fn manager() -> SessionManager {
    SessionManager::new(TransferKey::new([7; 32])).with_clock(|| {
        UNIX_EPOCH
            .checked_add(Duration::from_hours(500_000))
            .unwrap_or(UNIX_EPOCH)
    })
}

/// The cookie value of a `Set-Cookie` header.
fn value_of(header: &HeaderValue) -> Result<String, TestError> {
    let text = header.to_str()?;
    Ok(text
        .split(';')
        .next()
        .and_then(|pair| pair.split_once('='))
        .context("a name=value pair")?
        .1
        .to_owned())
}

/// The sealing usage of session cookies and their profile.
const USAGE: u32 = 0x4853_4553;

/// Open `value`, let `edit` change the plaintext, and seal it again.
fn forged(value: &str, edit: impl FnOnce(&mut Vec<u8>)) -> Result<String, TestError> {
    let blob = URL_SAFE_NO_PAD.decode(value)?;
    let (prefix, ciphertext) = blob.split_at(5);
    let mut plain = AesSha2Etype::Aes256.decrypt_message(&[7; 32], ciphertext, USAGE)?;
    edit(&mut plain);
    let sealed =
        AesSha2Etype::Aes256.encrypt_message_with_confounder(&[7; 32], &plain, USAGE, &[9; 16])?;
    Ok(URL_SAFE_NO_PAD.encode([prefix, sealed.as_slice()].concat()))
}

/// A principal at the part and component limits survives the sealed cookie.
#[test]
fn a_principal_at_the_encoding_limits_round_trips() -> Result<(), TestError> {
    let manager = manager();
    let part = "p".repeat(255);
    let principal = Principal::new(part.clone(), 1, vec![part; 8]);
    let (_identity, header) = manager.issue(&principal)?;
    assert_eq!(manager.resume(&value_of(&header)?)?.principal(), &principal);
    Ok(())
}

/// The value size limit is inclusive and a wrong prefix byte is malformed.
#[test]
fn cookie_values_are_bounded_and_prefixed() -> Result<(), TestError> {
    let manager = manager();
    let at_limit = manager.resume(&"A".repeat(4096));
    assert!(
        matches!(at_limit, Err(SessionError::Malformed { reason: _ })),
        "{at_limit:?}"
    );
    let over = manager.resume(&"A".repeat(4097));
    assert!(
        matches!(
            over,
            Err(SessionError::TooLarge {
                limit: 4096,
                actual: 4097
            })
        ),
        "{over:?}"
    );
    let (_identity, header) = manager.issue(&Principal::new(
        "EXAMPLE.COM".to_owned(),
        1,
        vec!["alice".to_owned()],
    ))?;
    let value = value_of(&header)?;
    for position in [0_usize, 4] {
        let mut blob = URL_SAFE_NO_PAD.decode(&value)?;
        let byte = blob.get_mut(position).context("prefix byte")?;
        *byte ^= 1;
        let refused = manager.resume(&URL_SAFE_NO_PAD.encode(blob));
        assert!(
            matches!(refused, Err(SessionError::Malformed { reason: _ })),
            "byte {position}: {refused:?}"
        );
    }
    Ok(())
}

/// A cookie from a generation the manager never issued is not authentic.
#[test]
fn a_future_generation_is_unauthentic() -> Result<(), TestError> {
    let manager = manager();
    let (_identity, header) = manager.issue(&Principal::new(
        "EXAMPLE.COM".to_owned(),
        1,
        vec!["alice".to_owned()],
    ))?;
    let value = value_of(&header)?;
    // Plaintext: magic, version, id (16), then the generation.
    let newer = forged(&value, |plain| {
        if let Some(generation) = plain.get_mut(21..25) {
            generation.copy_from_slice(&5_u32.to_be_bytes());
        }
    })?;
    let refused = manager.resume(&newer);
    assert!(
        matches!(refused, Err(SessionError::Unauthentic)),
        "{refused:?}"
    );
    drop(manager.resume(&value)?);
    Ok(())
}

/// A hand-built certificate whose signature algorithm is `algorithm`.
fn certificate_with(algorithm: &[u8]) -> Vec<u8> {
    let tbs = tlv(0x30, &[]);
    let signature = tlv(0x03, &[0]);
    tlv(0x30, &[tbs, algorithm.to_vec(), signature].concat())
}

/// One DER element.
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match u8::try_from(body.len()) {
        Ok(length) if length < 128 => out.push(length),
        _ => {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
        }
    }
    out.extend_from_slice(body);
    out
}

/// The DER of an object identifier from its content bytes.
fn oid(content: &[u8]) -> Vec<u8> {
    tlv(0x06, content)
}

/// `AlgorithmIdentifier` of a digest: its OID only.
fn digest(tail: u8) -> Vec<u8> {
    tlv(
        0x30,
        &oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, tail]),
    )
}

/// The SHA-1 `AlgorithmIdentifier`.
fn sha1() -> Vec<u8> {
    tlv(0x30, &oid(&[0x2b, 0x0e, 0x03, 0x02, 0x1a]))
}

/// `id-mgf1` with the digest `hash` as its parameter.
fn mgf1(hash: &[u8]) -> Vec<u8> {
    let id = oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08]);
    tlv(0x30, &[id, hash.to_vec()].concat())
}

/// A certificate signed with RSASSA-PSS and the given parameter fields.
fn pss_certificate(fields: &[u8]) -> Vec<u8> {
    let id = oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]);
    certificate_with(&tlv(0x30, &[id, tlv(0x30, fields)].concat()))
}

/// Each PSS message hash selects its own binding hash (SHA-1 maps to SHA-256).
#[test]
fn pss_message_hashes_select_the_binding_hash() -> Result<(), TestError> {
    for (tail, explicit_sha1) in [(4_u8, false), (1, false), (3, false), (0, true)] {
        let hash = if explicit_sha1 { sha1() } else { digest(tail) };
        let der = pss_certificate(&[tlv(0xa0, &hash), tlv(0xa1, &mgf1(&hash))].concat());
        let expected = match (tail, explicit_sha1) {
            (4, false) => Sha224::digest(&der).to_vec(),
            (3, false) => Sha512::digest(&der).to_vec(),
            _ => Sha256::digest(&der).to_vec(),
        };
        let channel = TlsChannel::from_end_entity(der.clone())?;
        assert_eq!(
            channel.server_end_point(),
            Some(&ChannelBindings::tls_server_end_point(&expected)?),
            "hash {tail} {explicit_sha1}"
        );
    }
    Ok(())
}

/// A PSS trailer other than 1, or a mask function that is not MGF1, has no binding.
#[test]
fn pss_trailer_and_mask_function_are_checked() -> Result<(), TestError> {
    let hash = digest(1);
    let base = [tlv(0xa0, &hash), tlv(0xa1, &mgf1(&hash))].concat();
    let trailer = |value: u8| tlv(0xa3, &tlv(0x02, &[value]));
    let with_trailer_one = pss_certificate(&[base.clone(), trailer(1)].concat());
    assert!(
        TlsChannel::from_end_entity(with_trailer_one)?
            .server_end_point()
            .is_some()
    );
    assert!(matches!(
        TlsChannel::from_end_entity(pss_certificate(&[base, trailer(2)].concat())),
        Err(ExchangeError::PeerCertificate { reason: _ })
    ));
    // A mask generation function with another identifier names no hash.
    let other = tlv(
        0x30,
        &[
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x09]),
            hash.clone(),
        ]
        .concat(),
    );
    let foreign = pss_certificate(&[tlv(0xa0, &hash), tlv(0xa1, &other)].concat());
    assert_eq!(
        TlsChannel::from_end_entity(foreign)?.server_end_point(),
        None
    );
    Ok(())
}

/// A hand-built certificate of exactly `total` bytes (opaque TBS padded to fit).
fn padded_certificate(total: usize) -> Result<Vec<u8>, TestError> {
    let algorithm = tlv(
        0x30,
        &oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
    );
    for pad in total.saturating_sub(40)..total {
        let candidate = certificate_with_tbs(&tlv(0x30, &vec![0_u8; pad]), &algorithm);
        if candidate.len() == total {
            return Ok(candidate);
        }
        if candidate.len() > total {
            break;
        }
    }
    Err("no padding gives the length".into())
}

/// A certificate whose opaque TBS is `tbs`.
fn certificate_with_tbs(tbs: &[u8], algorithm: &[u8]) -> Vec<u8> {
    tlv(
        0x30,
        &[tbs.to_vec(), algorithm.to_vec(), tlv(0x03, &[0])].concat(),
    )
}

/// The certificate bound is 64 KiB inclusive, and a channel never prints its certificate.
#[test]
fn the_certificate_bound_is_inclusive() -> Result<(), TestError> {
    drop(TlsChannel::from_end_entity(padded_certificate(
        0x0001_0000,
    )?)?);
    assert!(matches!(
        TlsChannel::from_end_entity(padded_certificate(0x0001_0001)?),
        Err(ExchangeError::PeerCertificate { reason: _ })
    ));
    let channel = TlsChannel::from_end_entity(padded_certificate(100)?)?;
    let shown = format!("{channel:?}");
    assert!(shown.contains("TlsChannel"), "{shown}");
    let prepared = PreparedConnection::new(Some(channel), |_request| {
        Box::pin(async { Err(ExchangeError::InvalidRequest { reason: "unused" }) })
    });
    let prepared_shown = format!("{prepared:?}");
    assert!(
        prepared_shown.contains("PreparedConnection"),
        "{prepared_shown}"
    );
    Ok(())
}

/// The session identity prints its type.
#[test]
fn a_session_identity_debug_names_its_type() -> Result<(), TestError> {
    let (identity, _header) = manager().issue(&Principal::new(
        "EXAMPLE.COM".to_owned(),
        1,
        vec!["alice".to_owned()],
    ))?;
    let shown = format!("{identity:?}");
    assert!(
        shown.contains("SessionIdentity") && !shown.contains("alice"),
        "{shown}"
    );
    Ok(())
}
