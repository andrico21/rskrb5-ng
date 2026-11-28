//! Service tickets that a GSS initiator credential acquires from a KDC on the network.
//!
//! As `gss_acquire_cred` followed by the first `gss_init_sec_context` in MIT:
//! the in-process KDC of these scenarios behind a loopback TCP listener.
//!
//! The profile sets `udp_preference_limit = 1`, so the client speaks TCP only
//! and no UDP socket is involved.

use alloc::sync::Arc;
use core::time::Duration;
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

use rskrb5_ng::{
    Config,
    error::Gss,
    gss::{
        Acceptor, AcceptorOptions, Credential, InitStep, Initiator, InitiatorOptions, Name,
        NameType,
    },
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    runtime::Builder,
    time::timeout,
};

use super::{
    client_keytab::keytab_credential,
    context::{Context as _, TestError},
    kdc::Kdc,
    seal::{REALM, USER},
    support::{HOST, establish, keytab, password_credential, target},
};

/// The bound of every exchange and every read of the KDC.
const BOUND: Duration = Duration::from_secs(30);

/// Read one length-prefixed request; `None` once the client hung up.
async fn read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut header = [0_u8; 4];
    let _header_length: usize = timeout(BOUND, stream.read_exact(&mut header))
        .await
        .ok()?
        .ok()?;
    let mut request = vec![0_u8; usize::try_from(u32::from_be_bytes(header)).ok()?];
    let _request_length: usize = timeout(BOUND, stream.read_exact(&mut request))
        .await
        .ok()?
        .ok()?;
    Some(request)
}

/// Answer every request of one connection until it closes.
async fn answer_connection(mut stream: TcpStream, kdc: Arc<Kdc>) {
    while let Some(request) = read_frame(&mut stream).await {
        let Ok(reply) = kdc.answer(REALM, &request) else {
            return;
        };
        let Ok(length) = u32::try_from(reply.len()) else {
            return;
        };
        if stream.write_all(&length.to_be_bytes()).await.is_err()
            || stream.write_all(&reply).await.is_err()
        {
            return;
        }
    }
}

/// The KDC listening on loopback, and the profile that names it.
async fn serve() -> Result<(Arc<Kdc>, Config), TestError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let kdc = Arc::new(Kdc::new());
    let served = Arc::clone(&kdc);
    drop(tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            drop(tokio::spawn(answer_connection(stream, Arc::clone(&served))));
        }
    }));
    let config = Config::parse(&format!(
        "[libdefaults]\n default_realm = {REALM}\n dns_lookup_kdc = false\n \
         dns_lookup_realm = false\n udp_preference_limit = 1\n\
         [realms]\n {REALM} = {{\n  kdc = 127.0.0.1:{port}\n }}\n"
    ))?;
    Ok((kdc, config))
}

/// The kinds of request the KDC answered, in order.
fn kinds(kdc: &Kdc) -> Vec<&'static str> {
    kdc.log().iter().map(|(_realm, kind)| *kind).collect()
}

/// Acquire a ticket for `HTTP@<host>` into `credential` and check what it kept.
///
/// That is the user's TGT and service ticket in a new cache for the user, the
/// TGT's end as the credential's expiry, and a ticket the acceptor of the host
/// takes.
fn acquire_and_check(mut credential: Credential) -> Result<(), TestError> {
    let runtime = Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async move {
        let (kdc, config) = serve().await?;
        // Given an initiator credential that holds no ticket yet,
        assert!(credential.ccache().is_none());
        assert_eq!(credential.inquire().expires(), None);
        // when it acquires a ticket for the service,
        timeout(
            BOUND,
            credential.acquire_service_ticket(&target()?, &config),
        )
        .await??;
        // then the KDC answered the probe, the preauthenticated AS-REQ and the TGS-REQ,
        assert_eq!(kinds(&kdc), ["AS", "AS", "TGS"]);
        // the credential keeps both tickets in a cache of the user,
        let cache = credential
            .ccache()
            .context("the credential keeps a cache")?;
        assert_eq!(cache.client_name(), USER);
        assert_eq!(cache.credentials().len(), 2);
        assert!(cache.contains_server(&["krbtgt", REALM]));
        assert!(cache.contains_server(&["HTTP", HOST]));
        // its expiry is the TGT's end,
        let tgt_end = cache
            .credentials()
            .iter()
            .find(|entry| entry.server().components == ["krbtgt", REALM])
            .map(|entry| entry.times().end_time)
            .context("the TGT")?;
        assert_eq!(
            credential.inquire().expires(),
            UNIX_EPOCH.checked_add(Duration::from_secs(u64::from(tgt_end)))
        );
        assert!(credential.inquire().expires() > Some(SystemTime::now()));
        // and the kept service ticket opens a context with the host's acceptor
        // without another exchange.
        let mut initiator = Initiator::new(target()?, InitiatorOptions::new());
        let InitStep::Continue(token) = initiator.init_sec_context(&credential, None)? else {
            return Err("mutual authentication waits for the AP-REP".into());
        };
        let store = Credential::from_keytab(keytab());
        let accepted = Acceptor::new(&store, AcceptorOptions::new())?.accept_sec_context(&token)?;
        let inquiry = accepted.into_context().inquire();
        let client = inquiry.source().principal();
        assert_eq!(
            (client.realm.as_str(), client.components.as_slice()),
            (REALM, [USER.to_owned()].as_slice())
        );
        assert_eq!(kinds(&kdc).len(), 3);
        Ok(())
    })
}

/// A password credential acquires the TGT and the service ticket and keeps both.
#[test]
fn a_password_credential_keeps_the_acquired_tickets() -> Result<(), TestError> {
    acquire_and_check(password_credential(true)?)
}

/// A client-keytab credential acquires the TGT and the service ticket and keeps both.
#[test]
fn a_client_keytab_credential_keeps_the_acquired_tickets() -> Result<(), TestError> {
    let (credential, directory) = keytab_credential("acquire")?;
    acquire_and_check(credential)?;
    fs::remove_dir_all(&directory)?;
    Ok(())
}

/// An acceptor credential acquires nothing: the KDC is never asked.
#[tokio::test]
async fn an_acceptor_credential_acquires_no_ticket() -> Result<(), TestError> {
    let (kdc, config) = serve().await?;
    let mut credential = Credential::from_keytab(keytab());
    let refused = timeout(
        BOUND,
        credential.acquire_service_ticket(&target()?, &config),
    )
    .await?;
    assert!(
        matches!(refused, Err(Gss::WrongCredentialUsage(_))),
        "{refused:?}"
    );
    assert!(kinds(&kdc).is_empty() && credential.ccache().is_none());
    Ok(())
}

/// IAKERB starts at the TGS exchange with the cached TGT of the client's realm.
///
/// MIT `iakerb_get_initial_state`: the relay carries no AS-REQ, and a ticket for
/// another service cached before the TGT, which is not a `krbtgt` of the
/// client's realm, is never used as one.
#[tokio::test]
async fn iakerb_starts_from_the_cached_tgt() -> Result<(), TestError> {
    let (kdc, config) = serve().await?;
    // Given a cache with a ticket for another host first and the realm's TGT second,
    let mut credential = password_credential(true)?;
    let other = Name::import(b"HTTP@other.example.com", NameType::HostbasedService)?;
    timeout(BOUND, credential.acquire_service_ticket(&other, &config)).await??;
    let mut cache = credential.ccache().context("the acquired cache")?.clone();
    cache.credentials_mut().reverse();
    let servers: Vec<Vec<String>> = cache
        .credentials()
        .iter()
        .map(|entry| entry.server().components.clone())
        .collect();
    assert_eq!(
        servers,
        [["HTTP", "other.example.com"], ["krbtgt", REALM]]
            .map(|parts| parts.map(str::to_owned).to_vec())
    );
    // when IAKERB establishes a context for `HTTP@<host>` from that cache alone,
    let relayed = Kdc::new();
    let pair = establish(&Credential::from_ccache(cache)?, &relayed)?;
    // then only the TGS exchange went through the relay, and the acceptor sees the user.
    assert_eq!(kinds(&relayed), ["TGS"]);
    assert_eq!(kinds(&kdc), ["AS", "AS", "TGS"]);
    let inquiry = pair.acceptor.inquire();
    let client = inquiry.source().principal();
    assert_eq!(
        (client.realm.as_str(), client.components.as_slice()),
        (REALM, [USER.to_owned()].as_slice())
    );
    Ok(())
}

/// A cached TGT that ends in the very second IAKERB looks at it is not used.
///
/// MIT `ts_after` (strictly after now): with no other ticket source the
/// initiator fails, and nothing goes to the relay.
#[tokio::test]
async fn iakerb_skips_a_tgt_that_ends_now() -> Result<(), TestError> {
    let (_kdc, config) = serve().await?;
    // Given a cache that holds only the realm's TGT, ending now,
    let mut credential = password_credential(true)?;
    let other = Name::import(b"HTTP@other.example.com", NameType::HostbasedService)?;
    timeout(BOUND, credential.acquire_service_ticket(&other, &config)).await??;
    let mut cache = credential.ccache().context("the acquired cache")?.clone();
    cache
        .credentials_mut()
        .retain(|entry| entry.server().components == ["krbtgt", REALM]);
    let now = u32::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    let tgt = cache.credentials_mut().first_mut().context("the TGT")?;
    tgt.times_mut().end_time = now;
    // when IAKERB establishes a context from that cache alone,
    let relayed = Kdc::new();
    let result = establish(&Credential::from_ccache(cache)?, &relayed);
    // then the TGT is not used and the relay is never asked.
    assert!(result.is_err(), "an ending TGT is no ticket source");
    assert!(kinds(&relayed).is_empty(), "the relay was asked");
    Ok(())
}
