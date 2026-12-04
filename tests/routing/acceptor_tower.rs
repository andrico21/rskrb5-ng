//! The profile-driven Tower acceptors use the profile's `[capaths]` like
//! `Validator::from_default_keytab_name` does (FU-HTC-P12).

use core::{
    convert::Infallible,
    fmt::Debug,
    future::{Ready, ready},
    pin::pin,
    task::{Context, Poll, Waker},
};
use std::{env, fs, process};

use http_types::{Request, Response, StatusCode};
use rskrb5_ng::{
    config::Config,
    http::{NegotiateLayer, NegotiateService},
    spnego::{self, Krb5MechToken, NegTokenInit, Token},
};
use tower_layer::Layer as _;
use tower_service::Service;

use crate::{
    TestError,
    forge::{self, Transit},
};

/// The `[capaths]` of the acceptor: FAR.TEST reaches SVC.TEST through MID.TEST.
const CAPATHS: &str = "[capaths]
 FAR.TEST = {
  SVC.TEST = MID.TEST
 }
";

/// An inner service that makes a successful authentication observable as 200.
#[derive(Clone)]
struct Accepted;

impl Service<Request<()>> for Accepted {
    type Response = Response<()>;
    type Error = Infallible;
    type Future = Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: Request<()>) -> Self::Future {
        ready(Ok(Response::new(())))
    }
}

/// Poll a service future that is ready at once.
fn ready_status<F, E>(future: F) -> Result<StatusCode, TestError>
where
    F: Future<Output = Result<Response<()>, E>>,
    E: Debug,
{
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(Ok(response)) => Ok(response.status()),
        Poll::Ready(Err(error)) => Err(format!("the acceptor failed: {error:?}").into()),
        Poll::Pending => Err("the acceptor future was pending".into()),
    }
}

/// The request of an unchecked ticket from `client_realm` through `transited`.
fn request(client_realm: &str, transited: &[u8]) -> Result<Request<()>, TestError> {
    let keytab = forge::keytab("service-password")?;
    let transit = Transit {
        client_realm,
        kind: 1,
        contents: transited,
        checked: false,
    };
    let bytes = forge::negotiate_ap_req(&keytab, &transit)?;
    let token = Token::Init(NegTokenInit::krb5(Krb5MechToken::ap_req(bytes).encode()?));
    Ok(Request::builder()
        .header("Authorization", spnego::negotiate_header(&token)?)
        .body(())?)
}

/// The profile-driven layer and service wrapper use the profile's `[capaths]`.
///
/// Built from a profile that names a keytab file, they admit the `[capaths]`
/// path of a pair and refuse every other unchecked ticket; without `[capaths]`
/// they refuse the listed pair too.
#[test]
fn configured_tower_acceptors_use_the_profile_capaths() -> Result<(), TestError> {
    // Given a service keytab file named by the profile, with and without [capaths].
    let path = env::temp_dir().join(format!("rskrb5-routing-tower-{}.keytab", process::id()));
    forge::keytab("service-password")?.save(&path)?;
    let named = format!(
        "[libdefaults]\n default_keytab_name = FILE:{}\n",
        path.display()
    );
    let with_capaths = Config::parse(&format!("{named}{CAPATHS}"))?;
    let without = Config::parse(&named)?;
    let layer = |config: &Config| -> Result<_, TestError> {
        Ok(NegotiateLayer::from_default_keytab_name(config)?
            .with_now(forge::now()?)
            .layer(Accepted))
    };
    let service = |config: &Config| -> Result<_, TestError> {
        Ok(NegotiateService::from_default_keytab_name(Accepted, config)?.with_now(forge::now()?))
    };
    // When tickets are sent through acceptors built from the profiles.
    let listed_layer = ready_status(layer(&with_capaths)?.call(request("FAR.TEST", b"MID.TEST")?));
    let listed_service =
        ready_status(service(&with_capaths)?.call(request("FAR.TEST", b"MID.TEST")?));
    let off_path = ready_status(layer(&with_capaths)?.call(request("FAR.TEST", b"EVIL.TEST")?));
    let unlisted =
        ready_status(layer(&with_capaths)?.call(request("A.EXAMPLE.TEST", b"EXAMPLE.TEST")?));
    let refused = ready_status(layer(&without)?.call(request("FAR.TEST", b"MID.TEST")?));
    fs::remove_file(&path)?;
    // Then only the listed pair's path is admitted.
    assert_eq!(listed_layer?, StatusCode::OK, "the layer honours [capaths]");
    assert_eq!(
        listed_service?,
        StatusCode::OK,
        "the service wrapper honours [capaths]"
    );
    assert_eq!(off_path?, StatusCode::UNAUTHORIZED);
    assert_eq!(unlisted?, StatusCode::UNAUTHORIZED);
    assert_eq!(refused?, StatusCode::UNAUTHORIZED);
    Ok(())
}
