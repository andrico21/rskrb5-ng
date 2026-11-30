//! `Chain::follow` of the Negotiate HTTP client: a response that is no redirect.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::io;

use http_types::{Request, Response};
use rskrb5_ng::{
    client::{
        Tokio, negotiate::Client as NegotiateClient, principal::Principal, transport::KdcProtocol,
    },
    config::Config,
    http::{
        agent::NegotiateHttpClient,
        wire::{ExchangeFuture, HttpExchange},
    },
};
use tokio::runtime::Builder;

use super::bounded::bounded;
use crate::context::{Context as _, TestError};

/// An origin that answers every request with an empty `200` and counts them.
struct Origin {
    /// The requests received.
    hits: Arc<AtomicUsize>,
}

impl HttpExchange for Origin {
    fn exchange(&self, _request: Request<Vec<u8>>) -> ExchangeFuture<'_> {
        let _previous = self.hits.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(Response::new(Vec::new())) })
    }
}

/// A response without a `Location` is final: one request, no redirect.
///
/// A client that took every response for a redirect would send for ever.
#[test]
fn a_plain_response_ends_the_exchange() -> Result<(), TestError> {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    let outcome = bounded("the request", move || {
        let tokio = Tokio::with_password(
            Config::new(),
            KdcProtocol::Auto,
            Principal::user("EXAMPLE.COM", "alice"),
            b"unused".to_vec(),
        );
        let mut client = NegotiateHttpClient::new(
            NegotiateClient::from_tokio_client(tokio),
            Origin { hits: seen },
        );
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let response = runtime
            .block_on(client.get("http://origin.test/"))
            .map(|answer| (answer.response().status().as_u16(), answer.redirects()));
        Ok::<_, io::Error>(response)
    })?;
    let (status, redirects) = outcome.context("a runtime")?.context("the request")?;
    assert_eq!((status, redirects), (200, 0));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    Ok(())
}
