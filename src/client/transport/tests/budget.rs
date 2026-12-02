//! The request budget (`request_timeout`) and the transport timeout of one attempt.

use core::{future, time::Duration};

use tokio::time::advance;

use super::{Error, Tokio};

/// The seconds of `total`.
const fn secs(total: u64) -> Duration {
    Duration::from_secs(total)
}

/// The configured total of the budget `transport` runs under.
fn total_of(transport: &Tokio) -> Option<Duration> {
    transport.budget.map(|budget| budget.total)
}

/// Under a running budget a nested one narrows it and never extends it: the earlier
/// deadline stays.
#[test]
fn a_nested_budget_keeps_the_earlier_deadline() {
    let running = Tokio::new().with_request_budget(secs(60));
    assert_eq!(total_of(&running), Some(secs(60)), "the first budget");
    assert_eq!(
        total_of(&running.with_request_budget(secs(5))),
        Some(secs(5)),
        "a shorter nested budget"
    );
    assert_eq!(
        total_of(&running.with_request_budget(secs(600))),
        Some(secs(60)),
        "a longer nested budget"
    );
    assert_eq!(
        total_of(&running.with_request_budget(Duration::ZERO)),
        Some(secs(60)),
        "no nested budget"
    );
}

/// An attempt ends at the earlier of the transport timeout and the budget, and reports
/// the timeout that ended it: the configured total only when the budget ended it first.
#[tokio::test(start_paused = true)]
async fn an_attempt_reports_the_timeout_that_ended_it() {
    let attempt = |transport: &Tokio| {
        let transport = transport.clone();
        async move {
            transport
                .with_transport_timeout(future::pending::<Result<(), Error>>())
                .await
        }
    };
    let transport = Tokio::new().with_timeout(secs(10));
    assert!(
        matches!(
            attempt(&transport.with_request_budget(secs(3))).await,
            Err(Error::TransportTimeout(expired)) if expired == secs(3)
        ),
        "the budget ends the attempt first"
    );
    assert!(
        matches!(
            attempt(&transport.with_request_budget(secs(60))).await,
            Err(Error::TransportTimeout(expired)) if expired == secs(10)
        ),
        "the transport timeout ends the attempt first"
    );
    // A budget of 15 s begun 5 s ago and a timeout of 10 s that begins now end at one instant.
    let budgeted = transport.with_request_budget(secs(15));
    advance(secs(5)).await;
    assert!(
        matches!(
            attempt(&budgeted).await,
            Err(Error::TransportTimeout(expired)) if expired == secs(10)
        ),
        "both end the attempt at the same instant"
    );
}
