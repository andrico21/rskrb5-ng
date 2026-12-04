//! The request budget (`request_timeout`) and the transport timeout of one attempt.

use core::{future, time::Duration};

use tokio::time::{advance, sleep};

use super::{Error, Tokio};

/// The seconds of `total`.
const fn secs(total: u64) -> Duration {
    Duration::from_secs(total)
}

/// The configured total of the budget `transport` runs under.
fn total_of(transport: &Tokio) -> Option<Duration> {
    transport.budget.map(|budget| budget.total)
}

/// The totals of a running 60 s budget, then of the budget under a nested 5 s, a nested 600 s
/// and a zero budget.
fn nested_totals() -> [Option<Duration>; 4] {
    let running = Tokio::new().with_request_budget(secs(60));
    [
        total_of(&running),
        total_of(&running.with_request_budget(secs(5))),
        total_of(&running.with_request_budget(secs(600))),
        total_of(&running.with_request_budget(Duration::ZERO)),
    ]
}

/// Under a running budget a nested one narrows it and never extends it: the earlier
/// deadline stays.
#[test]
fn a_nested_budget_keeps_the_earlier_deadline() {
    assert_eq!(
        nested_totals(),
        [
            Some(secs(60)),
            Some(secs(5)),
            Some(secs(60)),
            Some(secs(60))
        ],
        "the first budget, a shorter, a longer and no nested budget"
    );
}

/// The total of a 10 s budget that has run for 3 s once a 7 s budget is nested: both end at the same
/// instant.
async fn total_with_a_nested_budget_ending_together() -> Option<Duration> {
    let running = Tokio::new().with_request_budget(secs(10));
    advance(secs(3)).await;
    total_of(&running.with_request_budget(secs(7)))
}

/// A nested budget that ends at the very instant the running one does leaves the running one
/// in place, with its configured total.
#[tokio::test(start_paused = true)]
async fn a_nested_budget_ending_together_with_the_running_one_keeps_its_total() {
    assert_eq!(
        total_with_a_nested_budget_ending_together().await,
        Some(secs(10))
    );
}

/// The timeout that ended an attempt of `transport` that never finishes.
async fn expired_after(transport: &Tokio) -> Option<Duration> {
    match transport
        .with_transport_timeout(future::pending::<Result<(), Error>>())
        .await
    {
        Err(Error::TransportTimeout(expired)) => Some(expired),
        Ok(()) | Err(_) => None,
    }
}

/// The timeouts that end three attempts of a 10 s transport timeout.
///
/// The attempts run under a 3 s budget, under a 60 s budget and under a 15 s budget begun 5 s
/// before the attempt, which ends at the instant the attempt's own timeout does.
async fn expiries() -> [Option<Duration>; 3] {
    let transport = Tokio::new().with_timeout(secs(10));
    let (short, long) = (
        expired_after(&transport.with_request_budget(secs(3))).await,
        expired_after(&transport.with_request_budget(secs(60))).await,
    );
    let begun = transport.with_request_budget(secs(15));
    advance(secs(5)).await;
    [short, long, expired_after(&begun).await]
}

/// An attempt ends at the earlier of the transport timeout and the budget, and reports
/// the timeout that ended it: the configured total only when the budget ended it first.
#[tokio::test(start_paused = true)]
async fn an_attempt_reports_the_timeout_that_ended_it() {
    assert_eq!(
        expiries().await,
        [Some(secs(3)), Some(secs(10)), Some(secs(10))],
        "the budget first, the timeout first, both at the same instant"
    );
}

/// Twenty-five years: far longer than any real timeout, shorter than the far future.
const TWENTY_FIVE_YEARS: Duration = Duration::from_hours(24 * 365 * 25);

/// Whether `transport` lets an attempt that needs twenty-five years of the clock finish.
async fn lets_an_attempt_finish(transport: &Tokio) -> bool {
    transport
        .with_transport_timeout(async {
            sleep(TWENTY_FIVE_YEARS).await;
            Ok::<(), Error>(())
        })
        .await
        .is_ok()
}

/// A transport timeout that does not fit an `Instant` is no deadline: the longest timeout
/// does not end an attempt, however long.
#[tokio::test(start_paused = true)]
async fn the_longest_timeout_is_no_deadline() {
    assert!(lets_an_attempt_finish(&Tokio::new().with_timeout(Duration::MAX)).await);
}

/// A request budget that does not fit an `Instant` is no deadline either (the attempt's own
/// timeout is lifted, so only the budget could end it).
#[tokio::test(start_paused = true)]
async fn the_longest_budget_is_no_deadline() {
    assert!(
        lets_an_attempt_finish(
            &Tokio::new()
                .with_timeout(Duration::MAX)
                .with_request_budget(Duration::MAX)
        )
        .await
    );
}
