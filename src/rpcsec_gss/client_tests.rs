//! The sequence numbers of an `RPCSEC_GSS` context ([`super::next_sequence`]).

/// The last sequence number a context uses.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use super::super::{MAXSEQ, next_sequence};
    use crate::error::Rpc as Error;

    /// The server refuses a sequence number of `MAXSEQ` and above (RFC 2203 section 5.3.3.1), so
    /// the last call of a context carries `MAXSEQ - 1` and the call after it is refused here.
    #[test]
    fn the_sequence_ends_before_maxseq() {
        assert_eq!(next_sequence(0).ok(), Some(1), "the first call");
        assert_eq!(
            next_sequence(MAXSEQ.saturating_sub(2)).ok(),
            Some(MAXSEQ.saturating_sub(1)),
            "the last call"
        );
        for used in [MAXSEQ.saturating_sub(1), MAXSEQ, u32::MAX] {
            assert!(
                matches!(next_sequence(used), Err(Error::SequenceExhausted)),
                "after {used}"
            );
        }
    }
}
