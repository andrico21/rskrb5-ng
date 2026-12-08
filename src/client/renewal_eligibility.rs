//! Cached-session renewal eligibility.

use std::time::SystemTime;

use super::{AsRepSession, KDC_OPTION_RENEWABLE, session_valid_at};

/// Renewal requires a valid, flagged ticket before expiry and before `renew_till`; no expiry grace
/// is supported. `renew_till` may precede `end_time`, which the KDC renews to `renew_till`, and
/// `auth_time` may follow `start_time`, which a KDC whose clock is behind the AS KDC's issues
/// (MIT `do_tgs_req.c:826-830`).
pub(super) fn session_renewable_at(session: &AsRepSession, now: SystemTime) -> bool {
    session_valid_at(session, now)
        && u32::from_be_bytes(session.ticket_flags) & KDC_OPTION_RENEWABLE != 0
        && session
            .renew_till
            .is_some_and(|renew_till| now < renew_till)
}
