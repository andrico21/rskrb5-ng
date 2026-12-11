/// Turns `Option` and `Result` failures into test errors.
use super::context;

/// The keys, names, times and tickets of the in-process KDC.
#[path = "seal.rs"]
mod seal;

/// An in-process KDC and the relay in front of it.
#[path = "kdc.rs"]
mod kdc;

/// Keytabs, credentials and the token loop.
#[path = "support.rs"]
mod support;

/// Tickets and AP-REQs built by the tests.
#[path = "forged.rs"]
mod forged;

/// The token framing and the `IAKERB-HEADER`.
#[path = "token.rs"]
mod token;

/// The bounds of the proxy token: realm, token size and DER lengths.
#[path = "token_bounds.rs"]
mod token_bounds;

/// The acceptor's bounds and the establishment state of both ends.
#[path = "limits.rs"]
mod limits;

/// The relay policy: realms, requests, rounds and bytes.
#[path = "policy.rs"]
mod policy;

/// A refused proxy token leaves the acceptor as it was.
#[path = "refusal.rs"]
mod refusal;

/// Context establishment through the relay.
#[path = "flow.rs"]
mod flow;

/// The transcript checksum.
#[path = "finished.rs"]
mod finished;

/// Malformed, reordered and replayed tokens.
#[path = "malformed.rs"]
mod malformed;

/// A failed initiator step ends the context.
#[path = "ended.rs"]
mod ended;

/// The initiator's transcript bound, driven through its steps.
#[path = "initiator_bounds.rs"]
mod initiator_bounds;

/// The AP exchange shared with the krb5 mechanism.
#[path = "shared.rs"]
mod shared;

/// The mechanism an IAKERB context reports.
#[path = "inquiry.rs"]
mod inquiry;

/// Delegation over IAKERB.
#[path = "delegation.rs"]
mod delegation;

/// The acquired tickets in a cache the caller names.
#[path = "output.rs"]
mod output;

/// Prompts answered through the responder.
#[path = "responder.rs"]
mod responder;

/// The relay's duty to retry a too-big answer over a stream.
#[path = "retry.rs"]
mod retry;

/// An initiator credential of a client keytab.
#[path = "client_keytab.rs"]
mod client_keytab;

/// Service tickets a credential acquires from the KDC over loopback TCP.
#[cfg(feature = "tokio")]
#[path = "acquisition.rs"]
mod acquisition;
