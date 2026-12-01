//! The module tree of the HTTP client scenarios.

/// Turns `Option` and `Result` failures into test errors.
use super::context;

/// In-process origins, tickets and Kerberos servers.
#[path = "support.rs"]
mod support;

/// `Location` resolution and origins.
#[path = "location.rs"]
mod location;

/// Negotiate rounds, redirects, mutual authentication and limits.
#[path = "client.rs"]
mod client;

/// The cookie jar inside the client.
#[path = "cookies.rs"]
mod cookies;

/// The session manager.
#[path = "sessions.rs"]
mod sessions;

/// RFC 5929 channel bindings and the connection-bound send.
#[path = "channel.rs"]
mod channel;

/// Host acquisition: the service name may be canonicalized, the origin never.
#[path = "canonicalization.rs"]
mod canonicalization;

/// Survivors of the mutation campaign (todo 29).
#[path = "mutants.rs"]
mod mutants;

/// Survivors of the mutation campaign that need the cookie jar (the
/// `http-client` leaf).
#[path = "cookies_mutants.rs"]
mod cookies_mutants;
