//! The module tree of the GSS core scenarios.

/// Turns `Option` and `Result` failures into test errors.
use super::context;

/// Tickets, keytabs and credential caches made in process.
#[path = "support.rs"]
mod support;

/// Name import, display, export, comparison and canonicalization.
#[path = "names.rs"]
mod names;

/// Principal kinds, quoting, predicates and limits of names.
#[path = "name_forms.rs"]
mod name_forms;

/// Acceptor checks of AP-REQs whose authenticator is built here.
#[path = "forged_requests.rs"]
mod forged_requests;

/// Initiator checks of AP-REPs built here.
#[path = "forged_replies.rs"]
mod forged_replies;

/// The values of the mechanism's plain types.
#[path = "type_values.rs"]
mod type_values;

/// The RFC 4121 channel-binding digest and its constructors.
#[path = "bindings.rs"]
mod bindings;

/// Context establishment between the crate's initiator and acceptor.
#[path = "contexts.rs"]
mod contexts;

/// Per-message tokens, sequence and replay windows, reflection.
#[path = "messages.rs"]
mod messages;

/// Channel-binding policy of the acceptor.
#[path = "channel.rs"]
mod channel;

/// Credential delegation and `enforce_ok_as_delegate`.
#[path = "delegation.rs"]
mod delegation;

/// Credential acquisition from stores and `store_cred_into`.
#[path = "credentials.rs"]
mod credentials;

/// The rules a credential applies to names, stores, lifetimes and targets.
#[path = "credential_rules.rs"]
mod credential_rules;

/// The configuration relations the mechanism consumes.
#[path = "relations.rs"]
mod relations;

/// SPNEGO over the GSS Kerberos mechanism.
#[path = "spnego.rs"]
mod spnego;

/// The `mechListMIC` exchange of SPNEGO over the Kerberos mechanism.
#[path = "spnego_mics.rs"]
mod spnego_mics;

/// The mechanism, name, per-OID and status inquiries.
#[path = "inquiry.rs"]
mod inquiry;

/// Host-based targets named by explicit acquisition.
#[cfg(feature = "tokio")]
#[path = "host_target.rs"]
mod host_target;
