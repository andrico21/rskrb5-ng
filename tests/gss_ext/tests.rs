//! The module tree of the GSS extension scenarios.

/// Turns `Option` and `Result` failures into test errors.
use super::context;

/// Tickets, keytabs and contexts made in process.
#[path = "support.rs"]
mod support;

/// The RFC 4402 pseudo-random function.
#[path = "prf.rs"]
mod prf;

/// IOV and AEAD per-message tokens.
#[path = "iov.rs"]
mod iov;

/// The limits and framing checks of IOV tokens.
#[path = "iov_limits.rs"]
mod iov_limits;

/// The Camellia refusal of `SIGN_ONLY` bytes in a sealed token (the `camellia` leaf).
#[path = "iov_camellia.rs"]
mod iov_camellia;

/// Per-message tokens checked against an independent computation.
#[path = "token_keys.rs"]
mod token_keys;

/// Flags, sequence numbers, strength, keys, lifetime and token bounds of
/// established contexts.
#[path = "context_state.rs"]
mod context_state;

/// DCE-style three-leg establishment and its token rules.
#[path = "dce.rs"]
mod dce;

/// Context and credential transfer under a transfer key and a ledger.
#[path = "transfer.rs"]
mod transfer;

/// What a transferred context keeps, checked by opening its blob.
#[path = "transfer_state.rs"]
mod transfer_state;

/// The RFC 1964 and RFC 4757 token formats of opted-in legacy contexts.
#[path = "legacy.rs"]
mod legacy;

/// The wire format of legacy tokens, checked byte by byte.
#[path = "legacy_wire.rs"]
mod legacy_wire;

/// Name attributes from the verified PAC.
#[path = "attributes.rs"]
mod attributes;

/// Impersonation, proxy credentials and the `verify` store key.
#[path = "impersonate.rs"]
mod impersonate;
