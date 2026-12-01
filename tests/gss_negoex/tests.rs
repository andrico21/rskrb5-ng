//! The module tree of the `NegoEx` scenarios.

/// Turns `Option` and `Result` failures into test errors, and the test-only mechanism.
use super::{context, negoextest};

/// Message encoding, parsing and the conversation rules.
#[path = "wire.rs"]
mod wire;

/// The bounds of the message parser.
#[path = "bounds.rs"]
mod bounds;

/// The values the `NegoEx` types report.
#[path = "values.rs"]
mod values;

/// The `VERIFY` key usages and the metadata and scheme rules of a context.
#[path = "protocol_rules.rs"]
mod protocol_rules;

/// Tokens captured from MIT krb5 1.22.2.
#[path = "captures.rs"]
mod captures;

/// The exchange between two contexts (MIT's `t_negoex.py`).
#[path = "flow.rs"]
mod flow;

/// The `VERIFY` binding, replay and reorder refusals, and the mechanism and key policy.
#[path = "security.rs"]
mod security;

/// `NegoEx` under SPNEGO.
#[path = "spnego.rs"]
mod spnego;
