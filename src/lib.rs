//! Pure-Rust Kerberos 5 client and service library with HTTP Negotiate.
//!
//! `rskrb5-ng` continues `rskrb5` independently. The API can still change
//! before 1.0; Kerberos wire formats, cryptographic behavior and the gokrb5
//! fixture parity are treated as compatibility-sensitive. The supported
//! surface is centered on Kerberos password or keytab login, FILE/WRFILE/DIR
//! credential-cache loading, password-change flows, service-side AP-REQ
//! validation, and HTTP Negotiate/SPNEGO header generation and retry wrappers.
//!
//! ```ignore
//! let config = rskrb5_ng::Config::load_default()?;
//! let mut client =
//!     rskrb5_ng::NegotiateClient::from_ccache_name(config, "FILE:/tmp/krb5cc")?;
//! let header = client
//!     .authorization_header_for_host("HTTP", "auth.cern.ch")
//!     .await?;
//! ```
//!
//! # Feature Flags
//!
//! The default features are `spnego`, `tokio` and `serde`.
//!
//! - `messages`: Kerberos ASN.1 message wrappers and protocol modules.
//! - `spnego`: SPNEGO/GSSAPI token and HTTP Negotiate header support.
//! - `tokio`: async KDC/kpasswd transports and high-level client flows.
//! - `http`: generic `http` crate request/response helpers; with `tokio`,
//!   client retry wrappers.
//! - `tower`: service-side Tower Negotiate middleware.
//! - `serde`: JSON diagnostics and redacted metadata helpers.
//! - `evaluation`: candidate-crate compatibility report generation.
//! - `camellia`: the Camellia enctypes of RFC 6803.
//! - `ccache-keyring`: the Linux kernel keyring credential cache (`KEYRING:`).
//! - `http-client`: the cookie jar of the HTTP client.
//! - `kkdcp-rustls`: the built-in HTTPS transport of the KDC proxy and the
//!   HTTP client.
//! - `localauth`: local authorization (`.k5login`, `auth_to_local`).
//! - `pkinit`: PKINIT and anonymous PKINIT.
//! - `spake`: SPAKE pre-authentication (RFC 9588).
//! - `tracing`: an adapter from the library's trace events to the `tracing`
//!   crate.
//!
//! # Current Limits
//!
//! Supported: FILE, WRFILE, DIR and MEMORY credential caches, KCM over its
//! Unix socket, `KEYRING:` on Linux (`ccache-keyring`), FAST armor and
//! PKINIT (`pkinit`). `MSLSA:` on Windows and the macOS `API:` cache come from
//! the companion crate `rskrb5-ng-os`. The Windows `API:` cache is omitted and
//! fails with [`error::Ccache::UnsupportedWindowsApi`]; a cache name of another
//! type that no installed store claims fails with
//! [`error::Ccache::UnsupportedCacheType`].
//! Server-side Kerberos (KDC, kadmind), system GSSAPI/SSPI facades and a
//! maintained Active Directory CI against Windows are outside the scope.

#![forbid(unsafe_code)]
#![expect(clippy::pub_use, reason = "public facade")]
#![cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        reason = "public API: unused inside the unit-test harness"
    )
)]

extern crate alloc;

#[cfg(doctest)]
#[doc = include_str!("../docs/migration-from-rskrb5-patched.md")]
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct MigrationGuideDoctests;

#[cfg(all(doctest, feature = "tokio", feature = "spnego"))]
#[doc = include_str!("../README.md")]
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ReadmeDoctests;

use core::result;

#[cfg(feature = "evaluation")]
pub mod evaluation;

#[cfg(feature = "messages")]
pub mod ap_rep;
#[cfg(feature = "messages")]
pub mod ap_req;
pub mod asn1;
#[cfg(feature = "messages")]
pub mod authdata;
/// The capacity of a secret staging block after each write, as the unit tests observe it.
#[cfg(test)]
#[path = "capacity_observer_tests.rs"]
mod capacity_observer_tests;
pub mod ccache;
#[cfg(feature = "messages")]
pub mod client;
#[path = "config.rs"]
pub mod configuration;
#[path = "crypto.rs"]
pub mod cryptography;
#[cfg(feature = "messages")]
/// DER helpers: trimming zero padding after a top-level DER value.
mod der;
#[cfg(feature = "tokio")]
pub mod discovery;
pub mod error;
pub mod extensions;
/// Credential-cache and keytab file-name parsing with path-token expansion.
mod file_name;
#[cfg(feature = "spnego")]
pub mod gss;
#[cfg(feature = "http")]
pub mod http;
pub mod iana;
#[cfg(all(feature = "spnego", feature = "tokio"))]
pub mod kadm5;
#[cfg(feature = "messages")]
pub mod kadmin;
#[cfg(feature = "messages")]
pub mod kdc_rep;
#[cfg(feature = "messages")]
pub mod kdc_req;
pub mod keytab;
#[cfg(feature = "messages")]
pub mod krb_cred;
#[cfg(feature = "messages")]
pub mod krb_error;
#[cfg(feature = "messages")]
pub mod krb_priv;
#[cfg(feature = "messages")]
pub mod krb_safe;
#[cfg(feature = "localauth")]
pub mod localauth;
#[cfg(feature = "messages")]
pub mod messages;
pub mod pac;
#[cfg(feature = "messages")]
pub mod preauth;
pub mod replay;
pub mod routing;
#[cfg(feature = "spnego")]
pub mod rpcsec_gss;
mod secure_env;
#[cfg(feature = "messages")]
pub mod service;
#[cfg(feature = "spnego")]
pub mod spnego;
/// Zeroizing staging buffers that grow without leaving an unerased copy.
mod staging;
#[cfg(feature = "messages")]
pub mod ticket;
pub mod trace;
#[cfg(feature = "messages")]
pub mod transport;

#[cfg(feature = "tokio")]
pub use client::Tokio as TokioClient;
#[cfg(all(feature = "tokio", feature = "spnego"))]
pub use client::negotiate::{BlockingClient as BlockingNegotiateClient, Client as NegotiateClient};
#[cfg(feature = "messages")]
pub use client::principal::Principal;
pub use config::Config;
pub use configuration as config;
pub use cryptography as crypto;
#[cfg(feature = "messages")]
pub use service::Validator as ServiceValidator;

/// Current crate-level result type.
pub type Result<T> = result::Result<T, Error>;

use crate::error::Any as Error;
