# Changelog

## [0.3.0] - unreleased

The first release as `rskrb5-ng` (library `rskrb5_ng`), which continues
`rskrb5` independently from upstream `clelange/rskrb5` `main` at `6f4abc9`.
Changes are listed against `rskrb5-patched` 0.2.2, the last published
version; they include everything prepared for an `rskrb5-patched` 0.3.0 that
was never published. Upgrade steps, with every renamed path and changed
signature, are in
[`docs/migration-from-rskrb5-patched.md`](docs/migration-from-rskrb5-patched.md);
the lineage is in [`PROVENANCE.md`](PROVENANCE.md).

### Crate, library and repository

- Derive packaged heading fragments from parsed inline text, including entities
  and Setext headings; refuse unsupported anchor shapes. Require parser
  installation before every admitted importer in CI (FU-CI-R15, FU-CI-R16).
- Preserve Unicode profile value and include/includedir path bytes with one
  C-locale padding predicate; distinguish scalar data from subsection syntax
  and keep exact included-source policy admission (FU-CFG-R23, FU-CFG-R24).
- Treat only C-locale ASCII whitespace as an inline-comment boundary. v0.2.2
  cut a line at the first `#` or `;` anywhere, so `default_realm = A#B` was
  `A`; a comment now starts only at line start or after C-locale whitespace
  outside quotes, so `A#B` keeps every byte and `A #B` is still `A`. A Unicode
  space before `#` or `;` is a special case of this change and is now value
  data (behaviour change); add proofs for
  the remaining Unicode-padding decision sites and document two grammar
  divergences from MIT (FU-CFG-R25, FU-CFG-R26, FU-CFG-R27, FU-CFG-R28).
- Accept only C-locale ASCII whitespace after a closing quote: a Unicode space
  there is now an invalid line (behaviour change); split `extra_addresses` on
  vertical tab like MIT; guard the profile grammar against unreviewed
  Unicode-aware whitespace calls (FU-CFG-R29, FU-CFG-R30, FU-CFG-R31).
- Split `spake_preauth_groups` on exactly MIT's `" \t\r\n,"`: a form feed
  between group names is an invalid line; a vertical tab is one (an unknown
  group name), and the key is new in 0.3.0; the guard also reports the ASCII
  whitespace variants (`is_ascii_whitespace`, `trim_ascii*`,
  `split_ascii_whitespace`). Document in the migration guide that text after a
  closing quote is an invalid line where v0.2.2 kept it verbatim and that
  `extra_addresses` is split on commas and C-locale ASCII whitespace where
  v0.2.2 split on commas only (FU-CFG-R32, FU-DOC-R25).
- Collect package links with a hash-pinned CommonMark parser, preserving
  destination backticks, Unicode filenames and raw HTML attributes; reject
  unclassifiable destinations (FU-CI-R12, FU-CI-R13, FU-CI-R14).
- Preserve Unicode relation-tag data in directive prechecks and padding bytes
  inside section names; reject non-ASCII header suffixes instead of silently
  selecting a recognized policy section (FU-CFG-R21, FU-CFG-R22).
- Configuration relation tags use MIT's ASCII whitespace contract: Unicode
  whitespace in principal names is preserved, while internal ASCII whitespace
  returns a line-numbered syntax error; padding around `=` remains accepted
  (FU-CFG-R19, FU-CFG-R20).
- Resolve packaged Markdown destinations after CommonMark entity and backslash
  decoding, and keep code-span or escaped HTML delimiters from hiding later
  rendered links across fences (FU-CI-R10, FU-CI-R11).

- The package is `rskrb5-ng` (was `rskrb5-patched`) and the library
  `rskrb5_ng` (was `rskrb5`): depend on `rskrb5-ng = "0.3"` and replace
  `use rskrb5::` with `use rskrb5_ng::`.
- The compatibility-report binary is `rskrb5-ng-compat-report` and the fuzz
  crate `rskrb5-ng-fuzz`.
- The repository is `https://github.com/andrico21/rskrb5-ng`, a standalone
  repository (the old `andrico21/rskrb5` URL redirects there).

### Parity features

The parity work adds the capabilities of the MIT krb5 1.22.2 client
libraries and of gokrb5 v8.4.4 that the manifests
[`docs/mit-krb5-parity.md`](docs/mit-krb5-parity.md) and
[`docs/gokrb5-parity.md`](docs/gokrb5-parity.md) list, each row with its
tests; the decisions and defects of that work are the `FU-*-P*` rows of
`docs/review/parity-register.md`. Everything below is new in 0.3.0 unless it
is marked as a behaviour change against 0.2.2 or against an earlier draft of
this release.

Features, dependencies and companion crate:

- Eight optional leaf flags, none of them a default: `camellia`,
  `ccache-keyring`, `http-client`, `kkdcp-rustls`, `localauth`, `pkinit`,
  `spake` and `tracing`. Each one adds only admitted optional dependencies
  (`docs/dependency-admission.md`) and compiles only its own modules and
  declared seams; none grants a runtime permission (`docs/security-policy.md`).
  There is no `ccache-platform` flag: the Windows LSA cache `MSLSA:` and the
  macOS `API:` cache and Mach KCM transport live in the workspace crate
  `rskrb5-ng-os` (`publish = false`), which an application adds and registers
  itself (FU-OSS-P01, FU-OSS-P05).
- `rustix` is the one new non-optional dependency, only on Unix systems other
  than Linux and Android, for the set-uid and set-gid check of the ambient
  readers (FU-SEC-P01) and the effective user id of the default `dfl`
  replay-cache file name (FU-DEP-P05).
- The library compiles for Android (`aarch64-linux-android` and
  `x86_64-linux-android`; a compile check only, nothing runs on Android), and
  there the `%{uid}` and `%{euid}` tokens of credential file names and the
  default `dfl` replay-cache file name read the process identity from
  `/proc/self/status` as on Linux; the `%{uid}`, `%{euid}` and `%{USERID}`
  expansions of the config template, the kernel keyring store and the owner
  check of locked credential files stay Linux-only. (FU-DEP-P07).
- `url` is locked at 2.5.9 (RUSTSEC-2026-0592, FU-DEP-P01), and `cookie`, which
  the `http-client` leaf brings in through `cookie_store`, at 0.18.3
  (RUSTSEC-2026-0594 concerns its `private` feature, which is not enabled).
- `serde_json` is locked at 1.0.157, and the `serde` feature requires at least
  that release, which fixes RUSTSEC-2026-0649 (a `RawValue` built from a `Map`
  skipped JSON validation) and RUSTSEC-2026-0650 (a stack overflow on untrusted
  input); the crate only serializes with `to_string_pretty` and reads
  `serde_json::Value` from the caller's deserializer, and enables no
  `raw_value` feature (FU-DEP-P04).
- The `closures` CI job checks 53 feature closures: the 36 core closures, each
  leaf flag on the default and on its minimal build, and all features
  (FU-CRY-P02).

Extension points and exchanges:

- `extensions::Registry`: registered pre-authentication mechanisms, credential
  stores (`Registry::install_stores`), KDC locators, host-to-realm mappers,
  cache selectors and local-authorization modules, ordered by the profile's
  `[plugins]` `module` entries (FU-EXT-P03, FU-EXT-P06). The built-in
  `k5identity` cache selector reads a `.k5identity` line of at most 255 bytes
  before its trailing blanks, never matches a line that holds a NUL byte
  (FU-EXT-P19), and matches a pattern as glibc `fnmatch` does in the C locale,
  a malformed bracket included: a single-byte collating symbol or equivalence
  class matches its byte (FU-EXT-P12, FU-EXT-P14, FU-EXT-P15, FU-DOC-P176). Its
  realm, service or host constraint never matches a server text that holds a
  NUL byte (FU-EXT-P17), and the built-in `hostname` selector never chooses a
  cache whose realm is empty (FU-EXT-P16), nor any cache for a host that holds
  a NUL byte (FU-EXT-P18). A preauthentication mechanism answer with more than
  16 entries (`MAX_PADATA_OUTPUTS`) is `OutputTooLarge` naming that bound
  (FU-EXT-P10).
- The stepwise exchange engine `client::stepwise` (`InitCreds`, `TicketCreds`,
  `Responder`, `drive`, `drive_tokio`) runs every login, with prompts through a
  responder (FU-CLI-P01, FU-CLI-P02).
- `client::transport::Tokio::with_registry(Arc<Registry>)` makes the exchange
  routes consult registered locators and host-to-realm mappers (KDC requests,
  the primary retry, kpasswd and the service realm; MIT-plugin-6,
  MIT-authz-6, MIT-plugin-3). API change: `client::transport::Tokio` is no
  longer `Copy` (it stays `Clone` and `Eq`).
- `[plugins]` `disable` and `enable_only` are effective over the registered and
  the built-in `clpreauth`, `ccselect`, `hostrealm` and `localauth` modules; an
  exchange built for an excluded PKINIT or OTP mechanism fails with
  `error::Client::PreauthMechanismDisabled`. Another interface name is an
  `UnknownRelation` (FU-EXT-P01, FU-EXT-P07, FU-EXT-P08).

Pre-authentication and tickets:

- FAST armor (`preauth::fast`) with the encrypted challenge, `canonicalize`
  accepted only under FAST, and authenticated referrals (FU-FST-P02). Implicit
  TGS armor is opt-in: `TicketCreds::with_fast` and
  `client::Tokio::with_tgs_fast` (default `Off`, where MIT armors every TGS
  request; FU-FST-P01, FU-FST-P07, FU-FST-P08).
- SPAKE (`spake` leaf, RFC 9588; FU-SPK-P01, FU-SPK-P03), OTP (RFC 6560, only
  inside FAST; FU-OTP-P01), PKINIT and anonymous PKINIT (`pkinit` leaf;
  FU-PKI-P01). `pkinit_cert_match` is effective under the `pkinit` leaf with a
  bounded `regex` engine: a malformed rule is an error, more than one matching
  identity is `AmbiguousCertificates`, and without rules exactly one identity
  must be configured (FU-PKI-P04, FU-PKI-P05). An RSA certificate or CMS signer
  key whose modulus has fewer than 2,048 bits (`MIN_RSA_BITS`) is refused
  (FU-PKI-P12). PKINIT verifies an RSA signature on a certificate, a CRL or the
  KDC's SignedData only under a key whose SPKI algorithm is `rsaEncryption`:
  the KDC's SignedData under a signer key restricted to RSASSA-PSS
  (`id-RSASSA-PSS`) or to another use is `UnsupportedAlgorithm`, a certificate
  issued under such a key has no path to an anchor, and a CRL signed under it
  is not used, as MIT krb5 through OpenSSL refuses such a key (FU-PKI-P13). A
  `pkinit_cert_match` `<SUBJECT>` component never matches a certificate whose
  subject name prints a NUL, and an `<ISSUER>` component never matches one
  whose issuer name prints one, where MIT matches the text before the NUL
  (FU-PKI-P14, FU-DOC-P201). A name value that is not a `UTF8String` or a
  `BMPString` is matched as OpenSSL prints it with MIT's flags, one character
  per byte (its content, the whole encoding of a `SEQUENCE` or `SET`, the bits
  of a `BIT STRING`), so this holds for a NUL character that a value of any type
  prints, and a `BIT STRING` value that OpenSSL cannot decode fails the
  selection (FU-PKI-P15, FU-DOC-P196).
- `[realms] disable_encrypted_timestamp` is honoured by every exchange
  (FU-SPK-P01).
- KDC discovery: DNS URI and SRV records, sites, TXT realm lookup and
  `realm_try_domains` (both opt-in), registered locators and the total
  `request_timeout` budget (FU-DSC-P10 to FU-DSC-P15). A primary KDC is asked
  again after a replica's failure (FU-DSC-P15).
- MS-KKDCP: `transport::kkdcp`, the `transport::proxy::KdcProxyTransport`
  trait and, with `kkdcp-rustls`, the built-in rustls transport
  `transport::rustls_proxy::RustlsTransport` with explicit trust anchors only;
  an `ENV:` anchor is refused (FU-KDP-P02, FU-KDP-P05). An HTTPS-only realm
  changes passwords through its `admin_server = https://...` proxy URL, which
  stays complete, instead of failing on `https:464` (FU-KDP-P04).
- Cross-realm and delegation: `[capaths]` and `service::CapathsTransit`,
  referrals to a realm the client did not ask for, S4U2Self, S4U2Proxy and
  resource-based constrained delegation (`client::Tokio::delegate`,
  `s4u2self_identity`), and `verify_init_creds`
  (`routing::init_creds::VerifyOptions`; FU-RTE-P01, FU-IOP-P11, FU-IOP-P12).
  `routing::CertificateIdentity::new`, the certificate form of an S4U2Self
  identity, refuses an empty certificate as
  `error::Routing::EmptyCertificate` and one larger than
  `CertificateIdentity::MAX_CERTIFICATE_BYTES` (65,536 bytes) as
  `error::Routing::CertificateTooLarge { max }`, which carries that bound
  (FU-RTE-P05).
- Host-name canonicalization is an explicit operation:
  `CanonicalizationPolicy::acquire` with a `HostNamePolicy` that approves each
  canonical name, used by `client::Tokio::get_host_service_ticket`,
  `gss::Credential::acquire_host_service_ticket` and
  `NegotiateHttpClient::with_host_name_policy`. Every other constructor and
  `gss::Name::import` make no DNS lookup whatever the profile says, and the
  HTTP origin never changes (MIT-config-14, MIT-config-34, MIT-config-35,
  MIT-dns-4; FU-DSC-P13, FU-GSX-P07, FU-HTC-P08, FU-HTC-P11).
- Password expiry: `Responder::password_expiry` hears the `last-req` expiry
  entries, and `client::Tokio::login_with_expiry` changes an expired password
  (FU-KPW-P03, FU-KPW-P04). A password change whose request may have arrived
  blocks the next one until its outcome is known (FU-KPW-P02).
- The kadm5 administration client over RPCSEC_GSS (`kadm5::RemoteAdminClient`,
  `rpcsec_gss`), with `[realms] admin_server` effective (FU-KAD-P01 to
  FU-KAD-P03).
- Trace events (`trace`) with identities withheld unless asked for, and the
  `tracing` leaf adapter (FU-TRC-P01 to FU-TRC-P07).

Credential stores:

- The store API (`ccache::stores`, `keytab::stores`): MEMORY caches and
  keytabs, cache collections, `DIR`, owner-only atomic writes with
  `std::fs::File::lock` (FU-STO-P01 to FU-STO-P17).
- KCM over its Unix socket with the daemon trust checks; `kcm_socket` and
  `kcm_mach_service` are effective on every configured cache route, and a
  configuration that names a Mach service while no Mach provider is installed
  is `error::Kcm::NoMachTransport` (FU-KCM-P01 to FU-KCM-P06, FU-OSS-P02).
- `KEYRING:` on Linux (`ccache-keyring` leaf; FU-KEY-P01 to FU-KEY-P04).

GSS-API, service and messages:

- `gss`: names, credentials, initiator and acceptor contexts, channel
  bindings, delegation, IOV and AEAD wrapping, the PRF, context and credential
  transfer under a caller key (`TransferKey`), DCE style, S4U impersonation,
  PAC name attributes, and RFC 1964/4757 per-message tokens only for DES3 and
  RC4 contexts that the policy permits (FU-GSS-P03, FU-GSX-P01). Duplicated
  IOV header, trailer, padding, stream or MIC buffers are refused with
  `Gss::BadIov`. A desired name selects its cache from the collection, also
  under an explicit `ccache` store key, where MIT reads only the named cache
  (FU-GSX-P03, FU-GSX-P06). `gss::Credential::acquire_impersonate_name`
  refuses a certificate name that an `S4U2Self` request cannot carry (an empty
  one) with `BadName`, and another certificate name with `NoCredential` when
  the impersonator's name has an empty realm (FU-GSS-P15). A proxy credential
  whose impersonator has no name, is acceptor-only or has no keytab (only an
  imported one can hold such an impersonator) is refused for that
  (`NoCredential` or `WrongCredentialUsage`) before its evidence is looked up;
  MIT refuses a nameless or acceptor-only impersonator first (FU-GSS-P17,
  FU-DOC-P195, FU-DOC-P200). An acceptor whose credential can also initiate
  but has no name (only an imported one can lack it) composes no proxy
  credential: when the initiator delegates no credential,
  `gss::Acceptor::accept_sec_context` fails with `NoCredential`, DCE style
  included, as MIT fails the accept; an initiator that delegates one that
  yields a credential is accepted, as in MIT (FU-GSS-P18, FU-GSS-P19). A
  DCE-style first leg reads and checks a delegated KRB-CRED as the framed
  accept does, as MIT's first leg reads it too: where the framed accept fails,
  it fails with the same error (`DelegatedCredential`, `DefectiveToken`, or
  `NoCredential` for a first credential that names a client without name
  components, which MIT accepts); one that yields a credential is dropped, with
  no delegated credential and no `DELEG` flag (FU-GSS-P20, FU-DOC-P206). The
  framed and DCE-style accepts refuse a delegated KRB-CRED with a ticket whose
  `tkt-vno` is not 5 (`DelegatedCredential`), as MIT refuses it while decoding
  it (FU-GSS-P21).
- Verified AD-CAMMAC authentication indicators: the `auth-indicators` name
  attribute, `ValidatedApReq::auth_indicators` and the multivalue
  `NameAttribute::values`. A CAMMAC whose service verifier is absent or does not
  verify, and a CAMMAC in an authenticator, refuse the AP-REQ, where MIT skips a
  bad one (FU-GSX-P02, FU-GSX-P05).
- `service::Validator::with_expected_service` and `with_pac_extraction(false)`;
  the PAC policy checks still run when extraction is off (FU-GSX-P05).
- IAKERB (`gss::iakerb`): `inquire()` reports the IAKERB mechanism,
  `Context::store_acquired_into`, `init_sec_context_with_responder`, and
  delegation only when it is requested. Behaviour change matching MIT: the krb5
  acceptor refuses an `IAKERB-FINISHED` checksum extension and an IAKERB AP-REQ
  with the DCE flag (FU-IAK-P01 to FU-IAK-P06).
- NegoEx (`gss::negoex`): the negotiation framework with caller-supplied
  mechanisms, proven against MIT's `negoextest`. No Kerberos scheme is
  bundled, as in MIT (FU-NEG-P01 to FU-NEG-P05).
- The context-transfer payload carries the mechanism and the verified
  indicators; its format version is 1 (FU-GSX-P05).
- PAC: `pac::VerificationPolicy` with client binding and signature
  requirements, container hardening, and a zero-length claims buffer read as no
  claims (FU-PAC-P01 to FU-PAC-P04, FU-IOP-P14, FU-SVC-P01).
- Replay stores (`replay`): `file2` in MIT's format, `dfl:`, `memory:` and the
  named opt-out `none:`, with `default_rcache_name` effective; the GSS `rcache`
  store key takes the same names (FU-RPL-P01, FU-RPL-P03).
- The authenticated message API `messages::AuthContext` for KRB-SAFE,
  KRB-PRIV and KRB-CRED; a plaintext KRB-CRED travels only over a channel the
  caller vouches for (FU-RPL-P02). `AuthContext::rd_cred` and the checked
  import functions of `krb_cred::import` refuse a KRB-CRED with a ticket whose
  `tkt-vno` is not 5, as MIT krb5 does (FU-GSS-P21).

Local authorization and HTTP:

- Local authorization (`localauth` leaf): `localauth::authorize_local` and
  `principal_to_local_name` with `.k5login`, `auth_to_local` rules,
  `auth_to_local_names` and the built-in modules; `error::Any::LocalAuth`
  (FU-LAU-P01 to FU-LAU-P09). Behaviour change against 0.2.2:
  `LibDefaults::from_env` no longer reads `HOME` (FU-LAU-P04).
- The HTTP client `http::agent::NegotiateHttpClient` over the
  `http::wire::HttpExchange` trait: same-origin redirects, bounded challenges,
  mutual authentication and a cookie-jar hook; the `http-client` leaf adds the
  built-in jar `http::cookies::CookieStore`, and `kkdcp-rustls` the built-in
  HTTPS exchange. The session manager `http::sessions::SessionManager` seals
  session cookies (FU-HTC-P05, FU-HTC-P06).
- HTTP channel bindings: `HttpExchange::connect` returns the
  `wire::PreparedConnection` that carries one request, with its `TlsChannel`;
  `ChannelBindingPolicy` defaults to `WhenAvailable`, and a retry connection
  whose TLS peer changed is refused before a token is built. HTTPS Negotiate
  tokens of the HTTP client carry `tls-server-end-point` bindings by default
  (FU-HTC-P07, FU-HTC-P10).

Configuration diagnostics:

- `ConfigDiagnostic::FeatureUnavailable` names the leaf flag a relation's
  consumer needs, and the new `ConfigDiagnostic::OutOfScope` (with
  `error::Config::OutOfScope`) marks six relations as excluded for good:
  `plugin_base_dir`, `default_domain`, `pkinit_identity`, `pkinit_allow_upn`,
  `pkinit_indicator` and `pkinit_require_freshness`.
- A serialized nonzero `request_timeout` reads back (FU-CFG-P02).

### API

- `service::ValidatedApReq` and `service::VerifiedApRep` have no public setters:
  `ValidatedApReq::{set_authenticator_ctime, set_authenticator_cusec,
  set_authenticator_time, set_crypto_policy, set_session_key, set_subkey}` and
  `VerifiedApRep::set_subkey` are crate-internal. A validated context holds what
  the validator authenticated, as MIT's opaque context does; build replies from
  it as it is (behaviour change, FU-GSS-P01).

- Add opt-in `service::TransitPolicy::{direct, domain_x500_paths}` presets for
  AD cross-domain tickets without TRANSITED-POLICY-CHECKED. Both pin endpoint
  realms; the latter allow-lists exact complete encoded paths. The presets do
  not change default rejection or the rejection of unknown encodings
  (RSK-3E3C2278).

- Kpasswd preserves definite pre-send errors and reports possible-delivery
  failures as `Client::KpasswdOutcomeUnknown` exactly once, including malformed
  replies; unknown outcomes are not retried (RSK-14E2755A). A failed or timed
  out TCP connect, a failure to bind or connect the UDP socket, and a UDP
  refusal (`ConnectionRefused`, or `ConnectionReset`, which Windows reports for
  an ICMP port-unreachable, while the single reply is awaited) are definite and
  move to the next endpoint; every other failure after a UDP datagram was sent
  stays unknown (FU-CLI-R24).

- Password changes with `KdcProtocol::Auto` try TCP first, then UDP, as MIT's
  `changepw.c` does (FU-CLI-R24): all TCP endpoints before any UDP endpoint,
  and for an explicit address (`exchange_kpasswd_request` and the checked
  result helpers) TCP, then UDP. UDP is tried only after a definite TCP
  failure, with one datagram per endpoint and no retransmit. With DNS the
  servers are discovered once for both protocols, as in `changepw.c`
  (FU-CLI-R29, FU-CLI-R34, FU-CLI-R37): `_kpasswd._udp` and `_kpasswd._tcp` are both queried and form one list, a
  root SRV target adds no server and the other records of its set are kept (MIT
  1.22.2 never aborts on one), and the `_kerberos-adm._tcp` hosts (port 464,
  both protocols) are used only when no earlier stage named a server (the
  registered `kpasswd` locators, the `kpasswd_server` relation, the two
  `_kpasswd` sets, the registered `kadmin` locators and the `admin_server`
  relation come first); with root
  targets only the call fails with `DnsServiceUnavailable` before any request
  is sent to a password server; a published set none of whose targets resolves
  (with `Tokio::with_dns_server`) counts as published, and when no endpoint is
  left the call fails with `KdcEndpointFailures` (`KdcProtocol::Auto`) carrying the failure of every such
  set, UDP first (MIT ends in `KRB5_KDC_UNREACH`);
  v0.2.2 discovered separately for each protocol it tried. Explicit `Tcp` and `Udp`
  still discover for their own protocol, and a published `_kpasswd` set of that
  protocol none of whose targets resolves fails with `KdcEndpointFailures` of
  that protocol (a root target in the set fails with `DnsServiceUnavailable`
  instead) and does not fall back to `_kerberos-adm`.
  `udp_preference_limit` does not apply to password changes (MIT's `changepw.c`
  never consults it); it still orders KDC requests to a realm, and a KDC
  request to an explicit address goes UDP first whatever the limit. If a TCP
  request may have been delivered, the result is `KpasswdOutcomeUnknown` and UDP
  is never tried, which MIT does not do. v0.2.2 went UDP first for a request of
  at most `udp_preference_limit` bytes (a configured realm; default 1465; never
  at a limit of 1) and, with an explicit address, always UDP first, and it fell back to TCP after any UDP
  error, even one that arrived after the datagram was sent. A closed UDP
  kpasswd port is no longer the first thing tried, and in the UDP stage it is
  a plain endpoint failure.

These are breaking; the migration guide maps each one.

- Public structs and enums are `#[non_exhaustive]`; struct literals and struct
  patterns without `..` no longer compile outside the crate. Most gain
  constructors or `with_*` builders. Some types that the library only
  returns (`pac::Sid`, `service::ValidatedApReq`, `spnego::AcceptedContext`,
  `http::NegotiateHttpResponse` and the like) have no public constructor, so
  v0.2.2 code that built them by literal has no replacement (FU-DOC-R60).
- Request-option and result structs have only private fields: `AsReq`, `TgsReq`
  and `ApReq` (v0.2.2: `AsReqOptions`, `TgsReqOptions`, `ApReqOptions`), the
  `service::ApRepOptions`, and `kadmin::ChangePasswdData` (including its
  `new_passwd`, formerly an `OctetString`) are read through same-name getters
  and set through `with_*`, `set_*` or their constructor; `now` and `nonce` of
  `TgsReq` are constructor arguments only (FU-DOC-R50, FU-DOC-R51, FU-DOC-R52).
  `ccache::EncryptionKey` has private `etype` and `value` fields read through
  `etype()` and `value()` (FU-DOC-R53).
- `service::Validator`, `http::NegotiateLayer` and `http::NegotiateService` do
  not implement `UnwindSafe` or `RefUnwindSafe` (v0.2.2 did): they carry an
  `Arc<dyn TransitValidator>`. `pac::GroupMembership`, `pac::InfoBuffer` and
  `ccache::CredentialTimes` implement `Copy` (FU-DOC-R58).
- The Tower `Service::Future` of `http::NegotiateService` is the public
  `http::NegotiateFuture<S::Future, ResBody, S::Error>`; v0.2.2 used
  `Pin<Box<dyn Future<...>>>` (FU-DOC-R61).
- The module-local error types move into the new `error` module
  (`client::Error` is `error::Client`, the crate-level `Error` is
  `error::Any`, and so on); the old paths are private.
- Module-repeating names are dropped (`ap_req::build_ap_req` is `ap_req::build`,
  `service::ServiceValidator` is `service::Validator`, `client::TokioClient` is
  `client::Tokio`), and items move to new public modules (`client::{kpasswd,
  negotiate, options, principal, transport}`, `spnego::oid`,
  `evaluation::data`), and the defining modules of `config` and `crypto` are
  `configuration` and `cryptography`, which `config` and `crypto` alias so that
  the v0.2.2 paths keep working. The crate-root re-exports `Principal`,
  `NegotiateClient`, `BlockingNegotiateClient` and `Config` as v0.2.2 did, and
  add `TokioClient` and `ServiceValidator`, which v0.2.2 had only under their
  module paths (FU-DOC-R62, FU-DOC-R80).
- `config::LibDefaults` stores enctype names only:
  `default_tkt_enctype_ids`, `default_tgs_enctype_ids` and
  `permitted_enctype_ids` are methods that derive the ids; update the
  `*_enctypes` name lists directly or through `with_*_enctypes` builders. Eleven
  of its twelve v0.2.2 boolean options use `config::Toggle`; the twelfth,
  `dns_canonicalize_hostname`, is the enum `config::hostname::Canonicalization`
  (`Never`, `Always`, `Fallback`), so
  `if cfg.libdefaults.dns_canonicalize_hostname` no longer compiles and the
  profile value `fallback`, which v0.2.2 rejected as `InvalidBoolean`, is valid.
  Seven new `Toggle` options join them: `allow_rc4`, `allow_des3`,
  `dns_uri_lookup`, `enforce_ok_as_delegate`, `client_aware_channel_bindings`,
  `permitted_enctypes_explicit` and `verify_ap_req_nofail_explicit`, which has a
  `with_verify_ap_req_nofail_explicit` builder (FU-DOC-R39).
- `config::Realm::realm` is `name`. Several functions borrow their option
  structs, group arguments into parameter structs
  (`client::TgsRequestParts`, `kadmin::PasswordEncryption`) or become
  associated functions; argument-position `impl Trait` becomes a named
  generic with the same bound, except that the MIC and Wrap initiator
  constructors (`MicToken::new_initiator`, `WrapToken::new_initiator`,
  `new_initiator_sealed`, `new_initiator_sealed_with_confounder`) take
  `P: Into<Zeroizing<Vec<u8>>>` instead of `impl Into<Vec<u8>>`, and
  `client::principal::Principal::new` and `keytab::Principal::new` add a third
  named parameter `P` after their existing `<I, S>`, so `new::<I, S>` no longer
  compiles (FU-DOC-R55, FU-DOC-R56); many functions gain `#[must_use]` or
  become `const fn`.
- New error variants, among them `error::Client::{EnctypeNotRequested,
  EnctypeNotPermitted, KpasswdOutcomeUnknown, UdpResponseTooLarge,
  DnsServiceUnavailable}`, `error::Config::EnctypeNotPermitted`,
  `error::Kadmin::UnauthenticatedSuccess`,
  `error::Ccache::IdentityUnavailable` and
  `http::NegotiateHttpError::MutualAuthenticationNotProven`. The variants
  added by the follow-up review are listed under "Changes from the follow-up
  review" below.
  `http::NegotiateHttpError<E>` becomes `NegotiateHttpError<E, B>`, where `B`
  is the response body type the new variant carries.
- New public fields: `LibDefaults.permitted_enctypes_explicit` and
  `InitiatorContext.context_flags`.

### Dependencies and toolchain

- `rust-version` is 1.100 (was 1.88; FU-CI-R19).
- Every direct dependency is on its latest major version: `base64` 0.23,
  `getrandom` 0.4, `rasn` and `rasn-kerberos` 0.30 (v0.2.2: 0.28.13; the
  derived `encode_with_constraints`, `encode_with_constraints_and_identifier`,
  `encode_with_tag_and_constraints`, `decode_with_constraints` and
  `decode_with_tag_and_constraints` of `ChangePasswdData`, `EncryptedData`,
  `PaForUser`, `PaPacOptions` and `PaReqEncPaRep` take `&Constraints`,
  FU-DOC-R54, FU-DOC-R74), `compcol` 0.8,
  dev `picky-krb` 0.13, dev `toml` 1.1, and `pbkdf2`
  0.13 instead of the `=0.13.0-rc.10` pre-release pin. `proptest`, `syn`
  (default features off; `full`, `visit` and `parsing`) and `proc-macro2`
  (default features off; `span-locations`) are new dev-dependencies. The
  review work added no runtime dependency; the parity work adds optional
  dependencies behind leaf flags and `rustix` on Unix systems other than Linux
  and Android (Parity features, above).
- The `evaluation` feature now enables only `spnego` and `hex`: `picky-krb`,
  `picky-asn1`, `picky-asn1-der` and `serde` serve only the evaluation test
  targets, so they are dev-dependencies (`serde` stays an optional dependency
  of the `serde` feature). Cargo 1.100's `unused_dependencies` lint, denied by
  `build.warnings`, flagged them in the closures with `evaluation`
  (FU-CI-R17).

### Behaviour changes

- Single-file root Cargo targets fail closed on unclassified procedural
  attributes and derives, including nested inactive `cfg_attr` and imported
  derive aliases, while retaining built-in and inspectable macro controls
  (FU-GATE-R21).
- Package-link checks preserve HTML-contained backticks and fence-looking
  lines, and literal reference-definition backticks, so rendered links cannot
  disappear behind Markdown code-span stripping (FU-CI-R09).
- Real `include`/`includedir` paths containing `=` inside local-name maps load
  and enforce child policy. Keyword-named principal assignments are supported
  (FU-CFG-R18).

- Checked AS/TGS exchanges authorize encrypted request-body authorization data
  under the effective crypto policy before transport, preserving typed causes.
  PA types the client does not build (legacy, vendor and KDC-side types),
  outgoing peer-only enctype hints and the embedding wrapper
  PA-GET-FROM-TYPED-DATA (type 22) are rejected; an unsupported type is refused
  as `outgoing PA type N is not supported` (FU-CLI-R21, FU-CLI-R32, FU-CLI-R36).

- Ccache parsing bounds every record count (principal components, addresses,
  authorization data) against the remaining input before reserving memory, so
  a short malformed cache returns `error::Ccache::Truncated` instead of
  aborting the process on a multi-GB allocation.
- kpasswd: a success result is accepted only with authenticated provenance. An
  unsigned KRB-ERROR reply carrying result code 0 is rejected with
  `error::Kadmin::UnauthenticatedSuccess`, and the high-level client keeps
  its stored password; non-zero error results keep their
  `PasswordChangeFailed` behaviour.
- `[libdefaults] permitted_enctypes` is an enctype allowlist when it's set
  explicitly: request lists are narrowed to it and the config-driven AS/TGS
  exchanges reject a session key outside it
  (`error::Client::EnctypeNotPermitted`). An explicit `default_tkt_enctypes`
  or `default_tgs_enctypes` naming an enctype outside an explicit allowlist is
  a parse error (`error::Config::EnctypeNotPermitted`) rather than a silent
  narrowing, checked once on the final values across included files. The
  explicit flag (`LibDefaults.permitted_enctypes_explicit`) survives a serde
  round-trip.
- An explicit allowlist fails closed instead of meaning "no policy": a
  `permitted_enctypes` naming an unknown or disabled enctype is a parse error
  naming it, one that resolves to nothing is
  `error::Config::EmptyEnctypeExpression`, and an empty permitted list cannot
  build a crypto policy (FU-CFG-04 below).
- MIT's DES3 names `des3-cbc-sha1` and `des3-hmac-sha1` resolve to enctype 16
  like `des3-cbc-sha1-kd`, so an explicit list using them is honoured (subject
  to `allow_des3`, below) instead of silently dropping DES3.
- AS and TGS replies are bound to the requested enctype list: the AS-REP reply
  key enctype and the AS/TGS session-key enctype must appear in the request's
  `etype` list, otherwise `error::Client::EnctypeNotRequested`.
- The TGT refresh band is measured from the current ticket life
  (`end_time - start_time`) instead of `auth_time`, so a just-renewed TGT is no
  longer immediately due.
- Auto-renewal waits `retry_delay` when a refresh fails or leaves the TGT
  unchanged, so a due, non-renewable, cache-only TGT no longer spins a core.
- Automatic paths (`affirm_login`, `refresh_tgt_if_needed`,
  `get_service_ticket`, auto-renewal) recover through an AS exchange when the
  cached TGT has expired or its renewal is refused and a password or keytab is
  configured. Cache-only clients keep the renewal error.
- Host-based service principals fold the DNS host component to lower case
  (RFC 4120 section 6.2.1), so host-case variants name one SPN and share one
  cached service ticket. Service names, realms and `Principal::parse_service`
  keep their case.
- `[libdefaults] clockskew` reaches the `Config`-driven acceptors
  (`service::Validator::from_default_keytab_name`/`from_default_keytab`,
  `NegotiateLayer::from_default_keytab_name`/`from_default_keytab`, and the
  `NegotiateService` wrappers of the same names). The plain constructors keep
  the 300 s default.
- `[domain_realm]` lookups fold the DNS name to lower case (realm values stay
  case-sensitive).
- A bare `[domain_realm]` tag covers its subdomains, as MIT krb5.conf(5)
  defines; at each suffix level the leading-dot tag wins over the bare one.
- Mutual authentication fails closed. The classifier treats a completion
  without an AP-REP as `InvalidToken` when the `mutual-required` AP option or
  `CONTEXT_FLAG_MUTUAL` was requested, and the send wrappers return
  `NegotiateHttpError::MutualAuthenticationNotProven` unless the final
  response carries an AP-REP that verifies against the initiator context.
  Callers that don't request mutual authentication see no change.
- The AP-REQ replay cache also indexes a digest of the authenticator
  ciphertext, so an authenticator re-presented under a rewritten cleartext
  ticket `sname` (for example a keytab alias sharing the service key) is
  rejected (clelange/rskrb5 PR #20, updated).

#### From the review backlog

Each fixed review item with an observable behaviour change, by area. The
dispositions, tests and commits are indexed in `docs/review/README.md`.

SPNEGO, GSS tokens, DER and OIDs:

- OIDs under arc 2 encode, decode and round-trip for every valid `u32` arc;
  a malformed first subidentifier is `InvalidOidEncoding` (RSK-7487E947).
- DER state values and OID arcs that overflow are rejected instead of
  truncated, and so are redundant integer sign octets and non-minimal arcs
  (RSK-2A2C1928).
- Initiation that requests delegation (DELEG) without a credential fails with
  `DelegationRequiresCredential`; the raw checksum helper no longer fabricates
  delegation fields (RSK-622F4664).
- Sealed DES3 Wrap tokens round-trip for payloads of every length, and an
  EC overflow is rejected (RSK-2A906A3A).
- Unsealed Wrap tokens apply the right-rotation count (RRC) on encode and
  decode (RFC 4121 §4.2.5) (RSK-84FA90AE).
- The SPNEGO acceptor accepts an optimistic token for any offered standard or
  Microsoft Kerberos OID. Both OIDs are one mechanism for first-choice selection:
  Windows SSPI MS-KRB5-first / standard-inner AP-REQs work without mechListMIC. Only a
  non-Kerberos first preference requires a valid mechListMIC; supplied first-choice
  MICs also verify before replay insertion. Replies select the first offered Kerberos
  OID in `supportedMech`, preserving the token OID in AP-REP `thisMech` through the
  additive `AcceptedContext::token_mechanism()` accessor (MIT/MS-SPNG behavior). Replies
  include a reciprocal MIC over the received list when one was verified, retained in
  `AcceptedContext::mech_types_der`. Only RFC 4121 MIC tokens with AES session
  enctypes are supported for mechListMIC; RFC 4757 RC4 and RFC 1964 DES3 MIC formats
  fail closed as `InvalidMechListMic`. Missing or invalid MICs fail closed
  (`MissingMechListMic`, `InvalidMechListMic`); stateless continuations are
  `NegotiationRequiresState` (RFC 4178 §§4-5, RFC 4121 §2) (RSK-C4BE57A0, F2 M1).
- GSS acceptance checks the RFC 4121 §4.1.1 authenticator checksum type and
  framing and requires a sequence number before replay insertion
  (RSK-FAF64A85, run-2 lead `mandatory-gss-authenticator-fields`).
- A Negotiate header longer than 65,536 bytes is rejected with
  `NegotiateHeaderTooLong` before base64 decoding (upstream issue #9).
- The NegoEx-under-SPNEGO acceptor fails the context with
  `MechListMicUnsupported` when a `NegTokenInit` carries a `mechListMIC` and the
  selected mechanism offers integrity, as it already did for a `NegTokenResp`.
  (FU-NEG-P06).
- `Negoex::NoAvailableMechs` reports the GSS major status `GSS_S_FAILURE`, as
  MIT krb5 does. (FU-NEG-P07).
- Legacy DES3 and RC4 unwrap checks the checksum before the padding, as MIT
  krb5 does, so a damaged token is always `BadSignature` and the padding is no
  oracle. (FU-GSS-P07).
- A `gss::Credential` that names no `rcache` key (one from
  `Credential::from_keytab`, or from `acquire_cred_from` with a keytab and no
  `rcache`) owns an in-memory replay store that every `gss::Acceptor` and
  `spnego::Acceptor` built over it shares, so the second acceptor refuses a
  replay of an authenticator the first accepted. Two credentials share nothing,
  `rcache = none:` switches replay detection off, `Credential::from_keytab` is a
  `const fn`, and `Credential::export` does not carry the store: an imported
  credential starts with an empty one (FU-GSS-P10).

Service acceptor and HTTP layer:

- The Axum example sets the overlay's security response headers and removes
  `Server`, `X-Powered-By` and the ASP.NET fingerprint headers on every status
  (overlay deviation 8).
- Nonzero fractional seconds in ticket times, the authenticator `ctime` and
  AP-REP construction or verification are rejected with
  `Service::FractionalKerberosTime` (RFC 4120 §5.2.3) (RSK-B161A328).
- Authenticator and AP-REP microseconds outside 0..=999999 are rejected
  (RSK-985742B6).
- Replay caches own their skew and capacity (300 s and 65,536 records by
  default), expire entries automatically, reject a wider shared skew and a
  clock rollback larger than the configured maximum skew, tolerate smaller or
  equal backward steps without lowering the high-water mark, and fail closed
  on replay even after a tolerated rollback. Retention is three times the skew
  from each record's last-seen watermark; records admitted from a stepped-back
  sample are stamped at the watermark, so they never expire before earlier
  records. A replay refreshes the matched replay key and authenticator digest
  together without accepting it, and both expire together, so a rewritten-sname
  replay cannot keep a digest alive past its key record.
  The default retention is 900 seconds, three times the default skew; size
  capacity for peak admissions over that window. Caches fail closed when full
  (RSK-7D80FA41, run-2
  lead `ReplayCache:indefinite-entry-retention`).
- Ticket and authenticator authorization data are validated before success:
  unknown critical elements are rejected, within eight wrappers and 1 MiB of
  decoded payload (RFC 4120 §5.2.6) (RSK-D1D6BDC3, run-2 lead
  `mandatory-authorization-data-discarded`). An AD-KDC-ISSUED element is
  accepted only in a ticket, and only when its checksum verifies under the
  ticket session key with key usage 19; in an authenticator, where the client
  could have written it, it is `UnsupportedAuthorizationData`. An AD-AND-OR
  element is refused as `UnsupportedAuthorizationData` unless the application
  attaches a `ConditionEvaluator` with
  `Validator::with_authorization_conditions`; with one, the element passes when
  at least its condition count of its conditions are satisfied, a condition the
  evaluator does not understand never counts, and a count below one or above
  the number of conditions is refused (RFC 4120 §5.2.6.3; FU-RPL-P04).
- A cross-realm ticket without TRANSITED-POLICY-CHECKED is rejected unless a
  caller-supplied `TransitValidator` accepts its path (RFC 4120 §§2.7,
  3.3.3.2) (RSK-3E3C2278, run-2 lead `unchecked-cross-realm-transit`).
- Tickets with `tkt-vno` other than 5 and authenticators with
  `authenticator-vno` other than 5 are rejected (RSK-39F18D3B).

Cryptography and key derivation:

- RC4-HMAC encodes key usages as four-byte little-endian (RFC 4757 §3), so
  high usages no longer alias (RSK-11BF294C).
- The AES-SHA2 PRF accepts an empty input string (RFC 8009) (RSK-FA2BF25E).
- AES string-to-key and password reply-key derivation reject iteration counts
  above 2^24 with `Crypto::IterationCountTooHigh` before running PBKDF2
  (RSK-F240C18F, run-2 lead
  `s2kparams_to_iterations:unauthenticated-pbkdf2-work`).
- AES-SHA2 decryption verifies the HMAC before decrypting (RFC 8009 §5)
  (RSK-CE4ACA12).
- AES-SHA1 and DES3 key derivation reject constants longer than the cipher
  block with `Crypto::DerivationConstantTooLong` (RSK-8F3B02EE).
- Key-derived scratch buffers are zeroized: password encodings, PBKDF2 and
  DR intermediates, derived keys, decrypted buffers and HMAC key blocks
  (RSK-DEF6C438, upstream issue #6).

PAC and NDR:

- PAC lookup in authorization data stops at eight wrappers and 1 MiB of
  visited payload (RSK-6DF06BE8, run-2 lead
  `pac.authorization-data.unbounded-if-relevant-recursion`).
- Claims decompression has an independent 1 MiB output ceiling
  (RSK-B5912AE2, run-2 lead `pac.claims-decompression.peer-controlled-cap`).
- Credential counts (at most 1,000,000) are checked against the remaining
  input before reserving memory (RSK-A9B8B032, run-2 lead
  `pac.ndr.supplemental-credentials-unbounded-capacity`).
- PAC_CREDENTIAL_DATA parsing consumes and checks the NDR conformant count
  (MS-PAC 2.6.2) (RSK-DB101DC5).
- NTLM supplemental credentials use the validity masks 1 and 2 and reject a
  record with neither (MS-PAC 2.6.4) (RSK-8BA3D269).
- Both fixed NTLM hash slots are consumed whatever the validity flags say
  (RSK-59B45280).
- Boolean claims decode as aligned 64-bit values and reject values other than
  0 and 1 (RSK-8E17F182).
- Decrypted PAC credentials are zeroized and print redacted (RSK-5E15962F).
- The NDR private-header object length must equal the object extent
  (RSK-6A286805).
- SID summaries deduplicate with a set and keep first-seen order
  (RSK-D33671B2).
- `Pac::verify` and `Pac::verify_server_checksum` return `error::Pac::Crypto`
  with `Policy::RejectedFeature` (`SingleDes`, `WeakCrypto`, `Rc4Export`) for a
  key of enctype 1 to 6, 8 or 24, before the checksum is examined (v0.2.2
  returned `Ok(false)`, so `verify` gave `ServerChecksumVerificationFailed`, and
  `UnsupportedChecksumType` for an RC4 checksum).
  `CredentialsInfo::decrypt_credential_data` does the same for such a key when
  the credential enctype matches it (v0.2.2: `UnsupportedEncryptionType`)
  (FU-DOC-R92, FU-DOC-R106).
- `pac::find_pac_in_authorization_data` also descends into AD-MANDATORY-FOR-KDC
  (type 8) wrappers, which v0.2.2 skipped, so a PAC inside one is returned and a
  PAC entry in one that does not parse is a `Pac` error (v0.2.2 went on to a
  later PAC); the first PAC still ends the search (FU-DOC-R94, FU-DOC-R106).
- An authorization-data entry that lacks `ad-type` or `ad-data` or carries an
  extra field fails DER decoding: `rasn::der::decode::<AuthorizationData>`
  returns an error, and `pac::find_pac_in_authorization_data` returns
  `Pac::DerDecode` for such an entry in a nested AD-IF-RELEVANT payload. rasn
  0.28.13 under v0.2.2 dropped the entry, so v0.2.2 returned the PAC found
  beside it, or none (FU-DOC-R106).

Client AS/TGS exchanges, renewal and caches:

- TGS authenticators carry the client realm, not the ticket issuer realm
  (RFC 4120 §5.5.1) (RSK-AFE184E0).
- Password and keytab preauthentication retries echo the latest PA-FX-COOKIE
  (RFC 6113 §5.2) (RSK-34601373).
- Initial password AS replies use the reply's ETYPE-INFO2, ETYPE-INFO or
  PW-SALT salt and parameters (RSK-072A268D).
- AS request-integrity checks no longer require FAST to be advertised
  (RFC 6806 §11) (RSK-2099CE19).
- TGS replies are checked for the negotiated request checksum (RFC 6806 §11)
  (RSK-BC016031).
- The PA-REQ-ENC-PA-REP checksum of an AS or TGS reply must have the type that
  the reply key's encryption type requires (RFC 6806 §11); another type,
  including an implemented one such as HMAC-MD5 (-138) under an AES key, is
  `error::Client::UnsupportedChecksumType`. v0.2.2 verified an AS reply's
  checksum under any implemented type and did not check TGS replies
  (FU-CLI-R26).
- An explicit login always replaces the primary TGT and clears dependent
  service tickets (RSK-F526D18D).
- Tickets with the INVALID flag are not used and not renewed in place of
  validation (RSK-E48DA39B).
- Service-ticket cache keys keep realm and component boundaries
  (RSK-1922A31B).
- Unarmored AS requests no longer set the canonicalize option (RFC 6806 §6)
  (RSK-45397760).
- S4U2Self and S4U2Proxy bind the delegated client to the decrypted ticket
  and the request; a missing service key fails with `DelegationKeyRequired`,
  a mismatch with `DelegationPrincipalMismatch` (run-2 lead
  `s4u-delegation:delegated-client-unbound-to-ticket-payload`).

kpasswd, KRB-PRIV/KRB-SAFE messages and secrets:

- KRB-SAFE checksums are generated and verified over the whole DER KRB-SAFE
  with an empty checksum placeholder (RFC 4120 §5.6.1), not over the body
  only (RSK-A5F7D975).
- Bare RFC 3244 KRB-ERROR replies to kpasswd are accepted and keep their
  encoding; they never count as success (RSK-3B6BA222).
- The kpasswd result checks the KRB-PRIV sequence number or timestamp (within
  300 s), microseconds and sender addresses (RSK-789A6FBB).
- Whole-message decoders (AP, KDC, ticket and KRB messages) reject trailing
  bytes, and kpasswd frames must match their declared length
  (RSK-0C0007B7).
- Microsecond and whole-second KerberosTime limits apply to KRB-ERROR
  diagnostics, kpasswd request values and kpasswd AP-REP times
  (RSK-6A673A85).
- Password plaintext copies are zeroized and print redacted (RSK-471362A3,
  upstream issue #1).
- A kpasswd exchange that fails after the request may have been delivered
  returns `Client::KpasswdOutcomeUnknown` (RSK-14E2755A, upstream issue #8).

Transport, DNS, IPv6, SRV and kpasswd retry:

- Bare IPv6 literals keep their full address and the default port, so
  `fd00::1:88` is an address; brackets give an IPv6 literal a port
  (RSK-03EDCC7E).
- The admin-server fallback for kpasswd keeps IPv6 hosts and uses port 464
  (RSK-3F13B5FE).
- UDP transport reaches IPv6-only endpoints (RSK-0D8D7D97).
- An oversized UDP datagram is `Client::UdpResponseTooLarge`, never a
  truncated success (RSK-484961E9).
- The transport no longer reads `RSKRB5_DNS_SERVER`; set a DNS server with
  `Tokio::with_dns_server` (ambient input `RSKRB5_DNS_SERVER`).
- DNS admin-server fallback for kpasswd uses port 464 (RSK-4AD555A5).
- An SRV record with target `.` returns `Client::DnsServiceUnavailable` and
  stops the fallback (RSK-DF8D47BE); in the `_kpasswd` sets of a
  `KdcProtocol::Auto` password change a root target is skipped unless only root
  targets were published.
- DNS resolution keeps every address of each SRV target (RSK-521F824C).
- SRV weights select targets by probability within a priority (RFC 2782)
  (RSK-DBD57F3E).
- KDC TCP framing uses 31-bit lengths and rejects the reserved high bit
  (RFC 4120 §7.2.2); kpasswd framing is unchanged (RSK-351DC798).
- kpasswd never retries on another endpoint or protocol once the request may
  have been delivered; it returns `Client::KpasswdOutcomeUnknown`
  (RSK-4DB854C8, upstream issue #7, run-2 lead
  `send_to_endpoints/post-send-mutation-retry`).
- A password change gives connection setup (TCP connect, or UDP socket bind and
  connect) and the send-and-reply phase a full `Tokio::with_timeout` each, so
  one attempt on one endpoint can take up to twice the configured timeout
  (v0.2.2: one timeout covered the whole attempt). `KdcProtocol::Auto` with an
  explicit address resolves the name in a phase of its own first and may follow
  a definite TCP failure with a UDP attempt, so it can take up to four times the
  configured timeout (three when the TCP attempt ends after the connect). Only
  a timeout or failure in the second phase is `KpasswdOutcomeUnknown`; a
  timeout while connecting is `Client::TransportTimeout` (FU-DOC-R76).

Config and enctype policy:

- Repeated `[realms]` sections, path lists and includes merge per realm the
  way MIT does, so configured KDCs no longer fall back to DNS (RSK-40161D92,
  run-2 lead `apply_section/realms-replacement-dns-fallback`).
- Enctype names are the only stored policy; the wire ids are derived through
  methods, and an empty request list fails closed (RSK-77250646, upstream
  issue #4).
- Explicit enctype lists never fall back to defaults or an empty policy
  (RSK-45AC5D3A); since FU-CFG-04 and FU-CFG-05 (below) they are MIT list
  expressions that fail closed by token.
- The default enctypes are AES only. RC4 and DES3 need the
  `[libdefaults]` flags `allow_rc4` and `allow_des3` (both false by
  default), and a disabled explicit entry is an error naming it. Export RC4
  is refused permanently (RSK-5ECE9681, run-2 lead
  `DEFAULT_ENCTYPES/deprecated-rc4-default`, upstream issue #3).
- `LibDefaults::new()` and `LibDefaults::from_env()` read no environment
  (`from_env` is `new`, FU-LAU-P04). The default client keytab is the template
  `/usr/local/var/krb5/user/%{euid}/client.keytab` (v0.2.2 built it from the
  `UID` environment variable, so an unset variable gave `user/0`) and
  `k5login_directory` defaults to empty (upstream issue #10, project rule
  (13), FU-DOC-R72).

Ccache, keytab and credential files:

- Ccache upsert replaces a record with the same principal regardless of the
  name type (RSK-7F30E854).
- Serde rejects ccache versions outside 1-4 (RSK-01B7A90E).
- Keytab serialization rejects counts, strings, keys and enctypes the parser
  would reject (RSK-98FEE876).
- `%{uid}` and `%{euid}` come from `/proc/self/status` on Linux and Android and
  never from the environment. **On macOS, Windows and other platforms these tokens now
  fail with `IdentityUnavailable`** (RSK-DC80DC52, run-2 lead
  `file-name/uid-token-environment-substitution`).
- Credential files are saved with mode 0600 on Unix, through a new file and
  a rename, and existing permissions are never widened. Unix saves also sync
  the parent directory after replacement; cleanup failures preserve the
  original write/rename/sync error (RSK-DF3180A2, run-2
  lead `credential-file/save/inherited-permissions`).
- Saves reject a symlinked destination file, and DIR primary initialization
  rejects a symlink; parent-directory symlinks still work (RSK-58A6D5DD, run-2
  lead `credential-file/path-write/followed-symlink`).
- File read buffers, save buffers and partial serializer output holding key
  material are zeroized (RSK-361F35CC).
- The ccache write-back of the Tokio client (`update_ccache_file`,
  `update_ccache_name`, `update_default_ccache_name`, `update_default_ccache`)
  takes the exclusive cache-file lock the cache stores use, so a concurrent
  writer's credentials are no longer lost; it also refuses a symlink, a
  non-regular file and a group- or world-writable cache file. (FU-STO-P18).
- A version 3 credential cache that stores two different key types for one
  credential is read with the first key type, as MIT krb5 does, instead of the
  second. (FU-STO-P19).
- Listing a `DIR` credential-cache collection no longer fails as a whole when
  another process removes a `tkt` cache file during the listing; the vanished
  entry is skipped. (FU-STO-P20).
- The `DIR` primary pointer is read by one reader on every path: a primary
  file whose first line is 63 characters or longer is refused with
  `InvalidCacheName` and bytes after the first line are ignored, as in MIT
  krb5 and the store API. (FU-STO-P21).
- `error::Keytab::AmbiguousKeyVersion { kvno8 }` is new: `Keytab::to_bytes`
  and `save` return it, instead of `LengthOverflow`, for an entry whose 32-bit
  key version is 0 beside a nonzero 8-bit key version. (FU-STO-P22).
- On macOS, `API:` with an empty residual and the collection's primary cache
  refuse a CCAPI default cache name that carries a cache type (for example
  `KRB5CCNAME=FILE:...`) with `CacheNotFound`; MIT asks the
  `com.apple.GSSCred` service for the primary cache instead, which this store
  does not do. (FU-OSS-P08).
- On macOS the `API:` collection listing fails with `CacheNotFound` when CCAPI
  reports a default cache name that carries a cache type (for example
  `KRB5CCNAME=FILE:...` or a configured `default_ccache_name`), like `resolve`
  of the empty residual and the primary cache. (FU-OSS-P09).

Release workflow, CI docs and fixture scripts:

- Publishing runs only in the `release` environment (required reviewer), for
  a release tag on a commit that is an ancestor of `main` (run-2 lead
  `release.publish.crates-io-token.unprotected-tag-authorization`); the
  workflow split and the `N.N.N` tags are under FU-CI-06 below.
  `CARGO_REGISTRY_TOKEN` is an environment secret of `release` only (moved by
  the owner on 2026-10-29, FU-OPS-01).
- `scripts/check-github-ad-gate.py --dispatch` refuses to dispatch inputs the
  CI workflow does not declare, and the parity manifest names the fork CI job
  for each gate (RSK-E0AFE152).
- The gated-integration runner writes its environment file with mode 0600 in
  a private directory and prints keytab values as `<redacted>`;
  `RSKRB5_INTEGRATION_ENV_FILE` is replaced by `RSKRB5_INTEGRATION_ENV_DIR`
  (RSK-A8D595D8).

#### Changes from the follow-up review

- The workflow gate requires the docs-validation job and its checksum and
  pinned lychee steps to execute unconditionally, without advisory failures or
  skippable prerequisites; decoy link arguments do not certify it (FU-GATE-R13).

- Single-file root Cargo targets fail the allow and exception gates on
  out-of-line `mod $name;` declarations generated by macros, including repeated
  ones; inline-module macros are accepted (FU-GATE-R17).

- `feature_closures.py check-ci` rejects a legacy `.cargo/config` beside the
  checked `.cargo/config.toml`, since Cargo would use the legacy file
  (FU-GATE-R18).

- The package-link gate matches complete equal-length backtick runs, respects
  escaped openers and block boundaries, and keeps links after unmatched backticks
  visible to validation (FU-CI-R05).

- A backtick fence opener whose info string contains a backtick is prose, and a
  closing fence allows only trailing whitespace, so links after an invalid fence
  are checked; this rule does not apply to tilde fences (FU-CI-R07).

- Parity symbol evidence must be satisfiable by an actual Cargo feature closure;
  impossible combinations such as Tower without HTTP do not certify an API
  (FU-TST-R20).

- Explicit `auth_to_local_names` maps, empty ones included, select the
  local-authorization consumer: effective with the `localauth` leaf, and without
  it `FeatureUnavailable`, which fails Strict parsing (FU-CFG-R14).

- Local principal mapping keys under `[realms]/<realm>/auth_to_local_names`
  may spell prohibited protocol selectors without selecting those protocols;
  actual selectors are rejected (FU-CFG-R13).

- A local principal named `module` in an exact
  `[realms]/<realm>/auth_to_local_names` map is mapping data (case-sensitive,
  first value wins, one deferred diagnostic); real module declarations are rejected as
  `UnsupportedDynamicModule`
  (FU-CFG-R16).

- Configured service validators preserve permanent `Policy::RejectedFeature` causes
  through `Error::source`, matching the HTTP layer and service constructors; other
  invalid configurations are `InvalidConfiguration` (FU-SPN-R17).

- New `spnego::NegTokenInit::set_req_flags(Option<Vec<u8>>)` sets or clears
  request flags; encoding validates the BIT STRING (FU-SPN-R18).

- SPNEGO request flags reject more than 32 significant bits and nonminimal
  named-bit DER at encoding; canonical empty and valid sets retain their exact
  bytes (FU-SPN-R19). Decoding does not apply this rule (FU-SPN-R20).

- `NegTokenInit::decode` keeps the `reqFlags` BIT STRING contents as received
  and no longer rejects the token for them; only encoding validates them
  (`Spnego::InvalidReqFlags`). v0.2.2 accepted any `reqFlags` bytes on decode
  and on encode. `set_req_flags` stores a value as given and `encode` refuses
  one that breaks the named-bit rule (a 300-byte zero value was serialised in
  v0.2.2). The field must still wrap one well-formed BIT STRING TLV (tag
  `0x03`, a definite DER length in minimal form that fits, nothing after it; a
  non-minimal long-form length that v0.2.2 accepted there (for example `81 02`
  for a two-byte value) is `NonminimalLength`, as everywhere in SPNEGO DER,
  and a minimal long form, which a value of 128 bytes or more needs, is
  accepted); an empty, padded, oversized or non-DER-minimal value is accepted,
  as RFC 4178 section 4.2.1 and MS-SPNG 3.1.5.5 say the acceptor MUST ignore
  `reqFlags`. `req_flags()` returns the bytes as received, and encoding such a
  token again fails with `Spnego::InvalidReqFlags` instead of canonicalising
  them. MIT 1.22.2 is stricter: its `get_req_flags`
  (`spnego_mech.c:3394-3403`) fails the whole token with
  `GSS_S_DEFECTIVE_TOKEN` unless the field is exactly `03 02 01 xx`, so this
  decode accepts tokens that MIT's acceptor rejects, a deliberate divergence
  (FU-SPN-R20).

- Local principals named `include` or `includedir` retain their scalar mapping
  values with ordinary assignment spacing and one deferred diagnostic; real include
  directives inside a map expand independently (FU-CFG-R17).

Each fixed row of the follow-up review of `6586b7a` with a behaviour or API
change, by area, with its register ID. The proofs and commits are in
`docs/review/followup-6586b7a.md`, and the migration guide's "Follow-up review
changes" section shows each API change. Where a bullet here changes an earlier
bullet of this section, this one describes 0.3.0.

Security fail-closed parsing and verification:

- Credential-bearing public owners now use private fields and borrowed getters:
  client built AS/TGS/AP/FAST requests, sessions and KDC errors; password frames,
  password-encryption inputs and verified replies; keytab entries and ccache
  credentials; message payload wrappers; PAC containers and validation records;
  GSS tokens, initiator options/contexts; service validation/reply results; HTTP
  response wrappers. A getter borrows an owned field and returns a `Copy` field
  by value. The `with_*` and `set_*` methods replace owned secrets with erasure;
  types the library only returns (PAC containers, `KrbErrorInfo`,
  `InitiatorContext`, `NegotiateHttpResponse`) have no public constructor and
  few or no setters (FU-DOC-R59). ASN.1 dependency copies retain the documented
  residual-copy limitation. Metadata fields move to getters too because the
  strict profile prohibits partially public records (FU-CLI-R13, FU-TRN-R09,
  FU-PAC-R09).
- Credential-bearing error wrappers and generic HTTP response/error/future
  diagnostics redact nested causes and bodies. The class audit binds source
  inventories to populated compact/pretty formatting cases and named live-wipe
  tests; new secret owners, derived Debug and unreviewed mutation paths fail it
  (FU-CLI-R13, FU-TRN-R09, FU-PAC-R09).
- The PKINIT certificate path search passes over an issuer that is not valid (an
  expired old root listed before its renewal, same subject and key) and tries
  the next candidate. (FU-PKI-P07).
- PKINIT revocation checking takes no delta CRL, no CRL limited in scope, no CRL
  with an unprocessed critical extension or no CRL signed by an issuer without
  `cRLSign` for the issuer's current CRL (RFC 5280 sections 5.2 and 6.3.3).
  (FU-PKI-P08).
- PAC signature parsing takes the signature length from the crypto layer, so a
  PAC signed with a DES3 or Camellia key parses and `Builder::sign` works for
  those keys. (FU-PAC-P07).
- `Pac::parse` refuses a PAC header that declares no buffer, as MIT krb5 does.
  (FU-PAC-P08).
- Error messages print no unauthenticated peer text raw:
  `Service::WrongPrincipal` and `Iakerb::RealmNotPermitted` escape the peer name
  or realm, and `Kadmin::PasswordChangeFailed` shows only the result code; its
  `text` and `text_raw` fields still hold the server text. (FU-ERR-P01).
- The `Display` text of `error::Keytab::NoMatchingKey`, of
  `error::Service::{ClientPrincipalMismatch, TicketExpired, TicketNotYetValid,
  BadClientAddress, RequiredClientAddressMissing}`, of
  `error::Client::{PrincipalMismatch, ServicePrincipalMismatch, ReferralLoop,
  InvalidReferralTicket, InvalidTgtSession, DnsSrvLookup}`, of
  `error::Fast::ArmorTicket` and of `error::Routing::PathLoop` escapes the
  peer-controlled names and text, as `Service::WrongPrincipal` does, so a name
  with control characters cannot forge a log line. (FU-ERR-P02).
- The `Display` text of the `Decode` variants of the message error
  enums (`ApRep`, `ApReq`, `AuthData`, `Client`, `Kadmin`, `KdcRep`, `KdcReq`,
  `KrbCred`, `KrbErrorCodec`, `KrbPriv`, `KrbSafe`, `Messages`, `Service`,
  `Spnego`, `Ticket`), of `Fast::Codec`, `Pac::DerDecode`, `Spake::Malformed`
  and `Otp::Malformed`, and of `InvalidKerberosString` of `Client`, `Kadmin`,
  `KrbCred` and `Spnego` now prints the decoder text or the failed value in
  the quoted, escaped debug form, so a malformed `KerberosTime` in an
  unauthenticated KRB-ERROR can no longer forge a log line; the fields keep
  the text as received. (FU-ERR-P03).
- `error::AuthMessage::CredentialOwner` prints the client of a received
  KRB-CRED and the identity the context is bound to in the quoted, escaped
  debug form, so the sender of a KRB-CRED cannot forge a log line through a
  refused credential owner; the fields keep the names. (FU-ERR-P04).
- The `Display` text of `Config::{NoRealm, NoKdc, NoKpasswdServer}`,
  `Client::{DnsSrvLookup, DnsServiceUnavailable, NoKdcEndpoints,
  KdcEndpointFailures, EncryptedTimestampDisabled}`,
  `Fast::{ArmorUnavailable, ArmorTicket}`, `KdcProxy::NoAnchors` and
  `Pkinit::{NoAnchors, KdcName}` prints the realm in the quoted, escaped debug
  form, because a referral realm chosen by a KDC becomes the realm of the next
  request; the fields keep the text. (FU-ERR-P05).

- PAC NTLM hashes and credential payloads have private storage and borrowed
  accessors; replacement setters erase old bytes and maintain size/validity
  metadata (FU-PAC-R09). Password built-request DER uses zeroizing owners and
  password frames redact ciphertext in Debug (FU-TRN-R09).
- AS/TGS/AP request options and explicit TGS request inputs redact credential
  payloads and confounders in compact and pretty Debug output (FU-CLI-R13).
- `ReferralTgsResult` keeps its final ticket and referral TGTs private: read
  them with `ticket()` and `referral_tgts()` or take them with the consuming
  `into_parts()`; the public fields are gone (behaviour change). The secret
  audit treats session and client-credential owners as secrets, so a public
  session field fails it (FU-CLI-R22).
- `client::TgsRequestParts` has only private fields: read them with `options()`,
  `timestamp()`, `cusec()`, `confounder()` and `subkey()` or take them with the
  consuming `into_parts()`. The secret
  audit classifies `Keytab` and the `AsReq`/`TgsReq` types as credential
  storage, so a public field of those types fails it and every public
  replacement of one needs a proof or a reviewed exception (FU-CLI-R31,
  FU-TST-R60). The `#[non_exhaustive]` on `TgsRequestParts` is gone: it added
  nothing, and clippy's denied `exhaustive_structs` does not ask for it on a
  struct with no public field (FU-CLI-R35).
- `spnego::AcceptedContext` has only private fields (v0.2.2: `pub ap_req`):
  read them with `ap_req()`, `selected_mechanism()`, `token_mechanism()` and
  `mech_types_der()`. An accepted context cannot be changed; `ap_req().clone()`
  gives an owned copy of the validated request (FU-SPN-R23, FU-SPN-R24).
- The secret audit finds secret owners by tracking them, not by a list of type
  names: a public field of a type that holds a registered secret owner, directly
  or through other owners, fails it, and so does a public replacement of such a
  field that has no proof or reviewed exception. `AcceptedContext::ap_req` was
  the public field it reported (FU-TST-R61). It missed a field typed by a name
  imported with `use super::Name`, so `NegotiateClient` and
  `BlockingNegotiateClient`, which hold `Tokio` that way, were not owners: it now
  reads that import as the type in the parent module and reports
  `NegotiateClient::inner_mut`, `BlockingNegotiateClient::client_mut` (both exist
  in 0.2.2) and the nine forwarding methods of each type; all are reviewed
  exceptions. It also fails a covered owner or a reviewed exception that no
  longer names a registered owner or a replacing method (FU-TST-R65).
- A test observes `with_auth_data` erase the replaced entries' payloads
  (FU-FIL-R11).
- Service-ticket acquisition judges a cached realm TGT from one clock reading
  and no longer tries a TGS renewal of one it has just found invalid (v0.2.2
  renewed any cached TGT whose `renew_till` had not passed); it now falls through to primary-TGT acquisition
  like every other invalid cached TGT (behaviour change, FU-CLI-R23).
- Configured password discovery, raw forwarding and checked exchanges reject
  permanently prohibited configuration selectors before delivery (FU-TRN-R10).
- S4U2Proxy places its explicit evidence ticket before option-provided tickets,
  so the KDC request and authenticated reply validation use that evidence (FU-CLI-R14).
- Uncompressed PAC claims now require the declared decoded size to equal the
  actual byte count, just as compressed claims do (FU-PAC-R10).
- SPNEGO sequences with duplicate or reordered known fields fail with the new
  `Spnego::InvalidFieldOrder`; legal omissions are still accepted (FU-SPN-03).
- Unknown constructed SPNEGO context fields `[4]` to `[30]` are skipped after
  their framing is validated, instead of being rejected (FU-SPN-04).
- DER lengths in non-minimal long form fail with the new
  `Spnego::NonminimalLength` (FU-SPN-05).
- `WrapToken::encrypt_payload_with_confounder` leaves the token unchanged when
  encryption fails (FU-SPN-R02).
- `MicToken::verify` and `WrapToken::verify` return `Result<(), Spnego>`
  instead of a `bool` that was never `false` (FU-SPN-R04).
- `MicToken::set_checksum`, `MicToken::verify`, `WrapToken::set_checksum`,
  `WrapToken::verify` and `WrapToken::encrypt_payload_with_confounder` fail with
  `Spnego::Crypto` wrapping `Policy::RejectedFeature` for a key of enctype 1 to
  6, 8 or 24, where v0.2.2 returned `Spnego::UnsupportedEtype`. `verify` on a
  token that carries no checksum returns `Spnego::MissingGssChecksum` before it
  uses the key material (a key whose enctype is refused or unknown still fails
  first with `Crypto` or `UnsupportedEtype`), and a token with a checksum and a
  key of the wrong length is `GssChecksumMismatch`; v0.2.2 computed the
  checksum first and returned `Spnego::Crypto` (invalid key length) in both
  cases (FU-DOC-R105).
- `NegTokenInit::krb5_ap_req` and `Token::krb5_ap_req` (v0.2.2: `SpnegoToken`)
  apply checks that v0.2.2 did not apply, so an input that gave an AP-REQ can be
  an error (FU-DOC-R104, FU-DOC-R126, FU-DOC-R127). Seven `Spnego` errors are
  new for an input that v0.2.2 decoded or took an AP-REQ from:
  `NonminimalLength` (a DER length in non-minimal form), `InvalidOidEncoding`
  (an OID arc from the third on, with a redundant leading `0x80` octet or wider
  than 32 bits), `InvalidFieldOrder` (known `NegTokenInit` or `NegTokenResp`
  fields that repeat or are out of increasing tag order), `InvalidInteger` (a
  `negState` ENUMERATED with a redundant leading zero octet or a value wider
  than 32 bits), `MechListMicRequiresState` (a mechListMIC in the token),
  `MissingMechListMic` (the first offered mechanism is not Kerberos, a later one
  is, and no mechListMIC is supplied) and `NegotiationRequiresState` (a
  `NegTokenResp`). The first four are returned by `Token::decode`,
  `NegotiationToken::decode`, `NegTokenInit::decode`, `NegTokenResp::decode`,
  `spnego::parse_negotiate_header` and `accept_sec_context_header`;
  `Krb5MechToken::decode` returns the first two.
  `InitiatorContext::verify_ap_rep_response_header` returns the errors of
  `parse_negotiate_header` and `Krb5MechToken::decode`, and
  `NegotiationRequiresState` unless `negState` is accept-completed and a
  `supportedMech` is present (`UnsupportedMechanism` when `supportedMech` was
  not offered). A response with a mechListMIC also has the MIC verified: an
  absent response token is `MissingApRep` (`MissingMechToken` without a MIC),
  and the MIC must verify against the offer, the acceptor sequence and the
  context key (`InvalidMechListMic`); v0.2.2 decoded the MIC but never
  verified it.
  `NegTokenInit::krb5_ap_req` returns the first two (from its call of
  `Krb5MechToken::decode`), `MechListMicRequiresState` and `MissingMechListMic`;
  `Token::krb5_ap_req` returns the same and `NegotiationRequiresState`
  (`UnsupportedMechanism` when `supportedMech` is not Kerberos);
  `accept_sec_context_header` also returns `MissingMechListMic` and
  `NegotiationRequiresState`.
- `Spnego::Client` keeps the typed `Box<Client>` cause instead of a string
  (FU-SPN-R03).
- Mutual authentication requested through a combined context-flag mask needs a
  verified AP-REP, exactly as the split masks do, in the async and blocking
  wrappers and the response classification (FU-HTTP-03).
- The Negotiate client requires accept-completed and an offered
  `supportedMech`, and verifies a supplied mechListMIC against the offer, the
  acceptor sequence and the selected context key; `InitiatorContext` gains a
  redacted `initiator_subkey` (FU-HTTP-05).
- The Axum example builds the AP-REP and its header before calling the
  handler; a failure is an opaque hardened 500 (FU-HTTP-01). It loads the
  keytab with `Keytab::load_name`, so `WRFILE:` works and the keytab bytes are
  zeroized (FU-HTTP-R01).
- Generated `Authorization`/`WWW-Authenticate: Negotiate` values and forwarded
  incoming `Authorization` values are marked sensitive (FU-HTTP-02).
- Responses generated by the HTTP layer carry twelve hardening headers; the
  layer fills missing defaults on inner responses and strips fingerprints
  unless `with_response_hardening(false)` (FU-HTTP-04).
- `NegotiateFuture` is a public concrete future that is `Send` when the inner
  future, body and error are (FU-HTTP-06).
- `NegotiateService` maps replay-cache and poisoned-validator
  faults to an opaque hardened 500 with the cause as an `Arc<Http>` response
  extension; authentication failures stay 401 (FU-HTTP-R02). The new
  `http::is_internal_fault(&error::Spnego)` is the test of the replay-cache
  faults that the service and the Axum example share, for a hand-written layer
  that needs the same split (FU-HTTP-R10).
- `NegotiateService` is `Clone`; clones share the validator and replay state
  (FU-HTTP-R03).
- AP-REP and KRB-CRED accept DES3 zero padding below eight bytes; other
  padding stays strict (FU-MSG-02).
- KRB-CRED import rejects fractional ticket times with `TimeOutOfRange`
  instead of truncating them (FU-MSG-03).
- The complete KRB-PRIV builders reject fractional times and microseconds
  outside 0..=999999 (FU-MSG-04).
- The named KRB-ERROR and PA-* decoders reject trailing bytes (FU-MSG-05).
- KerberosTime conversion to `SystemTime` is whole-second and checked:
  `client::build_ap_req_with_confounder` rejects a fractional timestamp with
  `Client::Encode` (FU-API-06).
- PAC checksum type `0xffffff76` maps to HMAC-MD5 (`-138`) (FU-PAC-01).
- Ccache versions before 4 with nonempty headers, and version-1 principals
  with a nonzero name type, fail to serialize instead of losing data
  (FU-FIL-01).
- A DIR cache publishes a missing primary file only after the cache is saved,
  through a synced private stage that is hard-linked without replacing a
  concurrent winner (FU-FIL-03).
- A 1-3 byte keytab entry-size fragment is `Truncated`, not end of file; v0.2.2
  and MIT (`fread` in `kt_file.c:918-920`) treat it as the end of the table, so
  a keytab cut short by a crashed writer must be repaired before it is read
  (FU-FIL-04, FU-DOC-R87).
- A keytab entry whose principal has no name components or has a zero-length
  name component, whose realm is empty or whose key has zero length is now
  rejected as malformed: `Keytab::parse` and `Keytab::load` return
  `error::Keytab::InvalidPrincipalName` (no components, or an empty one), the
  new `error::Keytab::EmptyRealm` or the new `error::Keytab::EmptyKey` for the
  whole file. v0.2.2 returned such entries, and MIT (`kt_file.c:949-950`,
  `:973-975`, `:1003`, `:1065-1067`) treats them as the end of the table, hiding
  every later entry. The writer refuses the same shapes so that no file this
  crate saves is rejected on read: `Keytab::to_bytes` and `save*` return the
  same variants. `add_entry_from_password` and `add_entry_from_password_ref`
  reject an empty realm, an empty name component or a principal without name
  components before deriving a key, and `add_entry_from_password_name` rejects
  an empty realm (v0.2.2 stored such entries, except that `_name` already
  refused an empty name or component). Deleted-entry holes and the zero-size end
  of the entry list are unchanged (FU-FIL-R08, FU-FIL-R09).
- Opaque negative keytab enctype IDs serialize unchanged (v0.2.2:
  `LengthOverflow`). The enctype is a signed 16-bit field, so IDs 32768 to 65535
  now fail with `LengthOverflow` on serialization; v0.2.2 wrote them, and the
  parser reads them back as negative IDs (FU-FIL-05, FU-DOC-R87).
- `keytab::Entry::new` applies the 8-bit kvno fallback immediately;
  serialization rejects a zero kvno with a nonzero kvno8
  (FU-FIL-06).
- `keytab::Keytab::add_entry_from_password`, `_name` and `_ref` reject
  single-DES (1 to 4, 8), RC4-EXP (24) and weak (5, 6) enctypes with
  `error::Keytab::Crypto`; v0.2.2 returned `UnsupportedEtype` (FU-DOC-R87).
- `ccache::HeaderField::new` is fallible: it returns `InvalidHeaderField` for
  tag 1 with a value that is not 8 bytes and `LengthOverflow` for a value over
  65535 bytes, where v0.2.2 accepted any struct literal and checked only when a
  version 4 cache was serialized (FU-DOC-R87).
- A version-1 ccache whose principal component count is 0 or the minimum `i32`
  is still rejected, but 0.3 reports `LengthOverflow` and `NegativeLength`
  respectively where v0.2.2 reported `NegativeLength` and `LengthOverflow`
  (FU-DOC-R87).
- A `DIR:` collection whose `primary` file is a symlink, existing or dangling,
  fails with `Io` of kind `InvalidInput` when the name is resolved; v0.2.2
  followed the link: it read an existing target and created the target of a
  dangling link (FU-DOC-R87, FU-DOC-R95).
- ETYPE-INFO and ETYPE-INFO2 preauthentication hints reject any trailing DER
  value or garbage inside an otherwise valid KDC error (FU-CLI-R12).
- Version-one keytab serialization rejects nonzero principal name types with
  `UnrepresentableNameType` instead of silently losing them (FU-FIL-R03).
- Version-one ccache serialization of a nonzero principal name type returns
  `error::Ccache::UnrepresentableNameType`; v0.2.2 dropped the name type
  silently, and FU-FIL-01 first refused it as `LengthOverflow` (FU-FIL-R07).
- An `includedir` entry that is a directory, or a symlink to one, is skipped as
  in MIT and does not count against the include file limit; v0.2.2 failed the
  whole configuration with `IncludeFile` (`IsADirectory`), or with
  `IncludeCycle` for an entry that points to a directory already being read
  (FU-CFG-R33, FU-DOC-R89). An `includedir` directive that names such a
  directory is still `IncludeCycle`.
- A top-level configuration file that is not UTF-8 text is
  `error::Config::File` with kind `InvalidData`, like the other top-level read
  failures; v0.2.2 returned `Io`. An included file that is not UTF-8 stays
  `IncludeFile` (FU-CFG-R34).
- Every included file, and every file of a `KRB5_CONFIG` list or
  `Config::load_paths`, is parsed as its own source that starts outside every
  section: a relation before its first section header is an `InvalidLine`
  (v0.2.2 read it into the section that was open at the `include` or at the end
  of the previous file; MIT ignores it). After an `include` or `includedir` the
  including file continues in the section it was in (v0.2.2: the section where
  the included text ended). An `include` or `includedir` line inside a brace
  subsection runs at its position (v0.2.2: `InvalidLine` in a `[realms]`
  subsection, not run in other sections) (FU-DOC-R83).
- A directory passed to `Config::load` or `Config::load_paths`, or listed in
  `KRB5_CONFIG`, is read like an `includedir` directory (v0.2.2: an `Io` error).
  A file of such a list that another file of the list includes is read twice
  (v0.2.2: `IncludeCycle`) (FU-DOC-R83).
- The include byte budget is 4 MiB and the root counts against it: a root file
  or root text over 4 MiB, alone or with the files it includes, is
  `IncludeTooLarge` (v0.2.2: a 1 MiB budget over included files only, so a root
  of any size was read) (FU-DOC-R86).
- A configuration file with any byte that is not UTF-8 is refused as a whole, as
  in v0.2.2; MIT reads bytes (FU-DOC-R83).
- The Axum example reports replay infrastructure faults as hardened 500 responses
  and retains typed causes in local response extensions (FU-HTTP-R05).
- The Axum example owns its keytab and releases it on shutdown instead of
  leaking the allocation for process lifetime (FU-HTTP-R06).
- AP authenticators, tickets, KDC replies and KRB-PRIV now reject authenticated
  trailing zero bytes unless they are DES3 padding shorter than eight bytes
  (FU-MSG-R01).
- AuthorizationData wrappers reject trailing DER or arbitrary suffix bytes in
  both service validation and PAC discovery (FU-PAC-R01).
- PAC parsing rejects nonzero format versions with `Pac::InvalidPacVersion`
  before allocating the buffer table (FU-PAC-R02).
- Nonempty PAC RPC strings with null pointers now return `MissingNdrPointer`
  instead of silently becoming empty strings (FU-PAC-R04).
- PAC NDR arrays validate aligned descriptor/element extent before reserving
  from peer counts, preventing large allocations for truncated inputs
  (FU-PAC-R05).
- SPNEGO reqFlags encoding rejects malformed DER BIT STRING contents with the
  new `Spnego::InvalidReqFlags` error (FU-SPN-R08); decoding keeps the received
  bytes (FU-SPN-R20).
- `with_ap_rep(false)` no longer suppresses mandatory SPNEGO completion: a
  supplied valid mechListMIC receives its reciprocal MIC and AP-REP (FU-SPN-R09).
- PAC UTF-16 strings decode directly from the byte slice, bounding the
  character extent first instead of allocating an intermediate `Vec<u16>`;
  decoded values are unchanged (FU-PAC-R03).
- MIC and unsealed Wrap verification uses the enctype's audited verifier
  instead of a hand-written MAC comparison; a malformed tag is still
  `GssChecksumMismatch` (FU-SPN-R06).

Passwords and secret ownership:

- Password APIs take `client::Password` (alias of `client::password::Secret`)
  by value: the `change_password*` methods of `client::Tokio`,
  `NegotiateClient` and `BlockingNegotiateClient`, and
  `ChangePasswdData::new`/`for_target`. The password is erased on completion,
  error and cancellation (FU-CLI-07).
- `ChangePasswdData::new_passwd()` returns a redacted zeroizing
  `&kadmin::password::Bytes` (v0.2.2: a public `OctetString` field), and the
  request builders encode into zeroizing
  buffers (FU-TRN-14).
- MIC and Wrap payloads are owned as `Zeroizing<Vec<u8>>`, and their `Debug`
  is redacted (FU-SPN-01).
- `InitiatorContext` and the HTTP results print metadata and lengths, never the
  `Authorization` token (FU-SPN-02).
- AP-REQ, AP-REP, KDC-reply, KRB-CRED and ticket DER staging and decrypted DER
  are erased on drop (FU-MSG-01).
- The checked kpasswd result helpers take the `BuiltKpasswdRequest` and its
  `RequestOptions`, authenticate the AP-REP, use the server subkey and check
  freshness, sequence, addresses and reflection (FU-TRN-10).
- A reply that reflects the request KRB-PRIV is rejected before any password
  bytes are parsed and reported as an unknown outcome (FU-TRN-02).
- An unsigned refusal after delivery is
  `KpasswdOutcomeUnknown(Kadmin::UnauthenticatedRejection { code, text_raw })`,
  not a definite failure (FU-TRN-03).
- Decrypt and validation failures after delivery are wrapped in
  `KpasswdOutcomeUnknown` exactly once (FU-TRN-11).
- A fractional local request time or `cusec` of 1,000,000 or more is
  `Client::Encode`, not a reply-control error, and nothing is sent (FU-TRN-01).
- Own-password rotation of the stored credential ignores the advisory name
  type (FU-CLI-08).
- Client request DER, FAST AP-REQ bytes and session tickets now use
  `Zeroizing<Vec<u8>>`; owning constructors require that owner. Client request
  and session `Debug` expose metadata and lengths, never credential bytes
  (FU-CLI-R02).
- Keytab password-generation methods now consume `Zeroizing<Vec<u8>>`, erasing
  moved input on every exit. `add_entry_from_password_ref` provides explicitly
  borrowed input with caller erasure duties (FU-FIL-R01).
- Ccache credential, configuration-entry and authorization-data Debug now
  report payload lengths rather than credential bytes (FU-FIL-R02).
- Ccache ticket, second-ticket, configuration and authorization payloads now use
  `Zeroizing<Vec<u8>>`, including partially parsed records. Owning constructors
  and setters require zeroizing buffers (FU-FIL-R05).
- Keytab and ccache key bytes now use a read-only, zeroizing owner. Replacing
  a public key field erases the previous allocation; direct vector mutation
  is replaced by assignment of a new owner (FU-FIL-R06).
- `KerbValidationInfo::user_session_key` is now an owning, redacted
  `pac::session_key::SessionKey`; raw PAC buffers use `Zeroizing<Vec<u8>>`.
  Debug no longer exposes key-bearing PAC bytes, and parsing erases key staging
  on success or later failure (FU-PAC-R06).
- Retained SPNEGO token bytes, initiator DER/header fields and pending Tower
  AP-REP headers now use zeroizing owners; token and future Debug expose only
  metadata and lengths (FU-SPN-R05). Plain returned wire buffers remain the
  caller's erasure responsibility.
- Consuming MIC and Wrap constructors adopt plaintext into zeroizing storage
  before rejecting an unsupported key, so early errors also erase it (FU-SPN-R07).
- SPNEGO token encoders and header decoders now erase first-party credential
  staging, including nested DER buffers and parse-failure exits; header encoding
  writes base64 directly into the returned string (FU-SPN-R11).
- Completion MIC verification erases its temporary encoded AP-REQ offer, and
  the Axum example erases its temporary AP-REP header string (FU-SPN-R14).
- Secret staging preallocates MIC/Wrap checksum inputs, AES/DES3 padding and
  partial AES-CTS decryption and keytab/ccache serialization before copying secrets. Unknown-length ccache
  serde sequences erase each replaced allocation (FU-SPN-R15).
- The RPCSEC_GSS record reader and decoder grow their zeroizing buffer through
  the shared staging owner, so no replaced block is freed unerased.
  (FU-SEC-P10).
- The PAC builder assembles and signs a PAC in one zeroizing block of its final
  length, so signing frees no unerased prefixes of the PAC. (FU-SEC-P12).
- Both password request builders reject fractional KRB-PRIV timestamps and
  out-of-range microseconds before producing a mutation frame (FU-TRN-R02).
- Kadmin reply-key generation and random message confounders own erasure before
  entropy filling, including partial randomness failures (FU-TRN-R08).
- `Identity::from_files` and the configured `pkinit_identities` read the
  private-key PEM into zeroizing buffers, and a combined certificate-and-key
  file larger than 16 KiB is accepted when each PEM block is within its bound.
  (FU-PKI-P06).
- A PKINIT identity or key file whose size the operating system does not report
  (a pipe, a /dev/fd path, a /proc file) is staged through the shared zeroizing
  owner, so no outgrown copy of the key text is freed unerased. (FU-SEC-P11).
- The keytab and credential cache loaders, the locked read of a credential file
  and the PKINIT key file read stage a file whose size the operating system
  does not report (a pipe, a /dev/fd path, a /proc file) through the one
  zeroizing owner, so no outgrown copy of a key is freed unerased.
  (FU-SEC-P13).

Crypto policy:

- New `crypto::CryptoPolicy` snapshot (`from_libdefaults`, `check_use` with
  `crypto::Use`) applied at every consumer; enctype relations are
  `config::EnctypeExpr` expressions. Unknown, disabled and refused positive
  terms fail by token (`UnknownEnctype`, `DisabledEnctype`, `RejectedEnctype`),
  Camellia is a diagnostic in compatible mode and an error in strict mode,
  `allow_weak_crypto = true` is rejected, and an empty result is
  `EmptyEnctypeExpression`. New `Config::parse_with_mode` and `ParseMode`
  (FU-CFG-04).
- `-name` removes an entry, `DEFAULT` is the SHA2-first AES list
  `[20, 19, 18, 17]` and `aes` follows MIT's order (FU-CFG-05).
- KDC-supplied string-to-key counts below 4096 (AES-SHA1) or 32768 (AES-SHA2)
  are rejected before PBKDF2; `LibDefaults::with_min_s2k_iterations` lowers a
  minimum from trusted code (FU-CRY-01).
- MAC checks use the audited `hmac` verification instead of a hand-written
  comparison (FU-CRY-02).
- The acceptor applies the policy: `with_crypto_policy` on `Validator`,
  `NegotiateLayer` and `NegotiateService`. **A keytab with only RC4 keys no
  longer authorizes RC4**; that needs `allow_rc4` and RC4 in the permitted
  list (FU-SVC-R04).
- The `safe_checksum_type` default is 15 (was 8); refused checksums and
  protocols fail with typed `error::Policy::RejectedFeature` errors, and
  `Config::UnsupportedDirective` is removed. Every domain error and
  `error::Any` accept `error::Policy`; `RejectedFeature` and `RejectionReason`
  catalogue the permanent refusals. `LibDefaults::diagnostics()` returns
  `Cow<[ConfigDiagnostic]>` (FU-DOC-21).
- Complete client AP builders reject explicitly selected unkeyed/weak checksum
  IDs with `RejectedFeature::UnauthenticatedChecksum` before cryptographic work;
  keyed and GSS checksum selections remain supported (FU-CLI-R08).
- `Rc4HmacEtype::random_to_key` now returns `Result<Vec<u8>, error::Crypto>`:
  exactly sixteen random bytes are preserved, not MD4-hashed; other lengths
  return `InvalidKeyLength` (FU-CRY-R01). Password string-to-key is unchanged.
- Checked string-to-key retains the policy's per-family iteration minimum and
  rejects lower counts before PBKDF2. Raw vector APIs remain policy-free
  (FU-CRY-R02).
- Validated AP contexts retain their effective `crypto_policy`; AP-REP builders
  reject wrapping keys and outgoing subkeys outside it before producing a reply
  or calling the protected Tower handler (FU-SPN-R10).
- Reciprocal MIC signing rechecks the selected key against the retained context
  policy, including initiator-subkey fallbacks (FU-SPN-R12).
- The service AP-REP verifier enforces retained policy on both wrapping key IDs
  and the authenticated acceptor subkey (FU-SPN-R13).
- Random AP-REP headers and configured HTTP keytab constructors return typed
  permanent policy refusals (FU-SPN-R16).
- Checked kpasswd replies enforce runtime encryption permission on AP-REP and
  KRB-PRIV keys, including server-selected subkeys. Policy refusal after
  delivery is an unknown outcome; prohibited outgoing keys fail before delivery.
  Kpasswd request options and built requests retain policy (FU-TRN-R01).
- Kpasswd request construction preserves explicit RC4/DES3 permission through
  AP construction; high-level password changes propagate their configuration
  snapshot (FU-TRN-R04).
- Checked AS/TGS exchanges (synchronous `exchange_as_req`/`exchange_tgs_req`
  and the Tokio `exchange_*_req` and `exchange_*_req_with_config` methods)
  require the built request's DER to equal the canonical encoding of its
  `message` before transport; a mismatch, including stale DER after
  `set_message`, is `error::Client::Encode` (FU-CLI-R15).
- Every additional TGS ticket is authorized with `Use::TicketKey` under the
  effective policy: by the TGS builders before checksum or encryption, and
  again by checked exchanges for directly built requests (FU-CLI-R16).
- Implemented credential-bearing preauthentication is authorized before request
  cryptography or transport: PA-TGS-REQ ticket and authenticator enctypes and
  the PA-ENC-TIMESTAMP enctype, whether supplied through `with_padata` options
  or inside a built request. Malformed envelopes fail; cookies and unknown PA
  types stay opaque (FU-CLI-R20).
- `client::options::AsReq::from_libdefaults` and `TgsReq::from_libdefaults`
  now return `Result<Self, error::Client>`. Staged request lists that name an
  enctype outside the permitted set are rejected by name, and so are the
  configured Tokio client paths; `CryptoPolicy::from_libdefaults` and the
  acceptor constructors read the permitted list only. Parsed implicit defaults
  inherit the permitted list (FU-CLI-R18, FU-CLI-R33).
- Client and request-option admission keeps permanent
  `Policy::RejectedFeature` causes (for example `SingleDes`, `WeakCrypto`,
  `UnauthenticatedChecksum`) through `Error::source`, and other configuration
  failures keep their named `error::Config` cause (FU-CLI-R19).
- The raw `kdc_req::encode_as_req`, `encode_tgs_req`, `encode_kdc_req_body` and
  their `encode_build_*` wrappers reject requested enctypes 1 to 4 and 8
  (`SingleDes`), 24 (`Rc4Export`) and 5 to 6 (`WeakCrypto`). `encode_as_req` and
  `encode_tgs_req` (and the `encode_build_*` wrappers of the two) also refuse a
  PA-DATA of type 14 or 15 with the policy error `RejectedFeature`
  (`Draft9Pkinit`); v0.2.2 encoded both without a check. Decoding is unchanged
  and raw encoding still needs no RC4-HMAC or DES3 opt-in (FU-MSG-R02,
  FU-DOC-R77).
- The IANA tables resolve `des3-cbc-sha1-kd`, `hmac-sha1-des3-kd` and
  `PA-ENC-UNIX-TIME` by name and report their references; the constants are
  named `DES3_CBC_SHA1_KD`, `HMAC_SHA1_DES3_KD` and `PA_ENC_UNIX_TIME`.
  (FU-CRY-P08).
- RC4-HMAC decryption of a TGS-REP encrypted with the authenticator subkey
  (usage 9) also accepts MIT's message type 9, so RC4 replies from an MIT KDC
  decrypt; encryption is unchanged. (FU-CRY-P10).
- The pre-authentication table of `iana::padata_type` reports the RFC or draft
  of eleven rows (`PA-GET-FROM-TYPED-DATA`, `TD-PADATA`, `PA-SAM-ETYPE-INFO`,
  `PA-EXTRA-TGT`, `TD-KRB-PRINCIPAL`, `TD-KRB-REALM`, `TD-APP-DEFINED-ERROR`,
  `TD-REQ-NONCE`, `TD-REQ-SEQ`, `PA-EPAK-AS-REQ`, `PA-EPAK-AS-REP`) instead of
  a note, and the constant `PA_OTP_CONFIRM_OBSOLETED` is renamed
  `PA_OTP_CONFIRM` (the entry is named `PA-OTP-CONFIRM` and flagged
  deprecated). (FU-CRY-P11).

Configuration:

- A top-level file that cannot be read is `Config::File { path, source }`
  (FU-CFG-01).
- `Config::new_without_env`, `Config::parse_without_env` and
  `LibDefaults::new_without_env` are removed; use `new` and `parse`
  (FU-CFG-02).
- The profile reader rejects structure the v0.2.2 reader ignored. v0.2.2
  selected a section from `[name]` while ignoring any text after `]`, trimmed
  the name, accepted `[]` and an unterminated `[name`, ignored relations and
  other text before the first section, and dropped a section behind a byte order
  mark. Each of those is now an `InvalidLine` (`junk` before `[libdefaults]`,
  `[libdefaults] junk`, `[]`, `[libdefaults`, a BOM before the first header). A
  padded `[ libdefaults ]` is no longer trimmed: it names a different, unknown
  section (a diagnostic in `ParseMode::Compatible`, an error in
  `ParseMode::Strict`) (FU-DOC-R38). After `]` a header takes blanks, one `*`
  directly after the bracket and a comment after blanks, so `[libdefaults] *`
  and `[libdefaults]#c` are an `InvalidLine` (v0.2.2 accepted them), as is a
  file with bare CR line ends (`[libdefaults]\r default_realm = X\r`, v0.2.2:
  `default_realm` empty). MIT also ignores lines before the first header, so it
  too loses the first section behind a BOM without a message; this crate rejects
  that content instead (FU-DOC-R63).
- Subsections follow MIT's rule that `{` opens one only as the whole value,
  blanks aside; unlike MIT, a comment after blanks is allowed too, so
  `A = { # c` opens one where MIT reads the plain value `{ # c`. `A = {}` and
  `A = { kdc = k }` define no realm (v0.2.2: an empty realm `A`). `A = {#` is a
  plain value, so with `kdc = k` and `}` after it the `}` is an `InvalidLine`
  (v0.2.2: realm `A`), and a bare `A = {#` or `A = {#}` now loads as an ignored
  plain line (v0.2.2: `InvalidRealmsSection`); `} junk` and `A B = {` are an
  `InvalidLine`. An
  unclosed subsection at the end of a file or before the next header is an
  `InvalidRealmsSection` in every section (v0.2.2 accepted it outside
  `[realms]`, where `default_realm = {` was the value `{`, and already returned
  that error in `[realms]`); MIT accepts it at the end of a file. A `}` at the
  end of a value line is text, so `kdc = k }` leaves the realm open (v0.2.2
  closed it). Unknown sections are parsed: `[foo]` followed by `not a relation`
  is an `InvalidLine` (v0.2.2 skipped the section). A plain `A = x` line in
  `[realms]` is ignored (v0.2.2: `InvalidRealmsSection`), and a brace subsection
  in `[libdefaults]` or `[domain_realm]` is accepted and sets nothing (v0.2.2:
  `InvalidLine`) (FU-DOC-R64).
- A relation with an empty name (` = X`, `* = A`, a realm line ` = {`) is an
  `InvalidLine`; v0.2.2 ignored ` = X` in `[libdefaults]`, stored it under the
  empty key in `[domain_realm]`, stored `*` as a literal `[domain_realm]` key
  and created a realm with an empty name for ` = {`. MIT accepts `* = A` as a
  node with an empty name; this crate rejects it because its data model cannot
  represent one (FU-DOC-R65).
- A realm defined twice merges its `kdc` lists in file order, within one
  `[realms]` section and across two. v0.2.2 kept two entries within a section
  (`Config::realm` returned the first) and let a later section replace the
  realms of an earlier one (FU-DOC-R66).
- A trailing `*` on an unquoted value marks any relation final and is dropped
  from the value: `default_realm = X*` is `X` and `forwardable = true*` is
  `true`. v0.2.2 honoured `value*` only in the `kdc`, `admin_server`,
  `master_kdc` and `kpasswd_server` lists (`default_realm` was `X*`,
  `forwardable = true*` was `InvalidBoolean`); `auth_to_local` and
  `pkinit_cert_match` keep a trailing `*` (FU-DOC-R67).
- A value that opens a double quote and never closes it is an `InvalidLine`
  (v0.2.2 kept the quote: `default_realm = "X` was `"X`) (FU-DOC-R68).
- `kdc_default_options` is a signed 32-bit decimal, or hex after `0x` or `0X`:
  `-1`, `2147483647` and `0X1F` are accepted and `abc`, `1e3` and `0b11` are an
  `InvalidInteger`. v0.2.2 read bare text as hex digits (`010` was 16, `abc`
  was 0xabc) and rejected `-1`, `2147483647` and `0X1F` (FU-DOC-R69).
- `clockskew` uses the checked MIT interval parser of the ticket and renewable
  lifetimes: `1h1h`, `1 d`, `+300`, `1m1h` and values of 2^31 seconds or more
  are an `InvalidDuration` (v0.2.2 accepted them), while a signed component
  after the first is accepted when the total is nonnegative (`1h-1m` is 3540 s;
  v0.2.2: `InvalidDuration`) (FU-DOC-R71).
- `LibDefaults::preferred_preauth_types` defaults to `[17, 16]` (v0.2.2:
  `[17, 16, 15, 14]`; the draft-9 PKINIT IDs 14 and 15 are permanently
  rejected, so an explicit value drops them: `preferred_preauth_types = 14` is
  `[]`, v0.2.2: `[14]`). Boolean relations also accept `on`, `off` and `nil`
  like MIT; v0.2.2 accepted only `1`, `t`, `true`, `y`, `yes` and `0`, `f`,
  `false`, `n`, `no`, and reported `InvalidBoolean` for any other spelling
  (FU-DOC-R40, FU-DOC-R70).
- The first value of a repeated scalar wins (it was the last), across files,
  includes, lists and `[domain_realm]`. `forwardable` and `proxiable` set the
  request bits, `default_realm` is the host fallback, a bare
  `kdc_default_options` number is decimal, a malformed `extra_addresses` entry
  is `InvalidAddress`, and `noaddresses = false` binds requests to
  `extra_addresses` (FU-CLI-P02) (FU-CFG-03).
- Section, subsection and relation finals (`*`) stop later contributions;
  `auth_to_local` and `pkinit_cert_match` values keep a trailing `*`, and
  application, realm and local-name scopes keep their case (FU-CFG-06).
- A plain `0` duration means zero seconds (FU-CFG-07).
- `parse_supported_enctype_ids` is no longer public (FU-CFG-08).
- Ignored sections have their own brace state; re-reading a completed include is
  not a cycle (as in v0.2.2); the limits are 256 files (v0.2.2: 64) and 4 MiB
  (v0.2.2: 1 MiB over included files only). Unknown sections and relations are
  diagnostics in compatible mode and errors in strict mode, settings whose
  consumer is not compiled in are `FeatureUnavailable` and permanently excluded
  ones `OutOfScope`, `module` is `UnsupportedDynamicModule`, and default-name
  templates are expanded once when a name is resolved, failing on unavailable
  facts. New `Config::from_reader`, `from_string` and `from_path` (FU-CFG-09).
- `[appdefaults]`, `[capaths]` and `[plugins]` were skipped by v0.2.2 and are
  now parsed into `Config::applications`, `Config::capaths` and
  `Config::plugins`. A file that loaded before can fail: a `[capaths]` value
  list that mixes `.` with realm names or holds a whitespace token, and an
  `[appdefaults]` relation nested deeper than application, realm and key, are
  `InvalidLine`; a `[plugins]` control that disables the encrypted-timestamp
  mechanism is effective (FU-EXT-P08) (FU-DOC-R93).
- `[plugins]` interface names and the control names `disable`, `enable_only` and
  `module` are matched case-sensitively, as MIT does (`strcmp` in the profile
  library); v0.2.2 read nothing inside `[plugins]`. A wrongly cased name is not
  folded: `CLPREAUTH = { disable = encrypted_timestamp }` is an interface
  without a consumer, not the client preauthentication interface, so compatible
  mode loads it, as v0.2.2 did, and records an `UnknownRelation` diagnostic for
  its `disable` relation, while strict mode fails with `UnknownRelation`
  (FU-EXT-P01); `DISABLE = pkinit` or `MODULE = x:/y` under an interface is an
  unknown relation (a diagnostic in compatible mode, `UnknownRelation` in strict
  mode; v0.2.2 loaded both), so `MODULE` is not `UnsupportedDynamicModule`. The
  spelling `module` is refused in `[plugins]` (v0.2.2 loaded it), and in every
  other section `module` is refused in any case. The section header is
  case-sensitive too (next bullet), so `[Plugins]` is an unknown section
  (FU-CFG-R36).
- Section headers and relation names are matched case-sensitively, as MIT does
  (`strcmp` in the profile library; MIT 1.22.1 ignores `[LIBDEFAULTS]` and
  `DEFAULT_CCACHE_NAME`). v0.2.2 folded the `[libdefaults]`, `[realms]` and
  `[domain_realm]` headers, the relation names in them and the `[domain_realm]`
  keys to lower case, so `[LIBDEFAULTS] default_realm = X` and
  `[libdefaults] DEFAULT_REALM = X` set the default realm. Now a header that is
  not exactly a known name is an unknown section and a wrongly cased relation is
  an unknown relation: nothing in it applies, compatible mode records
  `ConfigDiagnostic::UnknownSection` or `UnknownRelation` naming it as written,
  and strict mode fails with `error::Config::UnknownSection` or
  `UnknownRelation`. A `[domain_realm]` key with an upper-case letter maps
  nothing and is an unknown relation, because MIT folds the host name and never
  matches it; host names in lookups are still folded. `[Logging]`,
  `[KDCDEFAULTS]` and `[DBMODULES]` are unknown sections, not `ServerOnly`, and
  so are `[AppDefaults]`, `[CAPATHS]` and `[Plugins]` (v0.2.2 skipped these
  sections whatever their case). An enabled removed-protocol selector and a
  `module` relation outside `[plugins]` are refused whatever their case
  (FU-CFG-R38).
- v0.2.2 read relations only in `[libdefaults]`, `[realms]` and
  `[domain_realm]` and skipped every other section, so these inputs loaded and
  are errors in both parse modes in 0.3.0. These sections use the same line
  grammar as `[realms]`: a stray `}`, a name with a blank (`my app = {`) and an
  unterminated double quote are an `InvalidLine`, and subsection nesting deeper
  than eight levels is `IncludeTooDeep` (v0.2.2 had no limit); v0.2.2 loaded
  all of them in a section it skipped. A line that is not a relation,
  subsection opener, closing brace or comment is an `InvalidLine` in any other
  section, `[appdefaults]`,
  `[logging]`, `[kdcdefaults]`, `[dbmodules]`, `[otp]` and `[pkinit_anchors]`
  included (`FILE:/x` under `[pkinit_anchors]`; MIT rejects a line without `=`
  too). A `[capaths]` realm value that is empty (`B = ""` or `B = *`) is an
  `InvalidLine`, like one that holds whitespace. A `[plugins]` `disable` or
  `enable_only` value that is empty or holds ASCII whitespace (`disable = "a
  b"`, `disable = pkinit encrypted_timestamp`, `disable = ""`) is an
  `InvalidLine`, where MIT keeps it as one module name that matches nothing and
  loads the file; a comma form such as `disable = a,b` is one name, as in MIT.
  The `InvalidLine` for a repeated `[plugins]` `disable` or `enable_only`
  relation or a `[capaths]` relation names the line of the offending value, or
  for a route that mixes `.` with realm names the first value of the other
  kind, not the first line of the relation (FU-CFG-R37).
  A `module` relation in `[plugins]` or any other section is
  `UnsupportedDynamicModule` (`localauth = { module =
  sssd:/usr/lib64/sssd/modules/x.so }`) (FU-DOC-R102).
- An enabled removed-protocol selector is a `Policy::RejectedFeature` in every
  section but `[domain_realm]` and the entries of a realm's
  `auth_to_local_names`, including `[login]` and `[appdefaults]`, which MIT's
  library does not read for it: `krb4_convert = true`, `krb4_get_tickets = true`
  and any other `krb4_*` key, `v4_*` keys, `pkinit_win2k`, `pkinit_draft9`, the
  RSA PKINIT selectors, `kpasswd_unprotected` and a `kpasswd_protocol` or
  `kpasswd_version` such as `2`. A `krb4_*`, `v4_*`, `pkinit_*`,
  `flag_rsa_protocol`, `kpasswd_unprotected` or `kpasswd_cleartext` selector
  is not rejected when its value is false (`0`, `no`, `off`, ...);
  `pkinit_key_exchange` and `pkinit_kex` are rejected for `rsa`, `rsa-only`,
  `key-transport` and `dh-less`, not for `dh` or `ecdh`;
  `kpasswd_protocol` and `kpasswd_version` are rejected unless the value is
  `protected`, `rfc3244` or a supported version number. v0.2.2 ignored all of
  them in the sections it skipped, accepted `krb4_convert = true` and
  `pkinit_win2k = true` in `[libdefaults]` and `[realms]`, and answered every
  `v4_*` key there with `UnsupportedDirective`, even
  `v4_instance_resolve = false`. The path values `krb4_config` and
  `krb4_realms` count as enabled whenever they are not empty or false, so
  `krb4_config = /etc/krb.conf` is rejected too (v0.2.2 loaded it). An empty
  `krb4_convert =` opens a pending subsection in `[appdefaults]`, `[realms]`,
  `[plugins]` and `[capaths]`, where MIT rejects the line without a following
  `{` in every section, and here it is a `Policy` error rather than a structure
  error; in `[libdefaults]`, and in Compatible mode in `[logging]`,
  `[kdcdefaults]`, `[dbmodules]` and an unknown section such as `[login]`, the
  empty value counts as disabled. Delete the `[login]` stanza and those keys: the
  `krb5.conf` template of Debian `kerberos-configs` 2.3 and Ubuntu 16.04 ends
  with `[login] krb4_convert = true` and sets `krb4_config`, `krb4_realms`,
  `v4_instance_resolve` and `v4_name_convert` in `[libdefaults]`; an unmodified
  copy failed on v0.2.2 as well (`UnsupportedDirective`), and a copy cut down to
  the `[login]` stanza loaded there and fails here (FU-DOC-R103).
- `no_addresses` and `noaddresses` now share first-occurrence precedence and
  final markers (the last occurrence of either won in v0.2.2) (FU-CFG-R01).
- v0.2.2 had no quote handling: `default_realm = "EXAMPLE.COM"` kept the
  quotes in the value and a backslash was literal text. The profile reader now
  removes the quotes and decodes `\n`, `\t` and `\b`; any other escaped
  character stands for itself, so `\"` and `\\` yield `"` and `\`
  (behaviour change). Quoted profile values preserve leading/trailing
  whitespace after escape decoding, including credential names and appdefaults
  (FU-CFG-R02).
- Quoted endpoint stars remain literal and do not suppress subsequent
  endpoints; final markers are handled only by the profile parser (FU-CFG-R03).
- Profile subsections accept MIT's next-line opening brace syntax. In
  every section except realms, appdefaults, plugins and capaths an empty
  assignment with no brace after it is an empty value, and the relation's own
  value rules apply to it, see `docs/config-profile.md` (FU-CFG-R04).
- Unsupported restrictive settings fail closed through serde and runtime
  configuration admission, not only text parsing: address inclusion, total
  deadlines, mandatory AP verification, channel-binding signaling, persistent
  replay stores and encrypted-timestamp prohibitions (FU-CFG-R05; every one of
  them has an effective consumer, `docs/config-relations.md`).
- Escaped permanently rejected protocol selectors are rejected before finalized
  or unknown profile scopes can discard them (FU-CFG-R06).
- Runtime/serde timestamp-restriction errors identify the preauthentication
  timestamp relations, matching text parsing (FU-CFG-R07).
- Next-line profile subsection braces give the same result as the inline form
  in every section, in Compatible and Strict mode (FU-CFG-R08). In realms,
  appdefaults, plugins and capaths an empty assignment expects an opening brace
  on the next structural line (FU-CFG-R04).
- Programmatic and serde realm timestamp restrictions reject every non-Boolean
  value with a named invalid-policy error (FU-CFG-R09).
- Programmatic and typed-serde realm protocol selectors receive the same
  permanent feature rejection as profile text; malformed selector variants fail
  (FU-CFG-R10).
- Empty profile scalars follow first-value precedence across include and
  includedir directives; next-line subsections allow intervening includes
  (FU-CFG-R11).
- Include parsing skips suffix lookahead unless an empty scalar is pending,
  removing repeated scans of comment tails (FU-CFG-R12).
- An `includedir` directive at include depth 9 returns `IncludeTooDeep` even
  when the directory is empty or holds only ignored files; depth 8 remains
  accepted (FU-CFG-R15).
- `Error::IncludeTooDeep` reads `include or subsection nesting reached depth N,
  past the limit of M`: the variant also reports subsection nesting, and the
  text said `include nesting` (FU-CFG-R44).
- Configuration defaults `k5login_authoritative` to true instead of false;
  only the opt-in `localauth` leaf reads it, and every failure there denies,
  so this grants no login by itself. Ticket
  and renewable lifetimes use the checked MIT interval parser, rejecting
  negative totals, overflow, malformed unit order and trailing garbage. Auto
  transport for KDC requests to a realm normalizes negative
  `udp_preference_limit` to 1465 (v0.2.2: never UDP first) and caps values above
  32700 (v0.2.2: no cap); a request size equal to the limit sends UDP first, as
  in v0.2.2 (which never went UDP first at a limit of 1; a request of at most
  one byte now does); password changes ignore the limit (FU-DOC-R10,
  FU-DOC-R75).
- A `pkinit_anchors` or `pkinit_pool` bundle of up to 1,024 certificates (a
  system CA bundle) loads, while the received set stays at 64; a count over a
  bound is `error::Pkinit::TooMany { structure, limit }`, and `TooLarge` means
  bytes only. (FU-PKI-P09).

Service and replay cache:

- `clear_older_than[_at]` is renamed `force_clear_older_than[_at]`, and the
  new `prune_expired[_at]` removes only expired records (FU-SVC-03).
- Admission expires records through an ordered index (v0.2.2 expired nothing
  at admission and pruned only through the explicit `clear_older_than[_at]`
  scan) (FU-SVC-04); bulk expiry removes only expired pairs
  (FU-SVC-05); debug builds check the index invariants (FU-SVC-06).
- `with_max_clock_skew` and `with_shared_replay_cache` on `Validator`,
  `NegotiateLayer` and `NegotiateService` return `Result`; an explicit cache
  with too small a skew fails at construction (FU-SVC-09).
- A same-realm ticket with a nonempty unchecked transited path is rejected
  with `TransitPolicyRejected` unless the KDC checked it or a
  `TransitValidator` accepts it (FU-SVC-10).
- PACs inside AD-MANDATORY-FOR-KDC are found and verified (FU-SVC-11).
- Each client principal may hold one eighth of the replay cache by default;
  `ReplayCache::with_principal_capacity` sets the share, and a full share is
  `ReplayCacheCapacityExceeded` with the share as `capacity` (FU-SVC-R01).
- `ValidatedApReq.service` names the keytab key that decrypted the ticket, not
  the cleartext `sname` (FU-SVC-R02).
- A signed PAC_CLIENT_INFO must match the ticket client name and auth time,
  else the new `Service::PacClientMismatch` (FU-SVC-R03).
- Cloned HTTP services reject replay-cache attachment incompatible with the
  actual shared validator; lowering a cloned layer's skew does not shorten
  its siblings' replay retention (FU-HTTP-R04).
- Config-backed HTTP layer and service constructors check the configuration
  before keytab discovery, as direct validators do: an enabled removed-protocol
  selector in a realm is a `Policy::RejectedFeature`, a setting the library
  cannot apply (a non-Boolean `disable_encrypted_timestamp`, a malformed
  `default_rcache_name`, an unknown permitted enctype) is
  `Policy::InvalidConfiguration`, and the `[plugins]` `clpreauth` controls are
  admitted (FU-HTTP-R07).
- Service validation rejects duplicate ticket PACs, including nested siblings,
  with `UnsupportedAuthorizationData { kind: 128 }` before replay admission
  instead of interpreting only the first PAC (FU-SVC-R05).
- `NegotiateLayer::from_default_keytab_name` and `from_default_keytab` (and the
  `NegotiateService` wrappers) honour the profile `[capaths]` like
  `Validator::from_default_keytab_name`. (FU-HTC-P12).
- `Validator::with_max_clock_skew` checks an attached replay store and returns
  `ReplayCacheSkewExceeded` at configuration. (FU-SVC-P03).
- Formatting a `Validator`, `NegotiateLayer`, `SharedReplayCache` or
  `MemoryReplayStore` no longer prints the replay records (client principals,
  times, digests); `ReplayCache`'s `Debug` shows the limits and the record
  count only. (FU-SVC-P04).
- The Display text of `error::Replay::Capacity` and
  `error::Service::ReplayCacheCapacityExceeded` says that the limit of N live
  records (the cache's capacity or one client's share of it) is reached.
  (FU-SVC-P08).
- `AuthContext::rd_cred` checks the sequence number of a plain KRB-CRED
  received over a protected channel, as MIT krb5 does, so a following KRB-PRIV
  or KRB-SAFE is accepted in order. (FU-MSG-P01).
- The text of `InvalidMessage`, `IntegerOutOfRange` and
  `InvalidUnsignedInteger` for a peer's INTEGER that does not fit 128 bits is
  now the fixed text `an integer wider than 128 bits`; before, the whole
  decimal value was quoted, at a cost that grows quadratically with the
  integer, so one oversized AP-REQ or KRB-ERROR header cost seconds of CPU and
  an error text as long as the integer. A value that fits 128 bits is still
  quoted. (FU-MSG-P02).
- The `kvno` field of the `KvnoOutOfRange` variants of `error::Messages` and
  `error::KrbErrorCodec` is a `String` instead of an `Integer`: it holds the
  decimal value of the peer's key version, or a fixed text when the INTEGER is
  wider than 128 bits, so a peer-sized key version no longer makes the error
  text quadratic in cost and size. This is a source-breaking change for a
  caller that matches on either variant and uses the field as an integer.
  (FU-ERR-P06).
- The `Debug` text of `messages::EncryptedData` shows the key version as quoted
  decimal text (`Some("5")` where it printed `Some(Integer(Primitive(5)))`),
  and as a fixed text for an INTEGER wider than 128 bits, so formatting a
  peer-sized key version is no longer quadratic. (FU-MSG-P03).
- The raw decoders `ap_req::decode_authenticator`,
  `ap_rep::decode_enc_ap_rep_part`, `krb_priv::decode_enc_krb_priv_part` (and
  the `kadmin` one, which reports `InvalidKerberosMessage`),
  `krb_cred::decode_enc_krb_cred_part` and `krb_safe::decode` refuse a `cusec`
  or `usec` outside 0 to 999999 with `InvalidMessage`, as RFC 4120 requires,
  and so do the `decrypt_*` functions that decode through them; 0.2.2 had no
  range check in any of them and returned the value. As a consequence
  `validate_ap_req` and the AP-REP verification of the service and SPNEGO paths
  report `InvalidMessage` (field `cusec`) for such a value. 0.2.2 refused only
  a `cusec` that does not fit `u32`, as `Service::IntegerOutOfRange` and, in
  the SPNEGO verification, `Spnego::IntegerOutOfRange`, so a `cusec` from
  1,000,000 to 4,294,967,295 was accepted by both and 0.3 refuses it.
  `verify_kpasswd_ap_rep` reports `InvalidMessage` (field `cusec`) for such an
  AP-REP, where 0.2.2 reported `Client::InvalidUnsignedInteger` only above
  `u32::MAX`; the password change refuses a KRB-PRIV result whose `usec` is
  outside the range (it reports `KpasswdOutcomeUnknown` wrapping
  `Kadmin(InvalidKerberosMessage)`, field `usec`) and
  `kadmin::Reply::decrypt_result` refuses it the same way, where 0.2.2 returned
  the result. The new `AuthContext::rd_priv`, `rd_safe` and `rd_cred` and the
  new GSS initiator and acceptor apply the same rule: the GSS acceptor refuses
  a delegated KRB-CRED with such a `usec` (`DelegatedCredential` wrapping
  `KrbCred::InvalidMessage`). (FU-MSG-P04).
- `krb_priv::build_krb_priv_with_confounder` names the field `usec` in the
  `InvalidMessage` it returns for a `usec` outside 0 to 999999 (it was the text
  `usec upper bound (minimum 0)`), the field the decoders name. (FU-MSG-P06).
- `AuthContext::rd_cred` stops at the key under which a KRB-CRED authenticated
  and reports its refusal (`InvalidMessage` for a `usec` outside 0 to 999999,
  `Decode` for a malformed plaintext); a message that opens under no key
  reports the failure of the key tried last: the integrity failure, or
  `KeyEtypeMismatch` when the last key's enctype is not the message's.
  (FU-MSG-P08).
- `gss::Acceptor::accept_sec_context` tries the initiator sub-key before the
  session key, as MIT krb5 does, and reports the refusal of a delegated
  KRB-CRED that authenticated under either key (`Gss::DelegatedCredential`
  wrapping `KrbCred::InvalidMessage` for a `usec` outside 0 to 999999, or
  `Decode` for a malformed plaintext); a message that opens under no key
  reports the failure of the key tried last: the integrity failure, or
  `KeyEtypeMismatch` when the last key's enctype is not the message's.
  (FU-MSG-P09).
- The delegated credential of `gss::Acceptor` holds the first credential of the
  delegated KRB-CRED only, as MIT krb5 does: the other credentials of the
  KRB-CRED are not handed to the application, which limits what an initiator
  can make an acceptor keep (a security hardening). (FU-GSS-P13).
- `gss::Credential::acquire_cred_from` (the `ccache` store key) and
  `gss::Credential::acquire_cred` (the default cache, with or without a desired
  name) refuse a credential cache whose primary principal names no client with
  `NoCredential`, as `Credential::from_ccache` does, so the failure comes at
  acquisition. (FU-GSS-P14).
- `EncryptedChallenge::padata` reports a `Malformed` reason that names the
  microseconds, not a fractional second, for a whole-second time whose `usec` is
  outside 0 to 999999, and its `# Errors` documentation names `Malformed`, which
  it returns. (FU-MSG-P13).
- The IAKERB acceptor (`gss::iakerb::Context::accept_sec_context`) leaves a
  proxy token it refuses out of the `IAKERB-FINISHED` transcript, so an
  application can present the same token again after a failed relay or a refused
  request and the exchange completes. (FU-IAK-P08).
- The IAKERB acceptor refuses a request that is over the token or transcript
  bound before it calls the application's `KdcRelay`, so an over-bound request
  costs no KDC round trip. (FU-IAK-P09).
- The IAKERB initiator ends the context when it cannot send its own next request
  (the echoed proxy cookie makes it exceed the token bound, or the round or
  transcript bound is reached): every later call returns `UnexpectedStep`, as
  documented. (FU-IAK-P11).
- The `dfl` replay cache refuses a symlink at its file name before it opens the
  file and never creates its file through a symlink: it opens an existing name
  without `O_CREAT` and creates an absent one with `O_CREAT | O_EXCL`, so a
  dangling symlink, or one that appears while the file is opened, makes the
  acceptor create no symlink target. (FU-RPL-P10, FU-RPL-P11).
- `http::is_internal_fault` also reports a failing replay store
  (`ServiceError::ReplayStore`: a full, corrupt, unsafe or failing replay file)
  as a fault of the server, so `NegotiateService` and a handler built on
  `accept_request` answer 500. (FU-HTC-P14).
- An expired cookie of a rotated-away session generation revokes no live rotated
  session: `http::sessions::SessionManager::resume` refuses it as expired and
  removes the session only when the cookie's generation is the current one.
  (FU-HTC-P15).

Client:

- `spawn_auto_renewal[_with_retry]` return the `#[must_use]`
  `client::auto_renewal::Handle` (`TokioClientAutoRenewal` is an alias)
  (FU-CLI-01).
- Cached and imported credentials are checked against the enctype policy
  before the cache changes; explicit RC4/DES3 permission reaches the SPNEGO
  AP options (FU-CLI-02).
- A failed in-memory ccache export leaves the destination unchanged
  (FU-CLI-03).
- An INVALID or future-dated primary TGT is due for refresh immediately
  (FU-CLI-04).
- Diagnostics no longer report preauth PA-DATA numbers as missing keytab
  enctypes (FU-CLI-05).
- `cache_service_ticket` returns `Result`, and both cache insertion APIs
  reject another client identity with the new `Client::CacheClientMismatch`
  (FU-CLI-06).
- `sessions_json` reports a cross-realm TGT under its destination realm
  (FU-CLI-09).
- TGT renewal keeps the exact `krbtgt/B@A` service and routes to its issuing
  realm (FU-CLI-10).
- An optimistic preauthentication that gets error 24 retries at most twice,
  guided by the KDC's hints, keeping cookies and the pinned TCP connection
  (FU-CLI-11).
- AS/TGS replies that break the requested times or grant unrequested flags
  fail with the new `ReplyTimeConstraint`/`ReplyFlagConstraint`;
  `AsReq`/`TgsReq` gain `clock_skew`, `BuiltAsReq`/`BuiltTgsReq` gain
  `reply_clock` (FU-CLI-12).
- PREAUTH_FAILED exposes its ETYPE-INFO2 hints and cookies (FU-CLI-13).
- Keytab preauthentication picks the first requested enctype the KDC offers
  and the keytab holds (FU-CLI-15).
- Renewal requires a valid RENEWABLE ticket inside its renewal window; explicit
  renewal otherwise fails with the new `Client::TicketNotRenewable` (FU-CLI-16).
- The blocking clients return the new `Client::BlockingRuntimeUnavailable`
  inside an entered Tokio context instead of panicking (FU-CLI-17).
- New constructors `Realm::new`, `ccache::HeaderField::new`,
  `ccache::HostAddress::{new, ipv4, ipv6}` and
  `service::HostAddress::{new, ipv6}` (FU-API-01).
- `error::Any` gains `Messages` and `Http` (FU-API-03).
- `source()` returns the kept cause of `DefaultCacheName`,
  `DefaultKeytabName`, `DefaultClientKeytabName`, `Spnego::Base64` and
  `KpasswdOutcomeUnknown` (FU-API-04).
- `error::Any::Decode` and `error::Config::InvalidIpAddress` are removed
  (FU-API-05).
- `KrbErrorCodec::InvalidString` retains `Utf8Error` as its source instead of
  a stringified cause (FU-API-R01).
- `error::Kadmin::Crypto` is `Crypto(error::Crypto)` and
  `Random(getrandom::Error)` is a separate variant; v0.2.2 had the single
  `Crypto { message: String }` for both (FU-API-R02, FU-DOC-R57).
- Complete PA/TGS/AP authenticator builders reject fractional explicit seconds
  and microseconds above 999999 before encryption (`Client::Encode`, FU-CLI-R03).
- Keytab diagnostics count only keys for the client's realm and ordered name
  components, ignoring advisory name type; other users' keys no longer hide
  missing credentials (FU-CLI-R05).
- Cached/imported sessions and AP construction reject service metadata that
  disagrees with the encoded ticket's realm or ordered components
  (`ServicePrincipalMismatch`, FU-CLI-R06).
- Direct AS reply processing enforces the offered reply encryption type before
  decryption, independently of the session-key type (`EnctypeNotRequested`,
  FU-CLI-R07); TGS reply wrapping is unchanged.
- TGT classification now requires exactly `krbtgt/<nonempty destination>`,
  with case-sensitive service components. Extra components and `KRBTGT` no
  longer enter the TGT cache or renewal path (FU-CLI-R09).
- TGS requests built with authenticator subkeys retain reply usage 9, so the
  normal and referral reply processors accept conforming subkey-encrypted
  replies when passed the returned subkey (FU-CLI-R11).
- A `KDC_ERR_PREAUTH_REQUIRED` whose METHOD-DATA does not offer
  `PA-ENC-TIMESTAMP` is no longer answered with an encrypted timestamp; the
  login ends with the KDC error, as in MIT krb5. (FU-CLI-P05).
- Every follow-up request of a stepwise AS exchange carries a fresh nonce;
  only the first keeps the caller-supplied one. (FU-CLI-P06).
- The stepwise AS exchange dates every request by the monotonic time elapsed
  since it was created, so a slow password prompt shortens no ticket and fails
  no reply start-time check. (FU-CLI-P07).
- A TGS-REP naming a canonicalized server is accepted when the request asked
  for `canonicalize`, as in MIT krb5; without the option the mismatch is still
  an error. (FU-CLI-P08).
- `Principal::parse_user` and `parse_service` turn the escapes `\n`, `\t`,
  `\b` and `\0` into the control characters, as MIT `krb5_parse_name` does,
  instead of the plain letters. (FU-CLI-P09).
- A `KDC_ERR_PREAUTH_EXPIRED` reply restarts the stepwise AS exchange once
  with a new nonce; a second one ends it with the KDC error, unless a followed
  client referral started a new exchange in between. MIT krb5 restarts on
  every such reply up to its loop bound of 16 requests. (FU-CLI-P10).
- A failed refresh of the Tokio auto-renewal task is reported to the client
  trace guard as a failure event; the paced retry is unchanged. (FU-CLI-P11).
- The kpasswd reply freshness window follows the profile `clockskew` instead
  of a fixed 300 seconds; the configuration-less `exchange_kpasswd_result`
  keeps 300 seconds. (FU-KPW-P06).
- `error::Kadmin::MissingReplyResult` is replaced by
  `error::Kadmin::KrbErrorWithoutResult { code: i32 }`, so a kpasswd KRB-ERROR
  without e-data keeps its error code. (FU-KPW-P07).
- `kadm5::Options::with_service_principal` (read back with `Options::service`)
  and `kadm5::host_service_principal` let the remote admin client target
  `kadmin/<admin_server host>`, the MIT fallback; `kadmin/admin` stays the
  default. (FU-KAD-P06).
- A kadmind refusal is named after the MIT `kadm_err.et` table:
  `kadm5::ServerCode` (new, with `from_wire` and `description`) is returned by
  `error::Kadm5::server_code`, and the error text carries the MIT message next
  to the number. (FU-KAD-P07).
- An armored exchange that asks for canonicalization binds registered
  preauthentication mechanisms, PKINIT checksums and the SPAKE key derivation to
  the request body the KDC receives, with the `canonicalize` option the armor
  sets. (FU-CLI-P18).
- A failed login inside the Tokio auto-renewal task is reported to the client
  trace guard once; `refresh_tgt_if_needed` reports the failures no exchange
  traced (a policy refusal, a renewal error without a credential to log in with,
  a missing credential). (FU-CLI-P19).
- A password-change KRB-ERROR whose e-data is present but empty is read as one
  without e-data, as in MIT krb5, so `error::Kadmin::KrbErrorWithoutResult`
  keeps the KRB-ERROR code instead of the call failing with
  `ResponseTooShort`. (FU-KPW-P08).
- A registered preauthentication mechanism is started afresh, with its round
  count reset, when the stepwise AS exchange starts over after
  `KDC_ERR_PREAUTH_EXPIRED`, as MIT krb5 does for its preauthentication modules.
  The FAST armor, built-in or custom, keeps its state across that restart, where
  MIT frees and chooses it again. (FU-CLI-P20).
- A followed client referral lets the stepwise AS exchange restart once again
  after `KDC_ERR_PREAUTH_EXPIRED` in the referred realm, as MIT krb5 does.
  (FU-CLI-P29).
- An armored exchange that does not expose its armor key binds the registered
  preauthentication mechanisms to the request body the armor actually sent: the
  engine reads the `canonicalize` option from the request the armor returns.
  (FU-CLI-P21).
- An AS or TGS reply whose `renew_till` is earlier than its `end_time` is not
  refused with `ReplyTimeConstraint`: a login against a KDC that grants such a
  ticket (`kinit -l 10h -r 2h`, a `ticket_lifetime` longer than
  `renew_lifetime`) succeeds, as MIT krb5 accepts it; a reply that extends
  `end_time` or `renew_till` beyond the request is refused. (FU-CLI-P30).
- A registered preauthentication mechanism that `preferred_preauth_types` names
  ahead of `PA-OTP-CHALLENGE` is answered ahead of the OTP prompt when the KDC
  offers it, as the built-in mechanisms already are. (FU-OTP-P04).
- A followed client referral moves an explicit AS service set with
  `InitCredsOptions::with_service` to the referred realm. (FU-CLI-P26).
- A followed client referral keeps `disable_encrypted_timestamp` of the first
  realm in force in the referred realm, as MIT krb5 does. (FU-CLI-P27).
- Renewal of a cached TGT whose `renew_till` is earlier than its `end_time` is
  no longer refused: `Tokio::renew_tgt` and the refresh path send the renewal
  while the clock is before `renew_till`, as MIT krb5 does. (FU-CLI-P28).
- A followed client referral to a realm that sets `disable_encrypted_timestamp`
  sends no optimistic `PA-ENC-TIMESTAMP` in the first request to that realm: the
  strip of the optimistic timestamp is decided again for the referred realm, as
  MIT krb5 does. (FU-CLI-P31).
- A PKINIT exchange follows no client referral (RFC 6806 section 7): the KDC
  error ends the exchange and the caller builds the exchange of the realm that
  `KdcError::client` names, so the trust anchors and the certificate policy of
  the first realm never validate a KDC of the referred realm. (FU-CLI-P32).
- An AS or TGS reply and a cached ticket whose `auth_time` is later than its
  `start_time`, which a TGS KDC with a clock behind the AS KDC issues, are not
  refused with `ReplyTimeConstraint` or treated as not renewable; a `start_time`
  after the `end_time` is refused. (FU-CLI-P34).

Transport:

- Windows `WSAEMSGSIZE` is `UdpResponseTooLarge` (FU-TRN-04).
- Configured `Auto` keeps the winning TCP connection for preauthentication
  (FU-TRN-06).
- Pre-delivery password errors name the endpoint authority (FU-TRN-07).
- Password address APIs need `ToSocketAddrs` only, not `Clone` (FU-TRN-08).
- The kpasswd admin fallback always queries `_kerberos-adm._tcp` (FU-TRN-12).
- An SRV target that does not resolve no longer stops failover to the others
  (FU-TRN-13).
- New `client::transport::kdc_tcp_record_length` (FU-FUZ-02).
- Full-message kadmin AP-REQ/AP-REP adapters retain typed crypto and randomness
  causes instead of classifying them as string-only decode failures (FU-TRN-R05).
- Configured transport password and keytab AS logins admit the configuration
  before request construction or network I/O: an enabled removed-protocol
  selector (a policy refusal), a malformed `default_rcache_name` and a
  non-Boolean `disable_encrypted_timestamp` fail with the named configuration
  error, while the `[plugins]` `clpreauth` controls and a realm's
  `disable_encrypted_timestamp = true` are admitted and honoured by the
  exchange engine (FU-TRN-R06).
- The configured checked AS exchange admits the configuration the same way
  before it sends preauthentication, matching configured login (FU-TRN-R07).
- `client::transport::Tokio::discover_kdcs` applies the same
  whole-configuration admission first, so those failures come before
  configured endpoint selection or DNS (FU-TRN-R11).
- The same discovery rejects non-Boolean realm timestamp restrictions (text,
  choice, list or locations values) with `Client::Config(InvalidBoolean)` naming
  the relation; a typed disabled value discovers the configured endpoint
  (FU-TRN-R12).
- `Tokio::with_timeout(Duration::MAX)` no longer makes every KDC exchange time
  out at once: a timeout of about 30 years or more means no timeout.
  (FU-CLI-P15).
- The client asks the next KDC of the realm when a KDC answers
  `KDC_ERR_SVC_UNAVAILABLE`, as MIT krb5 does, and returns that error only
  when no KDC answers otherwise. (FU-CLI-P16).
- A password change asks its servers in the MIT krb5 order: the registered
  `kpasswd` locators, the explicit `kpasswd_server`, DNS `_kpasswd` records,
  the registered `kadmin` locators, the `admin_server` hosts on port 464 and
  DNS `_kerberos-adm` records; the `admin_server` fallback is derived when it
  is read, and no field stores it. (FU-DSC-P20).
- With `KdcProtocol::Auto` the registered server locator that answered the UDP
  lookup is asked for the TCP servers, and a locator that declined UDP is not
  asked for TCP, as in MIT krb5. (FU-DSC-P21).
- The built-in HTTP exchange of the `kkdcp-rustls` leaf bounds each phase
  (connect and TLS, request and response) by a timeout, 5 seconds by default and
  set with `RustlsTransport::with_timeout`. (FU-HTC-P13).
- `Realm::kpasswd_server` holds only the configured relation, and the
  `admin_server` fallback of the password-server order is derived when it is
  read, so the order holds for a configuration restored through serde and for
  a `kpasswd_server` assigned in code; `Config::configured_kpasswd_servers`
  (public since v0.2.2) now returns `Result<Vec<String>, Error>` instead of
  `Result<&[String], Error>`. (FU-DSC-P22).
- `ServerLocator::locate` for the password-change role asks the registry
  passed to it for the `kadmin` locators as well as the `kpasswd` ones, and no
  registry when given `None`, as its documentation says. (FU-DSC-P23).
- The port-464 password server derived from an `admin_server` entry keeps the
  host text as written and rewrites only the port, so a zoned IPv6 address
  (`[fe80::1%eth0]:749`, `[fe80::1%2]:749` or `fe80::1%eth0`) gives
  `[fe80::1%eth0]:464` (with its zone) from `Config::configured_kpasswd_servers`;
  before, the zone was dropped or the value was cut to a malformed
  `[fe80:464`. (FU-DSC-P24).
- A malformed `admin_server` entry (`host:`, `host:abc`, `[host]:abc`,
  `http://adm.example/kpx`) is no longer rewritten into a server on port 464:
  `Config::configured_kpasswd_servers` returns the entry as written and the
  password-change servers refuse it with `InvalidKdcEndpoint`. (FU-DSC-P25).
- An `admin_server` entry with an empty host (`:749`, `[]`, `[]:749`) is no
  longer rewritten to `:464`: `Config::configured_kpasswd_servers` returns it
  as written and the password change refuses it with `InvalidKdcEndpoint`
  naming the entry; only a well-formed host is rewritten to port 464.
  (FU-DSC-P26).
- `KdcEndpoint::configured_with_default_port`, and with it the `kdc`,
  `kpasswd_server`, `master_kdc`, `primary_kdc` and `admin_server` entries and
  the locators, refuses with `InvalidKdcEndpoint` a text with a colon that is
  neither a port separator nor part of an IPv6 address
  (`http://adm.example:8080/kpx`, `adm.example:749:extra`, `a:b:80`), an
  unbracketed IPv6 address followed by a port (`fe80::1%eth0:749`,
  `::ffff:192.0.2.1:749`: an address with a port needs brackets), a bare number
  (`749`), a bracketed text that is neither an address nor a host name, and a
  host with a blank or an ASCII control character (`host :749`). (FU-DSC-P28).
- `kadm5::admin_server` refuses an `admin_server` entry whose port carries a
  sign (`host:+749`), whose host holds a blank or an ASCII control character, or that is
  a bare number, with `BadAdminServer`, as every other parser of the relation
  does; the port is ASCII digits everywhere. (FU-KAD-P09).
- The connect error of the kadm5 client names an IPv6 administration server with
  brackets (`[::1]:749`). (FU-KAD-P10).
- `ServerLocator::locate` for `EndpointRole::Kadmin` is TCP only at every stage,
  as in MIT krb5: a UDP or `Auto` request returns TCP endpoints. (FU-DSC-P27).
- A server entry whose IPv6 address ends in an empty or repeated zone (`::1%`
  or `::1%%`) is no longer read as a server: the zone must be one non-empty
  name, and the entry is refused like any other malformed host. (FU-DSC-P29).
- A DNS URI record whose target is a bracketed text that is not an address or a
  host name, or whose host holds a blank or an ASCII control character, is skipped:
  the record target is read by the same rule as a `krb5.conf` server entry.
  (FU-DSC-P30).
- Unicode white space at the edge of a server entry (such as a no-break space
  after a host) is removed by every reader of the entry, so `kdc = host`
  followed by a no-break space names the host, and the administration client
  accepts the same padded `admin_server` as the password change. (FU-DSC-P31).
- A server entry whose bracketed host starts with Unicode white space (a
  no-break space after the opening bracket) is refused by every reader of a
  server entry. (FU-DSC-P39).
- The `BadAdminServer` error for a malformed `admin_server` entry names the
  entry without the white space at its edges, as the KDC endpoint error does.
  (FU-DSC-P40).

Gates, tests and CI:

- Root single-file Cargo targets reject opaque item-generating macro expansions and unknown
  macro calls; inspectable inline-module macros and unshadowed standard non-item macros are
  supported (FU-GATE-R19).
- Packaged Markdown fences close only with ASCII spaces or tabs after the
  delimiter; Unicode whitespace does not hide rendered links (FU-CI-R08).
- The changelog gate handles escaped register-table pipes and fails closed on
  uninterpretable FU rows, preserving explicit `none` exemptions and matching
  whole register IDs (FU-GATE-R20).

- The gates scan every Rust source Cargo compiles, including build scripts and
  custom target paths, and fail closed on a source outside the checkout or an
  empty set (FU-GATE-01).
- `--paths` with an empty selection selects nothing (FU-GATE-02).
- Lint paths are canonicalized before the exception allowlist (FU-GATE-03).
- `feature_closures.py check-ci` also rejects lint-capping or
  failure-swallowing settings and checks `.cargo/config.toml` (FU-GATE-04).
- `fuzz_coverage.py --enforce` is a blocking gate (FU-GATE-05) and rejects a
  row whose function is gone (FU-GATE-06).
- Prose rules cover every non-test file and macro-generated items
  (FU-GATE-07); a cancellation contract must sit directly above its function
  (FU-GATE-08).
- `semver-checks` takes its baseline from crates.io and fails a release tag
  whose manifest version differs (FU-GATE-10), and compares with the highest
  published version up to the candidate, so an unbumped published version
  fails (FU-GATE-11).
- The fixture runner writes operator values as `printf %q` data (FU-GATE-12)
  and prints keytab secrets as `<redacted>` (FU-GATE-13).
- docs.rs builds the `http` and `tower` features (FU-CI-01).
- CI and the prek hook run the AD helper suites (FU-CI-02).
- The advisory `geiger` job uploads a JSON report (FU-CI-03).
- `mutants` runs in 32 shards under a kill deadline, aggregated by
  `mutants-report` (FU-CI-04).
- `publish.yml` uses CI's stable toolchain revision (FU-CI-05).
- Releases use `N.N.N` tags: the secret-free `Release` coordinator dispatches
  `publish.yml`, whose token-free `verify` job builds the crate and whose
  `publish` job uploads it with `--no-verify` after checking its sha256
  (FU-CI-06); re-dispatching `publish.yml` is the recovery path (FU-CI-07).
- The example's security-header tests run under `cargo test` (FU-TST-01).
- `INTEGRATION_REQUIRED=1` fails when a requested live prerequisite is
  missing (FU-TST-05); the live harness brackets bare IPv6 addresses
  (FU-TST-07) and bounds its TCP probe (FU-TST-10).
- Release tag discovery fails on invalid commit IDs or Git failures instead of
  reporting a successful non-release invocation (FU-CI-R01).
- Package-link validation scans multiline Markdown destinations and tokenizes
  HTML attributes, including unquoted `href` and `src` values (FU-CI-R03).
- Package-link validation scans reference destinations on the following line,
  including angle-wrapped targets and escaped labels (FU-CI-R04).
- Workflow wiring validation requires executed gate commands, rejecting
  printed, commented, conditional or failure-swallowing substitutes (FU-GATE-R01).
- Workflow wiring rejects quoted execution-control keys and duplicate gate step
  mappings (FU-GATE-R02).
- Lint workflow admission allowlists environment values and setup inputs and
  rejects interpreter, PATH, shell and defaults overrides at every scope
  (FU-GATE-R03).
- Mutation completeness rejects empty shards, absent or failed baselines, and
  generated/tested identity mismatches; equal counts alone are not enough
  (FU-GATE-R04).
- Workflow readers reject escaped keys and unsupported mapping syntax, so no
  command is certified under a different YAML interpretation (FU-GATE-R05).
- Lint workflow admission rejects container, services and options settings that
  can override the interpreter environment (FU-GATE-R06).
- The package excludes the checkout-only MIT parity audit, matching the Go
  audit and avoiding its dependency on excluded development scripts (FU-GATE-R07).
- Workflow wiring validates the lint hook's pre-push stages and file
  applicability, rejecting suppressing filters and metadata (FU-GATE-R08).
- Mutation aggregation rejects nonpositive shard counts, overlapping shard
  identities, duplicate outcomes and invalid mutant summaries (FU-GATE-R09).
- Lint workflow admission checks the complete execution shape, rejecting extra
  run steps, unknown/non-plain keys and unapproved setup inputs (FU-GATE-R10).
- Both mandatory CI jobs reject prerequisites and conditional execution, so
  skipped, failed or cancelled dependencies cannot suppress them (FU-GATE-R11).
- Action pin checks inspect normalized YAML keys across every workflow, including
  quoted `uses`; opaque syntax and missing version comments fail closed (FU-GATE-R12).
- The gated integration runner preserves explicit test-time environment overrides
  instead of replacing them with saved fixture defaults, including strict AD and
  password-change flags (FU-TST-R07).
- AD preflight rejects truncated or unusable keytab overrides rather than
  treating a valid two-byte header as readiness evidence (FU-TST-R09).
- AD keytab preflight stops at zero-length terminators like the Rust loader;
  a usable key after a terminator no longer certifies readiness (FU-TST-R13).
- Parity symbol evidence ignores Rust comments/literals and distinguishes a
  child-local type from its parent type when resolving methods (FU-TST-R14).
- Parity symbol evidence rejects declarations and aliases inside unsupported
  inline module scopes (FU-TST-R15).
- Parity symbol evidence excludes cfg-disabled and test-only item scopes and
  requires supported non-test configurations for conditional declarations (FU-TST-R18).
- The ambient-environment test guard resolves `extern crate` aliases for
  `var`, `var_os` and environment enumeration (FU-AMB-R01).
- Test fixture peers that a mutant never contacts fail after 10 s instead of
  hanging the suite, and the `mutants` job runs its 32 shards in a 12 GiB
  memory cgroup (FU-FUZ-01).
- The offline link check scans every `docs/**/*.md`, including the
  development documents (FU-CI-R02).
- `fuzz_coverage.py` rejects a fuzz-target claim for a function that exists
  only under `cfg(test)` (FU-FUZ-R01).
- Parity symbol evidence resolves the full module and type owner path and
  aliases, not only the last path segment (FU-TST-R08).
- The fuzz harnesses build AES-encrypted tickets that pass session
  admission, give GSS legacy keys explicit policy permission and fail
  loudly when a fixed context is rejected (FU-FUZ-R02).
- The kpasswd no-retry tests observe TCP and UDP until the client
  completes, with bounded deadlines (FU-TST-R17).
- Single-file root Cargo targets fail closed on `include!` macros and
  `#[path]` attributes (including inline modules and `cfg_attr`), so they cannot
  compile source outside the gate inventory (FU-GATE-R14).
- `feature_closures.py check-ci` rejects `runner` keys, string or array, in
  every Cargo `[target.*]` table, besides the rustflags overrides
  (FU-GATE-R15).
- `changelog_rows.py` fails when a fixed follow-up register row that records a
  behaviour change is not named in this changelog (FU-DOC-R19).

Documentation:

- The cache insertion methods document which entry wins (FU-DOC-16).
- `error::Ccache::Io` says "read or written" (FU-DOC-22).
- The compatibility report's recommendation and rustdoc name `rskrb5-ng`,
  not the predecessor crate (FU-DOC-R05).

Further behaviour changes of this release:

- A client's own password change (no target fields) is the version 1
  change-password request, with the new password itself in the KRB-PRIV, as
  MIT `krb5_change_password` sends it; a request with a target stays the
  RFC 3244 version `0xff80` set-password. v0.2.2 sent every change as
  `0xff80`, which Samba as AD treats as an administrative reset and refuses
  for a plain user. `kadmin::Request` has `version()` and `Request::parse`
  accepts version 1 (FU-IOP-P13).
- The default UDP reply limit follows the address family: 65,507 bytes over
  IPv4 and 65,527 over IPv6, so a valid IPv6 reply of 65,509 to 65,527 bytes
  is accepted where v0.2.2's single limit of 65,508 bytes refused it as
  `UdpResponseTooLarge`, and an IPv4 reply of 65,508 bytes is over the limit.
  `with_udp_response_limit` still sets one limit for both families
  (FU-KDP-P01).
- Peer-supplied Camellia string-to-key work has a floor of 32768 iterations
  (the RFC 6803 default): a KDC that sends fewer is refused when a policy is
  consulted. This is stricter than MIT 1.22.2, which has no floor
  (FU-CRY-P03).
- A `module <id>:<residual>` profile directive over 4 MiB is refused with
  `IncludeTooLarge` before it reaches the provider, the bound that ordinary
  parsing applies (FU-EXT-P05).
- SRV discovery keeps the real endpoints of a record set that mixes a root
  target (`.`) with real records; only a set of root targets alone means no
  service (`DnsServiceUnavailable`), as in MIT `locate_kdc.c`
  (FU-DSC-P01).
- With `Tokio::with_dns_server`, a published KDC set none of whose targets
  resolves fails with `KdcEndpointFailures`, one entry per set (as kpasswd
  does), not `DnsSrvLookup` (FU-DSC-P02).
- Only NXDOMAIN and an empty NOERROR answer skip an SRV target: any other
  lookup error (SERVFAIL, refusal, timeout) fails the discovery with one
  `DnsSrvLookup` whose message is `target <name>: <error>` (FU-DSC-P03).
- With an explicit DNS server, a URI record whose target forms no DNS name is
  skipped and the next record is used, and a name with an underscore label (an
  Active Directory host name) is looked up. The DNS name of a URI target is
  formed by a relaxed rule that refuses an empty label, a label longer than 63
  bytes, a name longer than 255 wire bytes, a control character or white space,
  an ASCII label that starts with a hyphen (a label with non-ASCII text is
  IDNA-encoded first, so `-é` is formed as `xn----bga`), ASCII punctuation
  other than `-` and `_`, a colon, a backslash, non-ASCII text that IDNA
  refuses, a label that holds a dot or starts with a star (the ideographic full
  stop U+3002, the full-width full stop U+FF0E and the half-width ideographic
  full stop U+FF61 are IDNA-mapped to a dot inside the label), and a name
  without a label (the root name and the empty name). The refusal of a label
  that holds a dot or starts with a star applies, as that of a backslash does,
  to a URI target host, a realm, a site, a host whose TXT realm is looked up
  and a host whose canonical name is looked up: no question is sent for such a
  name, a realm that forms none fails the discovery with `DnsSrvLookup`, and a
  site that forms none falls back to the realm name. MIT's `getaddrinfo` sends
  no question for a URI target host of that shape either (nor for a first label
  that starts with a hyphen), but the rule is stricter than MIT for five kinds
  of target host that glibc asks or answers: a lone `*` (answered with the
  loopback addresses), a label that starts with a hyphen after the first label,
  a backslash before a letter, an underscore, or a hyphen that does not start
  the first label, the three-digit decimal escape of a digit, a letter, an
  underscore or a hyphen (`a\065b.example` is asked as `aAb.example`; 64 of the
  256 values), and the root dot. For a realm, a site and a host whose TXT realm
  is looked up MIT asks (`res_nsearch`) every name except one with an empty
  label, a label over 63 bytes, a name over 253 bytes or a malformed escape, so
  every other refusal of the rule is stricter than MIT there too: a label that
  starts with a star or a hyphen, a backslash that forms an escape, a control
  character, white space, ASCII punctuation, a colon, and non-ASCII text that
  IDNA refuses or maps to a dot. A failing resolver (SERVFAIL, refusal,
  timeout) aborts the discovery of the role. An SRV target is not read that
  way: it is looked up under the name its record carries (FU-DSC-P37), so a
  target with a control character in a label is asked and skipped only when the
  server has no address data for it, and a failing resolver aborts the
  discovery for it as for any other target. (FU-DSC-P34, FU-DSC-P52,
  FU-DSC-P55, FU-DSC-P56, FU-DOC-P92, FU-DOC-P101, FU-DOC-P102, FU-DOC-P107).
- A URI target host, a realm, a site, a host whose TXT realm is looked up and a
  host whose canonical name is looked up that hold a backslash form no DNS
  name: no question is sent for them. (FU-DSC-P46, FU-DSC-P48, FU-DSC-P53).
- A URI target host and a host to canonicalize that are the root dot or empty
  form no DNS name: no question is sent for them. (FU-DSC-P51).
- A realm, a site or a host name with an underscore label (such as
  `MY_REALM.EXAMPLE`) is looked up in DNS for SRV, URI, TXT realm and
  canonical-name discovery. v0.2.2 sent no SRV question for such a realm and
  failed the discovery with `DnsSrvLookup` for such an SRV target.
  (FU-DSC-P35).
- The endpoint failure of a URI target that forms no DNS name says that it forms
  no DNS name. (FU-DSC-P36).
- An SRV target whose label holds raw non-ASCII bytes is now looked up under
  the name the record carries (with an explicit DNS server) instead of under
  another name. (FU-DSC-P37).
- An SRV target named by an internationalized (xn--) label is kept under that
  name when the system resolver looks it up, instead of its decoded Unicode
  text, which the system resolver refuses. (FU-DSC-P42).
- The canonical host name of a host-based service principal is taken from DNS
  (the name that the address records of the host carry and, with `rdns`, the
  PTR name of its first address) or from the system hosts file only when it is
  a host name: every label holds letters, digits, hyphens and underscores and
  the first label does not start with a hyphen. A CNAME, PTR or hosts-table
  name that is no host name leaves the host as it is, where MIT takes the name
  that `getaddrinfo` and `getnameinfo` give: `glibc` gives the passed-in name
  for such a CNAME target, fails `getnameinfo` for such a PTR name, returns a
  hosts-table name whatever it is and gives the root name `.` for a CNAME
  target or a PTR name that is the root, which MIT's trailing-dot removal turns
  into the empty name, so the refusal is stricter than MIT for a hosts-table
  name and for the root. The first PTR record of a DNS answer decides the
  reverse name. The system hosts file answers before DNS is asked, as the
  `files` source of `getaddrinfo` does. This crate reads it at most once per
  call, by the first lookup that consults it (an IP literal that `rdns` does
  not look up and a name that forms no DNS name read nothing), by the byte
  classes of `glibc`, and keeps its lines in file order: a line ends at its
  first NUL or `#`, words are split by the white space of the C locale only (a
  space, a tab, a vertical tab, a form feed and a carriage return, not a
  no-break space or U+3000), and names are folded to lower case by ASCII only
  (the Kelvin sign is no `k`). The read of the file (at most 16 MiB) and its
  parse run on the blocking pool of the Tokio runtime that polls the call; the
  lookup in the parsed table and its drop still run on the polling thread (9 to
  15 ms for a file of 5 MiB and 32 to 45 ms for one of 16 MiB in a release
  build), so a large file stalls the other tasks of the worker for that long,
  not for the whole read. At most 4 reads of the file by calls polled in a
  Tokio runtime run at once in a process: a further call waits for a permit
  before it asks the pool for a thread, and a permit stays with its read until
  the read ends, also when its call is dropped while the read runs, so 4 reads
  that never end (a hosts file whose open or read blocks) make every later call
  polled in a runtime that has to read the file wait. A call whose runtime's
  blocking pool has no free thread (none of its threads is idle and it already
  runs `max_blocking_threads` of them, so that it queues the read instead of
  starting a thread) holds its permit while its read waits in the queue of that
  pool, so the calls of other runtimes can wait for that pool too, and a call
  dropped before a thread of the pool has taken its read gives its permit back
  at once, and that read is not made, but such a call leaves one empty task in
  the queue of that pool until a thread of the pool is free (about 500 bytes,
  measured in a debug build on Linux), so a caller that drops and retries calls
  while the pool stays busy grows that queue without bound. A call made through
  `Handle::block_on` on a thread of the blocking pool of the runtime that polls
  it (in a `spawn_blocking` task, for example), while every other thread of
  that pool is busy and the pool already runs `max_blocking_threads` threads,
  waits for itself: its read waits in the queue, with its permit, until another
  thread of the pool is free, and where none ever is (a pool of one thread, as
  `max_blocking_threads(1)` makes it, or one whose other threads, up to its
  `max_blocking_threads`, never end), the call never ends and holds one of the
  4 permits for ever, so 4 such calls make every later call polled in a runtime
  that has to read the file wait; a pool that runs fewer threads than its
  `max_blocking_threads` starts another thread for the read where the OS gives
  it one, and the call ends. Where the OS refuses the pool a thread while the
  pool has no thread at that moment (none started yet, or all ended after their
  keep-alive), or for a reason that is not temporary, the spawn panics; the
  call catches any panic of the spawn, that one and a panic of the runtime's
  own thread-name callback (`thread_name_fn`, called when the pool starts a
  thread), and reads the file on the polling thread, unless a thread of the
  pool has already taken the read from the queue, whose table the call then
  answers (the default panic hook still prints the message of that panic, and a
  build that aborts on a panic cannot catch it); where the pool has a thread at
  that moment, a temporary refusal panics nothing and the read waits in the
  queue of the pool until that thread is free. A call polled outside a Tokio
  runtime reads the file on the polling thread and takes no permit, and a read
  that the pool does not complete is an empty table. A shutdown of the runtime
  cancels a read that still waits in the queue of the pool, whose permit is
  then given back, and a read that has started runs to its end: dropping the
  runtime waits for it, so a read that never ends makes the drop of the runtime
  never end, `shutdown_background` returns without it, and `shutdown_timeout`
  waits for it at most for its duration; a read that outlives the return keeps
  its permit until it ends. A host that it lists is named by the first name of
  the first line that lists it and, with `rdns`, by the first name of the first
  line that lists the address of that line; an address that it lists is named,
  with `rdns`, by the first name of the first line that lists the address, not
  by a PTR question; and no DNS question is sent for either. The resolver is
  made by the first lookup that has use for it, so a call that has no use for
  the resolver builds none and cannot fail for want of one: where the system
  resolver cannot be built (on Linux, where `/etc/resolv.conf` is missing or
  lists no name server), a host that the hosts file lists, an address that it
  lists, an IP literal that `rdns` does not look up (and `::`, which is named
  by nothing) and a name that forms no DNS name are still answered, and a
  lookup that has use for the resolver, whether DNS or the resolver's own zones
  (below) answer it, ends with `Error::DnsResolverConfig`. An IPv4-mapped IPv6
  address and the IPv4 address that it maps are one address in the file, and
  for an IPv4 address a `::1` line (in any spelling of `::1`) also lists
  `127.0.0.1`, as `glibc` reads a line for the family of the query; the rule is
  one way, so a `127.0.0.1` line does not list `::1`, nor a `::1` line
  `::ffff:127.0.0.1`; an IPv4-compatible address (`::10.0.0.4`) is an address
  of its own in the file. The PTR question for an address that the file does
  not list is asked for the IPv4 address of a mapped address and of an
  IPv4-compatible one other than `::1` (`::ffff:10.0.0.1`, `::10.0.0.4`:
  `in-addr.arpa`, never `ip6.arpa`), as `glibc` asks it; `::` is named by
  nothing: no line and no question. A first name that is no host name leaves
  the host as it is, and so does a CNAME target or a PTR name of a DNS answer
  that is none. A name is a host name when no label is empty or holds a byte
  other than a letter, a digit, a hyphen or an underscore, and the first label
  does not start with a hyphen: `glibc` refuses the same DNS names
  (`res_hnok`), and it gives a hosts-table name whatever it is. A hosts-table
  name must also have no label that starts with a hyphen: it is read by the
  rule that forms the names this crate asks. Any other address is named by the
  first PTR record of the DNS answer. `getaddrinfo` and `getnameinfo` of
  `glibc` give the same names for a listed address on the stock hosts files of
  Debian, Ubuntu, RHEL, Alpine, FreeBSD, SUSE, Docker, Kubernetes, WSL and
  cloud-init and on the file of the Gentoo handbook, and for a listed host on
  all of them except the cloud-init SUSE template, which lists `localhost`
  under `127.0.0.1` and `::1`; and they compare a host written with its root
  dot (`kdc.`) as text, so that it finds no entry, as here. A host of more than
  253 bytes of text (the root dot not counted) is never looked up, and a host
  of 253 bytes written with its root dot is, as for `glibc`; the bytes are
  those of the UTF-8 text, not the characters of the host and not the wire
  bytes of its DNS name after IDNA, so a host of 95 characters (90 CJK
  characters and 5 dots: 275 bytes of text) is never looked up even when its
  DNS name is under 255 wire bytes (215 for the one measured), and a non-ASCII
  host of at most 253 bytes is looked up in its `xn--` form, for which `glibc`
  sends no question. The names differ where the file lists a host under several
  addresses: this takes the first line of the file, `glibc` sorts the addresses
  by RFC 6724 and takes the first, `::1` before `127.0.0.1` on the host
  measured, which with `rdns` can name the host by another line; a name has
  several address records: this names it by the first address of the resolver's
  answer (AAAA before A, then the order of the answer) and, with `rdns`, asks
  the PTR question of that address, `glibc` sorts the addresses by RFC 6724 (an
  address with no route last, then the longest matching prefix) and names the
  host by the first, so with `rdns` the PTR question can be about another
  address; the first line of the file starts with a byte-order mark: this reads
  it, `glibc` does not; a host name is purely numeric (`456`): `glibc` reads it
  as an address; the first name of a line is no host name (`10.0.0.13
  *.wild.example plain`, a first name that holds a backslash, a first name with
  a label that starts with a hyphen): `glibc` gives its bytes, this leaves the
  host as it is; a line lists an address without a name: `glibc` names the
  address by the empty name with `rdns`, this ignores the line; a name holds
  non-ASCII text: it is named as the resolver's name type maps it, in its
  `xn--` form or in ASCII where the mapping gives ASCII, as for the Kelvin sign
  U+212A, which gives `k`, where `glibc` gives the bytes; the host forms no DNS
  name (for example a label that starts with a hyphen): it is never looked up,
  so the file is not consulted for it; a CNAME target or a PTR name is the
  root: `glibc` gives the root name `.`, which MIT's trailing-dot removal turns
  into the empty name (`sn2princ.c:139-143`), and this leaves the host or the
  address as it is; a loopback address that the file does not list (127/8,
  `::1`, and the mapped and compatible forms of a 127/8 address) or a host that
  is `localhost` or below `.localhost` and is not listed (`localhost.`,
  `foo.localhost`) is looked up with `rdns`: the resolver's own special-use
  zones (RFC 6761) answer it from the resolver, with no packet on the network,
  whatever the file says (the resolver is still built, for a host with or
  without `rdns`, so this ends with `Error::DnsResolverConfig` where none can
  be built): the address is named `localhost` (`127.0.0.2`) and the host by the
  file's name for `::1`, the first address of the zone's answer (`localhost` on
  the Debian file, `ip6-localhost` on the Ubuntu and WSL files, the host's own
  name on a cloud-init file whose `::1` line starts with it), where `glibc`
  keeps the address or the host or asks DNS; the file cannot be read, is not
  UTF-8 or is larger than 16 MiB: this takes an empty table (a Latin-1 comment
  is enough to make a file not UTF-8, and `glibc` reads such a file), and every
  lookup goes to DNS; and the order of the sources is fixed, the file and then
  DNS: `getaddrinfo` takes it from `/etc/nsswitch.conf` (`hosts: dns` ignores
  the file), and `host.conf` and `HOSTALIASES` are not read. The DNS questions
  of `CanonicalizationPolicy::expand` (and so of `candidates` and `acquire`) go
  to the explicit DNS server of the `Tokio` transport that is passed
  (`Tokio::with_dns_server`) when one is set, and to the system's name servers
  when it is not. The resolver of the discovery of servers (URI and SRV
  records) reads the file too, without a bound, and takes an empty table when
  it cannot read it or it is not UTF-8, but only with an explicit DNS server
  (`Tokio::with_dns_server`), where it looks the targets of the records up
  through it, and not on Windows, where it reads none; no other lookup of this
  crate reads it (a TXT lookup of a realm, discovery with the system resolver).
  A one-label host gets the `qualify_shortname` suffix only when no lookup
  answered for it: a host that the hosts file lists, an answer whose name is
  refused and an IP literal are answers and are not qualified, as in MIT. An IP
  literal is what `std::net::IpAddr` parses. The numeric forms that `inet_aton`
  also accepts (`2130706433`, `0x7f000001`, `127.1`) are looked up as names,
  and an IPv6 literal with a zone (`fe80::1%eth0`) forms no DNS name and is not
  looked up. Neither is an answer, so a one-label one may be qualified and a
  numeric form does not get the reverse name of its address, where MIT's
  `getaddrinfo` answers the numeric forms, and a zone literal whose interface
  exists (`fe80::1%lo`), as numeric. (FU-DSC-P44, FU-DSC-P45, FU-DSC-P49,
  FU-DSC-P50, FU-DSC-P54, FU-DSC-P57, FU-DSC-P58, FU-DSC-P59, FU-DOC-P87,
  FU-DSC-P60, FU-DSC-P61, FU-DSC-P62, FU-DSC-P63, FU-DSC-P64, FU-DSC-P65,
  FU-DOC-P98, FU-DOC-P99, FU-DOC-P100, FU-DSC-P66, FU-DSC-P68, FU-DSC-P69,
  FU-DOC-P114, FU-DOC-P115, FU-DOC-P116, FU-DOC-P117, FU-DOC-P118, FU-DOC-P119,
  FU-DOC-P120, FU-DOC-P121, FU-DOC-P122, FU-DOC-P123, FU-DOC-P124, FU-DOC-P125,
  FU-DOC-P126, FU-DOC-P127, FU-TST-P84, FU-DOC-P128, FU-DOC-P129, FU-DOC-P130,
  FU-DOC-P131, FU-DSC-P70, FU-DOC-P144, FU-DOC-P145, FU-DOC-P143, FU-DSC-P71,
  FU-DSC-P72, FU-TST-P92, FU-DOC-P142, FU-DOC-P146, FU-TST-P91, FU-TST-P93,
  FU-DSC-P73, FU-DSC-P74, FU-DOC-P158, FU-DOC-P160, FU-DOC-P169, FU-DOC-P170,
  FU-DOC-P173, FU-DOC-P180, FU-DOC-P181).
- Password-server discovery propagates SRV lookup errors other than absence,
  so a resolver failure no longer selects the `_kerberos-adm` hosts; MIT
  swallows every SRV error there (FU-DSC-P04).
- `DnsSrvLookup::protocol` is the SRV label queried (always `Tcp` for the
  `_kerberos-adm` fallback), and an unresolvable target of that fallback
  reports the requested protocol in its endpoint failure (FU-DSC-P05).
- `Tokio::with_dns_server` refuses a value with a zone id (`[fe80::1%2]:5353`)
  with `DnsResolverConfig` (FU-DSC-P06).
- A bracketed host holds no `[` and a port is ASCII digits of a `u16`, for
  `KdcEndpoint::configured` and `Tokio::with_dns_server` alike: `[a]:+88` and
  `[[a:b]` are `InvalidKdcEndpoint`, where v0.2.2 parsed the port with
  `u16::from_str`, which takes a sign (FU-DSC-P07).
- A policy refusal of `[libdefaults]` (`allow_weak_crypto`, single DES, an
  unauthenticated `safe_checksum_type`) on the kpasswd result path is
  `Error::Crypto(Policy::RejectedFeature)` as on the AS, TGS and client
  paths; named configuration errors without a typed cause stay
  `Error::Config` (FU-KPW-P01).
- `service::TransitPolicy` holds any number of endpoint pairs (`new`,
  `and_direct`, `and_domain_x500_paths`), and `service::CapathsTransit`
  validates a decoded DOMAIN-X500-COMPRESS path against `[capaths]` or the
  hierarchy (MIT `chk_trans.c`); `Validator::from_default_keytab_name` and
  `from_default_keytab` attach it when the profile has `[capaths]`
  (FU-SVC-08).
- `ccache::selection::Selected` prints the cache name in its `Debug`, not the
  handle (FU-TST-P08).
- In the companion crate `rskrb5-ng-os`, a macOS CCAPI principal text with a
  bare `/` or `@` in the realm is malformed (`Platform::Ccapi { code: -1 }`)
  while `\/` and `\@` stay realm text (FU-MUT-P80), and a missing `API:`
  cache is `Error::CacheNotFound { name }`, not an I/O error (FU-MUT-P81).
- `rasn` and `rasn-kerberos` 0.30 reject bytes after a DER value, so a trailing
  suffix now refuses the message in these decoders, as it already did in the
  other named message decoders: `PaS4uX509User::decode_der`, the PKINIT
  `PA-PK-AS-REQ`, `PA-PK-AS-REP` and `PA-PKINIT-KX` messages, and the FAST
  replies (AS-REP, TGS-REP, KRB-ERROR, its METHOD-DATA, `PA-FX-FAST` reply and
  `KrbFastResponse`). The raw `messages::decode_der` keeps its documented
  contract and returns the first value of a longer input (FU-DEP-P02).
- `Config::resolve_realm` gives no `[domain_realm]` realm for a host that holds
  a NUL byte; the `host_realm`, `fallback_realm` and `service_realm` methods of
  `discovery::realm::HostRealmResolver` ask no module for such a host
  (`service_realm` then gives only the default realm), and `default_realm`
  refuses a local host name that holds a NUL byte with `DnsSrvLookup` when it
  asks the `dns` module, sending no question, as it refuses an empty or
  root-only local host name, one of more than 253 bytes (the root dot not
  counted), one that holds a colon and is no IPv6 address and one of only
  digits and three dots that forms no TXT name (an empty label, a label of
  more than 63 bytes, or too long with the `_kerberos.` prefix), which never
  take the global `_kerberos` record, while an IPv6 address literal and a name
  of only digits and three dots that forms a TXT name (an IPv4 address
  literal) ask no record of their own and take the global one (FU-DSC-P76,
  FU-DSC-P77, FU-DSC-P78, FU-DOC-P198, FU-DOC-P203); an `auth_to_local`
  `RULE` whose selection string holds a NUL byte gives `InvalidLocalName`
  whatever its pattern, so no later rule or localauth module maps the
  principal. MIT uses
  the text before the NUL of a host and of a selection string, and reads the
  local host name from the system itself (FU-CFG-P07, FU-DSC-P75, FU-CFG-P08).

### Lint compliance

- The crate passes the core Section 9 lint profile of the vendored Rust
  guidelines unchanged, with `clippy.toml`, `rustfmt.toml` and
  `.cargo/config.toml` (`build.warnings = "deny"`). There is no baseline, no
  `allow` attribute and no `unsafe` code; the only `expect` attributes are
  the six sanctioned forms in `docs/lint-policy.md`.
- Every feature closure (53, computed from `[features]`) passes
  `cargo clippy --all-targets -- -D warnings` and its tests, and clippy is
  clean on Windows.
- The core's non-lint rules apply to the whole tree: cancel-safety sections
  on async functions (`NOT cancel-safe` on credential-mutating ones), test
  docs, `Result`-returning tests, Drop audits and emptiness messages.
- The tests set environment variables in a child test process instead of
  through `unsafe` `set_var`; shared test helpers live under
  `tests/support/`.
- The universal Rust guidelines and the project overlay are vendored at
  `docs/rust-guidelines/` (pinned and checksummed), indexed by
  `RUST_GUIDELINES.md`.

### Fuzzing, tests and CI

- 41 `cargo fuzz` targets cover every attacker-facing parser: the thirteen
  of the review work (`kpasswd_reply`, `ccache_parse`, `keytab_parse`,
  `pac_parse`, `spnego_token`, `gss_token`, `kdc_reply`, `krb5_conf`,
  `der_oid`, `krb_messages`, `name_parse`, `http_negotiate`, `kdc_tcp_frame`)
  and 28 for the parsers of the parity work, seeded from the test fixtures; `docs/review/fuzz.md` maps each parser to its target. Ccache and
  config property tests run with `proptest`, including a ccache
  serialization round-trip.
- CI runs on floating stable: rustfmt (`nightly-2026-10-03`), strict clippy
  and the tests in each of the 53 feature closures (`closures`, held equal to
  `feature_closures.py list`: 36 core closures, each leaf flag on the default
  and on its minimal build, and all features), clippy on Windows, library-only feature sets,
  the README commands, the test suite on Linux, macOS and Windows, i686,
  rustdoc on stable and nightly, MSRV 1.100.0, `cargo semver-checks` once a
  published `rskrb5-ng` baseline exists, a publish dry run, a path-dependency
  consumer build, `cargo deny`, `cargo audit`, `cargo vet`, `cargo machete`,
  `taplo`, an offline link check with the guideline checksums, the lint gates,
  a build of every fuzz target and `cargo package`. Advisory: `geiger`, a
  floating-nightly rustdoc canary, and on schedule or dispatch the
  mutants run in 32 shards over the files cargo-mutants enumerates
  (`docs/review/mutants.md` covers the `include!`d files separately) and 300 s
  of fuzzing per target.
- Publishing needs an `N.N.N` tag on a CI-green commit of `main` and the
  owner's approval of the `release` environment (`docs/RELEASING.md`).
- The `interop` workflow runs the live interop suites in containers on every
  push to `main` and weekly: against an MIT krb5 1.22.2 realm and, in its
  `samba` job, also against two Samba AD domains (`scripts/interop/run.sh`).
  The upstream Docker MIT KDC and Active Directory integration gates run
  locally with `scripts/run-gated-integration.sh`; the upstream
  workflow-dispatch jobs aren't part of this CI, and `docs/gokrb5-parity.toml`
  records their upstream runs as historical evidence.

## [0.2.2] - 2026-10-23

Published to crates.io on 2026-10-23; the `v0.2.2` tag was created on
2026-10-07.

Patched fork of `rskrb5`, still based on upstream `clelange/rskrb5` `main` at
`6f4abc9`, adding the changes below on top of the 0.2.1 set. The upstream
references are in `PROVENANCE.md` (formerly `FORK-NOTES.md`).

- AP-REQ replay identity is canonicalized over the advisory name-type: a
  name-type-only replay of a captured AP-REQ is rejected, and the replay key
  binds the service component to the key identity that accepted the ticket
  (clelange/rskrb5 PR #20).
- The authenticator client realm is bound to the KDC-authenticated ticket
  realm, and `ValidatedApReq.client` returns the ticket-derived identity, so
  no authenticator-supplied value reaches callers (clelange/rskrb5 PR #21).
- TCP transport: the record mark and the request body are written as one
  segment, `TCP_NODELAY` is set, and the preauth retry rides the pinned stream
  that answered the first AS phase (third-party PR #19's commits, authorship
  preserved), plus a pinning extension for the `Auto` fallback (Gittingc0dez
  stacked PR #1).
- Documentation: detailed fix plans for the remaining audit findings live in
  `docs/fix-plans/` (now `docs/history/fix-plans/`, excluded from packaging).

## [0.2.1] - 2026-10-06

Patched fork of `rskrb5`, based on upstream `clelange/rskrb5` `main` at
`6f4abc9` plus the changes below - published as `rskrb5-patched` so consumers
can depend on a registry version that carries them while they wait upstream.
The upstream references are in `PROVENANCE.md` (formerly `FORK-NOTES.md`).

- Clippy lints reported by Rust 1.98 (PR #15).
- `hex` as a dev-dependency so the crate's own integration tests build
  (issue #12, PR #16).
- `PA_FX_COOKIE`, `PA_AS_FRESHNESS` and `random_nonce` exported (issue #14,
  PR #17).
- `ChangePasswordResult` and `PasswordChangeFailed` carry the result bytes as
  received (`text_raw`), instead of `String::from_utf8_lossy`; the test
  fixtures are completed (issue #2, PR #18).
- `Config`/`LibDefaults` constructors that read no environment
  (`new_without_env`, `parse_without_env`) (issue #10).
- `include`/`includedir` support in `krb5.conf`, with depth/count/byte bounds
  and named errors; cycle detection for root files and directories; the scan
  cap enforced while scanning; non-UTF-8 `.conf` names read, MIT-style
  (issue #11).
- TGS-REQ builder returns the AP-REQ bytes and the authenticator subkey
  (RFC 6113 implicit FAST armor inputs) (issue #13).
- `TCP_NODELAY` on the KDC TCP connect (the record mark and body are two
  writes; Nagle holds the body) (equivalent third-party PR #19).
