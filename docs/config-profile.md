# Profile composition, typed relations and name expansion

This page documents MIT profile composition, explicit-context credential-name
expansion, bounded readers, typed relations and diagnostics. The generated
[relation catalogue](config-relations.md) covers 43 libdefaults, 28 realm and six
section rows. No row is deferred: each relation has an effective consumer (with
its leaf Cargo feature where the catalogue names one; a build without the leaf
reports `FeatureUnavailable`) or is excluded by an owner decision (`OutOfScope`).
The catalogue is the current statement of every consumer; this page records the
composition, syntax and divergence rules and the history of the stages below.

The delivery index links the completed parts of this reference. Stage labels
identify the implementation sequence, not outstanding work. The docs tests parse
the delimited status/link rows and check their local destinations.

<!-- profile-delivery:start -->
| Part | Status |
| --- | --- |
| [A: composition](#composition) | delivered |
| [B1: expansion](#expansion) | delivered |
| [B2: readers and consumers](#readers) | delivered |
| [C1: initial typed relations](#relations-c1) | delivered |
| [C2: complete libdefaults](#relations-c2) | delivered |
| [D: realm and section relations](#relations-d) | delivered |
| [E: diagnostics](#diagnostics) | delivered |
| [F: generated catalogue](#catalogue) | delivered |
<!-- profile-delivery:end -->

<a id="composition"></a>

## Reference and lookup classification

The reference is MIT **krb5-1.22.2-final**, commit
`8570e77819563e036027e1da789d08ec9333ed4d`.
[prof_get.c:215–249](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_get.c#L215-L249)
returns only the first value for scalar lookup;
[155–194](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_get.c#L155-L194)
collects all values for multi-valued lookup. Boolean and integer getters use
the scalar lookup. A whitespace/comma-separated list inside one value is **not**
a multi-valued profile relation. This crate refuses a `[plugins]` `disable` or
`enable_only` value that is empty or holds ASCII whitespace instead of keeping
it as one name (see the divergence list).

The table below groups representative lookups; the generated catalogue lists
every typed relation and its effective consumer or owner-decision exclusion.

| Section | Relations | Lookup kind |
| --- | --- | --- |
| libdefaults | allow_rc4, allow_des3, allow_weak_crypto, canonicalize, dns_canonicalize_hostname, dns_lookup_kdc, dns_lookup_realm, forwardable, ignore_acceptor_hostname, k5login_authoritative, noaddresses (alias no_addresses), proxiable, rdns, verify_ap_req_nofail | Boolean; first value |
| libdefaults | ccache_type, clockskew, default_ccache_name, default_client_keytab_name, default_keytab_name, default_realm, k5login_directory, kdc_default_options, kdc_timesync, realm_try_domains, renew_lifetime, safe_checksum_type, ticket_lifetime, udp_preference_limit | Single; first value |
| libdefaults | default_tgs_enctypes, default_tkt_enctypes, permitted_enctypes, extra_addresses, preferred_preauth_types | Delimited list inside a single value; first relation |
| realms / realm | kdc, kpasswd_server, master_kdc, admin_server | Repeated list; accumulate in source order |
| realms / realm | default_domain | Single; first value (legacy parse-only field) |
| domain_realm | each mapping key | Single; first value; the host name is folded to lower case, a key with an upper-case letter is an unknown relation |

`admin_server` is multi-valued for **libkrb5 location and kpasswd fallback**:
[locate_kdc.c:273–296,538–576](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/os/locate_kdc.c#L273-L296),
[changepw.c:60–89](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/os/changepw.c#L60-L89).
The separate kadm5 consumer selects a single string: the kadm5 client
(`kadm5::admin_server`, features `spnego` and `tokio`) takes the first value, `host`, `host:port` or
`[address]:port`, with port 749 when none is given. The port is ASCII digits of a `u16`, as in
every other endpoint relation; the kadm5 client also refuses port 0: a sign, a blank or port 0
makes the entry `BadAdminServer`.

Typed decoding preserves the distinction: `auth_to_local`, capaths
intermediates, plugin `disable`/`enable_only`/`module`, and endpoint
`primary_kdc` are multi-valued. Other libdefaults list syntax (for example
`spake_preauth_groups`) is contained in a scalar relation. Unknown paths are
retained during composition and reported by the diagnostic classifier. Typed
decoding hands each relation to the consumer the catalogue names.

## Sources, finals and syntax

Files in `KRB5_CONFIG` compose in platform path-list order (colon on Unix). A
directory entry uses the same filter as `includedir`: ASCII alphanumerics, `-`,
`_`, or a non-dot name ending `.conf`. Sorting is bytewise. An entry that is a
directory (or a symlink to one) is skipped, as in MIT, and does not count
against the include file limit (v0.2.2: `IncludeFile` for a directory,
`IncludeCycle` for a symlink to a directory already being read). The same filter
applies to a directory passed to `Config::load` or `Config::load_paths` (v0.2.2:
an `Io` error); one that cannot be listed is `IncludeDir` (v0.2.2: `Io`).
Includes execute at their directive site, even inside a subsection (v0.2.2 ran a
directive only outside a subsection), with fresh syntax state and the shared
profile tree; the parent resumes its original state (v0.2.2 continued in the
section where the included text ended). A relative `include` or `includedir`
path is used as written and resolved against the process working directory, as
MIT does (`fopen` on the token) and v0.2.2 did, also inside an included file: it
is not rebased on the including file's directory. Every source, whether an
included file or a file of a path list, starts outside every section, so a
relation before its first section header is an `InvalidLine` (v0.2.2 read such
lines into the section that was open at the `include` or at the end of the
previous file; MIT ignores them). A file of a path list that another file of the
list includes is read twice (v0.2.2: `IncludeCycle`). See
[prof_parse.c:214–256](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_parse.c#L214-L256).

`[section]*`, `subsection* = {`, `}*`, and `relation* = value` prevent later
contributions to the marked scope, within the file and across files. Earlier
values remain; a final value does not replace them. The defining block still
contributes its own values. See
[prof_parse.c:92–210](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_parse.c#L92-L210)
and [prof_tree.c:208–249](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_tree.c#L208-L249).

Comments begin with `#` or `;` after optional leading whitespace. The gokrb5
extension also recognizes them after C-locale ASCII whitespace outside quotes;
Unicode space before `#` or `;` is value data. `RULE:[2:$1;$2]` survives
unchanged. v0.2.2 cut a line at the first `#` or `;` anywhere in it, so
`default_realm = A#B` was `A`; it is `A#B` here. Quoted values support escaped
quotes, backslashes, newline, tab and backspace. Braces are structural only in a
subsection assignment or closing-brace line, not arbitrary value text. As in MIT
([prof_parse.c:177](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_parse.c#L177)),
`{` opens a subsection only when it is the whole value, blanks aside; unlike
MIT, a comment after blanks is allowed too (`A = { # c` opens one; MIT reads the
plain value `{ # c`). `{}`, `{ kdc = k }` and `{#` are plain values.

Unquoted assignment padding is removed, but only ASCII whitespace (space, tab,
CR, LF, VT, FF) counts as padding; Unicode space characters at the edges of a
value are value data.

### Deliberate divergences and bounds

- Missing or unreadable explicitly named `KRB5_CONFIG` entries are errors; MIT
  skips them. A leading `~/` in an entry is not expanded: the entry is used as
  written, relative to the working directory, where MIT replaces it with the
  home directory
  ([prof_file.c:188–207](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_file.c#L188-L207)).
- The environment variables that the functions with an `# Ambient input`
  rustdoc section read (`KRB5_CONFIG`, `KRB5CCNAME`, `KRB5_KTNAME`,
  `KRB5_CLIENT_KTNAME`, `KRB5_TRACE`, `KRB5RCACHENAME`, `KRB5RCACHETYPE`,
  `KRB5RCACHEDIR`, `TMPDIR` and `HOME` on Unix, `LOCALAPPDATA` elsewhere; not
  the Windows-only `TEMP` and `APPDATA`) are ignored in a process that the
  secure-environment decision of `docs/security-policy.md` restricts (Linux:
  `AT_SECURE`; other Unix: differing real and effective ids), as MIT 1.22.2
  ignores them through `secure_getenv`
  ([init_os_ctx.c:300](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/os/init_os_ctx.c#L300),
  [ccdefname.c:303](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/os/ccdefname.c#L303),
  [ktdefname.c:45,66](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/os/ktdefname.c#L45-L66),
  [expand_path.c:283](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/os/expand_path.c#L283)).
  Such programs use the explicit constructors (`Config::load_paths`,
  `CCache::load_name`, `Keytab::load_name`, a literal name).
  `LibDefaults::from_env` no longer reads `HOME` for `k5login_directory`, which
  MIT never reads from the environment: it uses the home directory of the target
  user's passwd entry
  ([localauth_k5login.c:106](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/os/localauth_k5login.c#L106)),
  and the `localauth` leaf takes that home from the caller's `AccountResolver`. Windows
  has no set-uid or set-gid processes: MIT gets `%{TEMP}` and `%{APPDATA}` from
  `GetTempPath` and `SHGetFolderPath`
  ([expand_path.c:60](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/os/expand_path.c#L60),
  [:242](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/os/expand_path.c#L242)),
  where this crate reads the `TEMP` and `APPDATA` variables.
- Section headers and relation names are case-sensitive, as in MIT
  ([prof_tree.c:588,615](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_tree.c#L588-L615)
  compare them with `strcmp`); v0.2.2 folded the `[libdefaults]`, `[realms]` and
  `[domain_realm]` names. A wrongly cased header (`[Realms]`, `[Plugins]`) is an
  unknown section and a wrongly cased relation an unknown relation, named as
  written: a diagnostic in compatible mode, an error in strict mode. A
  `[domain_realm]` key with an upper-case letter is an unknown relation, since
  MIT folds the host name before it compares. The divergence: an enabled
  removed-protocol selector and a `module` relation outside `[plugins]` are
  refused whatever their case, where MIT ignores a name it does not know.
- Leading whitespace before a directive is accepted. No dynamic module code is
  loaded.
- One text rule reads every server entry of `kdc`, `kpasswd_server`,
  `master_kdc`, `primary_kdc` and `admin_server`, and the host of a DNS URI
  record target; MIT reads an entry with `k5_parse_host_string`
  ([parse_host_string.c:69-124](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/krb/parse_host_string.c#L69-L124)).
  White space at the edges of an entry, Unicode white space included, is removed
  by every reader, although the profile itself keeps Unicode space as value data.
  A bare IPv6 address (`::1`, `fe80::1%eth0`, one non-empty zone name) is accepted
  by the endpoint readers and refused by the URI-record reader and by
  `kadm5::admin_server`, which also refuses a port of 0 (MIT's `atoi` takes it);
  MIT refuses the bare address, because a leading colon is an error and the host
  ends at the first colon. An
  empty or repeated zone is refused. A host with a blank or an ASCII control character
  inside it, a bracketed host that starts with Unicode white space, a signed or
  blank-padded port, text after `]`, an unclosed `[`, bracket text that is not a
  host name or an IPv6 address and a port that is not ASCII digits of a `u16` are
  refused where MIT accepts or misreads them (`kdc.example.com :88` is that host
  on the default port in MIT, `strtoul` takes `+88` and ` 88`, and `[<U+00A0>host]`
  is the host `<U+00A0>host` in MIT, where here a host that starts with white
  space is padding that the edge trimming of an entry would remove). An unbracketed IPv6 address followed by a port
  (`fe80::1%eth0:88`) is refused, as MIT refuses it.
- The unquoted value-suffix `value*` final form is a gokrb5 extension. It
  applies to every relation except the rule-language `auth_to_local` and
  `pkinit_cert_match` values, and the `*` is dropped from the value. v0.2.2
  honoured it only in the `kdc`, `admin_server`, `master_kdc` and
  `kpasswd_server` lists and kept the `*` in other values, so
  `default_realm = X*` was `X*` there and is `X` here.
- Non-comment content before the first section header, a BOM line and a stray
  line such as `garbage line` included, is an `InvalidLine`. MIT ignores every
  line before the first line that starts with `[`
  ([prof_parse.c:326](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_parse.c#L326)),
  so it silently loses the first section of a file that starts with a BOM.
  `tests/config/mutation_profile.rs`
  (`profile_syntax_rejects_malformed_components`) pins the rejection.
- A relation with an empty name is an `InvalidLine`, including `* = A` once the
  final marker is removed. MIT rejects a line that starts with `=` but accepts
  `* = A` as an unmatchable node with an empty name
  ([prof_parse.c:152](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_parse.c#L152),
  [203](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_parse.c#L203));
  this crate's data model cannot represent an empty name.
- An empty assignment (`name =`) with no `{` on the next structural line is an
  empty value in `[libdefaults]`, `[domain_realm]`, `[logging]`,
  `[kdcdefaults]`, `[dbmodules]` and an unknown section, in Compatible and
  Strict mode alike (Strict still refuses the server-only and unknown
  sections); the result is the one of `name = ""`. Two consequences:
  `[libdefaults] default_realm =` sets an empty default realm, and
  `[domain_realm] .example.test =` maps that domain to the empty realm, so
  `Config::resolve_realm` and `Config::realm_for_host` return `Some("")` for
  the hosts under it. MIT rejects `name =` when a line other than `{` follows,
  in every section (`PROF_MISSING_OBRACE`,
  [prof_parse.c:174–176](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_parse.c#L174-L176),
  [331–334](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_parse.c#L331-L334)).
  In `[realms]`, `[appdefaults]`, `[plugins]` and `[capaths]` the crate rejects
  it too, as an `InvalidLine` or, at the end of a file, an
  `InvalidRealmsSection`.
- An unclosed subsection at the end of a file is an `InvalidRealmsSection` in
  every section; MIT accepts it because `profile_parse_file` never checks the
  group level
  ([prof_parse.c:418–436](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_parse.c#L418-L436)).
- `include` and `includedir` arguments lose ASCII padding at both ends; MIT
  removes only leading blanks and a trailing CR or LF, so it keeps trailing
  spaces and tabs in the file name.
- A closing quote may be followed only by C-locale ASCII whitespace; MIT
  ignores everything after the closing quote.
- A file with any byte that is not UTF-8 is refused as a whole, with kind
  `InvalidData`: `File` for a top-level file, `IncludeFile` for an included file
  and `Io` for `from_reader`; MIT reads bytes. v0.2.2 had the same restriction
  (its top-level error was `Io`).
- Total source bytes, including caller text and root files: **4 MiB** (v0.2.2: 1
  MiB, counted over included files only, so a root of any size was read). Every
  filesystem read stops at remaining budget plus one byte.
- Total files, including repeated reads and root files: **256** (the v0.2.2
  limit was 64 included files).
- Include depth: **8 edges**, with root depth zero. Subsection nesting is also
  capped at eight to bound path allocations. Excess uses `IncludeTooDeep`.
- Typed limits: `IncludeTooDeep`, `IncludeTooMany`, `IncludeTooLarge`.
  Canonical active-chain cycles use `IncludeCycle`; re-reading a completed
  source is not a cycle. An unclosed subsection is an error in every section,
  unknown ones included, and always reports `InvalidRealmsSection`.
- A `[plugins]` `disable` or `enable_only` value that is empty or holds ASCII
  whitespace (`"a b"`, `""`) is an `InvalidLine`; MIT compares each value with
  `strcmp` as one module name
  ([plugin.c:179–186](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/krb/plugin.c#L179-L186)),
  loads the file and disables nothing for such a value. A comma form is one
  name, as in MIT. `capath_and_plugin_names_use_c_locale` in
  `tests/config/value_whitespace_sites.rs` pins the rule; the `[capaths]` realm
  tokens follow it, and a token emptied by a final marker (`B = *`) is an
  `InvalidLine` as well. v0.2.2 skipped both sections.
- v0.2.2 read relations only in `[libdefaults]`, `[realms]` and
  `[domain_realm]`; every other section is parsed, so a line there that is not
  a relation, brace or comment is an `InvalidLine` (MIT rejects a line without
  `=` too,
  [prof_parse.c:150–151](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_parse.c#L150-L151)).
- Permanent protocol rejection checks run before discarded relations can hide
  forbidden protocol selections. They cover every relation of every section
  except `[domain_realm]` and the `auth_to_local_names` entries, `[login]` and
  `[appdefaults]` included, although MIT's library reads no `[login]` section
  (the removed `login.krb5` application read it through MIT 1.7, and its
  `krb4_*` keys through MIT 1.6); an enabled `krb4_*` key counts whatever its
  value is (`krb4_config` and `krb4_realms` are paths and are rejected as well).
  A `krb4_*`, `v4_*`, `pkinit_*`, `flag_rsa_protocol`, `kpasswd_unprotected` or
  `kpasswd_cleartext` selector is not rejected when its value is false (`0`,
  `no`, `off`, ...); `pkinit_key_exchange` and `pkinit_kex` are rejected for
  `rsa`, `rsa-only`, `key-transport` and `dh-less`, not for `dh` or `ecdh`;
  `kpasswd_protocol` and `kpasswd_version` are rejected unless the value is
  `protected`, `rfc3244` or a supported version number. An empty value opens a
  pending subsection in `[realms]`, `[appdefaults]`, `[plugins]` and
  `[capaths]`, as in MIT, so `krb4_convert =` there is a `Policy` error where
  MIT reports a missing `{`. In `[libdefaults]` the empty value counts as
  disabled; so it does in `[logging]`, `[kdcdefaults]`, `[dbmodules]` and, for
  example, `[login]` in Compatible mode (Strict refuses those sections whatever
  their relations). `[domain_realm]` has no selector check.

## Independent expected values

`tests/fixtures/profile/mit-sample.conf` copies the sample stanzas from
[krb5_conf.rst:1237–1256](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/doc/admin/conf_files/krb5_conf.rst#L1237-L1256).
`mit_documentation_sample_matches_expected_values` checks `ATHENA.MIT.EDU`,
DNS booleans, three ordered Athena KDCs and two ordered example KDCs against
that sample and the scalar/list getters cited above. Port 88 is the crate's
existing endpoint normalization. This is a source-derived differential fixture,
not a claim that a live MIT process was executed.

The `resolve_realm_applies_bare_domain_tags_to_subdomains` fixture is
MIT's three-tag example at
[krb5_conf.rst:585–603](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/doc/admin/conf_files/krb5_conf.rst#L585-L603):
`crash.mit.edu` and hosts below `.dev.mit.edu` map to `TEST.ATHENA.MIT.EDU`,
while `dev.mit.edu` and `mit.edu` map to `ATHENA.MIT.EDU`.

Composition and boundary tests live in `tests/config/profile*.rs`; the original
config tests remain, with deliberately changed expectations recorded in the
follow-up register and task evidence.

<a id="expansion"></a>
## Explicit-context name expansion (B1)

`config::parameters::expand(template, &ExpansionContext)` is pure: it reads no
environment, files or process identity. `DefaultName::{Ccache, Keytab,
ClientKeytab}.expand(&config.libdefaults, &context)` selects the first-wins
template for `default_ccache_name`, `default_keytab_name` or
`default_client_keytab_name`, then applies that same expander. Parsing still
preserves templates and does not discover facts or resolve names implicitly.
Expansion errors are raised when a name is resolved, not by ordinary parsing.

The contract follows MIT's
[parameter table](https://web.mit.edu/kerberos/krb5-1.22/doc/admin/conf_files/krb5_conf.html#parameter-expansion)
and the pinned
[1.22.2 scanner](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/os/expand_path.c).

| Parameter | Explicit context fact |
| --- | --- |
| `TEMP` | Temporary directory |
| `uid`, `euid` | Real/effective `u32` identities, Linux only |
| `USERID` | Real UID on Linux; supplied SID on Windows |
| `username` | Username of the effective identity, not `USER`/`USERNAME` text |
| `null` | Empty string, without a context field |
| `LIBDIR`, `BINDIR`, `SBINDIR` | Installation directories supplied by the embedding application |
| `USERCONFIGDIR`, `USERCONFIG` | Per-user MIT configuration directory |
| `APPDATA` | Roaming application data directory |

`USERCONFIGDIR` is the plan's spelling, supported as an explicit extension:
MIT documents `USERCONFIG`. The Windows directory facts and username may be
provided explicitly on any host; this is not Windows shell-folder or account
discovery. No installation prefix, SID, username or home-derived directory is
invented. Missing facts return `parameters::Failure::Unavailable`; unrecognized
names return `UnknownToken`, and an unterminated `%{` returns
`UnterminatedToken`. Exact names are required: MIT's incidental prefix matching
is deliberately not copied.

`%%` remains two percent signs; it is not an escape. `%%{TEMP}` produces one
literal percent followed by the replacement. Inserted values, including `%{uid}`,
unknown tokens and bare `%{`, remain literal and are never recursively expanded.
Caller facts retain their path separators, rather than MIT Windows' final slash
conversion. The result is resolved data: use literal-path APIs (`Keytab::load`,
`CCache::load`) after handling any store prefix, not token-expanding name APIs.
The name loaders read the Linux procfs UID/eUID and use the
consumer integration described below.

`tests/config/expansion.rs` covers each token, platform identity policy,
missing facts, exact-name errors, malformed tokens, literal percent signs,
nonrecursive Unicode replacements and resolution of all three profile names.

<a id="readers"></a>
## Reader adapters and dynamic providers (B2)

GO-config-1 names gokrb5 `Load`, `NewFromString`, `NewFromReader`,
`NewFromScanner`, `New` and `JSON`. Their Rust equivalents are respectively
`Config::load`/`from_path`, `parse`/`from_string`, `from_reader` (also accepts
`BufRead`), `new`, and `json`. No Go scanner object or redundant Rust scanner
constructor is required. The existing parity manifest has an area-level
`config` row, not a prescribed Rust constructor-name list.

`from_reader` reads at most **4 MiB plus one sentinel byte**, rejects oversize
input with `IncludeTooLarge`, rejects invalid UTF-8 with `Config::Io` carrying
`InvalidData`, and retains reader I/O causes. Successful bytes enter the same
include-aware composition as `parse`. Root and included bytes share the 4 MiB
budget (v0.2.2: 1 MiB, counted over included files only); a relative include
path resolves against the process working directory, as in v0.2.2 (a reader has
no base directory of its own), with the depth limit (8) and cycle check
unchanged and a file limit of 256 (v0.2.2: 64).

`module MODULEPATH:RESIDUAL` and `module = ...` relations are rejected with
`Config::UnsupportedDynamicModule` in Compatible and Strict modes. This also
applies in `[plugins]` (there only for the exact lowercase `module`: `MODULE` is
an unknown relation, as MIT never reads it), nested or ignored sections,
finalized/discarded scopes, and included sources. No dynamic code is loaded.
`Config::parse` and the other profile entry points therefore resolve no module.
`extensions::Registry::parse_config` resolves a `module <id>:<path>` relation
or directive to a registered provider of that interface and ignores the path;
any other module stays `UnsupportedDynamicModule`.

## Effective default-name consumers (B2)

Configured names now pass through `DefaultName::expand` with explicit facts
built by the credential-discovery adapter, outside profile parsing:

- Tokio ccache default load, save and update (both configured-only and
  environment-override variants), including Negotiate/blocking delegates.
- Tokio configured/default client keytab.
- Service validator and HTTP layer/service configured/default server keytab.

The name environment variables retain precedence. Their explicit values use the
UID-token expansion of the migration guide ("Credential filename identity
tokens"), not profile-template semantics. Expanded
profile values flow into literal-name/path handling without a second scan;
`DIR:` saves retain primary-file publication. The child-process regression
`ambient_templates_are_expanded_once` loads real credentials from a directory
whose substituted value itself contains `%{uid}`.

The adapter reads only requested facts: Linux real/effective IDs from the
procfs reader (`/proc/self/status`); `TMPDIR` (fallback `/tmp`) for non-Windows
TEMP;
Windows `TEMP` and `APPDATA`, with `USERCONFIG[DIR]` derived as
`APPDATA\\MIT\\Kerberos5`. A value that is not Unicode is an error that names the
variable it was read from (`TMPDIR`, `TEMP` or `APPDATA`). The Windows environment
mapping is an explicit limitation, not a claim of native shell-folder lookup.
The three new environment reads are pinned by exact path/owner in
`ambient_guard`; transitive public consumers document them and literal-input
alternatives. Configured-name loaders avoid the name-override environment but
are not environment-free when their templates request these facts.

All three default-name relations have consumers. Ambient effective-username,
Windows SID and installation-directory discovery is unavailable under the
current no-unsafe/no-new-dependency implementation; such tokens fail typed
`Unavailable` instead of silently selecting a wrong credential. Applications
can supply those facts through the pure API and use explicit literal paths.
Dynamic-module refusal is delivered alongside composition and decoding.

<a id="relations-c1"></a>
## C1: initial typed libdefaults relations

The first group of typed public `LibDefaults` fields covers the 22 values from
`allow_des3` through `ignore_acceptor_hostname`; C2 completes the 43-relation
catalogue. `hostname::Canonicalization` preserves
`Never`, `Always`, and `Fallback`; boolean serde representations remain
compatible, with the additional string `"fallback"`. The boolean `LibDefaults`
builders take `Toggle`; convert a `bool` with `Toggle::from_bool`. New fields
are `default_rcache_name`, `dns_uri_lookup`,
`enforce_ok_as_delegate`, and `err_fmt`.

`src/config/libdefaults/relations.rs::RELATIONS` is the machine-readable source
for the generated catalogue. Its 43 literal rows contain six columns: relation,
value kind, MIT default, consumer symbol or `out of scope: <decision>`,
fail-closed rationale, and named test. The initial group's tests are in `tests/config/relations_c1.rs`.
Every libdefaults relation is a **scalar lookup**; list tokens are inside that
first value. The generated catalogue is checked by the delivered step-F checker.

The production classifier reads the same table after complete decoding and
enctype resolution. `Config::diagnostics()` exposes its `FeatureUnavailable` and
`OutOfScope` diagnostics alongside the enctype diagnostics, and Strict mode
rejects every diagnostic. The relations that this stage first typed are
effective: `default_rcache_name` names the replay store
(`replay::RcacheName::default_for`), `extra_addresses` are the request addresses
when `noaddresses=false`, and `noaddresses=false` without `extra_addresses` fails
a request with `error::Client::NoRequestAddresses` instead of issuing an
addressless ticket. With `noaddresses=true` the addresses are ignored.

DNS hostname canonicalization, TXT and URI discovery, delegation policy,
acceptor-name relaxation, error formatting and cache-format selection each have
the consumer named in the catalogue. AS canonicalization is suppressed on an
unarmored AS request to preserve the authenticated identity (v0.2.2 set the
option on unarmored AS requests); under FAST the armored request asks for it and
a changed client is accepted only from `KrbFastFinished`; TGS options consume
the flag.

Existing consumers now apply `forwardable` to AS and TGS request bits; false
clears a conflicting raw KDC-options bit. `Config::realm_for_host` selects a
domain mapping before `default_realm`, and the high-level service-realm lookup
uses it before its existing client-realm fallback. Explicit service realms
retain precedence. Clockskew reaches reply-validation and acceptor
options; enctype expressions are consumed by the runtime encryption policy and
default-name loaders by the credential-name expansion.

### MIT references and deliberate grammar differences

- [1.22 krb5.conf relation defaults](https://web.mit.edu/kerberos/krb5-1.22/doc/admin/conf_files/krb5_conf.html#libdefaults).
  Build-time `DEFCCNAME`, `DEFCKTNAME`, `DEFKTNAME` are not universal paths.
  This crate uses its B2 defaults. DNS KDC lookup defaults false here rather
  than MIT's true in DNS-enabled builds, and so does DNS URI discovery
  (`dns_uri_lookup`, which only applies under `dns_lookup_kdc`). The replay-name
  relation is unset in the profile and `replay::RcacheName::default_for` then
  selects `dfl:`, as MIT does.
- [prof_get.c](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/util/profile/prof_get.c):
  booleans include `on`, `off`, `nil`; historical `f` remains a gokrb5 extension.
  `ccache_type` is signed decimal i32, not a four-value parsing enum.
- [x-deltat.y:143–171](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/krb/x-deltat.y#L143-L171):
  C1 clockskew accepts seconds, ordered `d/h/m/s` terms, `h:m[:s]`, and
  `d-h:m:s`. Signed components are accepted when their checked i32 total is
  nonnegative. Colon fields after the first have at most two digits; duplicate
  or reordered units, concatenated whitespace-separated digits, overflow and
  trailing garbage are errors. Negative tolerances fail closed. MIT's context
  initializer actually reads clockskew as integer seconds: time syntax here is
  the requested extension. Unlike MIT's lexer, unknown trailing characters
  are not treated as end-of-input. Other duration relations use the same
  bounded interval parser described in C2 below.
- [localaddr.c](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/os/localaddr.c):
  address lists accept commas and ASCII whitespace. This crate deliberately
  rejects malformed address tokens instead of silently narrowing the list.

Parse diagnostics are excluded from serde. The serde round-trip regression
compares all serialized fields and explicitly pins that diagnostic exclusion.
The malformed-address regression expects `InvalidAddress` for a bad token
(v0.2.2 dropped it silently); a valid fixture keeps the address-order assertions
of the v0.2.2 test, with lower-case names.

<a id="relations-c2"></a>
## C2: complete 43-relation libdefaults catalogue

`RELATIONS` has **43 rows**, with six columns and one
production classifier. `relations_match_todo_15_item_2` compares its ordered
names and count with an independent literal checklist of the relations that
the test keeps apart from the table. `tests/config/relations_c2.rs` provides one named table-driven test
per additional relation. Realm/section decoding and generated documentation are
also delivered, as described below.

MIT defaults and relation types are sourced from the pinned
[1.22.2 krb5.conf documentation, lines 274–420](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/doc/admin/conf_files/krb5_conf.rst#L274-L420).
The table records each default explicitly. `k5login_authoritative` now defaults
true, matching MIT. With the `localauth` leaf both relations are effective
(`localauth::LocalAuthorizer::from_config`); without it they are
`FeatureUnavailable` diagnostics and nothing authorizes a login.

New typed public fields preserve KCM service/socket names, the plugin
directory template, optional shortname suffix, total request duration, SPAKE
group names, and channel-binding-aware signaling. Empty shortname suffix is
distinct from unset. SPAKE words are case-insensitive and canonicalized to
`edwards25519`, `P-256`, `P-384`, `P-521`; empty lists remain empty. Unknown
names fail instead of MIT's trace-and-skip behavior. The KCM names, the
shortname suffix and the SPAKE groups reach the consumers the catalogue names
(`kcm::Store::from_libdefaults`, the host-name policy, and the `spake` leaf).
`plugin_base_dir` stays an inert template: nothing expands it, discovers a module
or loads code (`OutOfScope`, owner decision D1/D3).

These rules apply in both modes:

- `noaddresses=false` (including `no_addresses`) binds the requests to
  `extra_addresses` and fails closed with `error::Client::NoRequestAddresses`
  when none is configured; interface addresses are not enumerated. Parsing
  accepts the setting.
- `request_timeout` is a total budget per KDC or password-change request over
  DNS lookups, connects, endpoint retries and the wait for the reply; `0` is no
  budget. A password-change request whose budget ends after it was sent has an
  unknown outcome.
- `verify_ap_req_nofail` is read by `client::Tokio::verify_init_creds`: unset or
  true, a keytab without a host key is an error; false skips the verification
  then; an invalid proof always fails.
- `client_aware_channel_bindings=true` adds the MS-KILE
  `KERB_AP_OPTIONS_CBT` authorization data of a GSS initiator, so an acceptor
  with channel bindings refuses a token without matching ones.

In Strict mode every diagnostic is an error. `rdns`, `realm_try_domains`,
`kdc_timesync`, `qualify_shortname`, the KCM names and the SPAKE groups act
through their catalogue consumers. SPAKE group and preauth preference lists are
not requirements to use a mechanism. `preferred_preauth_types` orders the KDC's
offers (v0.2.2 had no diagnostics); the draft-9 IDs 14/15 are removed from the
default (v0.2.2: `[17, 16, 15, 14]`) and diagnosed individually.
`permitted_enctypes` is an effective cryptographic policy (the runtime encryption policy).

`proxiable` now reaches both AS/TGS option consumers and the encoded AS request;
false clears a conflicting raw option bit, as for C1 forwardable. Existing
ticket/renewable lifetime consumers now receive the bounded MIT interval
parser used by C1 clockskew. Negative totals, overflow, malformed unit order,
and trailing garbage fail closed; zero renewable lifetime remains disabled.

[MIT init_ctx.c:265–270](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/krb/init_ctx.c#L265-L270)
uses the decimal signed-integer profile getter for `kdc_default_options` and
`kdc_timesync`. Bare option numbers now mean decimal; explicit `0x`/`0X`
bitmasks remain a documented extension. Signed values preserve their 32-bit
bit pattern. `kdc_timesync` accepts signed integers like the implementation
(nonzero means enabled), despite the documentation recommending 0 or 1.
Profile scalar first-wins applies (v0.2.2: the last value won), rather than
claiming the old
documentation's XOR wording describes the current getter.

[sendto_kdc.c:474–494](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/os/sendto_kdc.c#L474-L494)
defines effective Auto transport UDP preference: negative uses default 1465
(v0.2.2: never UDP first), large values cap at 32700 (v0.2.2: no cap), and
request size equal to the limit uses UDP first (as in v0.2.2, which never went
UDP first at limit 1; a request of at most one byte now does). It governs KDC
requests to a realm only: a KDC request to an explicit address is UDP first
whatever the limit, and `Auto` for a password change is TCP first and ignores
it (v0.2.2 applied it to a password change for a realm). Explicit TCP/UDP still
bypass Auto selection.
Table-driven lib tests exercise this actual consumer, including limit 1 and cap
boundaries.

Three old fixture tests used `noaddresses=false`: each now asserts that the
original input parses with `no_addresses` disabled (an exchange built from it
needs `extra_addresses`), then checks its existing loading, realm, and
serialization behavior with an explicitly addressless copy. This is a deliberate
policy change, not silently weakening those fixtures. The follow-up register
records the behavior changes and their proofs.

<a id="relations-d"></a>
## D: typed realm and other profile sections

`REALM_RELATIONS` has **28 rows**: all 13 relations in the krb5.conf realms
section, nine client PKINIT relations, four additional KDC PKINIT names shared
by realm profiles, and two retained draft-9 rejection names. Each row has the
same six columns as `RELATIONS` (43 rows). `SECTION_RELATIONS` has six
rows: domain_realm, capaths, appdefaults, disable, enable_only, module.
`realm_and_section_catalogues_are_complete` verifies the exact independent
name lists. Every row has a named table-driven test.

References are pinned to **krb5-1.22.2-final**:

- [Realm relations](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/doc/admin/conf_files/krb5_conf.rst#L424-L577).
- [Client PKINIT options](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/doc/admin/conf_files/krb5_conf.rst#L967-L1203).
- [KDC PKINIT names/defaults](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/doc/admin/conf_files/kdc_conf.rst#L766-L856).
- [Application lookup implementation](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/src/lib/krb5/krb/appdefault.c#L38-L138).
- [Capaths/appdefaults/plugins examples and order](https://github.com/krb5/krb5/blob/krb5-1.22.2-final/doc/admin/conf_files/krb5_conf.rst#L614-L779).

### Realm values and classification

`Realm::relations` exposes typed `section_values::Value` variants: Boolean,
Text, List, Choice, Locations. Locations distinguish FILE, DIR, ENV, PKCS12,
and PKCS11 references; the latter two are identity-only. No files, environment
variables, native modules, certificates or credentials are loaded. PKINIT EKU
and DH choices are case-insensitive finite vocabularies. Unknown choices are
errors, not MIT's fallback-to-default behavior. The documented DH choices are
accepted; MIT's additional numeric rounding/prefix parsing is not copied.

Repeated endpoints, authorization rules, certificate rules, trust locations,
identities and hostnames retain source order. Scalars select their first value.
`primary_kdc` metadata takes precedence over the legacy master list; the primary
retry after a replica's failure is made by the password and keytab login
functions of `client::transport::Tokio`. KDC and kpasswd endpoint consumers keep their
`host[:port]` syntax and the admin-server port-464 fallback, except that bare
IPv6 literals keep their full address and an IPv6 `admin_server` yields
`[addr]:464` (v0.2.2 cut `[::1]:749` to `[:464`; see CHANGELOG [0.3.0],
"Transport, DNS, IPv6, SRV and kpasswd retry"). An `https://` entry of `kdc`,
`primary_kdc`, `kpasswd_server` or an `admin_server` used as the kpasswd
fallback is an MS-KKDCP proxy URL (`transport::proxy::Url`); a UDP-only request
skips it, and `kadm5::admin_server` refuses it. Unix-socket entries are not
supported.

`disable_encrypted_timestamp=true` is accepted in both modes without a
diagnostic and takes effect in the exchange: the client never sends an
encrypted timestamp, not even optimistically, and a request that would carry
one is refused with `EncryptedTimestampDisabled`. The client-side PKINIT trust,
EKU, CRL, hostname and identity relations are effective with the `pkinit` leaf
and `FeatureUnavailable` diagnostics without it; the KDC-side PKINIT relations
(`pkinit_identity`, `pkinit_allow_upn`, `pkinit_indicator`,
`pkinit_require_freshness`) are `OutOfScope` diagnostics (D1). Authorization
rules and names are effective with the `localauth` leaf; without it they are
`FeatureUnavailable` diagnostics, because no local-login grant is performed.
An admitted `auth_to_local_names` subsection emits one such diagnostic without
the leaf, including an explicit empty map, and none with it; omission and
discarded later scopes emit none.
V4 and enabled draft-9 selectors keep todo-14's permanent typed rejection.
Every diagnostic becomes an error in Strict mode.

Rule languages are retained as strings in typed lists. `auth_to_local`
checks its DEFAULT/RULE discriminator; certificate matching checks the initial
MIT component discriminator. The `localauth` leaf compiles every `auth_to_local`
rule with the linear-time `regex` engine when the mapper is built, and
the `pkinit` leaf matches `pkinit_cert_match` rules on a bounded linear-time
engine with MIT's `pkinit_matching.c` semantics
(`ConfiguredIdentities::from_config`): a malformed rule is a typed error, never
skipped. Without the leaf the rules stay unread strings. Rule-valued relations preserve trailing
`*` as regex syntax instead of treating it as the legacy value-final extension;
MIT's `tag*` final marker is supported (v0.2.2 treated `A*` as part of a realm
name and ignored `key* = value`).

### Application, graph and plugin APIs

`Config::appdefault(app, realm, relation)` returns a borrowed string using
app+realm, app, realm, global precedence. It selects the first scalar at the
winning path, even if empty. `appdefault_boolean` uses the same lookup and
returns `Result<Option<bool>>`: missing is None; malformed is an error rather
than MIT's silent false coercion. Application and realm keys preserve case.
The generic API follows the actual four-level `appdefault_get` implementation;
it does not add an undocumented fifth lookup in `[realms]`.

`Config::capath(client, server)` returns a typed `Route::Direct` for `.` or
`Route::Via` for ordered intermediate realm names; absent pairs remain None.
Mixed direct/intermediate values and empty/whitespace-containing realm tokens
are rejected. Case, repetitions and profile finals are preserved. The graph is
consumed (catalogue row `capaths`): the client crosses the configured path
farthest first (`routing::RealmPath`), and the acceptor admits an unchecked
transit only on a listed pair's path (`service::CapathsTransit`, attached by
`Validator::from_default_keytab` and `from_default_keytab_name`, by
`NegotiateLayer::from_default_keytab` and `from_default_keytab_name` and by the
`NegotiateService` wrappers of the same names when the profile has a `[capaths]`
section).

`Config::plugins` holds per-interface repeated disable/enable_only names, which
`extensions::Registry::enabled` applies; no code is loaded dynamically.
Interface names and the control names
`disable`, `enable_only` and `module` preserve case and match exactly, like MIT
(`prof_tree.c` compares with `strcmp`): `CLPREAUTH` is an interface without a
consumer, and `DISABLE` or `MODULE` under an interface is an unknown relation.
The `[plugins]` header is case-sensitive too: `[Plugins]` is an unknown section.
A `clpreauth` exchange built for a mechanism that a `disable` or `enable_only`
control excludes (the encrypted timestamp included) fails closed. `module` is
`UnsupportedDynamicModule` unless `extensions::Registry::parse_config` resolves
it to a registered provider. Server-only `[kdcdefaults]`,
`[dbmodules]`, `[logging]` headers, including empty sections, construct
`ConfigDiagnostic::ServerOnly` in production and error in Strict mode. No server
configuration is acted upon.

The `[domain_realm]` map keeps its exact, longest-suffix and dotted-apex rules;
lookups now fold the host name's case (a key with an upper-case letter never
matches, as in MIT) and a bare tag covers its subdomains (v0.2.2 matched only
the exact name and `.suffix` tags). `auth_to_local_names` mapping keys preserve
principal case.
Application paths serialize as ordered path/value pairs so nonempty hierarchical
keys remain valid JSON. D adds no implicit ambient reads. The generic PKINIT
libdefaults/realm-subsection override hierarchy is not added: the PKINIT
relations are read from the realm section only.

<a id="diagnostics"></a>
## E: complete diagnostic promotion and classification review

`Config::diagnostics()` returns the diagnostics accumulated by profile parsing:
UnknownSection, UnknownRelation, ServerOnly, FeatureUnavailable, OutOfScope,
IgnoredPreauthType and UnsupportedSecureEnctype. Each is constructed in
production and has a strict-mode error. The conversion is an exhaustive match,
so adding another diagnostic requires an explicit error mapping. Strict parsing
rejects **every** diagnostic, including removed draft-9 preferences
(`IgnoredPreauthType`).

UnknownSection includes empty headers; unknown nested relations/subsections
carry their full path. Unknown sections yield one section diagnostic rather
than one per contained option. Dynamic namespaces (application options,
realm/domain names, local-name maps and plugin interface names) remain open;
unknown relation names and shapes are reported. Finalized/discarded later
values do not generate diagnostics. Disabled recognized protocol selectors,
`safe_checksum_type`, and `no_addresses` are not mislabeled as typos.
Compatible mode cannot infer the security intent of unknown names: it reports
them, while Strict rejects them.

### Review of all three tables

All **43 libdefaults + 28 realm + 6 section rows** were reviewed. No row defers
its relation to a later change: each is effective (with its leaf, where the
catalogue names one) or excluded by an owner decision. In
`src/config/classification_e.rs`, `no_catalogue_row_is_deferred` asserts that no
row of the three tables names a deferred consumer, and
`every_permanent_scope_row_is_reviewed` parses a real profile for each of the
six `OutOfScope` rows (`plugin_base_dir`, `default_domain`, `pkinit_identity`,
`pkinit_allow_upn`, `pkinit_indicator`, `pkinit_require_freshness`): Compatible
mode reports the decision as a diagnostic and Strict mode refuses it with the
same decision.

### B2 unavailable facts: final disposition

| Token | Missing fact at credential-name resolution | Rationale |
| --- | --- | --- |
| username | typed Unavailable error | Never substitute an environment username or another user's credential. |
| USERID on Windows | typed Unavailable error | Native SID discovery is absent; guessing selects the wrong identity. |
| LIBDIR | typed Unavailable error | No known installation prefix; never search another credential location. |
| BINDIR | typed Unavailable error | No known installation prefix; never invent a path. |
| SBINDIR | typed Unavailable error | No known installation prefix; never invent a path. |
| uid/euid outside Linux | typed Unavailable error | Platform policy; do not implicitly equate UID and SID. |

These are errors in both modes **at effective credential-name resolution**,
not parse-time ambient discovery. Parsing retains templates; callers may
supply facts via ExpansionContext. Tests cover all three name selectors with
missing/supplied facts and the existing configured-cache consumer's causal
Unavailable error. The three effective table rows record the decision. Inert
plugin_base_dir containing `%{LIBDIR}` is an `OutOfScope` diagnostic (D1/D3): no
module/path is loaded/resolved. No identity or environment discovery was added.

### Host configuration fixture provenance

The host's `/etc/krb5.conf` was read on 2026-11-01. Its configuration values
are copied to `tests/fixtures/profile/host-e.conf`, with normalized comments/
whitespace and includedir replaced by an absolute test fixture path. It retains
rdns=false, default_domain, and the Heimdal fcc-mit-ticketflags option (now an
UnknownRelation diagnostic).

`/etc/krb5.conf.d/` was read and was **empty**. No real local crypto-policy
include could be copied. `host-e.d/crypto-policies` is explicitly Fedora-shaped,
using the secure AES+Camellia line that `tests/config/compatibility_e.rs` reads, not a claim of a
Fedora installation on this host. Both the host-plus-include fixture and the
independent snippet parse in Compatible with diagnostics and AES IDs 20/19/18/17.
TEST.RSKRB5 disable_encrypted_timestamp=true is admitted in both modes without a
diagnostic and honoured by the exchange engine.
Tests read no host config at runtime and require no LF-only checkout or network.

<a id="catalogue"></a>
## F: generated catalogue and differential fixture provenance

[config-relations.md](config-relations.md) is generated directly from the three
Rust tables by `scripts/check-config-relations.py --write`. Its self-test asserts
checked-in text equals generated output after CRLF normalization; CI and prek
also run the read-only checker. It verifies the independent pinned inventories,
all 77 named tests, and complete literal tuple consumption. Documentation drift,
opaque expressions, duplicates, missing names/tests and comment/string decoys
are negative self-test cases. The document is packaged with this file and the
security policy; README links to it with a package-local relative link.

The MIT differential tests are **source-example-derived**, not live MIT runs:

| Test/fixture | MIT example and independent expected result |
| --- | --- |
| mit-sample.conf / mit_documentation_sample_matches_expected_values | krb5_conf.rst:1237–1256; ATHENA.MIT.EDU default, ordered three Athena and two EXAMPLE KDCs; scalar first-wins from prof_get.c:215–249. |
| resolve_realm_applies_bare_domain_tags_to_subdomains | krb5_conf.rst:585–603; crash.mit.edu and subdomains of dev.mit.edu map TEST.ATHENA.MIT.EDU, dev.mit.edu and mit.edu map ATHENA.MIT.EDU. |
| section_composition_d::appdefaults | krb5_conf.rst:709–731 and appdefault.c:38–138; app+realm before app before realm before global, using distinct strings to expose precedence. |
| section_composition_d::capaths | krb5_conf.rst:628–695; repeated intermediates retain client traversal order and dot means direct; test uses renamed realms and adds final-marker regression. |

All URLs above are pinned by the reference links in sections A/D. Host-e.conf
is a normalized host fixture, not an MIT differential oracle. Its Camellia
snippet retains the explicitly recorded Fedora-shaped provenance from E.
