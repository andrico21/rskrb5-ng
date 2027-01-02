# Project overlay: rskrb5-ng

**Load order:** core `RUST_GUIDELINES.md` ->
`overlays/domains/kerberos-credential-protocols.md` -> `overlays/domains/http-services.md`
-> `overlays/domains/unsafe-ffi.md` (the workspace member `rskrb5-ng-os` only) -> this file.

`http-services.md` applies because the crate ships a server-side HTTP Negotiate Tower
layer (`NegotiateLayer`, which writes `401` challenge and reject responses) and an Axum
example that serves HTTP.

`unsafe-ffi.md` applies to `rskrb5-ng-os` because its platform stores call the Windows LSA,
Mach and CCAPI. Its one override, `unsafe_code = "deny"`, is for that member only;
`rskrb5-ng` itself stays on `forbid`.

**Precedence:** strictest wins. Where the core, the domain overlays, this file or a
sibling project's stricter practice that this file adopts pull apart, the stricter rule
applies. Nothing below weakens the core or a domain overlay (README, "The overlay
contract"), except a dated deviation, which is a task to end it.

## The project

A number or a list below is stated only because `scripts/lint-gates/overlay_facts.py`
recomputes it from the tree in CI (`python3 scripts/lint-gates/overlay_facts.py --enforce`);
everything else is timeless or a dated record.

- **What:** `rskrb5-ng`, a pure-Rust Kerberos 5 client and service library (`Cargo.toml`
  `description`).
  - Package `rskrb5-ng`, version `0.3.0`; the lib target is `rskrb5_ng` (`Cargo.toml`
    `[package]` and `[lib]`).
  - Repository `andrico21/rskrb5-ng`, a standalone repository detached from the fork
    network: `gh api repos/andrico21/rskrb5-ng --jq .fork` prints `false`, and `.parent`
    and `.source` are `null`. Development happens on `main`, the default branch
    (`--jq .default_branch`).
  - It is an independent continuation of `rskrb5` (`clelange/rskrb5`). Upstream is not
    tracked: nothing is merged from it and nothing is proposed to it (`PROVENANCE.md`).
  - The workspace member `rskrb5-ng-os` (`publish = false`) holds the platform credential
    stores ("Platform stores and unsafe code" below).
- **History:** the same code was published to crates.io as `rskrb5-patched` 0.2.1
  (2026-10-06) and 0.2.2 (2026-10-23) (`curl -A <agent>
  https://crates.io/api/v1/crates/rskrb5-patched | jq -r '.versions[] | .num + " " +
  .created_at'`). `rskrb5-ng` itself is not published (`curl -A <agent> -w '%{http_code}'
  https://crates.io/api/v1/crates/rskrb5-ng` prints `404`).
- **Consumer:** `kpasswd-rs` (at `76bc19b`, its `origin` `HEAD`) still vendors
  `rskrb5-patched` 0.2.1 as a **path dependency** (`crates/kpasswd-rs/Cargo.toml` line 62:
  `rskrb5 = { version = "0.2.1", package = "rskrb5-patched", path = "../../vendor/rskrb5",
  default-features = false, features = ["tokio"] }`) and denies warnings. So this crate's
  `[lints]` table runs inside the consumer's build.
- **Toolchain:** edition 2024; `rust-version` in `Cargo.toml` is the toolchain of the CI
  `msrv` job. CI runs floating `stable`, one dated `nightly-YYYY-MM-DD` for rustfmt, the
  second rustdoc run, Miri, fuzz and `fuzz_lint.py`, and the MSRV toolchain
  (`.github/workflows/ci.yml`). `src/lib.rs` has `#![forbid(unsafe_code)]`;
  `.cargo/config.toml` sets `build.warnings = "deny"` and the dependency cooldown of core
  Section 10.
- **Parity** (record of 2027-01-02): against the MIT krb5 and gokrb5 releases named in the
  `[target]` table of each manifest, no row of `docs/mit-krb5-parity.toml` or
  `docs/gokrb5-parity.toml` is `partial` or `absent`. A row that is not `implemented` is
  `rejected` (a permanent rejection), `omitted` (an owner decision: the legacy Windows
  `API:` cache, D13; gokrb5 `Client.Key`, D14) or `out-of-scope` (server-side parts, D1).
  The `.md` file beside each manifest is generated from it, and the
  `mit_parity_manifest` and `gokrb5_parity_manifest` tests hold both to the tree. Active
  Directory behaviour is verified against Samba AD, not against Windows AD (D12). D-numbers
  are decisions of the owner's plan `rskrb5-ng-parity`.
- **Interoperability:** `scripts/interop/` holds the live fixtures and their harness
  (`run.sh`; the layout contract is in `lib.sh`): MIT krb5 realms with a GSS peer and
  network services (HTTP, KCM, KDC proxy, DNS, RADIUS and a replay peer), and Samba AD
  domains joined by a forest trust. Each suite is a `tests/interop_*.rs` target.
  `.github/workflows/interop.yml` (jobs `mit` and `samba`) runs them with `run.sh all` in
  required mode (an unreachable fixture fails, and no listed scenario may skip) on each
  push to `main`, weekly and on dispatch.
- **Platform stores and unsafe code:** `rskrb5-ng-os/` (owner decision D11) registers the
  Windows `MSLSA:` store and the macOS `API:` store through the extension registry of
  `rskrb5-ng`, and supplies the Mach transport of the built-in `KCM:` store. Its only
  dependency is `rskrb5-ng`, which never depends on it. It is the only place with `unsafe`:
  - its `[lints]` tables are the core profile with `unsafe_code = "deny"` and without the
    `cargo::manual_readme` exemption (`profile_eq.py`);
  - every `unsafe` block, `extern` block, function and impl carries
    `#[expect(unsafe_code, reason = "...")]`, and every block a `SAFETY` comment
    (`scripts/check-os-unsafe.py` in the `miri-os` job; `exception_gate.py` admits that
    form only under `rskrb5-ng-os/`);
  - `miri-os` runs Miri over its host-testable modules, the reply parsers and codecs among
    them. The calls into LSA, CCAPI and Mach are not run under Miri; `platform-windows`
    and `platform-macos` run them against the real services.
- **Lint baseline:** 0 baseline entries. `rg -c lint-migration src tests examples fuzz`
  prints nothing (exit 1). The transition baseline, its generator and
  `scripts/lint-ratchet/` were deleted in `3c70076`; the CI `lint-gates` job fails on any
  `lint-migration` match.
- **Gates** (`scripts/lint-gates/`, run by the CI `lint-gates` job and the prek
  `lint-gates` hook; `workflow_gate.py` holds both to its `REQUIRED` list; every script the
  job runs is named here, which `overlay_facts.py` checks): every
  `scripts/lint-gates/*.py --self-test` and `scripts/check-error-constructions.py
  --self-test`, then `scripts/check-config-relations.py --self-test` and
  `scripts/check-config-relations.py`, `package_links.py --enforce` (relative links of
  packaged Markdown stay in the package), `overlay_facts.py --enforce` (this overlay's
  recomputable facts), `changelog_rows.py --enforce` (every register behaviour change has
  a CHANGELOG bullet), `allow_gate.py --enforce`, `exception_gate.py --enforce` (the six
  sanctioned `expect` forms), `profile_eq.py --clippy-toml`, `completeness_check.py`,
  `facade_gate.py --enforce`, `prose_gate.py --enforce` (whole tree),
  `feature_closures.py check-ci .github/workflows/ci.yml`, `dep_admission.py --enforce` (the
  dependency admission rules of `docs/dependency-admission.md`), `leaf_features.py --enforce`
  (leaf flags are additive), `advisory_ignores.py --enforce` (the ignore sets of `deny.toml`
  and `.cargo/audit.toml` are equal), `fuzz_lint.py --enforce`,
  `fuzz_coverage.py --enforce`, `gate_hygiene.py --enforce`, `workflow_gate.py --enforce`,
  `scripts/check-error-constructions.py`, `scripts/check-github-ad-gate.py --self-test`,
  `scripts/check-ad-integration-env-smoke.py`, `scripts/run-gated-integration.sh
  self-test`, `scripts/release-publish.sh self-test`, and no `lint-migration` match.
- **Feature closures:** the 36 core feature closures are computed from the core features of the
  `[features]` table (`python3 scripts/lint-gates/feature_closures.py list`); each is a `closures`
  matrix entry in CI running `cargo clippy --all-targets <args> -- -D warnings` and `cargo test
  <args>`. The leaf flags are the keys of `[package.metadata.rskrb5-ng.leaf-features]` in
  `Cargo.toml`; each adds a `default + <leaf>` entry, a minimal-build entry and, once, an
  `--all-features` entry. `feature_closures.py check-ci` keeps the matrix complete. The
  `closures` job runs on Linux; `clippy-windows` and `clippy-macos` lint every closure for
  their targets (`feature_closures.py run --clippy-only --no-lock`).
- **CI jobs:** the blocking and the advisory sets are the ones named in project rule 8;
  `overlay_facts.py` compares them with the jobs of `.github/workflows/ci.yml`.
- **Fuzz targets:** `fuzz/fuzz_targets/` holds 42 `.rs` files and `fuzz/Cargo.toml` declares
  41 `[[bin]]` targets. `session_ticket.rs` is a shared helper module, not a target.
- **Review backlog:** closed (record of 2027-01-02). Every row of the review register
  (`docs/review/README.md`, with the totals under "Totals"), of the follow-up register
  (`docs/review/followup-6586b7a.md`) and of the parity register
  (`docs/review/parity-register.md`) is final.
- **Ambient inputs:** 16 audited reader functions (21 reader/variable inventory entries
  over `KRB5_CONFIG`, `KRB5CCNAME`, `KRB5_KTNAME`, `KRB5_CLIENT_KTNAME`, `KRB5_TRACE`, `HOME`,
  `TMPDIR`, `TEMP`, `APPDATA`, `KRB5RCACHEDIR`, `KRB5RCACHENAME`, `KRB5RCACHETYPE` and
  `LOCALAPPDATA`), listed in `READERS` of
  `tests/ambient_guard.rs` and enforced by `cargo test --all-features --test
  ambient_guard`. `src` has 46 `# Ambient input` sections (`rg '# Ambient input' src | wc
  -l`). `LibDefaults::new()` and `LibDefaults::from_env()` read nothing: `HOME` never
  selects a `.k5login` file (the `localauth` leaf takes the home of an account from
  the caller's `AccountResolver`).
- **Vendored rules:** `docs/rust-guidelines/` holds the core, the domain overlays of the
  load order and this file with `SHA256SUMS`; the core copy carries the recorded patch of
  deviation 4. The root `RUST_GUIDELINES.md` index names the pin and the re-vendor
  procedure. CI (`docs-validate`) runs `(cd docs/rust-guidelines && sha256sum -c
  SHA256SUMS)`, and `profile_eq.py --clippy-toml` checks `Cargo.toml`,
  `rskrb5-ng-os/Cargo.toml` and `clippy.toml` against the vendored core.
- **Core updates for a new stable:** by the procedure of project rule 14. The profile in
  the vendored core's Section 9 names the stable whose `restriction` lints it classifies;
  `completeness_check.py` compares the profile with the installed stable.

## Project rules

1. **The core and every domain overlay of the load order apply in full.** A gap is a dated
   deviation below, phrased as a task, never permission.
2. **Lint profile:** the core Section 9 profile in the root `Cargo.toml`, with **zero
   generated exemptions**; `rskrb5-ng-os` takes the same profile with the two differences
   named above. Only six `expect` forms are sanctioned, plus, in `rskrb5-ng-os` only, the
   `unsafe-ffi.md` form `#[expect(unsafe_code, reason = "...")]`:
   - on `#[cfg(test)]` modules, `clippy::missing_errors_doc`, `clippy::missing_panics_doc`
     and `clippy::too_long_first_doc_paragraph` (only those that fire) with
     `reason = "test code is not rendered API documentation"`, and
     `clippy::panic_in_result_fn` with `reason = "a test fails by panicking"`;
   - `missing_copy_implementations` on a secret-holding type, with
     `reason = "secret material must not be implicitly copied"`;
   - `#![expect(clippy::pub_use, reason = "public facade")]` in `src/lib.rs` only;
   - `clippy::missing_const_for_fn` with `reason = "deliberate: <path> - <why it must not be const>"`;
   - `clippy::unused_async_trait_impl` with `reason = "deliberate: <path> - <foreign trait> mandates async"`;
   - in `src/lib.rs` only, `#![cfg_attr(test, expect(dead_code_pub_in_binary, reason =
     "public API: unused inside the unit-test harness"))]`.
3. **No `#[allow]`/`#![allow]`/`cfg_attr(.., allow(..))` anywhere, tests included, and no
   `unsafe` in `rskrb5-ng`.** `unsafe` exists only in `rskrb5-ng-os`, under
   `unsafe-ffi.md`. Environment-dependent tests set variables in a child test process.
4. **The 36 core feature closures lint and test clean; every leaf flag is additive, and is
   checked on top of the default build, the minimal build and all-features; Windows and
   macOS clippy clean.** The core closures are computed from the core features of the
   `[features]` table of `Cargo.toml`, never hand-listed. Each one passes `cargo clippy
   --all-targets -- -D warnings` and `cargo test`. A leaf flag is a key of
   `[package.metadata.rskrb5-ng.leaf-features]`; it enables optional dependencies and the code
   that uses them, and nothing else (`leaf_features.py` enforces it), and is never in
   `default`. Each leaf `L` is linted and tested as `--features L` on the default build, as
   `--no-default-features` with its declared minimal core features and `L`, and in the one
   `--all-features` run. Clippy with `--all-features --target x86_64-pc-windows-msvc` is
   clean too, and so is every closure on Windows and macOS.
5. **The core's prose rules apply to all code:** cancel-safety sections, test docs,
   `Result`-returning tests, Drop audits and emptiness messages.
6. **Toolchain:** floating `stable` in CI (core Version Policy), never pinned;
   `rust-version` is the latest stable the crate was verified on, proven by an MSRV job
   (open: deviation 3).
7. **Dependencies** are at their latest major versions, with no pre-release pins (open:
   deviations 5 and 6). A new dependency enters only through `docs/dependency-admission.md`
   (`dep_admission.py`).
8. **CI is the core Section 12 list plus rmcp-server-kit's stricter practice,** all
   blocking: `fmt`; clippy and tests in every feature closure (`closures`);
   `keyring` (the kernel keyring cache tests in required mode on a VM); `clippy-windows`
   and `clippy-macos` (clippy at all features and in every feature closure, on macOS also
   for the companion crate); `platform-macos`, `platform-windows` and `miri-os`
   (the platform stores of the companion crate against real services, Miri and its
   unsafe audit);
   `lib-feature-sets`; `readme-commands`; `test` on Linux, macOS and
   Windows; `setid` on Linux and macOS (the real set-id decision of `secure_env` in a
   privileged copy of the test binary); `i686`; `docs` (rustdoc `-D warnings` on stable and the dated nightly);
   `msrv`; `semver-checks`; `publish-dryrun`; `consumer` (the packaged crate as a path
   dependency with warnings denied, in the consumer's feature set and with default
   features); `deny`; `audit`; `vet`; `machete`; `taplo`; `docs-validate`; `lint-gates`
   (every gate listed above, including `package_links.py`,
   `scripts/check-error-constructions.py` and `scripts/check-config-relations.py`);
   `fuzz-build`; `package`; `cargo-issue` (on the weekly schedule only: it fails once
   rust-lang/cargo#17730 is closed, which ends the temporary `manual_readme` exemption).
   Advisory (`continue-on-error`): `geiger`,
   `rustdoc-nightly-canary`, and on schedule or dispatch `mutants` (256 shards),
   `mutants-report` and `fuzz`.
9. **Releases go only through the tag-gated workflows.** Release tags are `N.N.N`, without
   a `v`. The secret-free coordinator `release.yml` runs after a green CI run and, when an
   `N.N.N` tag equal to the `Cargo.toml` version points at a commit of `main`, dispatches
   `publish.yml` at the tag. Its token-free `verify` job builds and packages the crate
   (`--locked`); its `publish` job, in the `release` environment, uploads that package
   with `--no-verify` only if the sha256 matches (`docs/RELEASING.md`). Once a prior
   `rskrb5-ng` release exists, `cargo semver-checks` runs against the highest published
   version up to the candidate (`scripts/lint-gates/semver_baseline.py`; with none, it
   prints a notice and passes).
10. **Development files stay out of the published crate:** `RUST_GUIDELINES.md`,
    `docs/rust-guidelines/`, the lint scripts and `.cargo/` (`package.exclude`).
11. **Kerberos specifics:**
    - an explicitly configured enctype request list that names an enctype outside an
      explicit `permitted_enctypes` is **rejected with the enctype named**, never silently
      narrowed;
    - enctype tests assert on the **encoded** AS-REQ/TGS-REQ etype list;
    - every parser of attacker-controlled bytes has a fuzz target;
    - credential-mutating async functions carry a `# Cancel safety` section saying
      **NOT cancel-safe** (15 occurrences of the sentence `NOT cancel-safe: this mutates
      credentials on the KDC` in `src`).
12. **The frozen upstream PR heads are not maintained.** The `fix/*` branches and
    `rust-1-98-clippy-drift`, `hex-dev-dependency`, `export-padata-constants` and
    `kpasswd-verbatim-result-bytes` stay on the remote as they are. They receive no commits,
    and no deletion unless the owner asks for it. Record of 2027-01-02: most of them head
    open pull requests of `clelange/rskrb5`; the `fix/*` heads of closed pull requests,
    whose commits `main` holds, were deleted at the owner's request on 2026-11-26.
13. **Ambient inputs:** library code reads the environment only in named
    ambient-discovery constructors (`KRB5_CONFIG`, `KRB5CCNAME`, `KRB5_KTNAME`,
    `KRB5_CLIENT_KTNAME`, `KRB5_TRACE` in `trace::Options::from_env`, `HOME` in
    `ccache::selection::default_k5identity`, and the replay cache names `KRB5RCACHENAME`
    and `KRB5RCACHETYPE` in `RcacheName::default_for`), in the default replay cache
    directory (`KRB5RCACHEDIR`, else `TMPDIR`, on Windows else `LOCALAPPDATA`, in
    `replay::dfl`), in the credential template expansion (`TMPDIR` on non-Windows, `TEMP`
    and `APPDATA` on Windows, in `resolve_credential_template`) and in a PKINIT `ENV:`
    identity location, whose variable the profile names. Each one is documented with an
    `# Ambient input` section and pinned by the guard test `tests/ambient_guard.rs`. There
    are no implicit reads anywhere else.
14. **A new stable Rust is adopted by procedure:** the core Section 9 profile is updated
    here by a reviewed commit, re-vendored, mirrored into `Cargo.toml`, and every new
    diagnostic is fixed directly. No exemption is added (the one open exception is
    deviation 4, which waits for the nightly pin).

## Deviations to resolve

Each item is a task. "Todo N" refers to the owner's plan `rskrb5-ng-own-way`.

1. **Unpublished.** `rskrb5-ng` is not on crates.io
   (`https://crates.io/api/v1/crates/rskrb5-ng` returns `404`). The release workflow and
   `docs/RELEASING.md` are ready; publishing waits for the owner.
2. **`kpasswd-rs` still depends on `rskrb5-patched` 0.2.1** (`crates/kpasswd-rs/Cargo.toml`
   line 62). Its migration to `rskrb5-ng` is the consumer's own task.
3. 2026-11-14, restated 2027-01-02: `rust-version` stays `1.100` (rule 6) although the CI
   `stable` is newer, because raising it is a change for users; raise it in the release
   that needs it, and in that commit delete the sanctioned
   `#![cfg_attr(test, expect(dead_code_pub_in_binary, ...))]` in `src/lib.rs` (rule 2) once
   it is unfulfilled. Under Rust 1.101.0 it is still fulfilled (`cargo +1.101.0 check --lib
   --profile test`).
4. 2027-01-02: deny `clippy::deprecated_attributes_without_note` when the pinned nightly
   moves to one that knows it (Rust 1.101.0 knows it, `nightly-2026-10-03` does not, and
   `fuzz_lint.py` applies the root profile with that nightly, which rejects an unknown
   lint). Until then the vendored core carries a recorded patch that excludes it (the root
   `RUST_GUIDELINES.md` index); then re-vendor the core unpatched and add the lint to both
   manifests.
5. 2027-01-02: replace the two pre-release pins (rule 7; plan `rskrb5-ng-parity`, D7) when
   a stable release exists: `cms = "=0.3.0-rc.2"` (leaf `pkinit`) is the only `cms` release
   of the `der` 0.8 generation that `p256` 0.14 requires, and `rustls-rustcrypto =
   "0.1.0-pre.0"` (leaf `kkdcp-rustls`) has no stable release. Their records are in
   `docs/dependency-admission.md`.
6. 2027-01-02: move the dev-dependency `picky-krb` from 0.13 to 0.14 (rule 7; 0.14.0 was
   published on 2026-12-16).

### Closed (2027-01-02)

Resolved on `main`; "deviation N" is the number in the list of 2026-11-14.

- **Dependency cooldown** (deviation 3): `.cargo/config.toml` sets
  `global-min-publish-age = "3 days"` and `incompatible-publish-age = "deny"` (`git log
  --oneline -S'global-min-publish-age' -- .cargo/config.toml`). No update bot is configured.
- **Pinned gate tools** (deviation 4): `ci.yml` installs `cargo-audit` and `cargo-vet` at
  exact versions and runs cargo-deny through a commit-pinned action; `workflow_gate.py`
  refuses an unpinned install of the three (`git log --oneline -S'cargo-audit@' --
  .github/workflows/ci.yml`).
- **Feature closures on Windows and macOS** (rule 4): `clippy-windows` and `clippy-macos`
  lint every closure (`git log --oneline -S'--clippy-only --no-lock' --
  .github/workflows/ci.yml`).

### Closed (2026-11-14)

The Rust 1.100 tasks of 2026-11-14 that are resolved on `main`. The closing commits are not
listed: this file is re-vendored in the change that closes them, so each item names the
command that finds its commit.

- **`rust-version` 1.100** and the `msrv` job on 1.100.0 (`git log --oneline
  -S'rust-version = "1.100"' -- Cargo.toml`).
- **The Cargo lint table:** `[lints.cargo]` in `Cargo.toml` equals the core's
  `[workspace.lints.cargo]` (`profile_eq.py`), and what Cargo 1.100 reports is fixed (`git
  log --oneline -S'[lints.cargo]' -- Cargo.toml`).
- **Clippy 1.100:** `cargo clippy --all-targets -- -D warnings` is clean on 1.100 in every
  feature closure.

### Closed (2026-10-28)

The deviations recorded on 2026-10-25 that are now resolved on `main`, each with the
commits on `main` that closed it (`git merge-base --is-ancestor <commit> origin/main`):

- **Generated lint baseline** (rules 2 and 4): zero entries in `509c1c7` (todo 25), every
  feature closure strict in `856da18` (todo 26), the baseline and transition gates deleted
  in `3c70076` (todo 27), and the closures pipeline with Windows clippy in `bd6257a`
  (todo 28).
- **Open review backlog:** fixed or dismissed in `634adc6`, `2674c34`, `71ffd9c`,
  `340bfe0`, `4d42d0d`, `70fa923`, `ddf76cb`, `1f2019c`, `b804443` and `eec22c7` (todos 29
  to 38), indexed in `2c4a80b` (todo 39).
- **Parser fuzz coverage** (rule 11): 12 targets in `e283460` (todo 40).
- **Mutation-testing scope:** the mutation campaign in 8 shards in `8dd1753` (todo 41).
- **Prose rules on upstream-origin code** (rule 5): the prose gate over a clean-paths
  ratchet in `1b54b82` (todo 7), burned down by the Wave 2 merges through `dbe2f48` (todos
  8 to 21), and enforced on the whole tree in `3c70076` (todo 27).
- **Dependency majors held back** (rule 7): latest majors and stable `pbkdf2` 0.13 in
  `13db033` (todo 6).
- **Implicit environment reads** (rule 13): `RSKRB5_DNS_SERVER` became an explicit option
  in `ddf76cb` (todo 35), `LibDefaults::new()` stopped reading `UID` and `HOME` in
  `b804443` (todo 36), and `%{uid}` expansion stopped reading `UID` in `1f2019c` (todo
  37).
- **New-stable procedure not written** (rule 14): `docs/lint-policy.md` added in `3c70076`
  (todo 27).

## Common alignment steps (every project)

- **Lint tables:** the core Section 9 profile, unchanged; project additions go on top.
- **`clippy.toml`:** the core sample; duplicates and proper nouns appended, each with a reason.
- **`.cargo/config.toml`:** `[build] warnings = "deny"`, plus the cooldown keys `[registry]
  global-min-publish-age = "3 days"` and `[resolver] incompatible-publish-age = "deny"`
  (core Section 10).
- **CI:** the full core Section 12 list, including rustdoc `-D warnings` and `cargo machete`.
- **Guideline file:** a `RUST_GUIDELINES.md` pointer or vendoring index naming this overlay,
  with any vendored copy pinned and checksum-verified, never a partial copy.
