# Rust guidelines (vendoring index)

This file is the **index** for the Rust rules that apply in this repository.
The rules themselves are the vendored universal guidelines under
`docs/rust-guidelines/`; the vendored core is
[`docs/rust-guidelines/RUST_GUIDELINES.md`](docs/rust-guidelines/RUST_GUIDELINES.md).
This index and the vendored directory are development-only. `package.exclude` in
`Cargo.toml` keeps them out of the published `rskrb5-ng` crate.

**Precedence: strictest wins.** Where the core, a domain overlay, the project overlay or a
practice the project overlay adopts pull apart, the stricter rule applies. No file here
weakens another (see the overlay contract below).

## Load order

Read, in this order, before writing or reviewing Rust code here:

1. [`docs/rust-guidelines/RUST_GUIDELINES.md`](docs/rust-guidelines/RUST_GUIDELINES.md) - universal core
2. [`docs/rust-guidelines/overlays/domains/kerberos-credential-protocols.md`](docs/rust-guidelines/overlays/domains/kerberos-credential-protocols.md) - Kerberos and credential-bearing protocol clients
3. [`docs/rust-guidelines/overlays/domains/http-services.md`](docs/rust-guidelines/overlays/domains/http-services.md) - HTTP services (the server-side Negotiate layer and the Axum example)
4. [`docs/rust-guidelines/overlays/domains/unsafe-ffi.md`](docs/rust-guidelines/overlays/domains/unsafe-ffi.md) - `unsafe` and FFI, **for the workspace member `rskrb5-ng-os` only**; `rskrb5-ng` stays on `unsafe_code = "forbid"`
5. [`docs/rust-guidelines/overlays/projects/rskrb5-ng.md`](docs/rust-guidelines/overlays/projects/rskrb5-ng.md) - this project's overlay (always last)

The project overlay lists deviations that are still open. Treat them as tasks,
not as permission.

## Source and pin

- **Upstream repository:** `andrico21/rust-guidelines` (private; readable through `gh api`).
- **Pinned commit:** `e257d1f5e04a775812116c4d535a5f27038fa348` (2027-01-02), a commit on `master` of the upstream repository. It changed the project overlay and the overlay table of the upstream `README.md`; its parent `91c98b525d67a30483ab962399de1b9a10994893` (2026-12-26) classified the three new lints of Rust 1.101 in the core. Both commits are on the upstream, so `gh api` fetches the files at the pin. The four vendored overlays are byte for byte the upstream files at the pin, and the vendored core is the upstream core at the pin plus the one recorded patch below (the blob ids and SHA-256 hashes below).
- **Temporary core exemption:** the pinned core sets `cargo::manual_readme` to `allow` (Exclusions table) because of the open Cargo bug [rust-lang/cargo#17730](https://github.com/rust-lang/cargo/issues/17730) (`cargo package` verification lints the normalized manifest). The removal condition: Cargo no longer lints the normalized manifest during `cargo package` verification. `docs/lint-policy.md` names the same condition.
- **Rule changes:** they are made upstream, by review, then re-vendored here. Errata found in the vendored text are reported upstream, never patched locally; the recorded patch is the one exception.

## The recorded patch to the vendored core

The upstream core denies `clippy::deprecated_attributes_without_note`. The pinned
`nightly-2026-10-03` and Rust 1.100 do not know that lint, and the fuzz-lint step applies the
root profile with that nightly, which rejects an unknown lint. So the vendored core excludes it
until the pinned nightly moves (project overlay deviation 4; no `#[deprecated]` item exists in
either crate). The patch is exactly these four changes to the upstream file at the pin:

1. in the `In numbers:` paragraph, `121 of 137` `restriction` lints becomes `120 of 137`, and
   `29 lints are excluded` becomes `30 lints are excluded`;
2. the comment of the profile, `(121 of 137)`, becomes `(120 of 137)`;
3. the line `deprecated_attributes_without_note = "deny"` is removed;
4. an exclusion row for `clippy::deprecated_attributes_without_note` is added before the row of
   `clippy::implicit_return`.

When the nightly pin moves to one that knows the lint: vendor the core without the patch, deny
the lint in `Cargo.toml` and `rskrb5-ng-os/Cargo.toml`, and remove this section.

## Do not edit; re-vendor to update

The four overlays below are byte-for-byte copies of the upstream files at the pinned commit,
and the core is that copy plus the recorded patch above. Do not edit them, and do not "fix" a
rule locally. A local edit forks the rulebook silently, and the next re-vendor would overwrite
it. To update, follow the re-vendor procedure below.

## Vendored files

| File | Git blob at the pin | SHA-256 |
|------|---------------------|---------|
| `RUST_GUIDELINES.md` (patched) | `1a28938bf1ebcf6a46e796f66429c23dd015ec39` | `c902b4ffaecce64bc5d27faeb1fbd8f20ced0f228d12e07368b413b2594beaed` |
| `overlays/domains/kerberos-credential-protocols.md` | `99da625eb44c51de0fb8d047edb6957319882bce` | `9f2d10141e4e576e0fdbe3873e633403454e4370a206c9dd0154b7bf9f9517d5` |
| `overlays/domains/http-services.md` | `a80c843f7f8b69e1026cc8bf50e465b253e6ea19` | `120d64975591eb62801c5f83586cebebcfe4495e939ef1b7bd376eb476859d83` |
| `overlays/domains/unsafe-ffi.md` | `4abcccc0eea3aae576cb93d9e12fc818be627959` | `341d0a27979f66c9c64d0077154fb68560b62ef5919f5ad00f38a18b58ac414e` |
| `overlays/projects/rskrb5-ng.md` | `1320c528390505b75541c3907e80e2acb1223494` | `9f6d0005192cc031c61cd11db69fe2e2b91e3a401291f7b97e860b3b892da25b` |

The SHA-256 column is of the vendored file; the upstream core at the pin has SHA-256
`b23c9a1a914c6c1def4090489f6e4293f9115a3bb95427ee280a8d953b809057`.
`docs/rust-guidelines/SHA256SUMS` holds the same hashes. CI checks them with
`(cd docs/rust-guidelines && sha256sum -c SHA256SUMS)`.

`http-services.md` is byte-identical to the copy vendored by `rmcp-server-kit`, the lint
profile's reference project.

## Not vendored

- **The repository `README.md`.** Its overlay contract is quoted verbatim below.
- **The other domain overlays** (`embedded-no-std`, `mcp-servers`). No crate here loads them.
- **The other project overlays.**

## The overlay contract (verbatim excerpt, `README.md` at the pin)

1. **The core applies to every crate.** Every overlay is read *on top of* it.
2. **Domain overlays add rules for their domain and never weaken the core.** There is
   exactly one declared override: `unsafe-ffi.md` may lower `unsafe_code` from `forbid` to
   `deny`, and only with per-item `#[expect(unsafe_code, reason = "...")]`.
3. **Project overlays add project rules and record deviations.** They never weaken the core
   or a domain overlay. A deviation is dated, temporary, and phrased as a task.
4. **Lints: add, never remove.** The core Section 9 profile is the floor. Local exceptions
   are `#[expect(lint, reason = "...")]` on the narrowest item; manifests carry no
   group-level allows. Cargo lints (`[lints.cargo]`) have no local exception: an
   unsatisfiable Cargo lint is a core change (an exclusion row), never a member opt-out.
5. **If an overlay contradicts the core outside a declared override, the core wins.** The
   overlay is then a bug to fix in this repository.
6. **Order of precedence when rules pull apart:** security, then correctness, then
   cleanliness.

## Re-vendor procedure

1. Fetch all five files at the new pinned commit and prove blob-id identity:

   ```bash
   PIN=<new commit>
   for P in RUST_GUIDELINES.md overlays/domains/kerberos-credential-protocols.md \
            overlays/domains/http-services.md overlays/domains/unsafe-ffi.md \
            overlays/projects/rskrb5-ng.md; do
     gh api -H 'Accept: application/vnd.github.raw' \
       "repos/andrico21/rust-guidelines/contents/$P?ref=$PIN" \
       > "docs/rust-guidelines/$P"
     test "$(git hash-object "docs/rust-guidelines/$P")" = \
          "$(gh api "repos/andrico21/rust-guidelines/contents/$P?ref=$PIN" --jq .sha)"
   done
   ```

2. Re-apply the recorded patch to the core while the pinned nightly still needs it, then
   regenerate and check `docs/rust-guidelines/SHA256SUMS`:

   ```bash
   (cd docs/rust-guidelines && sha256sum RUST_GUIDELINES.md \
      overlays/domains/kerberos-credential-protocols.md \
      overlays/domains/http-services.md overlays/domains/unsafe-ffi.md \
      overlays/projects/rskrb5-ng.md > SHA256SUMS)
   (cd docs/rust-guidelines && sha256sum -c SHA256SUMS)
   ```

3. Update this index: the pinned commit, its date, and the blob/hash table. Beyond the
   recorded patch, never edit the vendored bytes, and never write upstream from this checkout.
4. If the core's Section 9 profile or `clippy.toml` sample changed, the profile-equality
   gate (`scripts/lint-gates/profile_eq.py`) fails until `Cargo.toml` and `clippy.toml`
   match the new pin. Follow the new-stable procedure in `docs/lint-policy.md`.
