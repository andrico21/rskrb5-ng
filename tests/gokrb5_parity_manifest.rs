//! Checks of the gokrb5 parity manifest in `docs/gokrb5-parity.toml` and of the
//! repository tooling it cites: the release and CI workflows and the fixture runner.
//! The per-row checks share `tests/parity_manifest/` with the MIT manifest test. The
//! tooling files are excluded from the package, so these tests read them from the
//! repository checkout at run time.

include!("parity_manifest/feature.rs");

/// Typed view of the manifests and the todo index.
#[cfg(test)]
#[path = "parity_manifest/model.rs"]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod model;

/// Lexical scans of the checkout.
#[cfg(test)]
#[path = "parity_manifest/sources.rs"]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod sources;

/// Shared Markdown building blocks.
#[cfg(test)]
#[path = "parity_manifest/render.rs"]
#[expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
mod render;

/// Row consistency rules.
#[cfg(test)]
#[path = "parity_manifest/rules.rs"]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod rules;

/// Manifest-independent audits.
#[cfg(test)]
#[path = "parity_manifest/audit.rs"]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod audit;

/// Markdown rendering of the gokrb5 manifest.
#[cfg(test)]
#[path = "gokrb5_parity_manifest/markdown.rs"]
#[expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
mod markdown;

/// Per-row gokrb5 manifest and Markdown tests.
#[cfg(test)]
#[path = "gokrb5_parity_manifest/checks.rs"]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod rows;

/// gokrb5 parity manifest and repository tooling tests.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    extern crate alloc;

    use alloc::collections::BTreeSet;
    use core::error;
    use std::{env, fs, path::Path, process};

    use toml::{Table, Value};

    /// Error type of the `Result`-returning tests.
    type TestError = Box<dyn error::Error>;

    /// Parity areas the manifest must describe.
    const REQUIRED_AREAS: [&str; 13] = [
        "config",
        "keytab",
        "ccache",
        "crypto",
        "messages",
        "kadmin-kpasswd",
        "client",
        "service",
        "gssapi-spnego",
        "pac",
        "docker-mit",
        "active-directory",
        "non-goals",
    ];
    /// Statuses a parity area may have.
    const ALLOWED_AREA_STATUSES: [&str; 7] = [
        "covered",
        "covered-with-gated-evidence",
        "covered-needs-ad-evidence",
        "partial",
        "needs-live-evidence",
        "blocked-on-lab",
        "intentionally-out-of-scope",
    ];
    /// Parity gates the manifest must describe.
    const REQUIRED_GATES: [&str; 7] = [
        "linux-docker-mit-full",
        "linux-docker-mit-kpasswd",
        "linux-docker-dns-srv",
        "linux-docker-privileged-ccache",
        "linux-docker-http-spnego",
        "active-directory-testad",
        "http-client-wrapper",
    ];
    /// Statuses a parity gate may have.
    const ALLOWED_GATE_STATUSES: [&str; 5] = [
        "proven",
        "historical-upstream",
        "unproven",
        "blocked-on-lab",
        "missing-api",
    ];
    /// Prefix of a manifest string that records evidence from the upstream
    /// `clelange/rskrb5` workflow, whose jobs the fork's CI does not run.
    const HISTORICAL_UPSTREAM: &str = "historical upstream clelange/rskrb5";
    /// `workflow_dispatch` inputs of the upstream CI workflow.
    const UPSTREAM_DISPATCH_INPUTS: [&str; 4] =
        ["integration", "test_ad", "test_ad_dry_run", "test_kpasswd"];
    /// Fixture runbooks that must describe the fork's own workflow.
    const FIXTURE_RUNBOOKS: [&str; 2] =
        ["docs/gated-integration.md", "docs/github-ad-gate-setup.md"];

    /// Pins the manifest's gokrb5 target, its required parity areas and its required gates.
    #[test]
    fn gokrb5_parity_manifest_has_expected_target_and_areas() -> Result<(), TestError> {
        let manifest: Table = include_str!("../docs/gokrb5-parity.toml").parse()?;

        check_target(&manifest)?;
        let area_ids = check_areas(&manifest)?;
        check_gates(&manifest, &area_ids)
    }

    /// Asserts the gokrb5 module, version, release date and release URL of the manifest target.
    fn check_target(manifest: &Table) -> Result<(), TestError> {
        let target = manifest
            .get("target")
            .and_then(Value::as_table)
            .ok_or("manifest has target table")?;
        assert_eq!(
            target.get("module").and_then(Value::as_str),
            Some("github.com/jcmturner/gokrb5/v8")
        );
        assert_eq!(
            target.get("version").and_then(Value::as_str),
            Some("v8.4.4")
        );
        assert_eq!(
            target.get("release_date").and_then(Value::as_str),
            Some("2023-02-25")
        );
        assert_eq!(
            target.get("release_url").and_then(Value::as_str),
            Some("https://github.com/jcmturner/gokrb5/releases/tag/v8.4.4")
        );
        Ok(())
    }

    /// Asserts every parity area and the required ones; returns the area ids.
    fn check_areas(manifest: &Table) -> Result<BTreeSet<String>, TestError> {
        let areas = manifest
            .get("area")
            .and_then(Value::as_array)
            .ok_or("manifest has area array")?;
        assert!(!areas.is_empty(), "manifest should describe parity areas");

        let mut ids = BTreeSet::new();
        for area_value in areas {
            let area = area_value.as_table().ok_or("area entry is a table")?;
            let id = area
                .get("id")
                .and_then(Value::as_str)
                .ok_or("area has id")?;
            assert!(ids.insert(id.to_owned()), "duplicate area id {id}");

            let status = area
                .get("status")
                .and_then(Value::as_str)
                .ok_or("area has status")?;
            assert!(
                ALLOWED_AREA_STATUSES.contains(&status),
                "area {id} has unknown status {status}"
            );

            let evidence = area
                .get("evidence")
                .and_then(Value::as_array)
                .ok_or("area has evidence array")?;
            assert!(!evidence.is_empty(), "area {id} should list evidence");

            let next = area
                .get("next")
                .and_then(Value::as_array)
                .ok_or("area has next array")?;
            if status != "covered" && status != "intentionally-out-of-scope" {
                assert!(
                    !next.is_empty(),
                    "area {id} with status {status} should list next work"
                );
            }
        }

        for id in REQUIRED_AREAS {
            assert!(ids.contains(id), "missing required parity area {id}");
        }
        Ok(ids)
    }

    /// Asserts every parity gate, the areas it proves, and the required gates.
    fn check_gates(manifest: &Table, area_ids: &BTreeSet<String>) -> Result<(), TestError> {
        let gates = manifest
            .get("gate")
            .and_then(Value::as_array)
            .ok_or("manifest has gate array")?;
        assert!(!gates.is_empty(), "manifest should describe parity gates");

        let mut gate_ids = BTreeSet::new();
        for gate_value in gates {
            let gate = gate_value.as_table().ok_or("gate entry is a table")?;
            let id = gate
                .get("id")
                .and_then(Value::as_str)
                .ok_or("gate has id")?;
            assert!(gate_ids.insert(id.to_owned()), "duplicate gate id {id}");
            check_gate(gate, id, area_ids)?;
        }

        for id in REQUIRED_GATES {
            assert!(gate_ids.contains(id), "missing required parity gate {id}");
        }
        Ok(())
    }

    /// Asserts the name, status, command, proved areas, flags, evidence and next work of gate `id`.
    fn check_gate(gate: &Table, id: &str, area_ids: &BTreeSet<String>) -> Result<(), TestError> {
        let name = gate
            .get("name")
            .and_then(Value::as_str)
            .ok_or("gate has name")?;
        assert!(!name.is_empty(), "gate {id} should have a non-empty name");

        let status = gate
            .get("status")
            .and_then(Value::as_str)
            .ok_or("gate has status")?;
        assert!(
            ALLOWED_GATE_STATUSES.contains(&status),
            "gate {id} has unknown status {status}"
        );

        if status != "missing-api" {
            let command = gate
                .get("command")
                .and_then(Value::as_str)
                .ok_or("gate with executable proof has command")?;
            assert!(!command.is_empty(), "gate {id} command should be non-empty");
        }

        let proved_areas = gate
            .get("proves")
            .and_then(Value::as_array)
            .ok_or("gate has proves array")?;
        assert!(
            !proved_areas.is_empty(),
            "gate {id} should list proved areas"
        );
        for proved_value in proved_areas {
            let area = proved_value
                .as_str()
                .ok_or("gate proves entries should be strings")?;
            assert!(
                area_ids.contains(area),
                "gate {id} proves unknown parity area {area}"
            );
        }

        for key in ["required_for_release", "required_for_parity"] {
            let _: bool = gate
                .get(key)
                .and_then(Value::as_bool)
                .ok_or_else(|| format!("gate {id} has boolean {key}"))?;
        }

        let evidence = gate
            .get("evidence")
            .and_then(Value::as_array)
            .ok_or("gate has evidence array")?;
        assert!(
            !evidence.is_empty(),
            "gate {id} should list current evidence"
        );

        let next = gate
            .get("next")
            .and_then(Value::as_array)
            .ok_or("gate has next array")?;
        assert!(!next.is_empty(), "gate {id} should list next work");
        Ok(())
    }

    /// Reads a repository file that the package excludes, relative to the manifest directory,
    /// with `\n` line endings whatever the checkout converted them to (`\r\n` on Windows).
    fn repository_file(relative: &str) -> Result<String, TestError> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
        Ok(fs::read_to_string(&path)
            .map_err(|error| format!("read {}: {error}", path.display()))?
            .replace("\r\n", "\n"))
    }

    /// Splits the `jobs:` section of a workflow into (job id, job body) pairs in file order.
    fn workflow_jobs(workflow: &str) -> Vec<(String, String)> {
        let mut jobs: Vec<(String, String)> = Vec::new();
        let mut in_jobs = false;
        for line in workflow.lines() {
            if !line.is_empty() && !line.starts_with([' ', '#']) {
                in_jobs = line == "jobs:";
                continue;
            }
            if !in_jobs {
                continue;
            }
            if let Some(key) = line
                .strip_prefix("  ")
                .and_then(|rest| rest.strip_suffix(':'))
                && !key.starts_with([' ', '#'])
            {
                jobs.push((key.to_owned(), String::new()));
            } else if let Some((_, body)) = jobs.last_mut() {
                body.push_str(line);
                body.push('\n');
            } else {
                // A comment or blank line before the first job belongs to no job.
            }
        }
        jobs
    }

    /// Returns the body of job `id` in `jobs`.
    fn job<'jobs>(jobs: &'jobs [(String, String)], id: &str) -> Result<&'jobs str, TestError> {
        jobs.iter()
            .find(|(name, _)| name == id)
            .map(|(_, body)| body.as_str())
            .ok_or_else(|| -> TestError { format!("workflow has no job {id}").into() })
    }

    /// Jobs of `.github/workflows/<name>`.
    fn workflow(name: &str) -> Result<Vec<(String, String)>, TestError> {
        Ok(workflow_jobs(&repository_file(&format!(
            ".github/workflows/{name}"
        ))?))
    }

    /// The names of every workflow file in `.github/workflows`, sorted.
    fn workflow_files() -> Result<Vec<String>, TestError> {
        workflow_names(&Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows"))
    }

    /// The names of the workflow files in `directory`, sorted: GitHub Actions
    /// runs both the `yml` and the `yaml` spelling, so both are scanned.
    fn workflow_names(directory: &Path) -> Result<Vec<String>, TestError> {
        let mut names = Vec::new();
        for entry in fs::read_dir(directory)
            .map_err(|error| format!("read {}: {error}", directory.display()))?
        {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if Path::new(&name)
                .extension()
                .is_some_and(|extension| extension == "yml" || extension == "yaml")
            {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }

    /// A workflow in a `.yaml` file is scanned like one in a `.yml` file.
    #[test]
    fn workflow_files_lists_both_yaml_spellings() -> Result<(), TestError> {
        let directory = env::temp_dir().join(format!("rskrb5-workflows-{}", process::id()));
        fs::create_dir_all(&directory)?;
        for name in ["a.yml", "b.yaml", "c.txt", "d.yxml"] {
            fs::write(directory.join(name), "jobs: {}\n")?;
        }
        let names = workflow_names(&directory);
        fs::remove_dir_all(&directory)?;
        assert_eq!(names?, ["a.yml", "b.yaml"]);
        Ok(())
    }

    /// Body of the shell function `name` in `scripts/release-publish.sh`.
    fn release_script_function(name: &str) -> Result<String, TestError> {
        let script = repository_file("scripts/release-publish.sh")?;
        let start = format!("\n{name}() {{\n");
        let (_, rest) = script
            .split_once(start.as_str())
            .ok_or_else(|| format!("release-publish.sh has no function {name}"))?;
        let (body, _) = rest
            .split_once("\n}\n")
            .ok_or_else(|| format!("function {name} is not closed"))?;
        Ok(body.to_owned())
    }

    /// The release coordinator holds no secret and dispatches `publish.yml` at the tag.
    ///
    /// It waits for no environment, so every green CI run reports its tag state
    /// without an approval prompt, and it accepts only `N.N.N` tags.
    #[test]
    fn release_coordinator_holds_no_secret_and_dispatches_publish_at_the_tag()
    -> Result<(), TestError> {
        let text = repository_file(".github/workflows/release.yml")?;
        assert!(
            !text.contains("secrets."),
            "release.yml must not read a secret"
        );
        assert!(
            !text.contains("environment:"),
            "release.yml must not wait for an environment"
        );
        let jobs = workflow("release.yml")?;
        let ids: Vec<&str> = jobs.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(
            ids,
            ["find-tag"],
            "the coordinator has the one job find-tag"
        );
        let find_tag = job(&jobs, "find-tag")?;
        for required in [
            "actions: write",
            "contents: read",
            "release-publish.sh find-tag \"$SHA\" \"$HEAD_BRANCH\"",
            "release-publish.sh check-ref \"refs/tags/$TAG\" \"$SHA\"",
            "gh workflow run publish.yml --ref \"$TAG\"",
        ] {
            assert!(find_tag.contains(required), "find-tag lacks `{required}`");
        }
        let lookup = release_script_function("find_tag")?;
        assert!(
            lookup.contains("No N.N.N tag points at"),
            "find-tag must report a run without a release tag"
        );
        assert!(
            repository_file("scripts/release-publish.sh")?
                .contains("RELEASE_TAG='^[0-9]+\\.[0-9]+\\.[0-9]+$'"),
            "only N.N.N tags, the names the tag ruleset protects, are release tags"
        );
        Ok(())
    }

    /// `publish.yml` runs only on `workflow_dispatch`, verifying before it publishes.
    ///
    /// Its token-free `verify` job re-checks the tag ref, the ancestry on `main`
    /// and the CI result before it packages; `publish` waits in the reviewed
    /// `release` environment and checks the tag again.
    #[test]
    fn publish_runs_at_a_tag_after_a_token_free_verify_job() -> Result<(), TestError> {
        let text = repository_file(".github/workflows/publish.yml")?;
        let (triggers, _) = text
            .split_once("\npermissions:")
            .ok_or("publish.yml has workflow permissions")?;
        assert!(
            triggers.contains("\non:\n  workflow_dispatch:\n"),
            "publish.yml must be dispatched"
        );
        for trigger in ["push:", "pull_request", "workflow_run", "schedule"] {
            assert!(
                !triggers.contains(trigger),
                "publish.yml must run only on workflow_dispatch, not {trigger}"
            );
        }
        let jobs = workflow("publish.yml")?;
        let verify = job(&jobs, "verify")?;
        assert!(
            !verify.contains("secrets."),
            "verify must not read a secret"
        );
        assert!(!verify.contains("environment:"), "verify must not wait");
        for required in [
            "release-publish.sh check-ref \"$REF\" \"$SHA\"",
            "release-publish.sh check-ci-run \"$REPO\" \"$SHA\"",
            "release-publish.sh package",
        ] {
            assert!(verify.contains(required), "verify lacks `{required}`");
        }
        let publish = job(&jobs, "publish")?;
        for required in [
            "needs: verify",
            "environment: release",
            "release-publish.sh check-ref \"$REF\" \"$SHA\"",
        ] {
            assert!(publish.contains(required), "publish lacks `{required}`");
        }
        let check_ref = release_script_function("check_ref")?;
        for required in [
            "^refs/tags/([0-9]+\\.[0-9]+\\.[0-9]+)$",
            "git -C \"$ROOT_DIR\" merge-base --is-ancestor \"$sha\" origin/main",
            "[[ \"$tagged\" == \"$sha\" ]]",
            "[[ \"$version\" == \"$tag\" ]]",
        ] {
            assert!(check_ref.contains(required), "check-ref lacks `{required}`");
        }
        let ci_run = release_script_function("check_ci_run")?;
        for required in [
            ".conclusion == \"success\"",
            ".head_repository.full_name == $repo",
            "(.event == \"push\" or .event == \"workflow_dispatch\")",
        ] {
            assert!(ci_run.contains(required), "check-ci-run lacks `{required}`");
        }
        Ok(())
    }

    /// The registry token reaches only a publish job that builds nothing.
    ///
    /// Every workflow file is scanned, including the live-interop one.
    ///
    /// That job runs no dependency build code (no build, test, dry run or
    /// verifying package); it re-packages with `--no-verify` and must match the
    /// verified sha256.
    #[test]
    fn registry_token_reaches_only_a_publish_job_that_builds_nothing() -> Result<(), TestError> {
        let mut holders = Vec::new();
        for name in workflow_files()? {
            for (id, body) in workflow(&name)? {
                if body.contains("CARGO_REGISTRY_TOKEN") {
                    holders.push(format!("{name}:{id}"));
                }
            }
        }
        assert_eq!(
            holders,
            ["publish.yml:publish"],
            "only the publish job may reference the registry token"
        );
        let jobs = workflow("publish.yml")?;
        let publish = job(&jobs, "publish")?;
        let upload = release_script_function("publish")?;
        let verify_published = release_script_function("verify_published")?;
        for text in [publish, upload.as_str(), verify_published.as_str()] {
            for forbidden in [
                "cargo build",
                "cargo test",
                "cargo check",
                "cargo clippy",
                "cargo doc",
                "cargo run",
                "cargo install",
                "--dry-run",
                "release-publish.sh package",
            ] {
                assert!(
                    !text.contains(forbidden),
                    "the token-holding job runs build code: `{forbidden}`"
                );
            }
        }
        let cargo_calls: Vec<&str> = upload
            .lines()
            .filter(|line| line.contains("&& cargo "))
            .map(str::trim)
            .collect();
        assert_eq!(
            cargo_calls.len(),
            2,
            "publish runs exactly one package and one upload: {cargo_calls:?}"
        );
        assert!(upload.contains("cargo package --locked --no-verify"));
        assert!(upload.contains("cargo publish --locked --no-verify"));
        assert!(
            upload.contains("[[ \"$local_sha\" == \"$expected\" ]]"),
            "the re-package must equal the verified artifact"
        );
        Ok(())
    }

    /// Release recovery creates the missing GitHub release once, from verified bytes.
    ///
    /// After an upload whose GitHub release failed, a re-dispatch verifies the
    /// published bytes and creates the release exactly once; different published
    /// bytes are never certified (`scripts/release-publish.sh self-test`, GNU tools
    /// on Linux, as on the `ubuntu-latest` release runners).
    #[cfg(target_os = "linux")]
    #[test]
    fn release_recovery_verifies_the_published_crate_and_creates_one_release()
    -> Result<(), TestError> {
        use std::process::Command;

        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/release-publish.sh");
        let output = Command::new("bash")
            .arg(&script)
            .arg("self-test")
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("self-test: ok"),
            "release-publish.sh self-test failed ({}):\n{stdout}{stderr}",
            output.status
        );
        Ok(())
    }

    /// Job ids and `workflow_dispatch` input names of `.github/workflows/ci.yml`.
    fn ci_workflow() -> Result<(BTreeSet<String>, BTreeSet<String>), TestError> {
        let text = repository_file(".github/workflows/ci.yml")?;
        let jobs = workflow_jobs(&text).into_iter().map(|(id, _)| id).collect();
        let mut inputs = BTreeSet::new();
        let mut in_dispatch = false;
        let mut in_inputs = false;
        for line in text.lines() {
            let content = line.trim_start();
            if content.is_empty() || content.starts_with('#') {
                continue;
            }
            match line.chars().take_while(|&ch| ch == ' ').count() {
                0 => {
                    in_dispatch = false;
                    in_inputs = false;
                }
                2 => {
                    in_dispatch = content == "workflow_dispatch:";
                    in_inputs = false;
                }
                4 => in_inputs = in_dispatch && content == "inputs:",
                6 if in_inputs => {
                    if let Some(name) = content.strip_suffix(':') {
                        let _: bool = inputs.insert(name.to_owned());
                    }
                }
                _ => {}
            }
        }
        Ok((jobs, inputs))
    }

    /// Collects every string inside `value` into `out`.
    fn collect_strings(value: &Value, out: &mut Vec<String>) {
        if let Some(text) = value.as_str() {
            out.push(text.to_owned());
        } else if let Some(items) = value.as_array() {
            for item in items {
                collect_strings(item, out);
            }
        } else if let Some(table) = value.as_table() {
            for item in table.values() {
                collect_strings(item, out);
            }
        } else {
            // Numbers, booleans and dates carry no prose.
        }
    }

    /// Every parity gate names the fork CI job that runs it; a gate without one is
    /// neither proven nor required for release, and a historical-upstream gate cites
    /// only attributed upstream runs.
    #[test]
    fn parity_gates_correspond_to_fork_ci_jobs() -> Result<(), TestError> {
        let manifest: Table = include_str!("../docs/gokrb5-parity.toml").parse()?;
        let (ci_jobs, _) = ci_workflow()?;
        let gates = manifest
            .get("gate")
            .and_then(Value::as_array)
            .ok_or("manifest has gate array")?;
        for gate in gates.iter().filter_map(Value::as_table) {
            let id = gate
                .get("id")
                .and_then(Value::as_str)
                .ok_or("gate has id")?;
            let ci_job = gate
                .get("ci_job")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("gate {id} has string ci_job"))?;
            let status = gate
                .get("status")
                .and_then(Value::as_str)
                .ok_or("gate has status")?;
            if ci_job.is_empty() {
                assert_ne!(
                    status, "proven",
                    "gate {id} is proven without a fork CI job"
                );
                assert_ne!(
                    gate.get("required_for_release").and_then(Value::as_bool),
                    Some(true),
                    "gate {id} is required for release without a fork CI job"
                );
            } else {
                assert!(
                    ci_jobs.contains(ci_job),
                    "gate {id} names ci_job {ci_job}, which .github/workflows/ci.yml does not define"
                );
            }
            if status == "historical-upstream" {
                assert!(
                    ci_job.is_empty(),
                    "historical-upstream gate {id} must not claim fork CI job {ci_job}"
                );
                let evidence = gate
                    .get("evidence")
                    .and_then(Value::as_array)
                    .ok_or("gate has evidence array")?;
                for item in evidence {
                    let text = item.as_str().ok_or("gate evidence entries are strings")?;
                    assert!(
                        text.starts_with(HISTORICAL_UPSTREAM),
                        "gate {id} evidence lacks the historical upstream attribution: {text}"
                    );
                }
            }
        }
        Ok(())
    }

    /// The manifest and the fixture runbooks cite no hosted run without the historical
    /// upstream attribution, no dispatch input the fork's `ci.yml` lacks, and no
    /// upstream repository as the dispatch target.
    #[test]
    fn manifest_and_runbooks_cite_only_fork_workflow_inputs() -> Result<(), TestError> {
        let (_, inputs) = ci_workflow()?;
        let removed: Vec<String> = UPSTREAM_DISPATCH_INPUTS
            .iter()
            .filter(|&&name| !inputs.contains(name))
            .map(|name| format!("{name}="))
            .collect();

        let manifest: Table = include_str!("../docs/gokrb5-parity.toml").parse()?;
        let mut texts = Vec::new();
        for value in manifest.values() {
            collect_strings(value, &mut texts);
        }
        for text in texts
            .iter()
            .filter(|text| !text.starts_with(HISTORICAL_UPSTREAM))
        {
            assert!(
                !text.contains("GitHub Actions run") && !text.contains("workflow_dispatch run"),
                "manifest cites a hosted run without the historical upstream attribution: {text}"
            );
            for token in &removed {
                assert!(
                    !text.contains(token.as_str()),
                    "manifest cites dispatch input `{token}`, which ci.yml does not declare: {text}"
                );
            }
        }

        for runbook in FIXTURE_RUNBOOKS {
            let text = repository_file(runbook)?;
            for line in text.lines() {
                for token in &removed {
                    assert!(
                        !line.contains(token.as_str()),
                        "{runbook} cites dispatch input `{token}`, which ci.yml does not declare: {line}"
                    );
                }
                assert!(
                    !line.contains("REPO=clelange/rskrb5")
                        && !line.contains("--repo clelange/rskrb5"),
                    "{runbook} targets the upstream repository: {line}"
                );
            }
        }
        Ok(())
    }

    /// Runs the fixture runner's self-test on dummy keytab secrets.
    ///
    /// The generated environment file must be private (mode 0600 in a 0700 directory,
    /// even over an earlier permissive file), `env` must redact keytab secrets, and
    /// `stop` must remove the file.
    #[cfg(unix)]
    #[test]
    fn fixture_runner_env_file_is_private_and_redacted() -> Result<(), TestError> {
        use std::process::Command;

        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/run-gated-integration.sh");
        let output = Command::new("bash")
            .arg(&script)
            .arg("self-test")
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("self-test: ok"),
            "run-gated-integration.sh self-test failed ({}):\n{stdout}{stderr}",
            output.status
        );
        Ok(())
    }
}
