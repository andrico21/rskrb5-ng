#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
# How to run: python3 scripts/lint-gates/workflow_gate.py --enforce
"""Hold the CI wiring of the gates and the release toolchain pin.

* The `lint-gates` job of `ci.yml` and the `lint-gates` hook of `prek.toml`
  each run every command in `REQUIRED`: the gate self-tests and enforcements,
  the error-variant construction audit with its self-test, and the offline
  self-tests of the AD dispatch helper, the AD preflight, the
  fixture runner and the release script. The job may not be skipped or allowed
  to fail.
* The `setid` job of `ci.yml` runs the real secure-environment decision of
  `os_decision_of_this_process` in a privileged copy of the library test
  binary (a file capability on Linux, set-uid root on macOS) with
  `RSKRB5_EXPECT_DECISION=restricted`, and its plain-copy control. The job may
  not be skipped or allowed to fail.
* Every action is pinned to a full commit SHA, each `dtolnay/rust-toolchain`
  channel (`# stable`, `# master`, `# nightly`) to one SHA across all
  workflows, and the release workflows set up their toolchain only with the
  `# stable` revision CI exercises.
* The `clippy-windows` and `clippy-macos` jobs of `ci.yml` lint every feature
  closure that `feature_closures.py` computes: the `closures` job compiles them
  for Linux only. The jobs may not be skipped or allowed to fail.
* Every workflow that installs a gate tool (`cargo-deny`, `cargo-audit`,
  `cargo-vet`) installs it at an exact version, `<tool>@x.y.z`.
"""

from __future__ import annotations

import argparse
import re
import shlex
import json
import sys
import tomllib
from workflow_shape import mandatory_runs
from workflow_yaml import structure, children, only, subtree
from pathlib import Path
from contextlib import redirect_stdout
from io import StringIO
from tempfile import TemporaryDirectory
from typing import Final

ROOT: Final = Path(__file__).resolve().parents[2]
PARSER_INSTALL: Final = (
    "python3 -m pip install --require-hashes -r scripts/lint-gates/requirements.txt"
)
REQUIRED: Final = (
    'for s in scripts/lint-gates/*.py scripts/check-error-constructions.py; do python3 "$s" --self-test',
    "python3 scripts/lint-gates/allow_gate.py --enforce",
    "python3 scripts/lint-gates/exception_gate.py --enforce",
    "python3 scripts/lint-gates/profile_eq.py --clippy-toml",
    "python3 scripts/lint-gates/completeness_check.py",
    "python3 scripts/lint-gates/facade_gate.py --enforce",
    "python3 scripts/lint-gates/prose_gate.py --enforce",
    "python3 scripts/lint-gates/feature_closures.py check-ci .github/workflows/ci.yml",
    "python3 scripts/lint-gates/dep_admission.py --enforce",
    "python3 scripts/lint-gates/leaf_features.py --enforce",
    "python3 scripts/lint-gates/advisory_ignores.py --enforce",
    "python3 scripts/lint-gates/fuzz_lint.py --enforce",
    "python3 scripts/lint-gates/fuzz_coverage.py --enforce",
    "python3 scripts/lint-gates/gate_hygiene.py --enforce",
    "python3 scripts/lint-gates/workflow_gate.py --enforce",
    "python3 scripts/check-error-constructions.py",
    "python3 scripts/check-config-relations.py --self-test",
    "python3 scripts/check-config-relations.py",
    "python3 scripts/lint-gates/package_links.py --enforce",
    "python3 scripts/lint-gates/overlay_facts.py --enforce",
    "python3 scripts/lint-gates/changelog_rows.py --enforce",
    "python3 scripts/check-github-ad-gate.py --self-test",
    "python3 scripts/check-ad-integration-env-smoke.py",
    "bash scripts/run-gated-integration.sh self-test",
    "bash scripts/release-publish.sh self-test",
    "lint-migration src tests examples fuzz",
)
RELEASE_WORKFLOWS: Final = ("release.yml", "publish.yml")
# GitHub Actions runs both spellings; any other file in the directory is refused.
WORKFLOW_SUFFIXES: Final = (".yml", ".yaml")
WORKFLOW_SUFFIX_PROBLEM: Final = "{name}: a workflow file must end in .yml or .yaml"
USES: Final = re.compile(r"([\w.-]+/[\w./-]+)@([^\s]+)(?:\s+#\s*(\S+))?")

SELF_TEST_LOOP: Final = REQUIRED[0] + " || exit 1; done"
CI_NEGATIVE: Final = (
    "grep -rn lint-migration src tests examples fuzz && exit 1\ntest $? -eq 1"
)
HOOK_NEGATIVE: Final = (
    "{ rg -n lint-migration src tests examples fuzz; test $? -eq 1; }"
)


def effective_commands(blocks: list[str], hook: bool = False) -> set[str]:
    """Accept only the documented fail-closed command grammar, never shell substrings."""
    accepted = set()
    for block in blocks:
        if "SELF_TEST_LOOP" in block or "NEGATIVE_SEARCH" in block:
            continue
        if hook:
            try:
                argv = shlex.split(block)
            except ValueError:
                continue
            if len(argv) != 3 or argv[:2] != ["bash", "-c"]:
                continue
            script = argv[2]
            prefix = "export PYTHONDONTWRITEBYTECODE=1; "
            if not script.startswith(prefix):
                continue
            script = script[len(prefix) :]
            script = script.replace(SELF_TEST_LOOP, "SELF_TEST_LOOP").replace(
                HOOK_NEGATIVE, "NEGATIVE_SEARCH"
            )
            commands = script.split(" && ")
        else:
            commands = [
                block.replace(SELF_TEST_LOOP, "SELF_TEST_LOOP").replace(
                    CI_NEGATIVE, "NEGATIVE_SEARCH"
                )
            ]
        mapped = []
        for command in commands:
            if command == "SELF_TEST_LOOP":
                mapped.append(REQUIRED[0])
            elif command == "NEGATIVE_SEARCH":
                mapped.append(REQUIRED[-1])
            elif command in REQUIRED[1:-1] or (not hook and command == PARSER_INSTALL):
                mapped.append(command)
            else:
                mapped = []
                break
        accepted.update(mapped)
    return accepted


def wiring_errors(workflow: str, prek: str) -> list[str]:
    errors = []
    blocks: list[str] = []
    try:
        blocks = mandatory_runs(workflow, "lint-gates")
        if blocks.count(PARSER_INSTALL) != 1 or any(
            index <= blocks.index(PARSER_INSTALL)
            for index, block in enumerate(blocks)
            if effective_commands([block])
            and (
                block == SELF_TEST_LOOP
                or re.search(r"package_(?:links|markdown|anchors)\b", block)
            )
        ):
            errors.append(
                "lint-gates must install hash-pinned parser dependencies before every parser importer"
            )
        for block in blocks:
            if not effective_commands([block]):
                errors.append("lint-gates contains an unapproved run block")
    except (RuntimeError, ValueError) as error:
        errors.append(str(error))
    hook_config = tomllib.loads(prek)
    if any(key in hook_config for key in ("files", "exclude")):
        errors.append("global hook file filters may not suppress lint gates")
    hooks = [
        hook
        for repo in hook_config.get("repos", [])
        for hook in repo.get("hooks", [])
        if hook.get("id") == "lint-gates"
    ]
    entry = hooks[0].get("entry", "") if len(hooks) == 1 else ""
    if len(hooks) != 1:
        errors.append(f"prek.toml needs exactly one lint-gates hook, has {len(hooks)}")
    else:
        hook = hooks[0]
        expected = {
            "language": "system",
            "pass_filenames": False,
            "stages": ["pre-push", "manual"],
            "files": r"\.(rs|toml|py|yml|md)$",
        }
        if any(hook.get(key) != value for key, value in expected.items()):
            errors.append("lint-gates hook must retain its pre-push applicability")
        if set(hook) - {"id", "name", "entry", *expected}:
            errors.append("unsupported lint-gates hook applicability setting")
    ci_commands = effective_commands(blocks)
    hook_commands = effective_commands([entry], hook=True)
    for command in REQUIRED:
        if command not in ci_commands:
            errors.append(f"ci.yml lint-gates does not run `{command}`")
        if command not in hook_commands:
            errors.append(f"prek.toml lint-gates does not run `{command}`")
    return errors


def pin_errors(workflows: dict[str, str]) -> list[str]:
    errors = []
    channels: dict[str, set[str]] = {}
    for name, text in sorted(workflows.items()):
        try:
            lines = structure(text)
        except RuntimeError as error:
            errors.append(f"{name}: {error}")
            continue
        for line in lines:
            if line.key != "uses":
                continue
            number = line.number
            match = USES.fullmatch(line.value)
            if match is None:
                errors.append(f"{name}:{number}: unsupported action reference")
                continue
            action, ref, comment = match.groups()
            if not re.fullmatch(r"[0-9a-f]{40}", ref):
                errors.append(
                    f"{name}:{number}: {action} is not pinned to a commit SHA"
                )
            elif comment is None:
                errors.append(f"{name}:{number}: action pin needs a version comment")
            if action == "dtolnay/rust-toolchain":
                channels.setdefault(comment or "(no channel comment)", set()).add(ref)
                if name in RELEASE_WORKFLOWS and comment != "stable":
                    errors.append(
                        f"{name}:{number}: the release toolchain must use CI's "
                        f"`# stable` dtolnay/rust-toolchain revision, not `# {comment}`"
                    )
    for channel, refs in sorted(channels.items()):
        if len(refs) > 1:
            errors.append(
                f"dtolnay/rust-toolchain `# {channel}` is pinned to {sorted(refs)}"
            )
    return errors


# Core "Required CI Tools": these tools decide whether a merge is allowed, and
# `cargo install` ignores the dependency cooldown, so each install names one
# exact version (FU-DOC-P14).
GATE_TOOLS: Final = frozenset({"cargo-deny", "cargo-audit", "cargo-vet"})
EXACT_TOOL: Final = re.compile(r"[a-z-]+@\d+\.\d+\.\d+")
CARGO_INSTALL: Final = re.compile(r"\bcargo(?:\s+\+\S+)?\s+install\b(.*)")


def gate_tool_errors(workflows: dict[str, str]) -> list[str]:
    errors = []
    for name, text in sorted(workflows.items()):
        for number, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("#") or not (install := CARGO_INSTALL.search(line)):
                continue
            errors += [
                f"{name}:{number}: {token.split('@')[0]} is a gate tool: install it as `<tool>@x.y.z`"
                for token in install[1].split()
                if token.split("@")[0] in GATE_TOOLS and not EXACT_TOOL.fullmatch(token)
            ]
    return errors


SETID_JOB: Final = re.compile(
    r"^  setid:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", re.DOTALL | re.MULTILINE
)
SETID_TEST: Final = "secure_env::decision_tests::tests::os_decision_of_this_process"
SETID_REQUIRED: Final = (
    "name: setid",
    "fail-fast: false",
    "os: [ubuntu-latest, macos-latest]",
    'sudo setcap cap_net_bind_service+ep "$RUNNER_TEMP/elevated"',
    'sudo chmod u+s "$RUNNER_TEMP/elevated"',
    f'RSKRB5_EXPECT_DECISION=restricted "$RUNNER_TEMP/elevated" {SETID_TEST} --exact --nocapture',
    'grep -q "test result: ok. 1 passed" elevated.log',
    f'RSKRB5_EXPECT_DECISION=restricted "$RUNNER_TEMP/plain" {SETID_TEST} --exact',
    f'"$RUNNER_TEMP/plain" {SETID_TEST} --exact',
    '[ "$rc" -ne 0 ] && [ "$rc2" -eq 0 ]',
)
SETID_FORBIDDEN: Final = re.compile(
    r"""^\s*(?:-\s+)?["']?(?:continue-on-error|needs)["']?\s*:|\|\|\s*(?:true|:)\b"""
)
SETID_IF: Final = re.compile(r"""^\s*(?:-\s+)?["']?if["']?\s*:""")


def setid_errors(ci: str) -> list[str]:
    """The `setid` job must run the real set-id decision on Linux and macOS, unskippably (S-01)."""
    match = SETID_JOB.search(ci)
    if match is None:
        return ["ci.yml has no `setid` job (the real set-id decision test, S-01)"]
    job = match[1]
    errors = [
        f"ci.yml setid job lacks `{needle}`"
        for needle in SETID_REQUIRED
        if needle not in job
    ]
    for line in job.splitlines():
        if SETID_FORBIDDEN.search(line):
            errors.append(f"ci.yml setid job may not be skipped or tolerated: `{line.strip()}`")
        if SETID_IF.search(line) and line.split(":", 1)[1].strip() != "runner.os == 'macOS'":
            errors.append(f"ci.yml setid job may not be conditional: `{line.strip()}`")
    return errors


MEMBER_DOC: Final = (
    ("docs", ("RUSTDOCFLAGS: \"-D warnings\"", "run: cargo +stable doc -p rskrb5-ng-os --no-deps")),
    ("platform-macos", ("RUSTDOCFLAGS: \"-D warnings\"", "run: cargo doc -p rskrb5-ng-os --no-deps")),
    ("platform-windows", ("RUSTDOCFLAGS: \"-D warnings\"", "run: cargo doc -p rskrb5-ng-os --no-deps")),
)


# `--no-lock`: the Windows and macOS runners have no `flock`.
SWEEP: Final = "scripts/lint-gates/feature_closures.py run --clippy-only --no-lock"
CLOSURE_SWEEP: Final = (
    ("clippy-windows", (f"run: python {SWEEP}",)),
    ("clippy-macos", (f"run: python3 {SWEEP}",)),
)


def job_span(ci: str, job: str) -> re.Match[str] | None:
    return re.search(
        rf"^  {job}:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", ci, re.DOTALL | re.MULTILINE
    )


def job_line_errors(ci: str, table: tuple[tuple[str, tuple[str, ...]], ...], purpose: str) -> list[str]:
    """Each job of `table` must exist and hold each of its lines, unchanged."""
    errors = []
    for job, required in table:
        match = job_span(ci, job)
        if match is None:
            errors.append(f"ci.yml has no `{job}` job")
            continue
        lines = {line.strip().removeprefix("- ") for line in match[1].splitlines()}
        errors += [
            f"ci.yml {job} lacks `{needle}` ({purpose})"
            for needle in required
            if needle not in lines
        ]
    return errors


def member_doc_errors(ci: str) -> list[str]:
    """The jobs that compile the platform items must run the rustdoc lints of `rskrb5-ng-os` (C30-U6-03)."""
    return job_line_errors(ci, MEMBER_DOC, "rustdoc lints of rskrb5-ng-os")


def closure_sweep_errors(ci: str) -> list[str]:
    """The Windows and macOS clippy jobs must lint every feature closure, unskippably (FU-CI-P02)."""
    errors = job_line_errors(ci, CLOSURE_SWEEP, "clippy over every feature closure")
    for job, _ in CLOSURE_SWEEP:
        match = job_span(ci, job)
        for line in match[1].splitlines() if match else []:
            if SETID_FORBIDDEN.search(line) or SETID_IF.search(line):
                errors.append(f"ci.yml {job} may not be skipped or tolerated: `{line.strip()}`")
    return errors


def check(root: Path) -> list[str]:
    files = sorted(
        path for path in (root / ".github/workflows").iterdir() if path.is_file()
    )
    workflows = {
        path.name: path.read_text(encoding="utf-8")
        for path in files
        if path.suffix in WORKFLOW_SUFFIXES
    }
    suffix_errors = [
        WORKFLOW_SUFFIX_PROBLEM.format(name=path.name)
        for path in files
        if path.suffix not in WORKFLOW_SUFFIXES
    ]
    link_errors = []
    try:
        ci = workflows.get("ci.yml", "")
        runs = mandatory_runs(ci, "docs-validate")
        if runs != ["(cd docs/rust-guidelines && sha256sum -c SHA256SUMS)"]:
            raise RuntimeError(
                "docs-validate must execute the guideline checksum check"
            )
        lines = structure(ci)
        top = [i for i, line in enumerate(lines) if line.indent == 0]
        jobs = only(lines, top, "jobs", "ci.yml")
        docs = only(lines, children(lines, jobs), "docs-validate", "jobs")
        steps = [
            line.value.split("@", 1)[0] if line.key == "uses" else "checksum"
            for line in subtree(lines, docs)
            if line.key in {"uses", "run"}
        ]
        if steps != ["actions/checkout", "checksum", "lycheeverse/lychee-action"]:
            raise RuntimeError(
                "docs-validate needs checkout, checksum and mandatory lychee scan in order"
            )
    except RuntimeError as error:
        link_errors.append(str(error))
    return (
        suffix_errors
        + link_errors
        + setid_errors(workflows.get("ci.yml", ""))
        + member_doc_errors(workflows.get("ci.yml", ""))
        + closure_sweep_errors(workflows.get("ci.yml", ""))
        + gate_tool_errors(workflows)
        + wiring_errors(
            workflows.get("ci.yml", ""),
            (root / "prek.toml").read_text(encoding="utf-8"),
        )
        + pin_errors(workflows)
    )


def self_test() -> int:
    actual_ci = (ROOT / ".github/workflows/ci.yml").read_text()
    actual_hook = (ROOT / "prek.toml").read_text()
    install = (
        "python3 -m pip install --require-hashes -r scripts/lint-gates/requirements.txt"
    )
    for replacement in ("", install.replace("--require-hashes ", "")):
        assert wiring_errors(actual_ci.replace(install, replacement), actual_hook), (
            "unverified parser installation accepted"
        )
    assert wiring_errors(
        actual_ci.replace(
            "      - name: Run every lint gate self-test",
            "      - run: " + install + "\n      - name: Run every lint gate self-test",
        ),
        actual_hook,
    ), "duplicate parser installation accepted"
    assert check(ROOT) == [], "actual workflows must enforce required checks"
    assert setid_errors(actual_ci) == [], "the actual setid job must satisfy its own gate"
    assert setid_errors("jobs:\n  test:\n    name: test\n"), "a missing setid job accepted"
    assert member_doc_errors(actual_ci) == [], member_doc_errors(actual_ci)
    assert member_doc_errors("jobs:\n  docs:\n    name: docs\n"), "missing member rustdoc accepted"
    for job, required in MEMBER_DOC:
        span = job_span(actual_ci, job)
        assert span is not None, job
        for needle in required:
            body = re.sub(rf"(?m)^(\s*(?:- )?){re.escape(needle)}$", r"\1true", span[1])
            hostile = actual_ci[: span.start(1)] + body + actual_ci[span.end(1) :]
            assert [e for e in member_doc_errors(hostile) if f"{job} lacks" in e], (
                f"{job}: removed `{needle}` accepted"
            )
    assert closure_sweep_errors(actual_ci) == [], closure_sweep_errors(actual_ci)
    assert closure_sweep_errors("jobs:\n  docs:\n    name: docs\n"), "a missing closure sweep accepted"
    for job, (needle,) in CLOSURE_SWEEP:
        span = job_span(actual_ci, job)
        assert span is not None and needle in span[1], job
        for before, after in (
            (needle, "run: true"),
            (needle, f"# {needle}"),
            (needle, f"{needle} || true"),
            (needle, f"if: false\n        {needle}"),
            ("    runs-on:", "    continue-on-error: true\n    runs-on:"),
            ("    runs-on:", "    needs: mutants\n    runs-on:"),
        ):
            assert before in span[1], before
            hostile = actual_ci[: span.start(1)] + span[1].replace(before, after, 1) + actual_ci[span.end(1) :]
            assert [e for e in closure_sweep_errors(hostile) if f"ci.yml {job} " in e], (
                f"{job}: weakened closure sweep accepted: {after}"
            )
    setid_job = SETID_JOB.search(actual_ci)
    assert setid_job is not None
    setid_text = setid_job[1]
    for before, after in (
        ("os: [ubuntu-latest, macos-latest]", "os: [ubuntu-latest]"),
        ("os: [ubuntu-latest, macos-latest]", "os: [windows-latest, macos-latest]"),
        ("fail-fast: false", "fail-fast: true"),
        (
            'RSKRB5_EXPECT_DECISION=restricted "$RUNNER_TEMP/elevated"',
            '"$RUNNER_TEMP/elevated"',
        ),
        (
            'RSKRB5_EXPECT_DECISION=restricted "$RUNNER_TEMP/elevated"',
            'RSKRB5_EXPECT_DECISION=restricted "$RUNNER_TEMP/plain"',
        ),
        ("sudo chmod u+s", "sudo chmod u+x"),
        ("sudo setcap cap_net_bind_service+ep", "sudo setcap -r"),
        ('grep -q "test result: ok. 1 passed" elevated.log', "true"),
        ('[ "$rc" -ne 0 ] && [ "$rc2" -eq 0 ]', "true"),
        ("    name: setid\n", "    name: setid\n    continue-on-error: true\n"),
        ("    name: setid\n", "    name: setid\n    needs: mutants\n"),
        (
            "    name: setid\n",
            "    name: setid\n    if: github.event_name == 'schedule'\n",
        ),
        ("    name: setid\n", "    name: setid\n    if: false\n"),
        ("tee elevated.log\n", "tee elevated.log || true\n"),
    ):
        assert before in setid_text, before
        hostile = actual_ci.replace(setid_text, setid_text.replace(before, after, 1))
        assert setid_errors(hostile), f"weakened setid job accepted: {after}"
    commands = [SELF_TEST_LOOP, *REQUIRED[1:-1]]
    run = "".join(
        f"      - run: {command}\n" for command in [PARSER_INSTALL, *commands]
    )
    run += (
        "      - run: |\n          " + CI_NEGATIVE.replace("\n", "\n          ") + "\n"
    )
    ci = (
        "jobs:\n  lint-gates:\n    runs-on: ubuntu-latest\n    steps:\n"
        + run
        + "  next:\n    steps: []\n"
    )
    prek = (
        '[[repos]]\nrepo = "local"\nhooks = [{ id = "lint-gates", entry = '
        + json.dumps(
            "bash -c 'export PYTHONDONTWRITEBYTECODE=1; "
            + " && ".join([*commands, HOOK_NEGATIVE])
            + "'"
        )
        + ', language = "system", pass_filenames = false, stages = ["pre-push", "manual"], files = "\\\\.(rs|toml|py|yml|md)$" }]\n'
    )
    assert wiring_errors(ci, prek) == [], wiring_errors(ci, prek)
    assert wiring_errors(ci.replace(f"      - run: {PARSER_INSTALL}\n", ""), prek), (
        "missing parser installation accepted"
    )
    late_install = ci.replace(f"      - run: {PARSER_INSTALL}\n", "").replace(
        f"      - run: {SELF_TEST_LOOP}\n",
        f"      - run: {SELF_TEST_LOOP}\n      - run: {PARSER_INSTALL}\n",
    )
    assert wiring_errors(late_install, prek), "parser installed after self-tests"
    # FU-CI-R16: enforcement also imports the parser on startup.
    enforcement = "      - run: python3 scripts/lint-gates/package_links.py --enforce\n"
    early_enforcement = ci.replace(enforcement, "").replace(
        f"      - run: {PARSER_INSTALL}\n",
        enforcement + f"      - run: {PARSER_INSTALL}\n",
    )
    assert wiring_errors(early_enforcement, prek), (
        "parser enforcement before install accepted"
    )
    assert wiring_errors(
        ci.replace("    steps:\n", "    needs: mutants\n    steps:\n", 1), prek
    ), "skippable prerequisite admitted"
    for variable in ("BASH_ENV", "PYTHONOPTIMIZE", "PYTHONPATH", "PATH", "LD_PRELOAD"):
        for position in ("    steps:\n", "      - run: " + REQUIRED[2] + "\n"):
            extra = f'      - run: echo "{variable}=hostile" >> "$GITHUB_ENV"\n'
            hostile = ci.replace(position, position + extra, 1)
            assert wiring_errors(hostile, prek), (
                f"extra environment step accepted: {variable}"
            )
    assert wiring_errors(
        ci.replace(
            "    steps:\n",
            '    steps:\n      - run: echo /tmp/bin >> "$GITHUB_PATH"\n',
            1,
        ),
        prek,
    ), "extra PATH step accepted"
    actual_prek = (ROOT / "prek.toml").read_text()
    for before, after in (
        ('stages = ["pre-push", "manual"]', 'stages = ["manual"]'),
        ('id = "lint-gates"', 'id = "lint-gates"\nexclude = ".*"'),
        ('id = "lint-gates"', 'id = "lint-gates"\ntypes = ["python"]'),
        ('id = "lint-gates"', 'id = "lint-gates"\ntypes_or = ["python"]'),
        ('id = "lint-gates"', 'id = "lint-gates"\nexclude_types = ["rust"]'),
        ('id = "lint-gates"', 'id = "lint-gates"\nalways_run = false'),
        ('files = "\\\\.(rs|toml|py|yml|md)$"', 'files = "never-match"'),
        ('language = "system"', 'language = "fail"'),
        ("pass_filenames = false", "pass_filenames = true"),
    ):
        hostile = actual_prek.replace(before, after)
        assert wiring_errors(actual_ci, hostile), f"suppressed hook accepted: {after}"
    for setting in ('exclude = ".*"', 'files = "never-match"'):
        assert wiring_errors(actual_ci, setting + "\n" + actual_prek), setting
    for setting in (
        "container: ubuntu:24.04",
        "container:\n      image: ubuntu:24.04\n      options: --env PYTHONOPTIMIZE=1",
        "container:\n      image: ubuntu:24.04\n      options: --env BASH_ENV=/tmp/skip-gates",
        "services:\n      helper:\n        image: ubuntu:24.04\n        options: --privileged",
        "options: --env PYTHONOPTIMIZE=1",
        "'container': {image: ubuntu:24.04, options: '--env PYTHONOPTIMIZE=1'}",
    ):
        hostile = ci.replace("    steps:\n", f"    {setting}\n    steps:\n", 1)
        assert wiring_errors(hostile, prek), (
            f"container execution override accepted: {setting}"
        )
    for key in (
        r'"\u0069f"',
        r'"\x69f"',
        r'"\u0065nv"',
        r'"\u0073hell"',
        r'"\U00000069f"',
    ):
        hostile = ci.replace(
            "      - run: " + REQUIRED[1],
            "      - " + key + ": false\n        run: " + REQUIRED[1],
        )
        assert wiring_errors(hostile, prek), f"escaped execution key accepted: {key}"
    for key in ("shell", "defaults", '"shell"', '"defaults"'):
        for hostile in (
            f"{key}: hostile\n" + ci,
            ci.replace("    steps:\n", f"    {key}: hostile\n    steps:\n", 1),
            ci.replace(
                "      - run: " + REQUIRED[1],
                f"      - {key}: hostile\n        run: " + REQUIRED[1],
            ),
        ):
            assert wiring_errors(hostile, prek), f"execution override accepted: {key}"
    for variable in (
        "BASH_ENV",
        "PYTHONOPTIMIZE",
        "PATH",
        "PYTHONPATH",
        "ENV",
        "SHELL",
    ):
        for hostile in (
            f"env:\n  {variable}: hostile\n" + ci,
            ci.replace(
                "    steps:\n", f"    env:\n      {variable}: hostile\n    steps:\n", 1
            ),
            ci.replace(
                "      - run: " + REQUIRED[1],
                f"      - env:\n          {variable}: hostile\n        run: "
                + REQUIRED[1],
            ),
        ):
            assert wiring_errors(hostile, prek), (
                f"interpreter override accepted: {variable}"
            )
    for key in [
        '"if"',
        "'if'",
        '"continue-on-error"',
        '"shell"',
        '"defaults"',
        '"working-directory"',
    ]:
        hostile = ci.replace(
            "      - run: " + REQUIRED[1],
            "      - " + key + ": false\n        run: " + REQUIRED[1],
        )
        assert wiring_errors(hostile, prek), f"quoted execution key accepted: {key}"
    assert wiring_errors(
        ci.replace("  next:", "    steps:\n      - run: true\n  next:"), prek
    ), "duplicate steps accepted"
    assert wiring_errors(ci.replace(SELF_TEST_LOOP, "SELF_TEST_LOOP"), prek)
    assert wiring_errors(
        ci.replace(
            "      - run: " + REQUIRED[1],
            "      - run: " + REQUIRED[1] + "\n        run: echo skipped",
        ),
        prek,
    )
    for wrapper in [
        "echo '{command}'",
        "printf '%s' '{command}'",
        "# {command}",
        "if false; then {command}; fi",
        "{command} || true",
        "cat <<'EOF'\n{command}\nEOF",
    ]:
        fake = ci.replace(
            "run: " + REQUIRED[1], "run: " + wrapper.format(command=REQUIRED[1])
        )
        assert wiring_errors(fake, prek), wrapper
        fake_hook = prek.replace(
            REQUIRED[1],
            wrapper.format(command=REQUIRED[1])
            .replace('"', '\\"')
            .replace("\n", "\\n"),
        )
        assert wiring_errors(ci, fake_hook), wrapper
    ad = "python3 scripts/check-ad-integration-env-smoke.py"
    dropped = ci.replace(f"      - run: {ad}\n", f"      # - run: {ad}\n")
    assert wiring_errors(dropped, prek) == [f"ci.yml lint-gates does not run `{ad}`"]
    assert f"prek.toml lint-gates does not run `{ad}`" in wiring_errors(
        ci, prek.replace(ad, "true")
    )
    advisory = ci.replace(
        "    steps:\n", "    continue-on-error: true\n    steps:\n", 1
    )
    assert any("continue-on-error" in error for error in wiring_errors(advisory, prek))
    assert gate_tool_errors({"ci.yml": actual_ci}) == [], gate_tool_errors({"ci.yml": actual_ci})
    for tool in sorted(GATE_TOOLS):
        for command in (
            f"cargo install {tool} --locked",
            f"cargo install {tool}@0 --locked",
            f"cargo install {tool}@^0.23 --locked",
            f"cargo +stable install --locked {tool}@0.23",
        ):
            assert gate_tool_errors({"ci.yml": f"        run: {command}\n"}), command
        assert gate_tool_errors({"ci.yml": f"        run: cargo install {tool}@1.2.3 --locked\n"}) == []
        assert gate_tool_errors({"ci.yml": f"      # cargo install {tool} --locked\n"}) == []
    assert gate_tool_errors({"ci.yml": "        run: cargo install cargo-machete --locked\n"}) == []
    sha = "a" * 40
    for key in ('"uses"', "'uses'"):
        assert pin_errors({"release.yml": f"      - {key}: actions/checkout@v7\n"}), (
            "quoted unpinned action admitted"
        )
        assert (
            pin_errors({"release.yml": f"      - {key}: actions/checkout@{sha} # v7\n"})
            == []
        )
    other = "b" * 40
    stable = f"      - uses: dtolnay/rust-toolchain@{sha} # stable\n"
    assert pin_errors({"ci.yml": stable, "publish.yml": stable}) == []
    assert pin_errors(
        {"ci.yml": stable, "publish.yml": stable.replace(sha, other)}
    ) == [f"dtolnay/rust-toolchain `# stable` is pinned to {sorted([sha, other])}"]
    master = f"      - uses: dtolnay/rust-toolchain@{other} # master\n"
    assert len(pin_errors({"ci.yml": stable + master, "release.yml": master})) == 1
    assert pin_errors({"ci.yml": "      - uses: actions/checkout@v7\n"}) == [
        "ci.yml:1: actions/checkout is not pinned to a commit SHA"
    ]
    with TemporaryDirectory() as directory:
        root = Path(directory)
        (root / ".github/workflows").mkdir(parents=True)
        (root / ".github/workflows/ci.yml").write_text(ci + stable)
        (root / ".github/workflows/publish.yml").write_text(master)
        (root / "prek.toml").write_text(prek)
        with redirect_stdout(StringIO()):
            assert main(["--root", str(root)]) == 0
            assert main(["--enforce", "--root", str(root)]) == 1
    # C30-U6-01: Actions runs `.yaml` workflows too, and any other suffix is refused.
    unpinned = "      - uses: actions/checkout@v7\n"
    with TemporaryDirectory() as directory:
        root = Path(directory)
        (root / ".github/workflows").mkdir(parents=True)
        (root / ".github/workflows/ci.yml").write_text(actual_ci)
        (root / "prek.toml").write_text(actual_hook)
        assert check(root) == []
        (root / ".github/workflows/hostile.yaml").write_text(unpinned)
        assert check(root) == [
            "hostile.yaml:1: actions/checkout is not pinned to a commit SHA"
        ]
        (root / ".github/workflows/hostile.yaml").rename(
            root / ".github/workflows/hostile.yxml"
        )
        assert check(root) == [WORKFLOW_SUFFIX_PROBLEM.format(name="hostile.yxml")]
    print(
        "workflow_gate self-test: ok (dropped and advisory wiring, split and release pins, unpinned action)"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--enforce", action="store_true")
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    try:
        errors = check(args.root)
    except (OSError, tomllib.TOMLDecodeError) as error:
        errors = [str(error)]
    print("\n".join(errors + [f"workflow_gate: {len(errors)} problem(s)"]))
    return int(args.enforce and bool(errors))


if __name__ == "__main__":
    sys.exit(main())
