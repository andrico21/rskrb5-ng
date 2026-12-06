#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
# How to run: python3 scripts/lint-gates/changelog_rows.py --enforce
"""Hold the changelog to the registers' behaviour changes.

Every `fixed` row of `docs/review/followup-6586b7a.md` and of
`docs/review/parity-register.md` whose "Behaviour change" cell does not
declare no change (it begins with `none`, is `no`, or begins with
`new API only` or `Test infrastructure only`; a `none for ...` or
`none that ...` cell scopes the absence to a subset, so it declares a
change outside that subset) must name its register ID in `CHANGELOG.md`, so
an observable change cannot ship without a release-record entry. Only the ID is matched (as a whole token, a range `FU-X-P10 to
FU-X-P15` names every row between): the wording is free.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Final

from mutants_report import cells

ROOT: Final = Path(__file__).resolve().parents[2]
REGISTER: Final = "docs/review/followup-6586b7a.md"
REGISTERS: Final = (REGISTER, "docs/review/parity-register.md")
CHANGELOG: Final = "CHANGELOG.md"
ROW_ID: Final = re.compile(r"FU-[A-Z]+-[RP]?\d+")
NO_CHANGE: Final = re.compile(
    r"(?:none(?![a-z])(?! (?:for|that)\b)|no(?: \(|\.?$)|new API only(?![a-z])|Test infrastructure only(?![a-z]))",
    re.IGNORECASE,
)
ID_RANGE: Final = re.compile(r"(?<![\w-])(FU-[A-Z]+-[RP]?)(\d+) to \1(\d+)(?![\w-])")


def changed_rows(register: str, path: str = REGISTER) -> list[str]:
    rows = []
    for line in register.splitlines():
        values = cells(line)
        if not values or not values[0].startswith("FU-"):
            continue
        if (
            len(values) != 7
            or ROW_ID.fullmatch(values[0]) is None
            or values[3] not in {"fixed", "dismissed", "transferred", "open"}
            or any(not value for value in values[:6])
            or (values[3] == "fixed" and values[5] == "-")
        ):
            raise RegisterSchemaError(f"{path}: uninterpretable FU row: {line}")
        if values[3] == "fixed" and NO_CHANGE.match(values[5]) is None:
            rows.append(values[0])
    return rows


class RegisterSchemaError(ValueError):
    """A FU row cannot be interpreted as the seven-column register schema."""


def named_ids(changelog: str) -> set[str]:
    named = set(re.findall(r"(?<![\w-])FU-[A-Z]+-[RP]?\d+(?![\w-])", changelog))
    for prefix, first, last in ID_RANGE.findall(changelog):
        named.update(
            f"{prefix}{number:0{len(first)}d}"
            for number in range(int(first), int(last) + 1)
        )
    return named


def check(root: Path) -> list[str]:
    changelog = (root / CHANGELOG).read_text(encoding="utf-8")
    named = named_ids(changelog)
    problems = []
    for path in REGISTERS:
        try:
            changed = changed_rows((root / path).read_text(encoding="utf-8"), path)
        except RegisterSchemaError as error:
            return [str(error)]
        problems += [
            f"{path}: {row} records a behaviour change missing from {CHANGELOG}"
            for row in changed
            if row not in named
        ]
    return problems


def self_test() -> int:
    header = "| ID | Sev | Title | Status | Proof | Behaviour change | Evidence |\n"
    register = header + "".join(
        f"| {row} | minor | t | {status} | p | {change} | e |\n"
        for row, status, change in (
            ("FU-CLI-R1", "fixed", "Constructor returns Result."),
            ("FU-CLI-R15", "fixed", "DER must match."),
            ("FU-DOC-R2", "fixed", "none; documentation only"),
            ("FU-DOC-R4", "fixed", "NONE: tooling only"),
            ("FU-CLI-R16", "fixed", "Nonempty input is rejected."),
            ("FU-GATE-R3", "dismissed", "Would have changed a gate."),
        )
    )
    cases = (
        ("- Constructors (FU-CLI-R1).\n- DER (FU-CLI-R15).\n- Input (FU-CLI-R16).\n", []),
        ("- DER (FU-CLI-R15).\n- Input (FU-CLI-R16).\n", ["FU-CLI-R1"]),
        ("- Constructors (FU-CLI-R1, FU-CLI-R15-x, FU-CLI-R16).\n", ["FU-CLI-R15"]),
        ("- Constructors (FU-CLI-R1).\n- DER (FU-CLI-R15).\n", ["FU-CLI-R16"]),
        ("", ["FU-CLI-R1", "FU-CLI-R15", "FU-CLI-R16"]),
    )
    plan2 = header + "".join(
        f"| {row} | minor | t | {status} | p | {change} | e |\n"
        for row, status, change in (
            ("FU-KDP-P01", "fixed", "yes: an IPv6 reply up to 65,527 bytes is accepted"),
            ("FU-KDP-P02", "fixed", "no"),
            ("FU-KDP-P03", "fixed", "no (the type is new)"),
            ("FU-KDP-P04", "fixed", "new API only"),
            ("FU-KDP-P05", "fixed", "Test infrastructure only"),
            ("FU-KDP-P06", "fixed", "none (new API)"),
            ("FU-KDP-P07", "fixed", "no buffer is required for a ticket"),
            ("FU-KDP-P10", "fixed", "yes: a zone id is an error"),
            ("FU-KDP-P11", "fixed", "yes: a second change"),
            ("FU-KDP-P12", "open", "pending"),
        )
    )
    with TemporaryDirectory() as directory:
        root = Path(directory)
        (root / REGISTERS[0]).parent.mkdir(parents=True)
        (root / REGISTERS[0]).write_text(register, encoding="utf-8")
        (root / REGISTERS[1]).write_text(header, encoding="utf-8")
        for changelog, expected in cases:
            (root / CHANGELOG).write_text(changelog, encoding="utf-8")
            found = [ROW_ID.search(problem)[0] for problem in check(root)]
            assert found == expected, (changelog, found)
        (root / REGISTERS[1]).write_text(plan2, encoding="utf-8")
        for changelog, expected in (
            ("- All (FU-CLI-R1, FU-CLI-R15, FU-CLI-R16, FU-KDP-P01, FU-KDP-P07, FU-KDP-P10 to FU-KDP-P12).\n", []),
            ("- All (FU-CLI-R1, FU-CLI-R15, FU-CLI-R16, FU-KDP-P01, FU-KDP-P07, FU-KDP-P10 to FU-KDP-P11).\n", []),
            ("- All (FU-CLI-R1, FU-CLI-R15, FU-CLI-R16, FU-KDP-P07, FU-KDP-P10 to FU-KDP-P11).\n", ["FU-KDP-P01"]),
            ("- All (FU-CLI-R1, FU-CLI-R15, FU-CLI-R16, FU-KDP-P01, FU-KDP-P10 to FU-KDP-P11).\n", ["FU-KDP-P07"]),
            ("- All (FU-CLI-R1, FU-CLI-R15, FU-CLI-R16, FU-KDP-P01, FU-KDP-P07, FU-KDP-P10).\n", ["FU-KDP-P11"]),
        ):
            (root / CHANGELOG).write_text(changelog, encoding="utf-8")
            found = [ROW_ID.search(problem)[0] for problem in check(root)]
            assert found == expected, (changelog, found)
        scoped = header + "".join(
            f"| {row} | minor | t | fixed | p | {change} | e |\n"
            for row, change in (
                ("FU-KDP-P20", "none for valid tickets; tickets with X are now accepted"),
                ("FU-KDP-P21", "none that a caller relied on: a new variant"),
                ("FU-KDP-P22", "none; documentation only"),
            )
        )
        (root / REGISTERS[0]).write_text(header, encoding="utf-8")
        (root / REGISTERS[1]).write_text(scoped, encoding="utf-8")
        for changelog, expected in (
            ("", ["FU-KDP-P20", "FU-KDP-P21"]),
            ("- Tickets (FU-KDP-P20).\n", ["FU-KDP-P21"]),
            ("- Tickets (FU-KDP-P20 to FU-KDP-P21).\n", []),
        ):
            (root / CHANGELOG).write_text(changelog, encoding="utf-8")
            found = [ROW_ID.search(problem)[0] for problem in check(root)]
            assert found == expected, (changelog, found)
        (root / REGISTERS[1]).write_text(header, encoding="utf-8")
        (root / CHANGELOG).write_text("", encoding="utf-8")
        failures = []
        for label, row in (
            (
                "escaped title",
                r"| FU-CLI-R999 | minor | AS \| TGS admission | fixed | proof | Rejects bad input. | evidence |",
            ),
            (
                "escaped proof",
                r"| FU-CLI-R999 | minor | admission | fixed | AS \| none | Rejects bad input. | evidence |",
            ),
            ("uninterpretable", "| FU-CLI-R999 | minor | admission | fixed | proof |"),
        ):
            (root / REGISTERS[0]).write_text(header + row + "\n", encoding="utf-8")
            problems = check(root)
            if len(problems) != 1 or "FU-CLI-R999" not in problems[0]:
                failures.append((label, problems))
        assert not failures, ("register rows escaped enforcement", failures)
    print("changelog_rows self-test passed")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--enforce", action="store_true")
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    problems = check(args.root)
    print("\n".join([*problems, f"changelog_rows: {len(problems)} problem(s)"]))
    return int(args.enforce and bool(problems))


if __name__ == "__main__":
    sys.exit(main())
