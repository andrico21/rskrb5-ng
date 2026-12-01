#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
# How to run: python3 scripts/lint-gates/rust_modules.py --self-test
"""Module tree of a crate, read from its sources (no compiler needed).

`build_tree(read, roots)` follows `mod x;` declarations from the crate roots
the way rustc loads files: `#[path = "..."]` (also inside `cfg_attr`),
`x.rs` and `x/mod.rs`, the directory a non-`mod.rs` file gives its children,
and inline `mod x { ... }` blocks. The result maps each file to every module
path it is mounted at (a file mounted as `pub mod cryptography;` through
`#[path = "crypto.rs"]` has the path `cryptography`), and each module to the
types (`struct`, `enum`, `union`, `trait`, `type`) it declares at module
level. `include!("x.rs")` is not a module: the included file is mounted at the module
the call sits in, so its items carry that module's path. `cfg` is not
evaluated, so every alternative of a `#[cfg]`-gated `mod` is mounted.
"""

from __future__ import annotations

import posixpath
import re
import sys
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Final

from rust_lex import iter_attributes, strip_comments_and_strings

ROOTS: Final = ("src/lib.rs", "src/main.rs")
ROOT_FILES: Final = frozenset({"lib.rs", "main.rs", "mod.rs"})
TOKEN: Final = re.compile(
    r"\{|\}"
    r"|(?<![\w$])mod\s+(?:r#)?(?P<mod>\w+)\s*(?P<end>[;{])"
    r"|(?<![\w$])(?:r#)?(?P<include>include)\s*!\s*[(\[{]"
    r"|(?<![\w$])(?:struct|enum|union|trait|type)\s+(?:r#)?(?P<type>\w+)"
)
STRING_ARGUMENT: Final = re.compile(r'\s*"([^"\\]*)"')
PATH_VALUE: Final = re.compile(r'[\[(,]\s*(?:r#)?path\s*=\s*"([^"\\]*)"')
VISIBILITY: Final = re.compile(r"(?:pub(?:\s*\([^)]*\))?)?\s*\Z")

ModulePath = tuple[str, ...]


@dataclass
class ModuleTree:
    """Where each file is mounted and what each module declares."""

    mounts: dict[str, list[ModulePath]] = field(default_factory=dict)
    types: dict[ModulePath, set[str]] = field(default_factory=dict)
    inline: set[ModulePath] = field(default_factory=set)

    def declaring(self, name: str) -> list[ModulePath]:
        """Every module that declares a type called `name`."""
        return sorted(path for path, names in self.types.items() if name in names)


@dataclass(frozen=True)
class Mount:
    """A `mod x;` declaration or an `include!("x.rs")` found in a file, not yet
    resolved to a file. An include has no `name`: its items belong to the
    module the call sits in."""

    chain: ModulePath
    name: str | None
    path: str | None


def declared_path(original: str, stripped: str, at: int) -> str | None:
    """The `#[path = "..."]` literal among the attributes before offset `at`."""
    attributes = {end: start for start, end, _, _ in iter_attributes(stripped)}
    cursor = len(VISIBILITY.sub("", stripped[:at]))
    while (end := len(stripped[:cursor].rstrip())) in attributes:
        cursor = attributes[end]
        if found := PATH_VALUE.search(original[cursor:end]):
            return found[1]
    return None


def scan_file(
    text: str,
) -> tuple[list[Mount], dict[ModulePath, set[str]], set[ModulePath]]:
    """(out-of-line mods and includes, types per inline-relative module, inline
    module paths)."""
    stripped = strip_comments_and_strings(text)
    stack: list[str | None] = []
    mounts: list[Mount] = []
    types: dict[ModulePath, set[str]] = {(): set()}
    inline: set[ModulePath] = set()
    for token in TOKEN.finditer(stripped):
        chain = tuple(name for name in stack if name is not None)
        if token[0] == "}":
            if stack:
                stack.pop()
        elif token[0] == "{":
            stack.append(None)
        elif token["include"]:
            if literal := STRING_ARGUMENT.match(text, token.end()):
                mounts.append(Mount(chain, None, literal[1]))
        elif token["mod"]:
            if token["end"] == "{":
                stack.append(token["mod"])
                inline.add((*chain, token["mod"]))
                types.setdefault((*chain, token["mod"]), set())
            else:
                path = declared_path(text, stripped, token.start())
                mounts.append(Mount(chain, token["mod"], path))
        elif None not in stack:
            types.setdefault(chain, set()).add(token["type"])
    return mounts, types, inline


def child_file(
    read: Callable[[str], str | None], file: str, path_loaded: bool, mount: Mount
) -> tuple[str, bool] | None:
    """The file `mount` loads, and whether it was loaded through `#[path]`."""
    directory = posixpath.dirname(file)
    if mount.name is None:
        target = posixpath.normpath(posixpath.join(directory, mount.path or ""))
        return (target, True) if read(target) is not None else None
    owns_directory = (
        path_loaded
        or posixpath.basename(file) in ROOT_FILES
        or file.endswith("/mod.rs")
    )
    children = (
        directory
        if owns_directory
        else posixpath.join(directory, posixpath.splitext(posixpath.basename(file))[0])
    )
    if mount.path is not None:
        base = posixpath.join(children, *mount.chain) if mount.chain else directory
        target = posixpath.normpath(posixpath.join(base, mount.path))
        return (target, True) if read(target) is not None else None
    base = posixpath.join(children, *mount.chain)
    for candidate in (
        posixpath.join(base, f"{mount.name}.rs"),
        posixpath.join(base, mount.name, "mod.rs"),
    ):
        if read(candidate) is not None:
            return candidate, False
    return None


def build_tree(
    read: Callable[[str], str | None], roots: tuple[str, ...] = ROOTS
) -> ModuleTree:
    tree = ModuleTree()
    queue: deque[tuple[str, ModulePath, bool]] = deque(
        (root, (), False) for root in roots if read(root) is not None
    )
    seen: set[tuple[str, ModulePath]] = set()
    while queue:
        file, base, path_loaded = queue.popleft()
        if (file, base) in seen:
            continue
        seen.add((file, base))
        tree.mounts.setdefault(file, []).append(base)
        mounts, types, inline = scan_file(read(file) or "")
        for relative, names in types.items():
            tree.types.setdefault((*base, *relative), set()).update(names)
        tree.inline |= {(*base, *relative) for relative in inline}
        for mount in mounts:
            if (found := child_file(read, file, path_loaded, mount)) is not None:
                inner = (*base, *mount.chain, *([mount.name] if mount.name else []))
                queue.append((found[0], inner, found[1]))
    return tree


def self_test() -> int:
    sources = {
        "src/lib.rs": (
            '#[path = "crypto.rs"]\npub mod cryptography;\nmod plain;\n'
            '#[cfg(feature = "x")]\n#[path = "alt.rs"]\nmod gated;\n'
            "mod error;\nmod inline_block {\n    mod nested;\n    pub struct InBlock;\n}\n"
            '// mod commented_out;\nconst S: &str = "mod in_string;";\n'
        ),
        "src/crypto.rs": (
            'pub struct Top;\n#[path = "crypto/camellia.rs"]\npub mod camellia;\n'
            "pub fn f() { struct Local; }\n"
        ),
        "src/crypto/camellia.rs": (
            "pub enum CtsCmacEtype { A }\n"
            '#[path = "camellia/etype.rs"]\nmod etype;\n'
            "trait T { type Item; }\n"
        ),
        "src/crypto/camellia/etype.rs": "impl super::CtsCmacEtype {}\n",
        "src/plain.rs": 'mod child;\n#[cfg_attr(unix, path = "other.rs")]\nmod via_attr;\n',
        "src/plain/child.rs": "pub union U { a: u8 }\nmod deeper;\n",
        "src/plain/child/deeper.rs": "pub type Alias = u8;\n",
        "src/other.rs": "pub struct Other;\n",
        "src/alt.rs": "pub struct Alt;\n",
        "src/inline_block/nested.rs": "pub struct Nested;\n",
        "src/error.rs": 'include!("error/any.rs");\nconst T: &str = include_str!("x.txt");\n',
        "src/error/any.rs": "pub struct AnyError;\n",
    }
    tree = build_tree(sources.get)
    assert tree.mounts["src/crypto.rs"] == [("cryptography",)], tree.mounts
    assert tree.mounts["src/crypto/camellia/etype.rs"] == [
        ("cryptography", "camellia", "etype")
    ]
    assert tree.mounts["src/alt.rs"] == [("gated",)]
    assert tree.mounts["src/inline_block/nested.rs"] == [("inline_block", "nested")]
    assert tree.mounts["src/plain/child/deeper.rs"] == [("plain", "child", "deeper")]
    assert tree.mounts["src/other.rs"] == [("plain", "via_attr")], tree.mounts
    assert tree.mounts["src/error/any.rs"] == [("error",)], tree.mounts
    assert tree.declaring("AnyError") == [("error",)]
    assert "src/commented_out.rs" not in tree.mounts
    assert tree.inline == {("inline_block",)}
    assert tree.declaring("CtsCmacEtype") == [("cryptography", "camellia")]
    assert tree.declaring("Top") == [("cryptography",)]
    assert tree.declaring("InBlock") == [("inline_block",)]
    assert tree.declaring("Alias") == [("plain", "child", "deeper")]
    assert tree.declaring("U") == [("plain", "child")]
    # Items of function bodies and associated types are not module-level types.
    assert tree.declaring("Local") == [] and tree.declaring("Item") == []
    assert build_tree({}.get).mounts == {}
    print(
        "rust_modules self-test: ok (#[path] mounts, cfg_attr path, mod.rs-less "
        "children, include!, inline blocks, module-level types only)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(self_test() if "--self-test" in sys.argv else 2)
