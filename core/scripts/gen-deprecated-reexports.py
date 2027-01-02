#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Adds deprecated-name re-exports beside every `pub use` that re-exports a renamed item, so old
paths such as `xcr_types::ENDURANCE_EPOCH_DRIP_DIVISOR` keep resolving for one release."""
from __future__ import annotations

import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("apply_renames", os.path.join(HERE, "apply-renames.py"))
ar = importlib.util.module_from_spec(spec)
sys.modules["apply_renames"] = ar
spec.loader.exec_module(ar)

BEGIN = "// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)"
END = "// xcr-rename: keep-end"
ALIAS_DEF = re.compile(r"^pub(?:\(crate\))?\s+(?:const\s+fn|fn|type|const|mod)\s+([A-Za-z_][A-Za-z0-9_]*)")
NOTE = re.compile(r'renamed to `([A-Za-z_][A-Za-z0-9_]*)`')


def parse_tree(s: str, prefix: list[str], out: list[tuple[list[str], str, str | None]]) -> None:
    s = s.strip()
    if not s:
        return
    if s.endswith("}") and "{" in s:
        brace = s.index("{")
        head = s[:brace].rstrip(":").strip()
        p = prefix + [x for x in head.split("::") if x]
        inner = s[brace + 1:-1]
        depth, cur = 0, ""
        for ch in inner:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            if ch == "," and depth == 0:
                parse_tree(cur, p, out)
                cur = ""
            else:
                cur += ch
        parse_tree(cur, p, out)
        return
    alias = None
    m = re.match(r"^(.*?)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)$", s)
    if m:
        s, alias = m.group(1).strip(), m.group(2)
    segs = [x for x in s.split("::") if x]
    out.append((prefix + segs[:-1], segs[-1], alias))


def main() -> int:
    apply = "--apply" in sys.argv
    root = sys.argv[sys.argv.index("--root") + 1]
    files = [(p, k) for p, k in ar.iter_files(root) if k == "rs"]
    # 1. which new names have a deprecated old-name alias, and under which old name
    old_of: dict[str, str] = {}
    for p, _ in files:
        src = open(p, encoding="utf-8", newline="").read()
        if BEGIN not in src:
            continue
        block = src[src.index(BEGIN):]
        lines = block.split("\n")
        for i, line in enumerate(lines):
            m = ALIAS_DEF.match(line.strip()) if not line.startswith(" ") else None
            if m and i >= 1:
                nm = NOTE.search("\n".join(lines[max(0, i - 3):i]))
                if nm:
                    old_of[nm.group(1)] = m.group(1)
    # 2. companion re-exports
    added = 0
    for p, _ in files:
        src = open(p, encoding="utf-8", newline="").read()
        code_parts = [t for k, t in ar.lex_rust(src.split(BEGIN)[0]) if k == "code"]
        code = "".join(code_parts)
        extra: list[str] = []
        for m in re.finditer(r"(?m)^(pub)\s+use\s+([^;]+);", code):
            vis, tree = m.group(1), " ".join(m.group(2).split())
            leaves: list[tuple[list[str], str, str | None]] = []
            try:
                parse_tree(tree, [], leaves)
            except Exception:
                continue
            for path, leaf, alias in leaves:
                if alias is None and leaf in old_of and path:
                    line = f"{vis} use {'::'.join(path)}::{old_of[leaf]};"
                    if line not in extra and line not in src:
                        extra.append(line)
        if not extra:
            continue
        added += len(extra)
        eol = "\r\n" if "\r\n" in src else "\n"
        body = eol.join(["#[allow(deprecated)]", *extra[:1]] + sum((["#[allow(deprecated)]", e] for e in extra[1:]), []))
        if BEGIN in src:
            src = src.replace(END, body + eol + END, 1)
        else:
            src = src.rstrip("\r\n") + eol + eol + BEGIN + eol + body + eol + END + eol
        print(os.path.relpath(p, root), extra)
        if apply:
            open(p, "w", encoding="utf-8", newline="").write(src)
    print("re-exports added:", added)
    return 0


if __name__ == "__main__":
    sys.exit(main())
