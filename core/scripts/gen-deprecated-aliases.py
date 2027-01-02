#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Generates `#[deprecated]` compatibility aliases for items renamed by `apply-renames.py`.

For every `pub` / `pub(crate)` type, constant, free function, associated function, method and
module whose name the migration changed, appends to the defining file, between
`// xcr-rename: keep-begin` and `// xcr-rename: keep-end` (which the rename engine never
touches):

* `pub type Old<..> = New<..>;` for structs, enums and type aliases,
* `pub const OLD: T = NEW;` (or `Self::NEW`) for constants,
* a one-line forwarding wrapper for functions and methods,
* `pub use self::new as old;`-style module aliases,

each tagged `#[deprecated(since = "0.5.8", note = "renamed to `New` ...")]`, and adds matching
re-exports next to every `pub use` that re-exports a renamed item. Usage:

    python gen-deprecated-aliases.py --backup <pre-rename zip> --root D:/-XCR [--apply]
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import re
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("apply_renames", os.path.join(HERE, "apply-renames.py"))
ar = importlib.util.module_from_spec(spec)
sys.modules["apply_renames"] = ar
spec.loader.exec_module(ar)

SINCE = "0.5.8"
BEGIN = "// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)"
END = "// xcr-rename: keep-end"
DEF = re.compile(
    r"^(?P<ind>[ ]*)(?P<vis>pub(?:\(crate\))?)\s+(?P<q>(?:const\s+|unsafe\s+)*)"
    r"(?P<kind>fn|struct|enum|type|trait|const|static|mod)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
)


def rename_ident(name: str, rel: str) -> str:
    for r in ar.RENAMES:
        if r.old == name and ar.in_scope(rel, r):
            return r.new
    if ar.POCKET_TOKEN.fullmatch(name):
        return ar.pocket_to_account(name)
    return name


def note(new: str) -> str:
    return f'#[deprecated(since = "{SINCE}", note = "renamed to `{new}` (docs/NAMING_MIGRATION.md)")]'


def balanced(text: str, start: int, open_c: str, close_c: str) -> int:
    depth = 0
    for i in range(start, len(text)):
        if text[i] == open_c:
            depth += 1
        elif text[i] == close_c:
            depth -= 1
            if depth == 0:
                return i
    return -1


def split_top(s: str) -> list[str]:
    parts, depth, cur = [], 0, ""
    s = s.replace("->", "\x00")
    for ch in s:
        if ch in "<([{":
            depth += 1
        elif ch in ">)]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return [p.replace("\x00", "->").strip() for p in parts if p.strip()]


def generics_of(text: str, after: int) -> tuple[str, str]:
    """Returns (`<params>`, `<args>`) for a generic list starting at `after`, or ("", "")."""
    j = after
    while j < len(text) and text[j] == " ":
        j += 1
    if j >= len(text) or text[j] != "<":
        return "", ""
    end = balanced(text, j, "<", ">")
    params = split_top(text[j + 1:end])
    decl, args = [], []
    for p in params:
        p = p.split("=")[0].strip()
        if p.startswith("const "):
            decl.append(p)
            args.append(p[6:].split(":")[0].strip())
        else:
            base = p.split(":")[0].strip()
            decl.append(base)
            args.append(base)
    return "<" + ", ".join(decl) + ">", "<" + ", ".join(args) + ">"


def preceding_attrs(lines: list[str], idx: int) -> list[str]:
    out = []
    k = idx - 1
    while k >= 0 and (lines[k].strip().startswith("#[") or lines[k].strip().startswith("///")):
        s = lines[k].strip()
        if s.startswith("#[allow") or s.startswith("#[expect") or s.startswith("#[cfg"):
            out.insert(0, s)
        k -= 1
    return out


def fn_wrapper(src: str, pos: int, old: str, new: str, receiver_ctx: bool) -> str | None:
    """Builds a single-line forwarding wrapper from the new function's signature at `pos`."""
    body_open = None
    depth = 0
    i = pos
    while i < len(src):
        c = src[i]
        if c in "(<[":
            depth += 1
        elif c in ")>]":
            depth -= 1
        elif c == "-" and i + 1 < len(src) and src[i + 1] == ">":
            i += 2
            continue
        elif c == "{" and depth == 0:
            body_open = i
            break
        elif c == ";" and depth == 0:
            return None
        i += 1
    if body_open is None:
        return None
    sig = " ".join(src[pos:body_open].split())
    m = re.search(r"\bfn\s+" + re.escape(new) + r"\b", sig)
    if not m:
        return None
    p_open = sig.find("(", m.end())
    p_close = balanced(sig, p_open, "(", ")")
    params = split_top(sig[p_open + 1:p_close])
    args, has_self = [], False
    for p in params:
        q = p
        if q in ("self", "&self", "&mut self", "mut self") or q.startswith("self:") or q.startswith("mut self:"):
            has_self = True
            continue
        if q.startswith("mut "):
            q = q[4:]
        name = q.split(":")[0].strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            return None
        args.append(name)
    old_sig = sig[:m.start()] + "fn " + old + sig[m.end():]
    old_sig = re.sub(r"\bmut\s+([A-Za-z_][A-Za-z0-9_]*)\s*:", r"\1:", old_sig)
    if has_self:
        call = f"Self::{new}(self{''.join(', ' + a for a in args)})"
    elif receiver_ctx:
        call = f"Self::{new}({', '.join(args)})"
    else:
        call = f"{new}({', '.join(args)})"
    return f"{old_sig} {{ {call} }}"


def enclosing_impl(lines: list[str], idx: int, ind: int) -> str | None:
    want = " " * (ind - 4)
    for k in range(idx - 1, -1, -1):
        line = lines[k]
        if line.startswith(want + "impl") and (len(want) == 0 or not line.startswith(want + " ")):
            header = line
            j = k
            while "{" not in header and j + 1 < len(lines):
                j += 1
                header += " " + lines[j].strip()
            header = header[: header.index("{")].strip()
            if re.search(r"\bfor\b", header):
                return None
            return header
        if line.startswith(want) and line.strip() and not line.startswith(want + " ") and not line.strip().startswith(("#", "//", "}")):
            if not line.startswith(want + "impl"):
                return None
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--backup", required=True)
    ap.add_argument("--root", required=True)
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()

    z = zipfile.ZipFile(args.backup)
    moved = {os.path.normpath(o): os.path.join(os.path.dirname(os.path.normpath(o)), n) for o, n in ar.FILE_RENAMES}
    renamed_items: dict[str, list[tuple[str, str]]] = {}  # file -> [(old, new)] defined there
    skipped: list[str] = []
    total = 0
    for name in z.namelist():
        if not name.endswith(".rs"):
            continue
        rel_old = os.path.normpath(name)
        parts = rel_old.split(os.sep)
        if any(ex == rel_old or rel_old.startswith(ex + os.sep) for ex in ar.EXCLUDED_PATHS):
            continue
        if "tests" in parts or "benches" in parts or "examples" in parts or parts[-1].endswith("tests.rs"):
            continue
        rel = moved.get(rel_old, rel_old)
        path = os.path.join(args.root, rel)
        if not os.path.exists(path):
            continue
        old_src = z.read(name).decode("utf-8")
        cur = open(path, encoding="utf-8", newline="").read()
        if BEGIN in cur:
            continue
        cur_lines = cur.split("\n")
        old_code = old_src
        blocks: list[str] = []
        impl_blocks: dict[str, list[str]] = {}
        for ol in old_code.split("\n"):
            m = DEF.match(ol)
            if not m:
                continue
            ind = len(m.group("ind"))
            if ind not in (0, 4):
                continue
            oname, kind, vis = m.group("name"), m.group("kind"), m.group("vis")
            nname = rename_ident(oname, rel)
            if nname == oname:
                continue
            # locate the new definition at the same indentation
            pat = re.compile(r"^" + " " * ind + re.escape(vis) + r"\s+(?:const\s+|unsafe\s+)*" + kind + r"\s+" + re.escape(nname) + r"\b")
            idx = next((i for i, l in enumerate(cur_lines) if pat.match(l)), None)
            if idx is None:
                skipped.append(f"{rel}: {kind} {oname} -> {nname} (new definition not found)")
                continue
            attrs = preceding_attrs(cur_lines, idx)
            line_pos = sum(len(l) + 1 for l in cur_lines[:idx])
            item: list[str] = []
            if ind == 4:
                header = enclosing_impl(cur_lines, idx, ind)
                if header is None:
                    skipped.append(f"{rel}: {kind} {oname} in a trait impl or unknown block")
                    continue
                if kind == "fn":
                    w = fn_wrapper(cur, line_pos, oname, nname, receiver_ctx=True)
                    if w is None:
                        skipped.append(f"{rel}: fn {oname} (signature not forwardable)")
                        continue
                    item = attrs + [note(nname), "#[inline]", w]
                elif kind == "const":
                    cm = re.match(r"^\s*" + re.escape(vis) + r"\s+const\s+" + re.escape(nname) + r"\s*:\s*([^=]+)=", cur_lines[idx])
                    if not cm:
                        skipped.append(f"{rel}: assoc const {oname} (type not on one line)")
                        continue
                    item = attrs + [note(nname), f"{vis} const {oname}: {cm.group(1).strip()} = Self::{nname};"]
                else:
                    skipped.append(f"{rel}: {kind} {oname} inside impl")
                    continue
                impl_blocks.setdefault(header, []).extend(item)
                total += 1
                continue
            if kind in ("struct", "enum", "type"):
                after = cur_lines[idx].find(nname) + len(nname)
                decl, use_args = generics_of(cur_lines[idx], after)
                item = attrs + [note(nname), f"{vis} type {oname}{decl} = {nname}{use_args};"]
            elif kind == "const":
                cm = re.match(r"^" + re.escape(vis) + r"\s+const\s+" + re.escape(nname) + r"\s*:\s*([^=]+)=", cur_lines[idx])
                if not cm:
                    skipped.append(f"{rel}: const {oname} (type not on one line)")
                    continue
                item = attrs + [note(nname), f"{vis} const {oname}: {cm.group(1).strip()} = {nname};"]
            elif kind == "fn":
                w = fn_wrapper(cur, line_pos, oname, nname, receiver_ctx=False)
                if w is None:
                    skipped.append(f"{rel}: fn {oname} (signature not forwardable)")
                    continue
                item = attrs + [note(nname), "#[inline]", w]
            elif kind == "mod":
                item = attrs + [note(nname), f"{vis} mod {oname} {{", f"    pub use super::{nname}::*;", "}"]
            else:
                skipped.append(f"{rel}: {kind} {oname} (no alias form)")
                continue
            blocks.extend(["#[allow(dead_code)]" if not l.startswith("#[") and False else l for l in item])
            renamed_items.setdefault(rel, []).append((oname, nname))
            total += 1
        for header, items in impl_blocks.items():
            blocks.append("#[allow(dead_code, clippy::too_many_arguments)]")
            blocks.append(header + " {")
            blocks.extend("    " + l for l in items)
            blocks.append("}")
        if blocks:
            # every alias item may be unreachable from outside its crate
            out_lines = []
            for l in blocks:
                if l.startswith(f"#[deprecated"):
                    out_lines.append("#[allow(dead_code, clippy::too_many_arguments)]")
                out_lines.append(l)
            eol = "\r\n" if "\r\n" in cur else "\n"
            alias_block = BEGIN + eol + eol.join(out_lines) + eol + END
            tm = re.search(r"(?m)^#\[cfg\(test\)\]\r?\n(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{", cur)
            if tm:
                head = cur[:tm.start()].rstrip("\r\n")
                tail = cur[tm.start():].rstrip("\r\n")
                text = (head + eol + eol if head else "") + alias_block + eol + eol + tail + eol
            else:
                text = cur.rstrip("\r\n") + eol + eol + alias_block + eol
            if args.apply:
                open(path, "w", encoding="utf-8", newline="").write(text)
    print(f"aliases generated: {total}")
    for s in skipped:
        print("skipped:", s)
    return 0


if __name__ == "__main__":
    sys.exit(main())
