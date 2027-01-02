#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Terminology rename migration (`docs/NAMING_MIGRATION.md`).

Renames Rust identifiers to standard cryptographic, mathematical and financial terms across the
multi-repo workspace. The engine is wire-, disk- and consensus-neutral by construction:

* It never edits the inside of Rust string, byte-string, raw-string or char literals, so every
  domain-separation tag (`"XCR.…"`), JSON key, CLI flag and pinned label stays byte-identical.
  The one exception is an inline format capture (`"{old_name}"`), which names a variable and
  must follow it; the formatted output is unchanged.
* Inside comments and Markdown it never edits text between double quotes.
* It matches whole identifier tokens only (`[A-Za-z0-9_]` boundaries, case-sensitive).
* Any line containing the marker `xcr-rename: keep` is left untouched; the `#[deprecated]`
  compatibility aliases carry that marker so re-running the script is idempotent.

Stalled branches can migrate mechanically:

    python xcr-core/scripts/apply-renames.py --root D:/-XCR            # dry run, prints counts
    python xcr-core/scripts/apply-renames.py --root D:/-XCR --apply    # rewrites files

Old names keep compiling for one release through `#[deprecated]` aliases (types, functions,
methods, constants). Enum variants and struct fields cannot be aliased in Rust; they carry
`#[doc(alias = "<old>")]` and are listed in the migration table, and this script rewrites them.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass, field

KEEP_MARKER = "xcr-rename: keep"

RUST_REPOS = [
    "xcr-protocol", "xcr-immutable", "xcr-core", "xcr-gateway", "xcr-client-shared", "xcr-ui",
    "xcr-desktop", "xcr-tui", "xcr-android", "xcr-ios", "xcr-operator-keys", "xcr-keys",
    "xcr-web-wallet", "xcr-explorer",
]
# Never rewritten: open in an editor / owns unrelated identically named items.
EXCLUDED_PATHS = [
    os.path.join("xcr-core", "crates", "xcr-sim"),
    os.path.join("xcr-core", "docs", "NAMING_MIGRATION.md"),
    "xcr-web",
]
SKIP_DIRS = {"target", ".git", "node_modules"}
MD_ROOTS = ["xcr-core", "xcr-immutable"]


@dataclass
class Rename:
    old: str
    new: str
    md: bool = False                 # also rewrite Markdown docs
    scope: list[str] | None = None   # path prefixes (relative to root); None = all Rust repos
    code_only: bool = False          # skip comments (for common English words)
    note: str = ""
    pattern: re.Pattern = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.pattern = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(self.old) + r"(?![A-Za-z0-9_])")


J = os.path.join
STARK = J("xcr-immutable", "crates", "proofs", "xcr-stark")
CORE = "xcr-core"
WAL_FILES = [
    J("xcr-core", "crates", "xcr-wal-store", "src"),
    J("xcr-immutable", "crates", "ledger", "xcr-state", "src", "wal_codec.rs"),
]
CONTRACT_OPS = J("xcr-core", "crates", "xcr-node", "src", "mesh_node", "contract_ops.rs")

RENAMES: list[Rename] = [
    # ---- Tier 1: misleading security terminology -------------------------------------------
    Rename("record_mac_16", "record_checksum_16", md=True, note="unkeyed truncated hash, not a MAC"),
    Rename("ForsStatelessKeypair", "ForsFewTimeKeypair", md=True),
    Rename("ForsStatelessPublicKey", "ForsFewTimePublicKey", md=True),
    Rename("ForsStatelessSignature", "ForsFewTimeSignature", md=True),
    Rename("ForsStateless", "ForsFewTime", md=True, note="FORS is a few-time signature scheme"),
    Rename("Signature65", "SignatureBytes", md=True),
    Rename("signature_65", "signature_bytes", md=True),
    Rename("actor_sig65", "actor_signature_bytes", md=True),
    Rename("voucher_sig65", "voucher_signature_bytes", md=True),
    Rename("owner_sig65", "owner_signature_bytes", md=True),
    Rename("drawer_sig65", "drawer_signature_bytes", md=True),
    Rename("decode_sig65_hex", "decode_signature_hex", md=True),
    Rename("sig65", "signature_bytes", md=True, note="hybrid signatures are >= 3,375 bytes"),
    Rename("stealth_kdf", "derive_stealth_tweak", md=True),
    Rename("kdf", "stealth_tweak", md=True, note="hashed stealth shared secret (claim witness)"),
    Rename("_kdf", "_stealth_tweak"),
    Rename("kdf1", "stealth_tweak1"),
    Rename("kdf2", "stealth_tweak2"),
    Rename("bad_kdf", "bad_stealth_tweak"),
    Rename("scan_kdf", "scan_stealth_tweak"),
    Rename("other_kdf", "other_stealth_tweak"),
    Rename("sp_kdf", "sp_stealth_tweak"),
    Rename("their_kdf", "their_stealth_tweak"),
    Rename("under_kdf", "under_stealth_tweak"),
    Rename("compute_scan_tag", "compute_view_tag", md=True),
    Rename("matches_scan_tag", "matches_view_tag", md=True),
    Rename("Rng", "ZkMaskPrf", scope=[J(STARK, "src", "prover.rs")], code_only=True),
    # ---- Tier 2: mathematical and financial precision ---------------------------------------
    Rename("EndogenousThermodynamicIndex", "WorkPerCreditEma", md=True),
    Rename("next_fee_year_bits", "next_trailing_fee_ems_bits", md=True),
    Rename("FEE_YEAR_EPOCHS", "FEE_EMS_TIME_CONSTANT_EPOCHS", md=True),
    Rename("fee_year_after_bits", "trailing_fee_ems_after_bits"),
    Rename("fee_year_bits", "trailing_fee_ems_bits", md=True),
    Rename("fee_year", "trailing_fee_ems"),
    Rename("SetFeeYear", "SetTrailingFeeEms", md=True),
    Rename("TAG_SET_FEE_YEAR", "TAG_SET_TRAILING_FEE_EMS", md=True),
    Rename("drip_for_epoch_drought_rationed", "release_for_epoch_with_inflow", md=True),
    Rename("drip_for_epoch", "release_for_epoch", md=True),
    Rename("ENDURANCE_EPOCH_DRIP_DIVISOR", "ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS", md=True),
    Rename("supply_floor_bps", "legacy_supply_floor_bps"),
    Rename("SUPPLY_FLOOR_BPS", "LEGACY_SUPPLY_FLOOR_BPS", md=True),
    Rename("PRACTICE_SUPPLY_FLOOR_EPOCH", "PRACTICE_RULES_V2_EPOCH", md=True),
    Rename("compute_with_supply_guard", "compute_with_legacy_supply_floor", md=True),
    Rename("settle_epoch_with_supply_guard", "settle_epoch_with_legacy_supply_floor", md=True),
    Rename("effective_floor_bps", "effective_legacy_floor_bps"),
    Rename("DigitalCheck", "DigitalCheque", md=True),
    Rename("MeteredCheckError", "MeteredChequeError", md=True),
    Rename("MeteredCheck", "MeteredCheque", md=True),
    Rename("check_status", "cheque_status", md=True),
    Rename("check_cancelled_marker", "cheque_cancelled_marker", md=True),
    Rename("ThreeRoomFeeController", "LaneFeeMarket", md=True),
    Rename("FAST_PAY_ROOM_CAP", "FAST_PATH_LANE_CAPACITY", md=True),
    Rename("CONTRACT_SEAL_ROOM_CAP", "SEAL_LANE_CAPACITY", md=True),
    Rename("SHIELDED_POOL_ROOM_CAP", "SHIELDED_LANE_CAPACITY", md=True),
    # ---- Tier 3: ledger and consensus verbs ------------------------------------------------
    Rename("UpsertHeldGiftOrBurn", "UpsertHeldFundsOrBurn", md=True),
    Rename("TAG_UPSERT_HELD_GIFT_OR_BURN", "TAG_UPSERT_HELD_FUNDS_OR_BURN", md=True),
    Rename("check_only_records", "preflight_records", scope=[CORE]),
    Rename("is_check_only_stop", "is_preflight_stop", scope=[CORE], md=True),
    Rename("stop_if_check_only", "stop_if_preflight", scope=[CORE]),
    Rename("CheckOnlyStop", "PreflightStop", scope=[CORE]),
    Rename("check_only", "preflight", scope=[CORE], md=True),
    Rename("watch_spenders", "track_debited_accounts", md=True),
    Rename("allow_spenders", "restrict_debited_accounts", md=True),
    Rename("spenders_of_state", "debited_accounts_of_state", md=True),
    Rename("spenders_of", "debited_accounts_of", md=True),
    Rename("UndeclaredSpender", "UndeclaredDebit"),
    Rename("undeclared_spender", "undeclared_debit", md=True),
    Rename("HeartbeatPingWire", "ProofOfLifeWire", md=True),
    Rename("HeartbeatPing", "ProofOfLife", md=True),
    Rename("encode_century_bytes", "encode_century_rs_codeword", md=True),
    Rename("Boundary", "BoundaryConstraint", scope=[STARK], code_only=True),
    # WAL frame trailer: an unkeyed checksum (follows `record_mac_16` -> `record_checksum_16`).
    Rename("FRAME_MAC_BYTES", "FRAME_CHECKSUM_BYTES", md=True),
    Rename("last_mac", "last_checksum", scope=WAL_FILES),
    Rename("expected_mac", "expected_checksum", scope=WAL_FILES),
    Rename("mac", "checksum", scope=WAL_FILES),
    Rename("MAC", "checksum", scope=WAL_FILES, note="prose in WAL comments"),
    # Contract-operation mempool admission (`mesh_node/contract_ops.rs`).
    Rename("hold", "admit", scope=[CONTRACT_OPS], code_only=True),
    Rename("newly_wanted", "newly_eligible", scope=[CONTRACT_OPS]),
    Rename("unwanted", "ineligible", scope=[CONTRACT_OPS]),
    Rename("wanted", "eligible", scope=[CONTRACT_OPS], note="the op would run (`OpCheck::WouldRun`) or a seal lists it"),
]

# ---- Pocket -> Account (every identifier containing pocket / Pocket / POCKET) -------------------
# Case-preserving: Pocket->Account, pocket->account, POCKET->ACCOUNT, with `a_account` fixed to
# `an_account`. Overrides avoid names that already mean something else in the workspace.
POCKET_OVERRIDES = {
    "verify_pocket_sig": "verify_address_sig",        # `verify_account_sig` / `verify_owner_sig` exist
    "verify_pocket_sig_in": "verify_address_sig_in",  # `verify_account_sig_in` / `verify_owner_sig_in` exist
}
# Bare `pocket` / `pockets` locals are left for review in files whose code already binds
# `account` / `accounts` (silent shadowing risk).
BARE_GUARDS = {"pocket": "account", "pockets": "accounts"}
POCKET_TOKEN = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z0-9_]*(?:pocket|Pocket|POCKET)[A-Za-z0-9_]*(?![A-Za-z0-9_])")
PROSE_ARTICLE = re.compile(r"(?<![A-Za-z0-9_])([Aa]) (Account|account|ACCOUNT)(?![A-Za-z0-9_])")
IDENT_ARTICLE = re.compile(r"(^|_)a_account")


def pocket_to_account(tok: str) -> str:
    if tok in POCKET_OVERRIDES:
        return POCKET_OVERRIDES[tok]
    new = tok.replace("POCKET", "ACCOUNT").replace("Pocket", "Account").replace("pocket", "account")
    return IDENT_ARTICLE.sub(lambda m: m.group(1) + "an_account", new)

# ------------------------------------------------------------------------------------------
# Rust lexer: yields (kind, text) where kind is "code", "comment" or "literal".


def lex_rust(src: str):
    i, n = 0, len(src)
    buf_start = 0

    def flush(end):
        nonlocal buf_start
        if end > buf_start:
            yield ("code", src[buf_start:end])
        buf_start = end

    while i < n:
        c = src[i]
        # comments
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            yield from flush(i)
            j = src.find("\n", i)
            j = n if j < 0 else j
            yield ("comment", src[i:j])
            i = buf_start = j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            yield from flush(i)
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth += 1
                    j += 2
                elif src.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            yield ("comment", src[i:j])
            i = buf_start = j
            continue
        prev_ident = i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_")
        # raw strings r"..", r#".."#, br".."
        if c in "rb" and not prev_ident:
            k = i
            if src.startswith("br", k):
                k += 2
            elif c == "r":
                k += 1
            else:
                k = -1
            if k > 0:
                h = k
                while h < n and src[h] == "#":
                    h += 1
                if h < n and src[h] == '"':
                    hashes = h - k
                    term = '"' + "#" * hashes
                    j = src.find(term, h + 1)
                    j = n if j < 0 else j + len(term)
                    yield from flush(i)
                    yield ("literal", src[i:j])
                    i = buf_start = j
                    continue
        if c == '"':
            yield from flush(i)
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == '"':
                    j += 1
                    break
                j += 1
            yield ("literal", src[i:j])
            i = buf_start = j
            continue
        if c == "'":
            # char literal or lifetime/label
            if i + 1 < n and src[i + 1] == "\\":
                j = src.find("'", i + 2)
                if j > 0:
                    yield from flush(i)
                    yield ("literal", src[i:j + 1])
                    i = buf_start = j + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'":
                yield from flush(i)
                yield ("literal", src[i:i + 3])
                i = buf_start = i + 3
                continue
        i += 1
    yield from flush(n)


QUOTED = re.compile(r'"[^"\n]*"')


# Never rewritten inside prose: double-quoted text, domain-separation tags and text-code prefixes.
PROTECTED = re.compile(r'"[^"\n]*"|XCR\.[A-Za-z0-9_.\\{}]+|\bxcr[a-z0-9]*1_')


def replace_outside_quotes(text: str, renames: list[Rename], counts: dict, ctx: dict) -> str:
    out, last = [], 0
    for m in PROTECTED.finditer(text):
        out.append(apply_tokens(text[last:m.start()], renames, counts, ctx, prose=True))
        out.append(m.group(0))
        last = m.end()
    out.append(apply_tokens(text[last:], renames, counts, ctx, prose=True))
    return "".join(out)


def apply_tokens(text: str, renames: list[Rename], counts: dict, ctx: dict, prose: bool = False) -> str:
    for r in renames:
        text, k = r.pattern.subn(r.new, text)
        if k:
            counts[r.old] = counts.get(r.old, 0) + k
    if ctx.get("pocket"):
        skip = ctx.get("skip_bare", set())

        def sub(m: re.Match) -> str:
            tok = m.group(0)
            if not prose and tok in skip:
                return tok
            counts["<pocket>"] = counts.get("<pocket>", 0) + 1
            return pocket_to_account(tok)

        text = POCKET_TOKEN.sub(sub, text)
        if prose:
            text = PROSE_ARTICLE.sub(lambda m: m.group(1) + "n " + m.group(2), text)
    return text


def rewrite_rust(src: str, renames: list[Rename], counts: dict, ctx: dict) -> str:
    lines_out = []
    # Process line-preserving: lex whole file, but honour the keep marker per line.
    keep_lines = set()
    in_block = False
    for idx, line in enumerate(src.split("\n")):
        s = line.lstrip()
        if s.startswith(("// xcr-rename: keep-begin", "<!-- xcr-rename: keep-begin")):
            in_block = True
        if in_block or KEEP_MARKER in line:
            keep_lines.add(idx)
        if s.startswith(("// xcr-rename: keep-end", "<!-- xcr-rename: keep-end")):
            in_block = False
    if keep_lines:
        parts = src.split("\n")
        # Rewrite runs of non-kept lines independently so literals never span a kept line in
        # practice (alias lines are single-line items).
        chunk: list[str] = []
        for idx, line in enumerate(parts):
            if idx in keep_lines:
                if chunk:
                    lines_out.append(rewrite_rust_chunk("\n".join(chunk), renames, counts, ctx))
                    chunk = []
                lines_out.append(line)
            else:
                chunk.append(line)
        if chunk:
            lines_out.append(rewrite_rust_chunk("\n".join(chunk), renames, counts, ctx))
        return "\n".join(lines_out)
    return rewrite_rust_chunk(src, renames, counts, ctx)


def rewrite_rust_chunk(src: str, renames: list[Rename], counts: dict, ctx: dict) -> str:
    code_all = [r for r in renames]
    comment_ok = [r for r in renames if not r.code_only]
    out = []
    for kind, text in lex_rust(src):
        if kind == "code":
            out.append(apply_tokens(text, code_all, counts, ctx))
        elif kind == "comment":
            out.append(replace_outside_quotes(text, comment_ok, counts, ctx))
        else:
            out.append(rename_format_captures(text, code_all, ctx))
    return "".join(out)


# Inline format-args captures (`format!("{name}")`, `{name:>8}`) name variables, so they follow the
# rename. `{{` escapes are skipped; nothing else inside a literal is ever touched.
FORMAT_CAPTURE = re.compile(r"(?<!\{)\{([A-Za-z_][A-Za-z0-9_]*)(:[^{}\"]*)?\}")


def rename_format_captures(literal: str, renames: list[Rename], ctx: dict) -> str:
    if "{" not in literal:
        return literal
    by_old = {r.old: r.new for r in renames}

    def sub(m: re.Match) -> str:
        name = m.group(1)
        new = by_old.get(name)
        if new is None and ctx.get("pocket") and POCKET_TOKEN.fullmatch(name):
            new = pocket_to_account(name)
        return m.group(0) if new is None else "{" + new + (m.group(2) or "") + "}"

    return FORMAT_CAPTURE.sub(sub, literal)


def rewrite_md(src: str, renames: list[Rename], counts: dict, ctx: dict) -> str:
    md = [r for r in renames if r.md and not r.code_only]
    out, keep = [], False
    for line in src.split("\n"):
        s = line.lstrip()
        if s.startswith("<!-- xcr-rename: keep-begin"):
            keep = True
        out.append(line if keep or KEEP_MARKER in line else replace_outside_quotes(line, md, counts, ctx))
        if s.startswith("<!-- xcr-rename: keep-end"):
            keep = False
    return "\n".join(out)


def code_tokens(src: str) -> str:
    return "".join(t for k, t in lex_rust(src) if k == "code")


# Module files whose names carry the old term (renamed with the identifiers).
FILE_RENAMES = [
    (J("xcr-immutable", "crates", "contracts", "xcr-contracts", "src", "pocket_registration.rs"), "account_registration.rs"),
    (J("xcr-immutable", "crates", "ledger", "xcr-state", "src", "pocket_spending.rs"), "account_spending.rs"),
    (J("xcr-core", "crates", "xcr-sdk", "src", "family_pockets.rs"), "family_accounts.rs"),
    (J("xcr-core", "crates", "xcr-sdk", "src", "pocket_registration.rs"), "account_registration.rs"),
]


def in_scope(rel: str, r: Rename) -> bool:
    if r.scope is None:
        return True
    return any(rel == s or rel.startswith(s + os.sep) for s in r.scope)


def iter_files(root: str):
    for repo in sorted(set(RUST_REPOS) | set(MD_ROOTS)):
        base = os.path.join(root, repo)
        if not os.path.isdir(base):
            continue
        for dp, dns, fns in os.walk(base):
            dns[:] = [d for d in dns if d not in SKIP_DIRS]
            rel_dp = os.path.relpath(dp, root)
            if any(rel_dp == e or rel_dp.startswith(e + os.sep) for e in EXCLUDED_PATHS):
                dns[:] = []
                continue
            for fn in fns:
                ext = os.path.splitext(fn)[1]
                if ext == ".rs" and repo in RUST_REPOS:
                    yield os.path.join(dp, fn), "rs"
                elif ext == ".md" and repo in MD_ROOTS:
                    yield os.path.join(dp, fn), "md"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
    ap.add_argument("--apply", action="store_true", help="rewrite files (default: dry run)")
    ap.add_argument("--only", default="", help="comma-separated old names to restrict to")
    ap.add_argument("--no-pocket", action="store_true", help="skip the Pocket -> Account rename")
    args = ap.parse_args()

    only = {s for s in args.only.split(",") if s}
    renames = [r for r in RENAMES if not only or r.old in only]
    do_pocket = not args.no_pocket and (not only or "Pocket" in only)
    skipped_bare: list[str] = []
    totals: dict[str, int] = {}
    collisions: list[str] = []
    changed = 0
    for path, kind in iter_files(args.root):
        rel = os.path.relpath(path, args.root)
        active = [r for r in renames if in_scope(rel, r)]
        if not active:
            continue
        with open(path, encoding="utf-8", newline="") as f:
            src = f.read()
        has_pocket = do_pocket and POCKET_TOKEN.search(src) is not None
        if not any(r.pattern.search(src) for r in active) and not has_pocket:
            continue
        ctx: dict = {"pocket": has_pocket, "skip_bare": set()}
        if has_pocket and kind == "rs":
            code = code_tokens(src)
            for old, new in BARE_GUARDS.items():
                tok = lambda t: re.search(r"(?<![A-Za-z0-9_])" + t + r"(?![A-Za-z0-9_])", code)
                if tok(old) and tok(new):
                    ctx["skip_bare"].add(old)
                    skipped_bare.append(f"{rel}: bare '{old}' kept ('{new}' already bound)")
        # Shadowing guard: the new name already exists in a file that still uses the old one.
        for r in active:
            if r.pattern.search(src) and re.search(r"(?<![A-Za-z0-9_])" + re.escape(r.new) + r"(?![A-Za-z0-9_])", src):
                collisions.append(f"{rel}: '{r.new}' already present while renaming '{r.old}'")
        if has_pocket and kind == "rs":
            code = code_tokens(src)
            idents = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", code))
            for tok in set(POCKET_TOKEN.findall(code)):
                new = pocket_to_account(tok)
                if new in idents and tok not in ctx["skip_bare"]:
                    collisions.append(f"{rel}: '{new}' already present while renaming '{tok}'")
        counts: dict[str, int] = {}
        out = rewrite_rust(src, active, counts, ctx) if kind == "rs" else rewrite_md(src, active, counts, ctx)
        if out != src:
            changed += 1
            for k, v in counts.items():
                totals[k] = totals.get(k, 0) + v
            if args.apply:
                with open(path, "w", encoding="utf-8", newline="") as f:
                    f.write(out)
    if do_pocket:
        for rel_old, new_name in FILE_RENAMES:
            src_path = os.path.join(args.root, rel_old)
            if os.path.exists(src_path):
                dst = os.path.join(os.path.dirname(src_path), new_name)
                print(f"rename file {rel_old} -> {new_name}")
                if args.apply:
                    os.replace(src_path, dst)
    for r in renames:
        if totals.get(r.old):
            print(f"{r.old:40} -> {r.new:40} {totals[r.old]:6}")
    if totals.get("<pocket>"):
        print(f"{'<pocket identifiers>':40} -> {'<account identifiers>':40} {totals['<pocket>']:6}")
    print(f"files {'changed' if args.apply else 'to change'}: {changed}")
    if skipped_bare:
        print("\nreview (bare pocket names kept):")
        for s in skipped_bare:
            print("  " + s)
    if collisions:
        print("\nreview (new name already present in file):")
        for c in collisions:
            print("  " + c)
    return 0


if __name__ == "__main__":
    sys.exit(main())
