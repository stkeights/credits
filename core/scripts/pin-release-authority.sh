#!/usr/bin/env bash
## ============================================================================================== ##
##                          ..::-----::..                                                         ##
##                    ..::--=============--::..                     CREDITS (XCR)                 ##
##              ..::--=========================--::..               ----------------------------- ##
##        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  ##
##  ..::--==================-------------==================--::..                                 ##
## :==================-------------------------==================:  INTEGRITY                     ##
## :==============---------------------------------==============:  INNOVATION                    ##
## :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           ##
## :=========--------###---------------------###--------=========:                                ##
## :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      ##
## :=========--------#####-----------------#####--------=========:  Apache-2.0                    ##
## :=================#####=================#####=================:  Copyright (c) 2026 Credits    ##
## :---------======###############################======---------:                                ##
## :---------======###############################======---------:  ----------------------------- ##
## :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci ##
## :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy ##
##  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe ##
##  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs ##
##  :----------=============######+######=============----------:   xgdo xgfu                     ##
##   :----------=============###########=============----------:    ----------------------------- ##
##    :----------=============#########=============----------:                                   ##
##     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  ##
##      :-----------============#####============-----------:                                     ##
##        :-----------===========###===========-----------:                                       ##
##         :------------==========#==========------------:                                        ##
##           :-------------===============-------------:                                          ##
##             ::---------------=====---------------::                                            ##
##                ::-------------------------------::                                             ##
##                   ::-------------------------::                                                ##
##                       :::---------------:::                                                    ##
##                            :::::::::::                                                         ##
## ============================================================================================== ##

# Pins the release authority that the key ceremony made, and the verifier program, in every file
# that carries a copy (docs/KEY_CEREMONY.md, "After the ceremony"). Run it on a normal computer,
# in a checkout of xcr-core (on Windows, in Git Bash), with the public USB stick plugged in.
#
#   scripts/pin-release-authority.sh keys <authentication key, 64 hex> <release key, 66 hex>
#                                    [--protocol <xcr-protocol checkout>]
#                                    [--console <xcr-console checkout>]
#                                    [--desktop <xcr-desktop checkout>]
#                                    [--dry-run]
#   scripts/pin-release-authority.sh verifier <xcr-core release tag>
#                                    [--protocol <xcr-protocol checkout>]
#                                    [--console <xcr-console checkout>]
#                                    [--desktop <xcr-desktop checkout>]
#                                    [--sha256-linux-x86_64 <64 hex> --sha256-linux-aarch64 <64 hex>
#                                     --sha256-windows-x86_64 <64 hex>]
#                                    [--dry-run]
#   scripts/pin-release-authority.sh --check [--require-pinned]
#                                    [--protocol <xcr-protocol checkout>]
#                                    [--console <xcr-console checkout>]
#                                    [--desktop <xcr-desktop checkout>]
#
# keys      writes the two keys into:
#             <xcr-protocol>/crates/messages/xcr-wire-protocol/src/release_wire/authority.rs
#                                                          OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX,
#                                                          OFFICIAL_RELEASE_AUTHORITY_KEY_HEX
#             scripts/install.sh, scripts/redeploy-testnet-node.sh
#                                                          RELEASE_CLASSICAL_KEY, RELEASE_AUTHORITY_KEY
#             scripts/install.ps1                          $ReleaseClassicalKey, $ReleaseAuthorityKey
#           plus any console installer scripts (when present) and, with --desktop, the same two
#           in scripts/install-desktop.sh and scripts/install-desktop.ps1 there.
#           The release key is one launch key (04 and a non-zero commitment) or, once
#           keyholders are added, a k-of-n policy (05 and its commitment). The all-zero
#           placeholder is refused. A later build that pins 05 no longer accepts the 04 key.
# verifier  downloads xcr-release-verify for Linux x86-64, Linux ARM64 and Windows from the
#           GitHub release <tag> of stkeights/credits, checks each file's build-provenance
#           attestation (built by that repository's release workflow from that tag), and writes
#           the tag and each file's SHA-256 into:
#             scripts/install.sh            VERIFIER_TAG, VERIFIER_SHA256
#             scripts/redeploy-testnet-node.sh
#                                           VERIFIER_TAG, VERIFIER_SHA256_X86_64, VERIFIER_SHA256_AARCH64
#             scripts/install.ps1           $VerifierTag, $VerifierSha256
#           plus any console installer scripts (when present) and, with --desktop, VERIFIER_TAG /
#           VERIFIER_SHA256 and $VerifierTag / $VerifierSha256 in install-desktop.sh and .ps1.
# --check   verifies without modifying any file that every canonical constant and script variable
#           is found unambiguously, matches across xcr-protocol / xcr-core / optional sibling repos,
#           and that contrib/repro/*.rev pins are 40-hex SHAs (not HEAD). Pass --require-pinned to
#           fail unless OFFICIAL_RELEASE_AUTHORITY_KEY_HEX and verifier hashes are non-empty.
# --dry-run validates inputs and computes every patch in memory without modifying any file on disk.
#
# It changes files only; review them with `git diff`, then commit and push as the document says.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PARENT_ROOT="$(cd "$ROOT/.." && pwd)"
REPO="stkeights/credits"

usage() { sed -n '/^#   scripts\/pin-release-authority.sh keys/,/^#$/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
fail() { echo "error: $*" >&2; exit 1; }

find_python() {
    local cand
    for cand in python3 python; do
        if command -v "$cand" >/dev/null 2>&1 && "$cand" -c 'import sys; assert sys.version_info >= (3, 7)' >/dev/null 2>&1; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    fail "needs Python 3.7+ (python3 or python on PATH)"
}

to_py_path() {
    if command -v cygpath >/dev/null 2>&1; then
        cygpath -m "$1"
    else
        printf '%s\n' "$1"
    fi
}

PYTHON="$(find_python)"

[ $# -ge 1 ] || usage

MODE=""
PROTOCOL=""
CONSOLE=""
DESKTOP=""
DRY_RUN=0
REQUIRE_PINNED=0
SHA_LINUX_X86_64=""
SHA_LINUX_AARCH64=""
SHA_WINDOWS_X86_64=""
ARGS=()

while [ $# -gt 0 ]; do
    case "$1" in
        --check)
            [ -z "$MODE" ] || fail "cannot combine --check with mode '$MODE'"
            MODE="check"
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --require-pinned)
            REQUIRE_PINNED=1
            shift
            ;;
        --protocol)
            [ $# -ge 2 ] || usage
            PROTOCOL="$(cd "$2" && pwd)"
            shift 2
            ;;
        --console)
            [ $# -ge 2 ] || usage
            CONSOLE="$(cd "$2" && pwd)"
            shift 2
            ;;
        --desktop)
            [ $# -ge 2 ] || usage
            DESKTOP="$(cd "$2" && pwd)"
            shift 2
            ;;
        --sha256-linux-x86_64)
            [ $# -ge 2 ] || usage
            SHA_LINUX_X86_64="$2"
            shift 2
            ;;
        --sha256-linux-aarch64)
            [ $# -ge 2 ] || usage
            SHA_LINUX_AARCH64="$2"
            shift 2
            ;;
        --sha256-windows-x86_64)
            [ $# -ge 2 ] || usage
            SHA_WINDOWS_X86_64="$2"
            shift 2
            ;;
        -h|--help)
            usage
            ;;
        -*)
            fail "unknown option: $1"
            ;;
        *)
            if [ -z "$MODE" ]; then
                MODE="$1"
            else
                ARGS+=("$1")
            fi
            shift
            ;;
    esac
done

[ -n "$MODE" ] || usage

# Locate canonical xcr-protocol checkout (containing release_wire/authority.rs).
if [ -z "$PROTOCOL" ]; then
    if [ -f "$PARENT_ROOT/xcr-protocol/crates/messages/xcr-wire-protocol/src/release_wire/authority.rs" ]; then
        PROTOCOL="$PARENT_ROOT/xcr-protocol"
    elif [ -f "$PARENT_ROOT/xcr-immutable/crates/messages/xcr-wire-protocol/src/release_wire/authority.rs" ]; then
        PROTOCOL="$PARENT_ROOT/xcr-immutable"
    else
        fail "could not locate xcr-protocol checkout (expected $PARENT_ROOT/xcr-protocol/crates/messages/xcr-wire-protocol/src/release_wire/authority.rs; pass --protocol <dir>)"
    fi
fi
RELEASE_WIRE_RS="$PROTOCOL/crates/messages/xcr-wire-protocol/src/release_wire/authority.rs"
[ -f "$RELEASE_WIRE_RS" ] || fail "$RELEASE_WIRE_RS does not exist (pass --protocol <xcr-protocol checkout>)"

# Auto-detect consolidated desktop directory under xcr-apps if --desktop was not explicitly supplied.
if [ -z "$DESKTOP" ] && [ -f "$PARENT_ROOT/xcr-apps/apps/desktop/scripts/install-desktop.sh" ]; then
    DESKTOP="$PARENT_ROOT/xcr-apps/apps/desktop"
fi
if [ -n "$DESKTOP" ] && [ ! -f "$DESKTOP/scripts/install-desktop.sh" ]; then
    fail "$DESKTOP is not a checkout of xcr-desktop (expected $DESKTOP/scripts/install-desktop.sh)"
fi
fi

# Validates a 64-hex SHA-256 string.
check_sha256() {
    local label="$1" val="$2"
    printf '%s' "$val" | grep -Eq '^[0-9a-f]{64}$' || fail "$label must be 64 lowercase hex characters (got '$val')"
}

# Multi-line-safe, post-patch-verified updater for Rust `pub const NAME: &str = ...;`
# Handles both single-line (`pub const NAME: &str = "...";`) and multi-line
# (`pub const NAME: &str =\n    "...";`) declarations, preserves CRLF/LF, and asserts
# exactly 1 match and verified post-write value.
set_rust_const() { # file name value
    local file="$1" name="$2" value="$3"
    "$PYTHON" - "$(to_py_path "$file")" "$name" "$value" "$DRY_RUN" <<'PY'
import re, sys
from pathlib import Path

path = Path(sys.argv[1])
name = sys.argv[2]
value = sys.argv[3]
dry_run = sys.argv[4] == "1"

raw = path.read_bytes()
newline = "\r\n" if b"\r\n" in raw else "\n"
text = raw.decode("utf-8")

pat = re.compile(
    rf'(^pub const {re.escape(name)}: &str =)(?:[ \t]*|[ \t]*\r?\n[ \t]*)"([^"]*)"(;)',
    re.MULTILINE,
)
matches = list(pat.finditer(text))
if len(matches) != 1:
    sys.exit(f"error: {path}: expected exactly 1 definition of `pub const {name}: &str`, found {len(matches)}")

single = f'pub const {name}: &str = "{value}";'
if len(single) <= 100:
    replacement = single
else:
    replacement = f'pub const {name}: &str ={newline}    "{value}";'

new_text, count = pat.subn(lambda _m: replacement, text, count=1)
if count != 1:
    sys.exit(f"error: {path}: failed to replace {name} (count={count})")

# Verify post-patch parse in memory before touching disk.
verify_matches = list(pat.finditer(new_text))
if len(verify_matches) != 1 or verify_matches[0].group(2) != value:
    sys.exit(f"error: {path}: post-patch verification failed for {name}")

if dry_run:
    old_val = matches[0].group(2)
    print(f"  [dry-run] {path}: {name} = \"{old_val}\" -> \"{value}\"")
else:
    path.write_bytes(new_text.encode("utf-8"))
    reread = path.read_bytes().decode("utf-8")
    reread_matches = list(pat.finditer(reread))
    if len(reread_matches) != 1 or reread_matches[0].group(2) != value:
        sys.exit(f"error: {path}: post-write verification failed for {name}")
    print(f"  {path}: {name} = \"{value}\"")
PY
}

# Verified line-anchored updater for shell (`NAME="..."`) and PowerShell (`$Name = "..."`) assignments.
# Preserves spacing around `=` and file line endings, and fails loudly if != 1 match or post-write mismatch.
set_script_var() { # file kind(sh|ps1) var_name value
    local file="$1" kind="$2" var_name="$3" value="$4"
    "$PYTHON" - "$(to_py_path "$file")" "$kind" "$var_name" "$value" "$DRY_RUN" <<'PY'
import re, sys
from pathlib import Path

path = Path(sys.argv[1])
kind = sys.argv[2]
var_name = sys.argv[3]
value = sys.argv[4]
dry_run = sys.argv[5] == "1"

raw = path.read_bytes()
text = raw.decode("utf-8")

if kind == "sh":
    pat = re.compile(rf'^({re.escape(var_name)}=)"([^"]*)"([ \t]*\r?)$', re.MULTILINE)
elif kind == "ps1":
    pat = re.compile(rf'^(\${re.escape(var_name)}[ \t]*=[ \t]*)"([^"]*)"([ \t]*\r?)$', re.MULTILINE)
else:
    sys.exit(f"error: unknown script kind {kind!r}")

matches = list(pat.finditer(text))
if len(matches) != 1:
    sys.exit(f"error: {path}: expected exactly 1 assignment for {var_name}, found {len(matches)}")

new_text, count = pat.subn(lambda m: f'{m.group(1)}"{value}"{m.group(3)}', text, count=1)
if count != 1:
    sys.exit(f"error: {path}: failed to update {var_name} (count={count})")

verify_matches = list(pat.finditer(new_text))
if len(verify_matches) != 1 or verify_matches[0].group(2) != value:
    sys.exit(f"error: {path}: post-patch verification failed for {var_name}")

if dry_run:
    old_val = matches[0].group(2)
    prefix = "$" if kind == "ps1" else ""
    print(f"  [dry-run] {path}: {prefix}{var_name} = \"{old_val}\" -> \"{value}\"")
else:
    path.write_bytes(new_text.encode("utf-8"))
    reread = path.read_bytes().decode("utf-8")
    reread_matches = list(pat.finditer(reread))
    if len(reread_matches) != 1 or reread_matches[0].group(2) != value:
        sys.exit(f"error: {path}: post-write verification failed for {var_name}")
    prefix = "$" if kind == "ps1" else ""
    print(f"  {path}: {prefix}{var_name} = \"{value}\"")
PY
}

# Updates optional xcr-console scripts if any carry pinned key/verifier declarations.
patch_console_scripts_if_present() { # mode args...
    [ -n "$CONSOLE" ] || return 0
    local submode="$1"
    shift
    local candidate
    for candidate in \
        "$CONSOLE/scripts/install.sh" \
        "$CONSOLE/scripts/install-console.sh" \
        "$CONSOLE/install.sh" \
        "$CONSOLE/scripts/install.ps1" \
        "$CONSOLE/scripts/install-console.ps1" \
        "$CONSOLE/install.ps1"; do
        [ -f "$candidate" ] || continue
        case "$candidate" in
            *.sh)
                if [ "$submode" = keys ]; then
                    if grep -q '^RELEASE_CLASSICAL_KEY="' "$candidate"; then
                        set_script_var "$candidate" sh RELEASE_CLASSICAL_KEY "$1"
                    fi
                    if grep -q '^RELEASE_AUTHORITY_KEY="' "$candidate"; then
                        set_script_var "$candidate" sh RELEASE_AUTHORITY_KEY "$2"
                    fi
                elif [ "$submode" = verifier ]; then
                    if grep -q '^VERIFIER_TAG="' "$candidate"; then
                        set_script_var "$candidate" sh VERIFIER_TAG "$1"
                    fi
                    if grep -q '^VERIFIER_SHA256="' "$candidate"; then
                        set_script_var "$candidate" sh VERIFIER_SHA256 "$2"
                    fi
                    if grep -q '^VERIFIER_SHA256_X86_64="' "$candidate"; then
                        set_script_var "$candidate" sh VERIFIER_SHA256_X86_64 "$2"
                    fi
                    if grep -q '^VERIFIER_SHA256_AARCH64="' "$candidate"; then
                        set_script_var "$candidate" sh VERIFIER_SHA256_AARCH64 "$3"
                    fi
                fi
                ;;
            *.ps1)
                if [ "$submode" = keys ]; then
                    if grep -q '^\$ReleaseClassicalKey' "$candidate"; then
                        set_script_var "$candidate" ps1 ReleaseClassicalKey "$1"
                    fi
                    if grep -q '^\$ReleaseAuthorityKey' "$candidate"; then
                        set_script_var "$candidate" ps1 ReleaseAuthorityKey "$2"
                    fi
                elif [ "$submode" = verifier ]; then
                    if grep -q '^\$VerifierTag' "$candidate"; then
                        set_script_var "$candidate" ps1 VerifierTag "$1"
                    fi
                    if grep -q '^\$VerifierSha256' "$candidate"; then
                        set_script_var "$candidate" ps1 VerifierSha256 "$4"
                    fi
                fi
                ;;
        esac
    done
}

case "$MODE" in
    check)
        [ ${#ARGS[@]} = 0 ] || usage
        "$PYTHON" - \
            "$(to_py_path "$PROTOCOL")" \
            "$(to_py_path "$ROOT")" \
            "$( [ -n "$CONSOLE" ] && to_py_path "$CONSOLE" || printf '' )" \
            "$( [ -n "$DESKTOP" ] && to_py_path "$DESKTOP" || printf '' )" \
            "$REQUIRE_PINNED" <<'PY'
import re, sys
from pathlib import Path

proto_dir = Path(sys.argv[1])
core_dir = Path(sys.argv[2])
console_dir = Path(sys.argv[3]) if sys.argv[3] else None
desktop_dir = Path(sys.argv[4]) if sys.argv[4] else None
require_pinned = sys.argv[5] == "1"

errors = []

def extract_rust_const(path: Path, name: str):
    text = path.read_text(encoding="utf-8")
    pat = re.compile(
        rf'^pub const {re.escape(name)}: &str =(?:[ \t]*|[ \t]*\r?\n[ \t]*)"([^"]*)";',
        re.MULTILINE,
    )
    matches = list(pat.finditer(text))
    if len(matches) != 1:
        errors.append(f"{path}: expected 1 definition of `pub const {name}: &str`, found {len(matches)}")
        return None
    return matches[0].group(1)

def extract_script_var(path: Path, kind: str, var_name: str):
    text = path.read_text(encoding="utf-8")
    if kind == "sh":
        pat = re.compile(rf'^{re.escape(var_name)}="([^"]*)"[ \t]*$', re.MULTILINE)
    else:
        pat = re.compile(rf'^\${re.escape(var_name)}[ \t]*=[ \t]*"([^"]*)"[ \t]*$', re.MULTILINE)
    matches = list(pat.finditer(text))
    if len(matches) != 1:
        errors.append(f"{path}: expected 1 assignment for {var_name}, found {len(matches)}")
        return None
    return matches[0].group(1)

def check_rev_file(path: Path):
    if not path.is_file():
        errors.append(f"missing repro pin file: {path}")
        return None
    lines = [re.sub(r"#.*$", "", l).strip() for l in path.read_text(encoding="utf-8").splitlines()]
    lines = [l for l in lines if l]
    if len(lines) != 1 or not re.fullmatch(r"[0-9a-f]{40}", lines[0]):
        got = lines[0] if lines else "<empty>"
        errors.append(f"{path}: must pin a single 40-hex commit SHA (not HEAD); got {got!r}")
        return None
    return lines[0]

wire_rs = proto_dir / "crates/messages/xcr-wire-protocol/src/release_wire/authority.rs"
reexport_rs = core_dir / "crates/xcr-release/src/release_authority.rs"

print("Checking canonical release authority & verifier pin locations:")
classical = extract_rust_const(wire_rs, "OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX")
authority = extract_rust_const(wire_rs, "OFFICIAL_RELEASE_AUTHORITY_KEY_HEX")
print(f"  {wire_rs}:")
print(f"    OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX = {classical!r}")
print(f"    OFFICIAL_RELEASE_AUTHORITY_KEY_HEX    = {authority!r}")

if reexport_rs.is_file():
    reexport_text = reexport_rs.read_text(encoding="utf-8")
    if "pub use xcr_wire_protocol::release_wire::" not in reexport_text:
        errors.append(f"{reexport_rs}: expected re-export from xcr_wire_protocol::release_wire")
    if re.search(r'^pub const OFFICIAL_RELEASE_(CLASSICAL_PUBKEY|AUTHORITY_KEY)_HEX\b', reexport_text, re.MULTILINE):
        errors.append(f"{reexport_rs}: duplicate pub const definition found (must live only in release_wire/authority.rs)")
    else:
        print(f"  {reexport_rs}: confirmed clean re-export of release_wire/authority.rs")

if classical is not None and not re.fullmatch(r"[0-9a-f]{64}", classical):
    errors.append(f"{wire_rs}: OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX is not 64 lowercase hex")

is_pinned = bool(authority and re.fullmatch(r"0[45][0-9a-f]{64}", authority) and not re.fullmatch(r"0[45]0{64}", authority))
if authority and not is_pinned:
    errors.append(f"{wire_rs}: OFFICIAL_RELEASE_AUTHORITY_KEY_HEX is malformed or all-zero placeholder: {authority!r}")

targets = [
    (core_dir / "scripts/install.sh", "sh", "RELEASE_CLASSICAL_KEY", "RELEASE_AUTHORITY_KEY", ["VERIFIER_TAG", "VERIFIER_SHA256"]),
    (core_dir / "scripts/redeploy-testnet-node.sh", "sh", "RELEASE_CLASSICAL_KEY", "RELEASE_AUTHORITY_KEY", ["VERIFIER_TAG", "VERIFIER_SHA256_X86_64", "VERIFIER_SHA256_AARCH64"]),
    (core_dir / "scripts/install.ps1", "ps1", "ReleaseClassicalKey", "ReleaseAuthorityKey", ["VerifierTag", "VerifierSha256"]),
]
if desktop_dir:
    targets.extend([
        (desktop_dir / "scripts/install-desktop.sh", "sh", "RELEASE_CLASSICAL_KEY", "RELEASE_AUTHORITY_KEY", ["VERIFIER_TAG", "VERIFIER_SHA256"]),
        (desktop_dir / "scripts/install-desktop.ps1", "ps1", "ReleaseClassicalKey", "ReleaseAuthorityKey", ["VerifierTag", "VerifierSha256"]),
    ])

for path, kind, c_var, a_var, v_vars in targets:
    if not path.is_file():
        errors.append(f"missing expected script: {path}")
        continue
    got_c = extract_script_var(path, kind, c_var)
    got_a = extract_script_var(path, kind, a_var)
    if classical is not None and got_c != classical:
        errors.append(f"{path}: {c_var}={got_c!r} != release_wire/authority.rs {classical!r}")
    if authority is not None and got_a != authority:
        errors.append(f"{path}: {a_var}={got_a!r} != release_wire/authority.rs {authority!r}")
    v_vals = {}
    for vv in v_vars:
        val = extract_script_var(path, kind, vv)
        v_vals[vv] = val
        if val and "sha256" in vv.lower() and not re.fullmatch(r"[0-9a-f]{64}", val):
            errors.append(f"{path}: {vv} is not 64 lowercase hex: {val!r}")
        if (is_pinned or require_pinned) and not val:
            errors.append(f"{path}: {vv} must be pinned when release authority is pinned / --require-pinned is set")
    print(f"  {path}: keys matched, verifier={v_vals}")

core_rev = check_rev_file(core_dir / "contrib/repro/xcr-immutable.rev")
if core_rev:
    print(f"  {core_dir / 'contrib/repro/xcr-immutable.rev'}: {core_rev}")

if console_dir:
    console_rev = check_rev_file(console_dir / "contrib/repro/xcr-core.rev")
    if console_rev:
        print(f"  {console_dir / 'contrib/repro/xcr-core.rev'}: {console_rev}")
    for rel in ["scripts/install.sh", "scripts/install-console.sh", "install.sh", "scripts/install.ps1", "scripts/install-console.ps1", "install.ps1"]:
        p = console_dir / rel
        if not p.is_file():
            continue
        txt = p.read_text(encoding="utf-8")
        if "RELEASE_AUTHORITY_KEY=" in txt:
            if extract_script_var(p, "sh", "RELEASE_CLASSICAL_KEY") != classical:
                errors.append(f"{p}: RELEASE_CLASSICAL_KEY out of sync")
            if extract_script_var(p, "sh", "RELEASE_AUTHORITY_KEY") != authority:
                errors.append(f"{p}: RELEASE_AUTHORITY_KEY out of sync")
        if "$ReleaseAuthorityKey" in txt:
            if extract_script_var(p, "ps1", "ReleaseClassicalKey") != classical:
                errors.append(f"{p}: ReleaseClassicalKey out of sync")
            if extract_script_var(p, "ps1", "ReleaseAuthorityKey") != authority:
                errors.append(f"{p}: ReleaseAuthorityKey out of sync")

if require_pinned and not is_pinned:
    errors.append("OFFICIAL_RELEASE_AUTHORITY_KEY_HEX is not pinned yet (--require-pinned set)")

status = "PINNED" if is_pinned else "UNPINNED (pre-ceremony)"
print(f"Authority pin status: {status}")

if errors:
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    sys.exit(1)
print("All pin locations verified cleanly.")
PY
        exit 0
        ;;
    keys)
        [ ${#ARGS[@]} = 2 ] || usage
        CLASSICAL="${ARGS[0]}"
        AUTHORITY="${ARGS[1]}"
        printf '%s' "$CLASSICAL" | grep -Eq '^[0-9a-f]{64}$' || fail "the classical key must be 64 lowercase hex characters"
        printf '%s' "$CLASSICAL" | grep -Eq '^0{64}$' && fail "the classical key cannot be all zeroes"
        printf '%s' "$AUTHORITY" | grep -Eq '^0[45][0-9a-f]{64}$' ||
            fail "the release key must be 04 or 05 and 64 lowercase hex characters"
        printf '%s' "$AUTHORITY" | grep -Eq '^0[45]0{64}$' && fail "that is the all-zero placeholder, not a release key"
        if [ "$DRY_RUN" = 1 ]; then
            echo "Dry-run: validating release authority pin updates (no files will be modified):"
        else
            echo "Pinning the release authority:"
        fi
        set_rust_const "$RELEASE_WIRE_RS" OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX "$CLASSICAL"
        set_rust_const "$RELEASE_WIRE_RS" OFFICIAL_RELEASE_AUTHORITY_KEY_HEX "$AUTHORITY"
        for f in "$ROOT/scripts/install.sh" "$ROOT/scripts/redeploy-testnet-node.sh"; do
            set_script_var "$f" sh RELEASE_CLASSICAL_KEY "$CLASSICAL"
            set_script_var "$f" sh RELEASE_AUTHORITY_KEY "$AUTHORITY"
        done
        set_script_var "$ROOT/scripts/install.ps1" ps1 ReleaseClassicalKey "$CLASSICAL"
        set_script_var "$ROOT/scripts/install.ps1" ps1 ReleaseAuthorityKey "$AUTHORITY"
        patch_console_scripts_if_present keys "$CLASSICAL" "$AUTHORITY"
        if [ -n "$DESKTOP" ]; then
            set_script_var "$DESKTOP/scripts/install-desktop.sh" sh RELEASE_CLASSICAL_KEY "$CLASSICAL"
            set_script_var "$DESKTOP/scripts/install-desktop.sh" sh RELEASE_AUTHORITY_KEY "$AUTHORITY"
            set_script_var "$DESKTOP/scripts/install-desktop.ps1" ps1 ReleaseClassicalKey "$CLASSICAL"
            set_script_var "$DESKTOP/scripts/install-desktop.ps1" ps1 ReleaseAuthorityKey "$AUTHORITY"
        fi
        if [ -n "$CONSOLE" ]; then
            echo "Note: xcr-console compiles OFFICIAL_RELEASE_* from xcr-protocol via Cargo.lock."
            echo "      After committing in xcr-protocol and xcr-core, run scripts/pin-revs.sh and update xcr-console/Cargo.lock."
        fi
        ;;
    verifier)
        [ ${#ARGS[@]} = 1 ] || usage
        TAG="${ARGS[0]}"
        case "$TAG" in
            main | master | HEAD) fail "verifier tag '$TAG' must be an immutable release tag (^v[0-9].*), not a branch name" ;;
            v[0-9]*) ;;
            *) fail "verifier tag '$TAG' must match ^v[0-9].*" ;;
        esac
        printf '%s' "$TAG" | grep -Eq '^[A-Za-z0-9._-]+$' || fail "'$TAG' is not a valid tag"

        if [ -n "$SHA_LINUX_X86_64" ] || [ -n "$SHA_LINUX_AARCH64" ] || [ -n "$SHA_WINDOWS_X86_64" ]; then
            [ -n "$SHA_LINUX_X86_64" ] && [ -n "$SHA_LINUX_AARCH64" ] && [ -n "$SHA_WINDOWS_X86_64" ] ||
                fail "provide all three --sha256-linux-x86_64, --sha256-linux-aarch64, and --sha256-windows-x86_64 (or omit all three to download & verify via gh)"
            check_sha256 "--sha256-linux-x86_64" "$SHA_LINUX_X86_64"
            check_sha256 "--sha256-linux-aarch64" "$SHA_LINUX_AARCH64"
            check_sha256 "--sha256-windows-x86_64" "$SHA_WINDOWS_X86_64"
            LINUX="$SHA_LINUX_X86_64"
            ARM="$SHA_LINUX_AARCH64"
            WIN="$SHA_WINDOWS_X86_64"
        else
            command -v gh >/dev/null 2>&1 || fail "needs the GitHub CLI (gh), signed in"
            WORK="$(mktemp -d)"
            trap 'rm -rf "$WORK"' EXIT
            echo "Downloading xcr-release-verify from $REPO release $TAG..."
            gh release download "$TAG" --repo "$REPO" --dir "$WORK" --pattern 'xcr-release-verify-*'
            declare -A SHA
            for file in xcr-release-verify-linux-x86_64 xcr-release-verify-linux-aarch64 xcr-release-verify-windows-x86_64.exe; do
                [ -f "$WORK/$file" ] || fail "release $TAG has no $file"
                gh attestation verify "$WORK/$file" --repo "$REPO" \
                    --signer-workflow "$REPO/.github/workflows/release.yml" --source-ref "refs/tags/$TAG" >/dev/null ||
                    fail "$file has no build-provenance attestation from $REPO's release workflow for $TAG"
                if command -v sha256sum >/dev/null 2>&1; then
                    SHA[$file]="$(sha256sum "$WORK/$file" | cut -d' ' -f1)"
                else
                    SHA[$file]="$(shasum -a 256 "$WORK/$file" | cut -d' ' -f1)"
                fi
                echo "  $file  attested, sha256 ${SHA[$file]}"
            done
            LINUX="${SHA[xcr-release-verify-linux-x86_64]}"
            ARM="${SHA[xcr-release-verify-linux-aarch64]}"
            WIN="${SHA[xcr-release-verify-windows-x86_64.exe]}"
        fi

        if [ "$DRY_RUN" = 1 ]; then
            echo "Dry-run: validating verifier pin updates (no files will be modified):"
        else
            echo "Pinning the verifier:"
        fi
        set_script_var "$ROOT/scripts/install.sh" sh VERIFIER_TAG "$TAG"
        set_script_var "$ROOT/scripts/install.sh" sh VERIFIER_SHA256 "$LINUX"
        set_script_var "$ROOT/scripts/redeploy-testnet-node.sh" sh VERIFIER_TAG "$TAG"
        set_script_var "$ROOT/scripts/redeploy-testnet-node.sh" sh VERIFIER_SHA256_X86_64 "$LINUX"
        set_script_var "$ROOT/scripts/redeploy-testnet-node.sh" sh VERIFIER_SHA256_AARCH64 "$ARM"
        set_script_var "$ROOT/scripts/install.ps1" ps1 VerifierTag "$TAG"
        set_script_var "$ROOT/scripts/install.ps1" ps1 VerifierSha256 "$WIN"
        patch_console_scripts_if_present verifier "$TAG" "$LINUX" "$ARM" "$WIN"
        if [ -n "$DESKTOP" ]; then
            set_script_var "$DESKTOP/scripts/install-desktop.sh" sh VERIFIER_TAG "$TAG"
            set_script_var "$DESKTOP/scripts/install-desktop.sh" sh VERIFIER_SHA256 "$LINUX"
            set_script_var "$DESKTOP/scripts/install-desktop.ps1" ps1 VerifierTag "$TAG"
            set_script_var "$DESKTOP/scripts/install-desktop.ps1" ps1 VerifierSha256 "$WIN"
        fi
        ;;
    *) usage ;;
esac

if [ "$DRY_RUN" = 1 ]; then
    echo "Dry-run complete: no files were modified."
else
    echo "Done. Review with: git diff (in each repository changed above)"
fi
