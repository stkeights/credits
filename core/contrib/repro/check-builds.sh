#!/bin/sh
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
## :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 ##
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

# Checks that independent builders reproduced a release, and that the files the release
# publishes are the ones they built (docs/REPRODUCIBLE_BUILDS.md). The release keyholders run it
# (scripts/publish-node-release.sh does) before they sign anything:
#
#   contrib/repro/check-builds.sh <tag> [--product core|console] [--repo-dir <dir>]
#                                 [--min <n>] [--ignore-dissent <builder>]
#                                 [--release-files <dir>] [--attestations <dir>]
#                                 [--signers <file>] [--write <file>]
#
# 1. Reads every <tag>/<builder>/SHA256SUMS and .sig from the `build-attestations` branch (or
#    from --attestations <dir>, laid out the same way) and checks each signature with ssh-keygen
#    against contrib/repro/builders/allowed_signers (or --signers). A builder not listed there,
#    or a bad signature, doesn't count.
# 2. Computes the fault-tolerant quorum from the number of listed builders N in allowed_signers:
#      K(N) = min(3, (N + 1) / 2)   (1->1, 2->1, 3->2, 4->2, 5+->3; fails closed on N = 0)
#    unless --min <n> overrides it. Groups valid signatures by SHA256SUMS hash (never blindly
#    trusting the first alphabetical builder), requires at least K agreeing builders, and halts on
#    any disagreement unless a compromised/broken builder is explicitly excluded with
#    --ignore-dissent <builder> (logged loudly, never counted toward quorum).
# 3. With --release-files <dir> (the release's downloaded files), checks each one against the
#    agreed list: the Linux archive byte for byte, and every Windows executable after its
#    Authenticode signature is removed (strip-authenticode.py). Both release archives must be there.
#
# Exits 0 only if everything matched. --write saves the agreed SHA256SUMS.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TAG=""; PRODUCT="core"; REPO_DIR="$ROOT"; MIN=""; FILES=""; ATT=""; SIGNERS="$HERE/builders/allowed_signers"; WRITE=""; IGNORED_DISSENT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --product) PRODUCT="$2"; shift 2 ;;
        --repo-dir) REPO_DIR="$2"; shift 2 ;;
        --min) MIN="$2"; shift 2 ;;
        --ignore-dissent) IGNORED_DISSENT="$IGNORED_DISSENT $2"; shift 2 ;;
        --release-files) FILES="$2"; shift 2 ;;
        --attestations) ATT="$2"; shift 2 ;;
        --signers) SIGNERS="$2"; shift 2 ;;
        --write) WRITE="$2"; shift 2 ;;
        -h|--help) sed -n '36,59p' "$0"; exit 0 ;;
        -*) echo "error: unknown option $1" >&2; exit 2 ;;
        *) TAG="$1"; shift ;;
    esac
done
[ -n "$TAG" ] || { echo "usage: $0 <tag> [--product core|console] [--min <n>] [--ignore-dissent <builder>] [--release-files <dir>]" >&2; exit 2; }
case "$PRODUCT" in
    core | console) ;;
    *) echo "error: --product must be core or console, not '$PRODUCT'" >&2; exit 2 ;;
esac
if [ -n "$MIN" ]; then
    case "$MIN" in ''|*[!0-9]*|0) echo "error: --min must be a whole number of at least 1" >&2; exit 2 ;; esac
fi

say() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
is_ignored_dissenter() {
    for x in $IGNORED_DISSENT; do
        [ "$x" = "$1" ] && return 0
    done
    return 1
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [ -z "$ATT" ]; then
    git -C "$REPO_DIR" fetch -q origin build-attestations ||
        die "can't fetch the build-attestations branch of origin in $REPO_DIR"
    mkdir -p "$WORK/att"
    git -C "$REPO_DIR" archive FETCH_HEAD "$TAG" 2>/dev/null | tar -xf - -C "$WORK/att" ||
        die "no builder has published a build of $TAG yet"
    ATT="$WORK/att"
fi
[ -d "$ATT/$TAG" ] || die "no builder has published a build of $TAG yet ($ATT/$TAG is missing)"
[ -s "$SIGNERS" ] || die "$SIGNERS lists no builders"

listed="$(awk '/^[[:space:]]*[^#[:space:]]/ { seen[$1] = 1 } END { n = 0; for (k in seen) n++; print n }' "$SIGNERS")"
[ "$listed" -ge 1 ] || die "$SIGNERS lists no builders"
if [ -z "$MIN" ]; then
    MIN=$(( (listed + 1) / 2 ))
    [ "$MIN" -gt 3 ] && MIN=3
    [ "$MIN" -lt 1 ] && MIN=1
fi

# 1 and 2. Valid signatures, plurality hash selection, and quorum/dissent checks.
: > "$WORK/valid.tsv"
ignored_seen=""
for dir in "$ATT/$TAG"/*/; do
    [ -d "$dir" ] || continue
    name="$(basename "$dir")"
    sums="$dir/SHA256SUMS"
    if [ ! -s "$sums" ] || [ ! -s "$sums.sig" ]; then
        echo "    $name: no SHA256SUMS with a signature; not counted"
        continue
    fi
    if ! ssh-keygen -Y verify -f "$SIGNERS" -I "$name" -n xcr-build -s "$sums.sig" < "$sums" >/dev/null 2>&1; then
        echo "    $name: signature not valid for a listed builder; not counted"
        continue
    fi
    h="$(sha "$sums")"
    if is_ignored_dissenter "$name"; then
        echo "    WARNING: $name: valid signature on SHA256SUMS $h (excluded via --ignore-dissent; not counted)" >&2
        ignored_seen="$ignored_seen $name"
        continue
    fi
    echo "    $name: valid signature on SHA256SUMS $h"
    printf '%s\t%s\t%s\n' "$h" "$name" "$sums" >> "$WORK/valid.tsv"
done

if [ ! -s "$WORK/valid.tsv" ]; then
    die "0 valid build(s) of $TAG; at least $MIN are needed"
fi

# Pick the hash backed by the most agreeing builders (ties sorted deterministically by hash).
best_line="$(cut -f1 "$WORK/valid.tsv" | sort | uniq -c | sort -k1,1nr -k2,2 | head -n 1)"
count="$(printf '%s\n' "$best_line" | awk '{ print $1 }')"
agreed="$(printf '%s\n' "$best_line" | awk '{ print $2 }')"
agreed_sums="$(awk -F '\t' -v h="$agreed" '$1 == h { print $3; exit }' "$WORK/valid.tsv")"
cp "$agreed_sums" "$WORK/SHA256SUMS"

disagree="$(awk -F '\t' -v h="$agreed" '$1 != h { printf " %s", $2 }' "$WORK/valid.tsv")"
if [ -n "$disagree" ]; then
    echo "Builders got different results (majority hash $agreed has $count builder(s)):" >&2
    awk -F '\t' -v h="$agreed" '$1 != h { print $2 "\t" $3 }' "$WORK/valid.tsv" | while IFS='	' read -r dname dsums; do
        echo "--- diff vs $dname ---" >&2
        diff "$WORK/SHA256SUMS" "$dsums" >&2 || true
    done
    die "the builds of $TAG don't agree (${disagree# }); find out why before signing anything (or pass --ignore-dissent <builder> to exclude a broken/compromised builder)"
fi
[ "$count" -ge "$MIN" ] || die "$count valid build(s) of $TAG; at least $MIN are needed"
say "$count of $listed listed builder(s) agree on SHA256SUMS $agreed (quorum $MIN)"
[ -z "$ignored_seen" ] || say "WARNING: excluded dissenting builder(s) via --ignore-dissent:${ignored_seen}"
[ -z "$WRITE" ] || cp "$WORK/SHA256SUMS" "$WRITE"

[ -n "$FILES" ] || exit 0

# 3. The release's files are the reproduced ones.
expected() { awk -v p="$1" '$2 == p { print $1 }' "$WORK/SHA256SUMS"; }
check() { # <file> <path in SHA256SUMS> <plain|strip>
    want="$(expected "$2")"
    [ -n "$want" ] || die "SHA256SUMS lists no $2"
    if [ "$3" = strip ]; then
        got="$(python3 -I "$HERE/strip-authenticode.py" "$1" | cut -d' ' -f1)"
    else
        got="$(sha "$1")"
    fi
    [ "$got" = "$want" ] || die "$(basename "$1") is not the reproduced build ($2): $got, builders got $want"
    echo "    $(basename "$1") = $2"
}
if [ "$PRODUCT" = console ]; then
    for archive in xcr-console-linux-x86_64.tar.gz xcr-console-linux-aarch64.tar.gz; do
        f="$FILES/$archive"
        [ -f "$f" ] && [ ! -L "$f" ] || die "the console release has no regular $archive"
        check "$f" "$archive" plain
    done
    if [ -f "$FILES/xcr-console-macos-arm64.tar.gz" ] || [ -n "$(expected "xcr-console-macos-arm64.tar.gz")" ]; then
        f="$FILES/xcr-console-macos-arm64.tar.gz"
        [ -f "$f" ] && [ ! -L "$f" ] || die "SHA256SUMS lists xcr-console-macos-arm64.tar.gz but the console release lacks it"
        check "$f" "xcr-console-macos-arm64.tar.gz" plain
    fi
    f="$FILES/xcr-console-windows-x86_64.zip"
    [ -f "$f" ] && [ ! -L "$f" ] || die "the console release has no regular xcr-console-windows-x86_64.zip"
    mkdir -p "$WORK/win-console"
    python3 -I - "$f" "$WORK/win-console" <<'PY' || die "the console Windows zip archive failed safe extraction"
import ntpath
import os
import posixpath
import stat
import sys
import zipfile

zip_path, dest_dir = sys.argv[1], os.path.realpath(sys.argv[2])
max_total_bytes = 256 * 1024 * 1024
total_written = 0
seen_paths = set()

with zipfile.ZipFile(zip_path, "r") as zf:
    infos = zf.infolist()
    if not infos:
        sys.exit("empty zip archive")
    validated = []
    for info in infos:
        raw = info.filename
        if not raw or "\x00" in raw or "\\" in raw:
            sys.exit(f"unsafe zip path: {raw!r}")
        if raw.startswith("/") or posixpath.isabs(raw) or ntpath.isabs(raw):
            sys.exit(f"absolute zip path rejected: {raw!r}")
        drive, _ = ntpath.splitdrive(raw)
        if drive:
            sys.exit(f"drive-qualified zip path rejected: {raw!r}")
        parts = raw.split("/")
        if any(part == ".." for part in parts):
            sys.exit(f"path traversal entry rejected: {raw!r}")
        unix_mode = (info.external_attr >> 16) & 0o170000
        if stat.S_ISLNK(unix_mode):
            sys.exit(f"symlink entry rejected: {raw!r}")
        if unix_mode != 0 and not (stat.S_ISREG(unix_mode) or stat.S_ISDIR(unix_mode)):
            sys.exit(f"special file entry rejected: {raw!r}")
        norm = posixpath.normpath(raw)
        if norm in ("", ".", "..") or norm.startswith("../") or norm.startswith("/"):
            sys.exit(f"unsafe normalized zip path rejected: {raw!r}")
        if norm in seen_paths:
            sys.exit(f"duplicate zip entry rejected: {raw!r}")
        seen_paths.add(norm)
        if info.is_dir():
            sys.exit(f"unexpected entries in console Windows zip: {sorted(seen_paths)!r}")
        if info.file_size > max_total_bytes:
            sys.exit(f"zip entry exceeds size cap: {raw!r}")
        validated.append((info, raw, norm))
    if seen_paths != {"xcr-console.exe"}:
        sys.exit(f"unexpected entries in console Windows zip: {sorted(seen_paths)!r}")
    for info, raw, norm in validated:
        target_parts = norm.split("/")
        parent = (
            os.path.realpath(os.path.join(dest_dir, *target_parts[:-1]))
            if len(target_parts) > 1
            else dest_dir
        )
        if parent != dest_dir and not parent.startswith(dest_dir + os.sep):
            sys.exit(f"zip parent escapes target root: {raw!r}")
        os.makedirs(parent, exist_ok=True)
        target = os.path.join(parent, target_parts[-1])
        if os.path.realpath(target) != target or not target.startswith(dest_dir + os.sep):
            sys.exit(f"zip file escapes target root: {raw!r}")
        with zf.open(info, "r") as src, open(target, "wb") as dst:
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                total_written += len(chunk)
                if total_written > max_total_bytes:
                    sys.exit("zip decompressed size exceeds cap")
                dst.write(chunk)
PY
    exe="$WORK/win-console/xcr-console.exe"
    [ -f "$exe" ] && [ ! -L "$exe" ] || die "the console Windows archive has no regular xcr-console.exe"
    if [ -n "$(expected "windows-x86_64/xcr-console.exe")" ]; then
        console_win_key="windows-x86_64/xcr-console.exe"
    elif [ -n "$(expected "xcr-console.exe")" ]; then
        console_win_key="xcr-console.exe"
    else
        console_win_key="windows-x86_64/xcr-console.exe"
    fi
    check "$exe" "$console_win_key" strip
else
    for arch in x86_64 aarch64; do
        f="$FILES/xcr-release-verify-linux-$arch"
        [ ! -f "$f" ] || check "$f" "linux-$arch/xcr-release-verify" plain
    done
    f="$FILES/credits-$TAG-linux-x86_64.tar.gz"
    [ -f "$f" ] || die "the updated version has no credits-$TAG-linux-x86_64.tar.gz"
    check "$f" "credits-$TAG-linux-x86_64.tar.gz" plain
    f="$FILES/credits-$TAG-windows-x86_64.tar.gz"
    [ -f "$f" ] || die "the updated version has no credits-$TAG-windows-x86_64.tar.gz"
    mkdir -p "$WORK/win"
    if tar -tzf "$f" | grep -Eq '(^/|^\.\.$|^\.\./|/\.\./|/\.\.$)'; then
        die "the Windows archive contains unsafe path entries"
    fi
    if tar -tvzf "$f" | grep -Eq '^[lh]'; then
        die "the Windows archive contains symlink or hardlink entries"
    fi
    tar -xzf "$f" -C "$WORK/win"
    for exe in xcr-cli.exe; do
        [ -f "$WORK/win/credits-$TAG-windows-x86_64/$exe" ] && [ ! -L "$WORK/win/credits-$TAG-windows-x86_64/$exe" ] || die "the Windows archive has no regular $exe"
        check "$WORK/win/credits-$TAG-windows-x86_64/$exe" "windows-x86_64/$exe" strip
    done
    f="$FILES/xcr-release-verify-windows-x86_64.exe"
    [ ! -f "$f" ] || check "$f" "windows-x86_64/xcr-release-verify.exe" strip
fi
say "Every release file of $TAG is the reproduced build"
