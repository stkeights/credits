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

# Checks that independent builders reproduced a release, and that the files the release
# publishes are the ones they built (docs/REPRODUCIBLE_BUILDS.md). Anyone can run it;
# scripts/publish-desktop-release.ps1 makes the same checks, in PowerShell, before it signs:
#
#   contrib/repro/check-builds.sh <tag> [--min <n>] [--ignore-dissent <builder>]
#                                 [--release-files <dir>] [--attestations <dir>]
#                                 [--signers <file>] [--write <file>]
#
# 1. Reads every <tag>/<builder>/SHA256SUMS and .sig from the `build-attestations` branch (or
#    from --attestations <dir>, laid out the same way) and checks each signature with ssh-keygen
#    against contrib/repro/builders/allowed_signers (or --signers). A builder not listed there,
#    or a bad signature, doesn't count.
# 2. Computes the fault-tolerant quorum K(N) = min(3, (N + 1) / 2) over N listed builders
#    (1->1, 2->1, 3->2, 4->2, 5+->3; fails closed on N = 0) unless --min <n> overrides it.
#    Groups valid signatures by SHA256SUMS hash (never trusting the first alphabetical builder),
#    requires at least K agreeing builders, and halts on disagreement unless a broken/rogue
#    builder is explicitly excluded via --ignore-dissent <builder>.
# 3. With --release-files <dir> (the release's downloaded files), checks both apps against the
#    agreed list: xcr-desktop-linux-x86_64 byte for byte, and xcr-desktop-windows-x86_64.exe once
#    its Authenticode signature is removed (strip-authenticode.py).
#
# Exits 0 only if everything matched. --write saves the agreed SHA256SUMS.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TAG=""; MIN=""; FILES=""; ATT=""; SIGNERS="$HERE/builders/allowed_signers"; WRITE=""; IGNORED_DISSENT=""
while [ $# -gt 0 ]; do
    case "$1" in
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
[ -n "$TAG" ] || { echo "usage: $0 <tag> [--min <n>] [--ignore-dissent <builder>] [--release-files <dir>]" >&2; exit 2; }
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
    git -C "$ROOT" fetch -q origin build-attestations ||
        die "can't fetch the build-attestations branch of origin"
    mkdir -p "$WORK/att"
    git -C "$ROOT" archive FETCH_HEAD "$TAG" 2>/dev/null | tar -xf - -C "$WORK/att" ||
        die "no builder has published a build of $TAG yet"
    ATT="$WORK/att"
fi
[ -d "$ATT/$TAG" ] || die "no builder has published a build of $TAG yet ($ATT/$TAG is missing)"
[ -s "$SIGNERS" ] || die "$SIGNERS lists no builders"

listed="$(awk '/^[[:space:]]*[^#[:space:]]/ { n++ } END { print n + 0 }' "$SIGNERS")"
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
for f in xcr-desktop-linux-x86_64 xcr-desktop-windows-x86_64.exe; do
    [ -f "$FILES/$f" ] || die "the updated version has no $f"
done
check "$FILES/xcr-desktop-linux-x86_64" xcr-desktop-linux-x86_64 plain
check "$FILES/xcr-desktop-windows-x86_64.exe" xcr-desktop-windows-x86_64.exe strip
say "Every app file of $TAG is the reproduced build"
