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

# Rebuilds xcr-core's release binaries in the locked environment and prints their SHA-256 list.
# This is what an independent builder runs (docs/REPRODUCIBLE_BUILDS.md):
#
#   git clone https://github.com/stkeights/credits && cd xcr-core
#   git checkout v0.5.6                       # the release tag to check
#   contrib/repro/build.sh v0.5.6             # results in ./repro-v0.5.6/dist
#   contrib/repro/attest.sh repro-v0.5.6/dist/SHA256SUMS --tag v0.5.6 \
#       --key ~/.ssh/id_ed25519 --name <you>
#
# Options:
#   [<tag or commit>]     what to build (default HEAD). The build environment and scripts come
#                         from your working tree, so check the tag out first.
#   --out <dir>           where to put the results (default ./repro-<ref>)
#   --targets "<list>"    a subset of "linux-x86_64 linux-aarch64 windows-x86_64"
#   --jobs <n>            limit parallel compile jobs (the result is the same either way)
#
# Needs Docker or Podman (XCR_CONTAINER=podman to choose), about 15 GB of disk space, and an
# x86-64 machine (or emulation). Network access is used to build the image and fetch the pinned
# xcr-immutable commit.
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REF=HEAD
OUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT="$2"; shift 2 ;;
        --targets) XCR_TARGETS="$2"; export XCR_TARGETS; shift 2 ;;
        --jobs) XCR_JOBS="$2"; export XCR_JOBS; shift 2 ;;
        -h|--help) sed -n '36,54p' "$0"; exit 0 ;;
        -*) echo "error: unknown option $1" >&2; exit 2 ;;
        *) REF="$1"; shift ;;
    esac
done

ENGINE="${XCR_CONTAINER:-}"
if [ -z "$ENGINE" ]; then
    if command -v docker >/dev/null 2>&1; then ENGINE=docker
    elif command -v podman >/dev/null 2>&1; then ENGINE=podman
    else echo "error: install Docker or Podman" >&2; exit 1
    fi
fi

git -C "$ROOT" rev-parse -q --verify "$REF^{commit}" >/dev/null ||
    { echo "error: $REF is not a commit in $ROOT" >&2; exit 1; }
# The environment must be the one the release was built in.
if ! git -C "$ROOT" diff --quiet "$REF" -- contrib/repro; then
    echo "error: contrib/repro in your working tree differs from $REF's. Run: git checkout $REF" >&2
    exit 1
fi

# Validates that a revision read from contrib/repro/*.rev is a 40-hex lowercase commit SHA.
# HEAD is never silently accepted: release tags (v*) always fail closed, and non-tag commits
# also fail closed unless XCR_ALLOW_UNPINNED_DEV=1 is explicitly set for local development.
validate_pinned_rev() { # <rev> <ref> <rev_file_label>
    _rev="$1"
    _ref="$2"
    _label="$3"
    _is_v_tag=0
    case "$_ref" in
        v* | refs/tags/v*) _is_v_tag=1 ;;
    esac
    if [ "$_is_v_tag" = 0 ] && git -C "$ROOT" rev-parse -q --verify "refs/tags/$_ref" >/dev/null 2>&1; then
        case "$_ref" in v*) _is_v_tag=1 ;; esac
    fi
    case "$_rev" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
            return 0
            ;;
        HEAD)
            if [ "$_is_v_tag" = 1 ]; then
                echo "error: release tag $_ref must pin a 40-hex commit SHA in $_label, not HEAD" >&2
                return 1
            fi
            if [ "${XCR_ALLOW_UNPINNED_DEV:-0}" = 1 ]; then
                echo "WARNING: XCR_ALLOW_UNPINNED_DEV=1 set; allowing unpinned HEAD in $_label for non-reproducible local dev" >&2
                return 0
            fi
            echo "error: $_label must pin a 40-hex commit SHA (refusing placeholder 'HEAD' in reproducible build). Run scripts/pin-revs.sh first (or set XCR_ALLOW_UNPINNED_DEV=1 for local dev only)." >&2
            return 1
            ;;
        *)
            echo "error: invalid revision '$_rev' in $_label (expected a lowercase 40-hex commit SHA)" >&2
            return 1
            ;;
    esac
}

IMM_REV="$(git -C "$ROOT" show "$REF:contrib/repro/xcr-immutable.rev" 2>/dev/null | sed -e 's/#.*//' -e 's/[[:space:]]//g' | grep -v '^$' | head -n 1 || true)"
[ -n "$IMM_REV" ] || { echo "error: $REF has no revision in contrib/repro/xcr-immutable.rev" >&2; exit 1; }
validate_pinned_rev "$IMM_REV" "$REF" "contrib/repro/xcr-immutable.rev"

[ -n "$OUT" ] || OUT="$PWD/repro-$(printf '%s' "$REF" | tr -c 'A-Za-z0-9._-' '_')"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

if [ -n "${XCR_IMMUTABLE_HOST:-}" ]; then
    RULES="$XCR_IMMUTABLE_HOST"
elif [ -f "$(dirname "$ROOT")/xcr-protocol/Cargo.toml" ]; then
    RULES="$(dirname "$ROOT")/xcr-protocol"
else
    RULES="$(dirname "$ROOT")/xcr-immutable"
fi
if [ ! -f "$RULES/Cargo.toml" ]; then
    RULES="$OUT/xcr-immutable-src"
    if [ ! -d "$RULES/.git" ]; then
        echo "==> Cloning https://github.com/stkeights/credits-protocol.git into $RULES"
        git clone --quiet https://github.com/stkeights/credits-protocol.git "$RULES"
    fi
    if [ "$IMM_REV" != HEAD ] && ! git -C "$RULES" cat-file -e "$IMM_REV^{commit}" 2>/dev/null; then
        git -C "$RULES" fetch --quiet origin "$IMM_REV"
    fi
fi
RULES="$(cd "$RULES" && pwd)"

# The image is named after the Dockerfile's hash, so a changed environment is never confused
# with an old one.
IMAGE="xcr-core-repro:$(sha256sum "$ROOT/contrib/repro/Dockerfile" | cut -c1-16)"

echo "==> Preparing the build environment ($IMAGE)"
"$ENGINE" build -t "$IMAGE" -f "$ROOT/contrib/repro/Dockerfile" "$ROOT/contrib/repro"

echo "==> Building $REF"
"$ENGINE" run --rm --user "$(id -u):$(id -g)" \
    -e HOME=/tmp -e XCR_REF="$REF" -e XCR_IMMUTABLE_SRC=/xcr-immutable \
    -e XCR_TARGETS="${XCR_TARGETS:-}" -e XCR_JOBS="${XCR_JOBS:-}" \
    -e XCR_ALLOW_UNPINNED_DEV="${XCR_ALLOW_UNPINNED_DEV:-0}" \
    -v "$ROOT:/xcr:ro" -v "$RULES:/xcr-immutable:ro" -v "$OUT:/out" \
    "$IMAGE" sh /xcr/contrib/repro/build-inside.sh

echo "==> $OUT/dist/SHA256SUMS"
