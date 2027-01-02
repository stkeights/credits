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

# Builds Credits Desktop reproducibly, with the xcr-cli it carries. It runs inside the locked
# environment of contrib/repro/Dockerfile; contrib/repro/build.sh starts it there. Anyone who runs
# it for the same commit gets the same bytes, and SHA256SUMS lists them (docs/
# REPRODUCIBLE_BUILDS.md here, and xcr-core's docs/REPRODUCIBLE_BUILDS.md for the method).
#
# Environment (all optional):
#   XCR_SRC        the repository, mounted read-only (default /xcr)
#   XCR_OUT        where results go (default /out); the files land in $XCR_OUT/dist
#   XCR_REF        the tag or commit to build (default: HEAD of $XCR_SRC)
#   XCR_TARGETS    which of linux-x86_64 windows-x86_64 (default: both)
#   XCR_JOBS       cargo's --jobs (default: all cores); the result must not depend on it
#
# The same rules as xcr-core's build: a fresh checkout of one commit, fixed paths inside the
# container (the MinGW linker orders import tables by input file path), remapped paths, the
# commit's time as SOURCE_DATE_EPOCH, no Windows link timestamp, --locked, no incremental state. Crates are
# downloaded by cargo and checked against the hashes in Cargo.lock; xcr-core comes from git at the
# commit Cargo.lock names.
#
# Results, named as the release publishes them:
#   xcr-desktop-linux-x86_64           the Linux app
#   xcr-desktop-windows-x86_64.exe     the Windows app, before its Authenticode signature
#   xcr-cli/<target>/xcr-cli[.exe]     the command line tool each app carries inside it
#   SHA256SUMS                         what builders sign
set -eu

SRC="${XCR_SRC:-/xcr}"
OUT="${XCR_OUT:-/out}"
# Fixed paths inside the container; see above.
BUILD=/build/xcr
TARGETS="${XCR_TARGETS:-linux-x86_64 windows-x86_64}"
MAX_GLIBC=2.35

say() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

want="$(cat /opt/xcr-repro-rust-version 2>/dev/null || true)"
[ -n "$want" ] || die "run this inside the image of contrib/repro/Dockerfile (contrib/repro/build.sh does that)"
rustc --version | grep -q "^rustc $want " || die "rustc is not $want"

unset RUSTFLAGS RUSTDOCFLAGS CARGO_BUILD_RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER \
    CARGO_BUILD_RUSTC_WRAPPER GITHUB_SHA XCR_GIT_SHA XCR_BUILD_NUMBER XCR_DESKTOP_BUILD_NUMBER \
    XCR_DESKTOP_BUNDLED_CLI CARGO_BUILD_TARGET 2>/dev/null || true
export TZ=UTC LC_ALL=C.UTF-8 CARGO_INCREMENTAL=0 CARGO_TERM_COLOR=never
umask 022

ref="${XCR_REF:-HEAD}"
commit="$(git -C "$SRC" rev-parse --verify "$ref^{commit}")" || die "$ref is not a commit in $SRC"
rm -rf "$BUILD"
mkdir -p "$(dirname "$BUILD")"
git -c core.autocrlf=false -c advice.detachedHead=false clone --quiet --no-local --no-checkout "$SRC" "$BUILD"
git -C "$BUILD" -c core.autocrlf=false checkout --quiet --detach "$commit"
SOURCE_DATE_EPOCH="$(git -C "$BUILD" log -1 --format=%ct)"
export SOURCE_DATE_EPOCH
# The version string's commit (build.rs here and in xcr-primitives) comes from here, not from CI.
export XCR_GIT_SHA="$commit"
say "Building $commit (commit time $SOURCE_DATE_EPOCH) with $(rustc --version)"

export CARGO_HOME=/build/cargo CARGO_TARGET_DIR=/build/target TMPDIR=/build/tmp
mkdir -p "$CARGO_HOME" "$CARGO_TARGET_DIR" "$TMPDIR"
remap="--remap-path-prefix=$BUILD=/xcr --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$CARGO_TARGET_DIR=/target"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$remap"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc-win32
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="$remap -C link-arg=-Wl,--no-insert-timestamp"
export CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc-win32 AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar
# C code that crates compile (ring, for example) must not carry build paths either.
export CFLAGS_x86_64_unknown_linux_gnu="-ffile-prefix-map=$BUILD=/xcr -ffile-prefix-map=$CARGO_HOME=/cargo -ffile-prefix-map=$CARGO_TARGET_DIR=/target"
export CFLAGS_x86_64_pc_windows_gnu="$CFLAGS_x86_64_unknown_linux_gnu"

jobs=""
[ -n "${XCR_JOBS:-}" ] && jobs="--jobs $XCR_JOBS"

DIST="$OUT/dist"
rm -rf "$DIST"
mkdir -p "$DIST"

# See xcr-core contrib/repro/build-inside.sh: zero checksum, length a multiple of 8, so the signed
# file minus its signature is the built one.
pe_canonical() {
    f="$1"
    [ "$(dd if="$f" bs=1 count=2 2>/dev/null)" = MZ ] || die "$f is not a PE file"
    lfanew="$(od -An -t u4 -j 60 -N 4 "$f" | tr -d ' ')"
    [ "$(dd if="$f" bs=1 skip="$lfanew" count=2 2>/dev/null)" = PE ] || die "$f has no PE header"
    printf '\000\000\000\000' | dd of="$f" bs=1 seek=$((lfanew + 88)) conv=notrunc 2>/dev/null
    size="$(wc -c < "$f")"
    pad=$(( (8 - size % 8) % 8 ))
    [ "$pad" -eq 0 ] || head -c "$pad" /dev/zero >> "$f"
}

glibc_check() {
    newest="$(objdump -T "$1" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -n 1)"
    [ -n "$newest" ] || die "$1 needs no glibc symbols? (objdump found none)"
    [ "$(printf '%s\n%s\n' "$newest" "$MAX_GLIBC" | sort -V | tail -n 1)" = "$MAX_GLIBC" ] ||
        die "$1 needs glibc $newest; releases may need at most $MAX_GLIBC"
}

(cd "$BUILD" && cargo fetch --locked)

for label in $TARGETS; do
    case "$label" in
        linux-x86_64) triple=x86_64-unknown-linux-gnu; ext="" ;;
        windows-x86_64) triple=x86_64-pc-windows-gnu; ext=".exe" ;;
        *) die "unknown target $label" ;;
    esac
    say "Building xcr-cli for $label ($triple)"
    # shellcheck disable=SC2086 # $jobs is empty or "--jobs N"
    (cd "$BUILD" && cargo build --release --locked $jobs --target "$triple" -p xcr-cli --bin xcr-cli)
    cli="$DIST/xcr-cli/$label/xcr-cli$ext"
    mkdir -p "$(dirname "$cli")"
    install -m 0755 "$CARGO_TARGET_DIR/$triple/release/xcr-cli$ext" "$cli"
    if [ -n "$ext" ]; then pe_canonical "$cli"; else glibc_check "$cli"; fi
    say "Building Credits Desktop for $label, carrying that xcr-cli"
    # The app embeds exactly the file listed in SHA256SUMS (build.rs, XCR_DESKTOP_BUNDLED_CLI).
    # shellcheck disable=SC2086
    (cd "$BUILD" && XCR_DESKTOP_BUNDLED_CLI="$cli" \
        cargo build --release --locked $jobs --target "$triple" -p xcr-desktop)
    app="$DIST/xcr-desktop-$label$ext"
    install -m 0755 "$CARGO_TARGET_DIR/$triple/release/xcr-desktop$ext" "$app"
    if [ -n "$ext" ]; then pe_canonical "$app"; else glibc_check "$app"; fi
done

(cd "$DIST" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS)
say "Done. $DIST/SHA256SUMS:"
cat "$DIST/SHA256SUMS"
