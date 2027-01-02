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

# Builds the release binaries of xcr-core reproducibly. It runs inside the locked environment of
# contrib/repro/Dockerfile; contrib/repro/build.sh starts it there. Anyone who runs it for the
# same commit gets the same bytes, and SHA256SUMS lists them (docs/REPRODUCIBLE_BUILDS.md).
#
# Environment (all optional):
#   XCR_SRC            the repository, mounted read-only (default /xcr)
#   XCR_IMMUTABLE_SRC  the xcr-immutable repository, mounted read-only (default /xcr-immutable)
#   XCR_OUT            where results go (default /out); the binaries land in $XCR_OUT/dist
#   XCR_REF            the tag or commit to build (default: HEAD of $XCR_SRC)
#   XCR_TARGETS        which of linux-x86_64 linux-aarch64 windows-x86_64 (default: all three)
#   XCR_JOBS           cargo's --jobs (default: all cores); the result must not depend on it
#
# What makes the output reproducible:
#   - the source is a fresh checkout of one commit, so nothing in the builder's working tree
#     (uncommitted changes, line-ending conversion, ignored files) reaches the build;
#   - the toolchain and every system file come from the pinned image;
#   - the source, cargo's home, the target folder and the temporary folder are at fixed paths
#     inside the container (/build/...), whatever the builder mounts where, and the compiler
#     remaps them to /xcr, /cargo and /target. Fixed paths matter beyond what the compiler writes:
#     the MinGW linker orders the Windows import tables by the path of each input file, and
#     rustc's import libraries live in a randomly named temporary folder, so a target folder
#     that sorts before /tmp on one machine and after it on another reorders them;
#   - SOURCE_DATE_EPOCH is the commit's time, and the Windows linker writes no timestamp;
#   - cargo builds with --locked, no incremental state, and one fixed set of packages, so
#     feature unification is the same every time;
#   - archives are packed in name order with fixed times, owners and modes, and gzip -n.
#
# Windows executables are checked before they are Authenticode-signed: the signed file differs
# from the built one only by the signature, and contrib/repro/strip-authenticode.py (or
# `xcr-release-verify --build-sums`) removes it again for comparison.
set -eu

SRC="${XCR_SRC:-/xcr}"
IMMUTABLE_SRC="${XCR_IMMUTABLE_SRC:-/xcr-immutable}"
OUT="${XCR_OUT:-/out}"
# Fixed paths inside the container; see above.
BUILD=/build/xcr
IMMUTABLE_BUILD=/build/xcr-immutable
TARGETS="${XCR_TARGETS:-linux-x86_64 linux-aarch64 windows-x86_64}"
# The newest glibc symbol version a Linux binary may need: Ubuntu 22.04's 2.35, so the binaries
# run on the systems the install scripts support.
MAX_GLIBC=2.35

say() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

want="$(cat /opt/xcr-repro-rust-version 2>/dev/null || true)"
[ -n "$want" ] || die "run this inside the image of contrib/repro/Dockerfile (contrib/repro/build.sh does that)"
rustc --version | grep -q "^rustc $want " || die "rustc is not $want"

# Nothing from the caller's environment may steer the compiler.
unset RUSTFLAGS RUSTDOCFLAGS CARGO_BUILD_RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER \
    CARGO_BUILD_RUSTC_WRAPPER GITHUB_SHA XCR_GIT_SHA XCR_BUILD_NUMBER CARGO_BUILD_TARGET 2>/dev/null || true
export RUSTUP_TOOLCHAIN="$want" TZ=UTC LC_ALL=C.UTF-8 CARGO_INCREMENTAL=0 CARGO_TERM_COLOR=never
umask 022

# 1. A clean checkout of exactly one commit of xcr-core and its pinned xcr-immutable sibling.
ref="${XCR_REF:-HEAD}"
commit="$(git -C "$SRC" rev-parse --verify "$ref^{commit}")" || die "$ref is not a commit in $SRC"
rm -rf "$BUILD" "$IMMUTABLE_BUILD"
mkdir -p "$(dirname "$BUILD")"
git -c core.autocrlf=false -c advice.detachedHead=false clone --quiet --no-local --no-checkout "$SRC" "$BUILD"
git -C "$BUILD" -c core.autocrlf=false checkout --quiet --detach "$commit"

is_v_tag=0
case "$ref" in
    v* | refs/tags/v*) is_v_tag=1 ;;
esac
if [ "$is_v_tag" = 0 ] && git -C "$SRC" rev-parse -q --verify "refs/tags/$ref" >/dev/null; then
    case "$ref" in v*) is_v_tag=1 ;; esac
fi

validate_pinned_rev() { # <rev> <is_v_tag> <ref> <label>
    _rev="$1"
    _vtag="$2"
    _ref="$3"
    _label="$4"
    case "$_rev" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
            return 0
            ;;
        HEAD)
            if [ "$_vtag" != 0 ]; then
                die "release tag $_ref must pin a 40-hex SHA in $_label, not HEAD"
                return 1
            fi
            if [ "${XCR_ALLOW_UNPINNED_DEV:-0}" = 1 ]; then
                say "WARNING: XCR_ALLOW_UNPINNED_DEV=1 set; allowing unpinned HEAD in $_label for local dev"
                return 0
            fi
            die "$_label must pin a 40-hex commit SHA (refusing placeholder 'HEAD' in reproducible build; run scripts/pin-revs.sh first)"
            return 1
            ;;
        *)
            die "invalid xcr-immutable revision '$_rev' in $_label (expected a lowercase 40-hex commit SHA)"
            ;;
    esac
}

[ -f "$BUILD/contrib/repro/xcr-immutable.rev" ] || die "missing contrib/repro/xcr-immutable.rev in $commit"
imm_rev="$(sed -e 's/#.*//' -e 's/[[:space:]]//g' "$BUILD/contrib/repro/xcr-immutable.rev" | grep -v '^$' | head -n 1 || true)"
validate_pinned_rev "$imm_rev" "$is_v_tag" "$ref" "contrib/repro/xcr-immutable.rev"

if [ -d "$IMMUTABLE_SRC/.git" ] || [ -f "$IMMUTABLE_SRC/HEAD" ]; then
    imm_commit="$(git -C "$IMMUTABLE_SRC" rev-parse --verify "$imm_rev^{commit}")" ||
        die "xcr-immutable revision $imm_rev is not in $IMMUTABLE_SRC"
    git -c core.autocrlf=false -c advice.detachedHead=false clone --quiet --no-local --no-checkout "$IMMUTABLE_SRC" "$IMMUTABLE_BUILD"
    git -C "$IMMUTABLE_BUILD" -c core.autocrlf=false checkout --quiet --detach "$imm_commit"
else
    git -c core.autocrlf=false -c advice.detachedHead=false clone --quiet https://github.com/stkeights/credits-protocol.git "$IMMUTABLE_BUILD"
    imm_commit="$(git -C "$IMMUTABLE_BUILD" rev-parse --verify "$imm_rev^{commit}")" ||
        die "xcr-immutable revision $imm_rev is not in upstream xcr-immutable"
    git -C "$IMMUTABLE_BUILD" -c core.autocrlf=false checkout --quiet --detach "$imm_commit"
fi
if [ "$imm_rev" != HEAD ] && [ "$(git -C "$IMMUTABLE_BUILD" rev-parse HEAD)" != "$imm_rev" ]; then
    die "checked out xcr-immutable $(git -C "$IMMUTABLE_BUILD" rev-parse HEAD), expected $imm_rev"
fi

SOURCE_DATE_EPOCH="$(git -C "$BUILD" log -1 --format=%ct)"
export SOURCE_DATE_EPOCH
# The version string's commit (crates/xcr-types/build.rs) comes from here, not from CI.
export XCR_GIT_SHA="$commit"
say "Building $commit (xcr-immutable $imm_commit, commit time $SOURCE_DATE_EPOCH) with $(rustc --version)"

export CARGO_HOME=/build/cargo CARGO_TARGET_DIR=/build/target TMPDIR=/build/tmp
mkdir -p "$CARGO_HOME" "$CARGO_TARGET_DIR" "$TMPDIR"
remap="--remap-path-prefix=$BUILD=/xcr --remap-path-prefix=/build/xcr-immutable=/xcr-immutable --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$CARGO_TARGET_DIR=/target"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$remap"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$remap"
export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc-win32
# GNU ld otherwise writes the link time into the PE header.
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="$remap -C link-arg=-Wl,--no-insert-timestamp"
export CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc-win32 AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar

jobs=""
[ -n "${XCR_JOBS:-}" ] && jobs="--jobs $XCR_JOBS"

DIST="$OUT/dist"
rm -rf "$DIST"
mkdir -p "$DIST"

# Archives that come out the same every time: name order, the commit's time, root owner, and
# modes that don't depend on anyone's umask.
det_tar() { # <out.tar.gz> <dir> <entries...>
    archive="$1"; dir="$2"; shift 2
    tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
        --mode='u=rwX,go=rX' --format=gnu -C "$dir" -cf - "$@" | gzip -9 -n > "$archive"
}

# Zeroes a PE file's CheckSum field and pads it to a multiple of 8 bytes. Authenticode signing
# rewrites the checksum and appends the signature at an 8-byte boundary, so in this form the
# signed file minus its signature is byte-for-byte the built one (strip-authenticode.py).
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

glibc_check() { # <objdump> <binary>
    newest="$("$1" -T "$2" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -n 1)"
    [ -n "$newest" ] || die "$2 needs no glibc symbols? (objdump found none)"
    [ "$(printf '%s\n%s\n' "$newest" "$MAX_GLIBC" | sort -V | tail -n 1)" = "$MAX_GLIBC" ] ||
        die "$2 needs glibc $newest; releases may need at most $MAX_GLIBC"
}

# 2. Populate Cargo cache from /build/xcr-immutable when git dependencies are locked, then build offline.
if grep -q '^source = "git+https://github.com/stkeights/credits-protocol.git' "$BUILD/Cargo.lock"; then
    if [ "$imm_rev" != HEAD ] && ! grep -q "#$imm_rev\"" "$BUILD/Cargo.lock"; then
        die "Cargo.lock xcr-immutable commit does not match contrib/repro/xcr-immutable.rev ($imm_rev)"
    fi
    say "Populating Cargo git cache from $IMMUTABLE_BUILD ($imm_commit)"
    GIT_CONFIG_GLOBAL="$TMPDIR/gitconfig"
    export GIT_CONFIG_GLOBAL CARGO_NET_GIT_FETCH_WITH_CLI=true
    git config --file "$GIT_CONFIG_GLOBAL" "url.file://$IMMUTABLE_BUILD.insteadOf" "https://github.com/stkeights/credits-protocol.git"
    (cd "$BUILD" && cargo fetch --locked)
fi

for label in $TARGETS; do
    case "$label" in
        linux-x86_64) triple=x86_64-unknown-linux-gnu; ext=""; objdump=objdump ;;
        linux-aarch64) triple=aarch64-unknown-linux-gnu; ext=""; objdump=aarch64-linux-gnu-objdump ;;
        windows-x86_64) triple=x86_64-pc-windows-gnu; ext=".exe"; objdump="" ;;
        *) die "unknown target $label" ;;
    esac
    say "Building for $label ($triple)"
    # shellcheck disable=SC2086 # $jobs is empty or "--jobs N"
    (cd "$BUILD" && cargo build --release --locked --offline $jobs --target "$triple" \
        -p xcr-cli -p xcr-release \
        --bin xcr-cli --bin xcr-release-verify)
    mkdir -p "$DIST/$label"
    for bin in xcr-cli xcr-release-verify; do
        install -m 0755 "$CARGO_TARGET_DIR/$triple/release/$bin$ext" "$DIST/$label/$bin$ext"
        if [ -n "$ext" ]; then
            pe_canonical "$DIST/$label/$bin$ext"
        else
            glibc_check "$objdump" "$DIST/$label/$bin"
        fi
    done
done

# 3. The Linux archive the release publishes, which the release authority signs.
stage="$(mktemp -d)"
tag=""
if [ -n "${XCR_REF:-}" ] && git -C "$SRC" rev-parse -q --verify "refs/tags/$XCR_REF" >/dev/null; then
    tag="$XCR_REF"
fi
case " $TARGETS " in *" linux-x86_64 "*) full=1 ;; *) full="" ;; esac
if [ -n "$tag" ] && [ -n "$full" ]; then
    name="credits-$tag-linux-x86_64"
    mkdir -p "$stage/$name"
    install -m 0755 "$DIST/linux-x86_64/xcr-cli" "$stage/$name/"
    for f in README.md TRADEMARK.md BUILD_NUMBER LICENSE; do install -m 0644 "$BUILD/$f" "$stage/$name/"; done
    git -C "$BUILD" archive --format=tar HEAD docs | tar -xf - -C "$stage/$name"
    det_tar "$DIST/$name.tar.gz" "$stage" "$name"
fi
rm -rf "$stage"

# 4. The list the builders sign.
(cd "$DIST" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS)
say "Done. $DIST/SHA256SUMS:"
cat "$DIST/SHA256SUMS"
