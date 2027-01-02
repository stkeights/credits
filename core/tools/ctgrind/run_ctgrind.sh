#!/usr/bin/env sh
# ============================================================================================== #
#                          ..::-----::..                                                         #
#                    ..::--=============--::..                     CREDITS (XCR)                 #
#              ..::--=========================--::..               ----------------------------- #
#        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  #
#  ..::--==================-------------==================--::..                                 #
# :==================-------------------------==================:  INTEGRITY                     #
# :==============---------------------------------==============:  INNOVATION                    #
# :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           #
# :=========--------###---------------------###--------=========:                                #
# :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      #
# :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 #
# :=================#####=================#####=================:  Copyright (c) 2026 Credits    #
# :---------======###############################======---------:                                #
# :---------======###############################======---------:  ----------------------------- #
# :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci #
# :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy #
#  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe #
#  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs #
#  :----------=============######+######=============----------:   xgdo xgfu                     #
#   :----------=============###########=============----------:    ----------------------------- #
#    :----------=============#########=============----------:                                   #
#     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  #
#      :-----------============#####============-----------:                                     #
#        :-----------===========###===========-----------:                                       #
#         :------------==========#==========------------:                                        #
#           :-------------===============-------------:                                          #
#             ::---------------=====---------------::                                            #
#                ::-------------------------------::                                             #
#                   ::-------------------------::                                                #
#                       :::---------------:::                                                    #
#                            :::::::::::                                                         #
# ============================================================================================== #

# Linux CI script for Valgrind memcheck constant-time taint analysis (`ctgrind`) of `xcr-crypto`.
# Requires: `valgrind` (including `/usr/include/valgrind/memcheck.h`), `cc`, `ar`, and Rust.

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
MANIFEST="${SCRIPT_DIR}/Cargo.toml"

if ! command -v valgrind >/dev/null 2>&1; then
    echo "error: valgrind is not installed (on Ubuntu/Debian: sudo apt-get install -y valgrind)" >&2
    exit 1
fi

echo "[ctgrind] Building xcr-ctgrind (release + --features valgrind)..."
cargo build --release --offline --manifest-path "$MANIFEST" --features valgrind

TARGET_DIR="${CARGO_TARGET_DIR:-${SCRIPT_DIR}/target}"
BIN="${TARGET_DIR}/release/xcr-ctgrind"

if [ ! -x "$BIN" ]; then
    echo "error: expected compiled binary at $BIN" >&2
    exit 1
fi

# Strictly branch-free secret-handling primitives: ANY secret-dependent branch or memory index
# MUST fail CI immediately (`--error-exitcode=1`).
for target in \
    ct_eq_slice \
    chacha20poly1305_open \
    x25519 \
    schnorr_sign \
    p256_public_key_from_secret \
    ml_kem_768_decaps \
    slh_dsa_256s; do
    echo "=== Valgrind ctgrind strict check: ${target} ==="
    valgrind \
        --tool=memcheck \
        --error-exitcode=1 \
        --track-origins=yes \
        --partial-loads-ok=no \
        "$BIN" "$target"
done

# ML-DSA-65 Fiat-Shamir-with-Aborts rejection-sampling audit report (see tools/ctgrind/README.md).
echo "=== Valgrind ctgrind inspection report: ml_dsa_65_sign ==="
valgrind \
    --tool=memcheck \
    --error-exitcode=0 \
    --track-origins=yes \
    "$BIN" ml_dsa_65_sign

echo "[ctgrind] All strict constant-time taint checks passed."
