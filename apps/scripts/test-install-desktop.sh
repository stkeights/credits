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

# Checks scripts/install-desktop.sh end to end against a Credits Desktop release made here, the
# way a user runs it:
#   - as it ships (the all-zero placeholder key until the key ceremony), it installs nothing;
#   - with a 2-of-3 release policy and the verifier pinned (a copy of the script with test keys),
#     it installs a build whose update manifest 2 members signed with `xcr-cli release-sign
#     --policy`, `release-cosign` and `release-combine`, and refuses a changed build, the wrong
#     tag, a single key and a verifier that isn't the pinned one. Nothing is installed when it
#     refuses.
#
# Usage: scripts/test-install-desktop.sh <dir holding xcr-cli and xcr-release-verify from xcr-core>
# CI runs it (.github/workflows/ci.yml); it needs no network.
set -eu

BIN="$(cd "$1" && pwd)"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
TAG="desktop-0.6.42"
BASE="https://github.com/xcr-org/xcr-desktop/releases/download/$TAG"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok: $*"; }

# A release: a Windows and a Linux build (the Linux one a script, so the installer can run it).
REL="$WORK/release"
mkdir -p "$REL" "$WORK/wallets"
{ printf 'MZ'; head -c 8192 /dev/zero; } >"$REL/xcr-desktop-windows-x86_64.exe"
{
    printf '#!/bin/sh\nexit 0\n'
    i=0
    while [ $i -lt 200 ]; do echo "# a release-sized build, line $i"; i=$((i + 1)); done
} >"$REL/xcr-desktop-linux-x86_64"

# The release authority: a classical key and a 2-of-3 policy, as the key ceremony makes them.
keys() {
    "$BIN/xcr-cli" release-keygen --wallet "$1" </dev/null >"$1.keys"
    sed -n 's/^Authentication key : //p' "$1.keys" >"$1.classical"
    sed -n 's/^Key custodian authentication key : //p' "$1.keys" >"$1.authority"
}
for w in signer1 signer2 signer3; do keys "$WORK/wallets/$w.wallet"; done
CLASSICAL="$(cat "$WORK/wallets/signer1.wallet.classical")"
"$BIN/xcr-cli" release-policy --threshold 2 --pubkey "$CLASSICAL" \
    --members "$(cat "$WORK/wallets/signer1.wallet.authority"),$(cat "$WORK/wallets/signer2.wallet.authority"),$(cat "$WORK/wallets/signer3.wallet.authority")" \
    >"$WORK/policy.txt"
POLICY="$(sed -n 's/^Release policy (share with every member): //p' "$WORK/policy.txt")"
AUTHORITY="$(sed -n 's/^Release key *: //p' "$WORK/policy.txt")"
case "$AUTHORITY" in 05*) ;; *) cat "$WORK/policy.txt"; fail "release-policy printed no 05 key" ;; esac

# The update manifest: the classical signature, then 2 members, then combined.
MANIFEST="$REL/desktop-update.manifest"
"$BIN/xcr-cli" release-sign --wallet "$WORK/wallets/signer1.wallet" --policy "$POLICY" \
    --bundle "$REL/xcr-desktop-windows-x86_64.exe" --param 0.6.42.abcdef1 --value 42 \
    --query "$BASE/xcr-desktop-windows-x86_64.exe" --memo "test release" \
    --artifact linux-x86_64 "$BASE/xcr-desktop-linux-x86_64" "$REL/xcr-desktop-linux-x86_64" \
    </dev/null >"$MANIFEST"
SHARES=""
for w in signer1 signer3; do
    share="$("$BIN/xcr-cli" release-cosign --wallet "$WORK/wallets/$w.wallet" --policy "$POLICY" \
        --pubkey "$CLASSICAL" --manifest "$MANIFEST" </dev/null |
        sed -n 's/^Authorisation key (send to the combiner): //p')"
    SHARES="${SHARES:+$SHARES,}$share"
done
"$BIN/xcr-cli" release-combine --policy "$POLICY" --pubkey "$CLASSICAL" --signatures "$SHARES" \
    --manifest "$MANIFEST" >/dev/null

# install-desktop.sh with the test authority and the verifier pinned.
pinned_script() { # authority verifier-sha256 out
    sed -e "s/^RELEASE_CLASSICAL_KEY=.*/RELEASE_CLASSICAL_KEY=\"$CLASSICAL\"/" \
        -e "s/^RELEASE_AUTHORITY_KEY=.*/RELEASE_AUTHORITY_KEY=\"$1\"/" \
        -e "s/^VERIFIER_TAG=.*/VERIFIER_TAG=\"test\"/" \
        -e "s/^VERIFIER_SHA256=.*/VERIFIER_SHA256=\"$2\"/" \
        "$ROOT/scripts/install-desktop.sh" >"$3"
    grep -q "^RELEASE_AUTHORITY_KEY=\"$1\"" "$3" || fail "could not pin a test authority in a copy of install-desktop.sh"
}
VERIFIER_SHA="$(sha256sum "$BIN/xcr-release-verify" | cut -d' ' -f1)"
pinned_script "$AUTHORITY" "$VERIFIER_SHA" "$WORK/install-pinned.sh"

# Runs a copy of the installer against release directory $2 into a fresh folder. No GitHub CLI
# login, so the attestation is not checked.
run() { # script release-dir [NAME=value...]
    script="$1"
    rel="$2"
    shift 2
    rm -rf "$WORK/installed"
    env -u GH_TOKEN -u GITHUB_TOKEN GH_CONFIG_DIR="$WORK/no-gh" XCR_DESKTOP_TAG="$TAG" \
        XCR_DESKTOP_RELEASE_URL="file://$rel" XCR_VERIFIER_URL="file://$BIN/xcr-release-verify" \
        XCR_INSTALL_DIR="$WORK/installed" XCR_OPEN_LINKS=0 XDG_DATA_HOME="$WORK/xdg" \
        "$@" bash "$script" >"$WORK/out.txt" 2>&1
}
nothing_installed() { [ ! -e "$WORK/installed/xcr-desktop" ]; }
refused() { # what reason script release-dir [NAME=value...]
    what="$1"
    reason="$2"
    shift 2
    if run "$@"; then cat "$WORK/out.txt"; fail "accepted $what"; fi
    grep -q -- "$reason" "$WORK/out.txt" || { cat "$WORK/out.txt"; fail "$what: refused, but not for: $reason"; }
    nothing_installed || fail "installed something from $what"
    pass "refused $what"
}

refused "to install with the placeholder key (as shipped)" "doesn't pin the release key yet" \
    "$ROOT/scripts/install-desktop.sh" "$REL"

run "$WORK/install-pinned.sh" "$REL" || { cat "$WORK/out.txt"; fail "pinned install of a 2-of-3 signed release"; }
grep -q "Verified: the authentication key and the release key match for $TAG" "$WORK/out.txt" || fail "the installer didn't say it verified"
cmp -s "$WORK/installed/xcr-desktop" "$REL/xcr-desktop-linux-x86_64" || fail "installed a different build"
pass "a build that 2 of 3 members of the release policy signed installs"

cp -r "$REL" "$WORK/tampered"
echo "# changed" >>"$WORK/tampered/xcr-desktop-linux-x86_64"
refused "a changed build" "isn't the build the release authority signed" "$WORK/install-pinned.sh" "$WORK/tampered"

refused "another release's tag" "isn't the build the release authority signed" "$WORK/install-pinned.sh" "$REL" XCR_DESKTOP_TAG=desktop-0.6.43

cp -r "$REL" "$WORK/no-manifest"
rm "$WORK/no-manifest/desktop-update.manifest"
refused "a release with no signed manifest" "desktop-update.manifest" "$WORK/install-pinned.sh" "$WORK/no-manifest"

pinned_script "04$(printf '%064d' 0)" "$VERIFIER_SHA" "$WORK/install-zero.sh"
refused "an all-zero launch placeholder key" "doesn't pin the release key yet" "$WORK/install-zero.sh" "$REL"

pinned_script "05short" "$VERIFIER_SHA" "$WORK/install-short.sh"
refused "a truncated release authority key" "doesn't pin the release key yet" "$WORK/install-short.sh" "$REL"

pinned_script "$(cat "$WORK/wallets/signer1.wallet.authority")" "$VERIFIER_SHA" "$WORK/install-single.sh"
refused "a single release key against a k-of-n manifest" "isn't the build the release authority signed" "$WORK/install-single.sh" "$REL"

pinned_script "$AUTHORITY" "$(printf '%064d' 0)" "$WORK/install-wrong-verifier.sh"
refused "a verifier that isn't the pinned one" "SHA-256 pinned in this installer" "$WORK/install-wrong-verifier.sh" "$REL"

pinned_script "$AUTHORITY" "" "$WORK/install-no-verifier.sh"
refused "the key pinned but no verifier" "not the xcr-release-verify program" "$WORK/install-no-verifier.sh" "$REL"

echo "All install-desktop.sh checks passed."
