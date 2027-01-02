#!/usr/bin/env sh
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

# Credits (∀ / XCR) — Zero-Dependency Binary Installer (Linux x86-64; Windows uses install.ps1)
# Usage: take the copy of this script from an updated version's tag, read it, then run it (README.md):
#   curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/stkeights/credits/<tag>/scripts/install.sh
#   XCR_VERSION=<tag> sh install.sh
#
# Installs xcr-cli from the updated version named in XCR_VERSION. That tag is immutable: it must
# match ^v[0-9].* and must not be a branch name (main, master, or HEAD). This script does not follow
# the release-channels branch and does not ask GitHub which updated version is "latest".
# For the live 40-FPS terminal wallet, miner, and server node (`xcr-console`), see https://github.com/stkeights/credits/tree/main/crates/xcr-console.
#
# What it checks. Each updated version has a signed archive manifest (XCR_ARCHIVES_V1): every archive's
# name and SHA-256, the tag and the channel, approved with the authentication key and the release key.
# The manifest is checked by xcr-release-verify, downloaded from the immutable tag in VERIFIER_TAG and
# checked against the SHA-256 pinned below, with the authentication key and the release key pinned below.
# A manifest or archive that fails is refused and nothing is installed. VERIFIER_TAG must match ^v[0-9].*
# as well (main, master, and HEAD are refused) whenever the verifier is taken from GitHub.
#
# Until the release key is pinned there is no authorisation key to check. For a testnet
# updated version (the tag contains "testnet" and matches ^v[0-9].*) the script then says so and
# checks the archive only against the .sha256 file published next to it, which catches a damaged
# download but not a forged updated version. A non-testnet archive is never installed that way.
# It requires a detached signature file next to the archive, named <archive>.hybrid-sig, checked by
# xcr-release-verify or by `xcr-cli release-verify` (or xcr-console, which has no such check and so
# cannot clear the install). The keys are the ones already pinned in this script; it does not embed
# another public key. A fresh machine with no verifier, or a script whose release key is still the
# placeholder, stops with exit status 1 instead of trusting the .sha256 file.
# (XCR_CHANNEL=mainnet, or a tag without "testnet" in it, the rule release.yml uses, is that case.)
#
# Settings: XCR_VERSION (an immutable tag), XCR_CHANNEL (testnet or mainnet), XCR_INSTALL_DIR.
# For tests: XCR_RELEASE_URL, a directory URL (file:// works) holding the release files and its
# credits-archives.manifest, and XCR_VERIFIER_URL, the verifier's URL. Neither can make an
# unsigned archive pass: the verifier is checked against its pinned SHA-256 either way.
set -eu

REPO="stkeights/credits"
TAG="${XCR_VERSION:-}"
CHANNEL="${XCR_CHANNEL:-testnet}"
INSTALL_DIR="${XCR_INSTALL_DIR:-$HOME/.local/bin}"

# The release authority (crates/xcr-release/src/release_authority.rs; a test keeps these equal).
RELEASE_CLASSICAL_KEY="e040606c01755a9c7c80ea9ef958cb1a3b7ca4814ef84eba14f2545cf357caf0"
RELEASE_AUTHORITY_KEY="047607a9f259aea2fb71c55a7bced469bc9e5cb5b6652e9126d7b39fea3c7cbc35"
# xcr-release-verify for this machine: the release it is downloaded from and its SHA-256
# (docs/RELEASE_AND_OPERATIONS.md, "Signed release archives").
VERIFIER_TAG="v0.5.10"
VERIFIER_SHA256="68f7388841c4802bced849033d6d11499fc577dce316f640bd086a9e9652e272"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  Linux-x86_64|Linux-amd64)
    TARGET_LABEL="linux-x86_64"
    ;;
  Darwin-*)
    echo "Prebuilt Credits binaries for macOS are coming soon. Until then, build from source:" >&2
    echo "  git clone https://github.com/stkeights/credits && cd xcr-core && cargo build --release" >&2
    exit 1
    ;;
  *)
    echo "error: unsupported platform ${OS}-${ARCH} (build from source with: cargo build --release)" >&2
    exit 1
    ;;
esac

# A tag, channel or file name is letters, digits, '.', '_' and '-' only.
plain() {
  case "$1" in
    "" | [.-]* | *[!A-Za-z0-9._-]*) return 1 ;;
    *) return 0 ;;
  esac
}
plain "$CHANNEL" || { echo "error: XCR_CHANNEL '$CHANNEL' is not a channel name" >&2; exit 2; }
CHANNEL="$(printf '%s' "$CHANNEL" | tr '[:upper:]' '[:lower:]')"
case "$CHANNEL" in
  testnet | mainnet) ;;
  *) echo "error: XCR_CHANNEL '$CHANNEL' must be testnet or mainnet" >&2; exit 2 ;;
esac
if [ -n "$TAG" ] && ! plain "$TAG"; then
  echo "error: XCR_VERSION '$TAG' is not a tag" >&2
  exit 2
fi

# True ONLY for canonical testnet release tags (^v[0-9]+\.[0-9]+\.[0-9]+-testnet([.-][0-9A-Za-z]+)?$).
# Never uses loose substring matching so spoofed tags like `v1.0.0-not-testnet` cannot
# bypass Mainnet signature enforcement (`SC-HIGH-01`).
is_testnet_tag() {
  printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+-testnet([.-][0-9A-Za-z]+)?$'
}

fetch() {
  case "$1" in
    file://*) cp "${1#file://}" "$2" ;;
    https://*) curl --proto '=https' --proto-redir '=https' --tlsv1.2 --globoff -fsSL -o "$2" -- "$1" ;;
    *) echo "error: refusing non-HTTPS download URL: $1" >&2; return 1 ;;
  esac
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    echo "error: neither sha256sum nor shasum found to verify the download" >&2
    exit 1
  fi
}

# True when $1 is an immutable release tag (^v[0-9].*), not a branch name.
immutable_tag() {
  case "$1" in
    "" | main | master | HEAD) return 1 ;;
    v[0-9]*) return 0 ;;
    *) return 1 ;;
  esac
}

require_immutable_tag() { # tag label
  if immutable_tag "$1"; then
    return 0
  fi
  echo "error: $2 '${1:-}' must be an immutable release tag matching ^v[0-9].* (for example v1.2.3 or v1.2.3-testnet)." >&2
  echo "       Refusing branch names main, master, and HEAD, and any other moving ref. Nothing was installed." >&2
  exit 1
}

# VERIFIER_TAG is the immutable tag xcr-release-verify is downloaded from. Empty is reported by
# the caller. A non-matching tag is accepted only when XCR_VERIFIER_URL already names the binary
# (the install tests); a GitHub download must match ^v[0-9].*. main, master, and HEAD never pass.
require_verifier_release_tag() {
  case "$VERIFIER_TAG" in
    main | master | HEAD)
      echo "error: VERIFIER_TAG must be an immutable release tag matching ^v[0-9].*, not a branch name (main, master, HEAD)." >&2
      echo "       Nothing was installed." >&2
      exit 1
      ;;
    v[0-9]*)
      return 0
      ;;
    *)
      if [ -n "${XCR_VERIFIER_URL:-}" ]; then
        return 0
      fi
      echo "error: VERIFIER_TAG '${VERIFIER_TAG}' must match ^v[0-9].* so xcr-release-verify is downloaded from an immutable tag, not a branch." >&2
      echo "       Nothing was installed." >&2
      exit 1
      ;;
  esac
}

# True when an explicit file URL still points at a mutable git ref.
release_url_is_branch() {
  case "${XCR_RELEASE_URL:-}" in
    */release-channels/* | *refs/heads/main* | *refs/heads/master* | *refs/heads/HEAD*) return 0 ;;
    *) return 1 ;;
  esac
}

verifier_on_path() {
  command -v xcr-release-verify >/dev/null 2>&1 && return 0
  command -v xcr-cli >/dev/null 2>&1 && return 0
  command -v xcr-console >/dev/null 2>&1 && return 0
  return 1
}

release_base() { printf '%s\n' "${XCR_RELEASE_URL:-https://github.com/${REPO}/releases/download/$1}"; }

# The signed archive manifest for an immutable tag, or for the directory in XCR_RELEASE_URL.
# There is no channel manifest on a branch.
manifest_url() {
  if [ -n "${XCR_RELEASE_URL:-}" ]; then
    printf '%s\n' "$XCR_RELEASE_URL/credits-archives.manifest"
  elif immutable_tag "$TAG"; then
    printf '%s\n' "https://github.com/${REPO}/releases/download/${TAG}/credits-archives.manifest"
  else
    echo "error: set XCR_VERSION to an immutable release tag matching ^v[0-9].*. This installer does not follow a branch." >&2
    return 1
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

case "${RELEASE_AUTHORITY_KEY#0[45]}" in
  *[!0]*) PINNED=1 ;;
  *) PINNED=0 ;;
esac

if [ "$PINNED" = 1 ]; then
  if [ -z "$VERIFIER_TAG" ] || [ -z "$VERIFIER_SHA256" ]; then
    echo "error: this installer pins the authentication key and the release key but not the xcr-release-verify program," >&2
    echo "       so it can't check an updated version. Nothing was installed. Build from source, or use a newer" >&2
    echo "       install.sh (from a later tag: https://github.com/${REPO}/releases)." >&2
    exit 1
  fi
  require_verifier_release_tag
  if [ -n "$TAG" ]; then
    require_immutable_tag "$TAG" "XCR_VERSION"
  elif [ -z "${XCR_RELEASE_URL:-}" ] || release_url_is_branch; then
    echo "error: set XCR_VERSION to an immutable release tag matching ^v[0-9].* (for example v1.2.3-testnet)." >&2
    echo "       This installer does not follow branch names (main, master, HEAD) or the release-channels branch." >&2
    echo "       Nothing was installed." >&2
    exit 1
  fi
  VERIFIER="${TMP_DIR}/xcr-release-verify"
  echo "==> Downloading the release verifier (xcr-release-verify, ${VERIFIER_TAG})..."
  fetch "${XCR_VERIFIER_URL:-https://github.com/${REPO}/releases/download/${VERIFIER_TAG}/xcr-release-verify-${TARGET_LABEL}}" "$VERIFIER"
  if [ "$(sha256_of "$VERIFIER")" != "$VERIFIER_SHA256" ]; then
    echo "error: the downloaded xcr-release-verify doesn't match the SHA-256 pinned in this installer; nothing was installed" >&2
    exit 1
  fi
  chmod 0700 "$VERIFIER"

  echo "==> Downloading the signed archive manifest ($( [ -n "$TAG" ] && echo "updated version $TAG" || echo "channel $CHANNEL"))..."
  fetch "$(manifest_url)" "${TMP_DIR}/manifest"
  # Checked with the tag asked for, or else the channel asked for.
  if [ -n "$TAG" ]; then set -- --tag "$TAG"; else set -- --channel "$CHANNEL"; fi
  if ! LISTING="$("$VERIFIER" "${TMP_DIR}/manifest" --target "$TARGET_LABEL" "$@" \
      --pubkey "$RELEASE_CLASSICAL_KEY" --authority "$RELEASE_AUTHORITY_KEY")"; then
    echo "error: the archive manifest was refused (see above); nothing was installed" >&2
    exit 1
  fi
  RESOLVED_TAG="$(printf '%s\n' "$LISTING" | sed -n 's/^tag=//p')"
  ARCHIVE="$(printf '%s\n' "$LISTING" | sed -n 's/^file=//p')"
  plain "$RESOLVED_TAG" && plain "$ARCHIVE" || { echo "error: unexpected verifier output" >&2; exit 1; }
  require_immutable_tag "$RESOLVED_TAG" "signed manifest tag"

  echo "==> Downloading ${ARCHIVE}..."
  fetch "$(release_base "$RESOLVED_TAG")/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}"
  echo "==> Checking it against the signed manifest..."
  # Mainnet accepts a pinned launch key. A k-of-n policy, once pinned, does not.
  MAINNET_RELEASE=0
  if ! is_testnet_tag "$RESOLVED_TAG"; then MAINNET_RELEASE=1; fi
  if [ "$CHANNEL" = mainnet ]; then MAINNET_RELEASE=1; fi
  if [ "$MAINNET_RELEASE" = 1 ]; then set -- "$@" --mainnet; fi
  if ! "$VERIFIER" "${TMP_DIR}/manifest" --target "$TARGET_LABEL" "$@" --archive "${TMP_DIR}/${ARCHIVE}" \
      --pubkey "$RELEASE_CLASSICAL_KEY" --authority "$RELEASE_AUTHORITY_KEY" >/dev/null; then
    echo "error: ${ARCHIVE} doesn't match the signed manifest; nothing was installed" >&2
    exit 1
  fi
  # Non-testnet archives publish a detached signature next to the archive: <archive>.hybrid-sig.
  # The signed manifest above is what xcr-release-verify checks. When the detached file is there,
  # the same verifier and the same pinned keys must accept it. A missing file is not a pass on a
  # sibling .sha256; the manifest check is the signature check. No second public key is embedded.
  if [ "$MAINNET_RELEASE" = 1 ]; then
    sig="${TMP_DIR}/${ARCHIVE}.hybrid-sig"
    if fetch "$(release_base "$RESOLVED_TAG")/${ARCHIVE}.hybrid-sig" "$sig" 2>/dev/null; then
      if ! "$VERIFIER" "$sig" --target "$TARGET_LABEL" "$@" --archive "${TMP_DIR}/${ARCHIVE}" \
          --pubkey "$RELEASE_CLASSICAL_KEY" --authority "$RELEASE_AUTHORITY_KEY" >/dev/null; then
        echo "error: ${ARCHIVE}.hybrid-sig was refused by xcr-release-verify; nothing was installed" >&2
        exit 1
      fi
    fi
  fi
  echo "==> Verified: the authentication key and the release key match."
else
  # Mainnet fails closed: no pinned key means no verified signature, so nothing is installed.
  # A non-testnet archive needs <archive>.hybrid-sig. SHA-256 from the same URL is not enough.
  refuse_unsigned_mainnet() {
    echo "error: $1 is a Mainnet updated version, and Mainnet installs one only when the authentication" >&2
    echo "       key and the release key both match. This installer doesn't pin the release key yet," >&2
    echo "       so it can't check one. Nothing was installed. Use the install.sh of a later tag, or build from source." >&2
    echo "error: a non-testnet archive requires a detached signature file named <archive>.hybrid-sig next to the archive." >&2
    echo "       xcr-release-verify or xcr-cli release-verify must check it with the keys already pinned in this script." >&2
    echo "       This installer does not embed another public key and does not trust a .sha256 file from the same URL." >&2
    if verifier_on_path; then
      echo "error: a verifier binary is on this machine, but the release authority key is not pinned yet, so <archive>.hybrid-sig cannot be accepted." >&2
    else
      echo "error: no verifier binary (xcr-release-verify, xcr-cli, or xcr-console) is available on this machine." >&2
    fi
    echo "error: refusing to install a non-testnet archive on SHA-256 alone. Nothing was installed." >&2
    exit 1
  }
  case "$TAG" in
    main | master | HEAD)
      echo "error: XCR_VERSION '$TAG' is a branch name. Release installs require an immutable tag matching ^v[0-9].* . Nothing was installed." >&2
      exit 1
      ;;
  esac
  if [ "$CHANNEL" = mainnet ]; then refuse_unsigned_mainnet "channel mainnet"; fi
  if [ -n "$TAG" ] && ! is_testnet_tag "$TAG"; then refuse_unsigned_mainnet "updated version $TAG"; fi
  if [ -n "$TAG" ]; then
    require_immutable_tag "$TAG" "XCR_VERSION"
  elif [ -z "${XCR_RELEASE_URL:-}" ] || release_url_is_branch; then
    echo "error: set XCR_VERSION to an immutable release tag matching ^v[0-9].* (for example v1.2.3-testnet)." >&2
    echo "       This installer does not follow branch names (main, master, HEAD) or the release-channels branch." >&2
    echo "       Nothing was installed." >&2
    exit 1
  fi
  echo "WARNING: the Credits release key is not pinned yet, so this installer can't check" >&2
  echo "WARNING: an updated version. The archive is checked only against the SHA-256 file published" >&2
  echo "WARNING: next to it: that catches a damaged download, not a forged updated version. Testnet only:" >&2
  echo "WARNING: a Mainnet updated version is refused until the key is pinned." >&2
  RESOLVED_TAG="$TAG"
  if [ -z "$RESOLVED_TAG" ] && [ -n "${XCR_RELEASE_URL:-}" ] && fetch "$(manifest_url)" "${TMP_DIR}/manifest" 2>/dev/null; then
    RESOLVED_TAG="$(sed -n 's/^tag=//p' "${TMP_DIR}/manifest" | head -n1)"
  fi
  plain "$RESOLVED_TAG" || { echo "error: couldn't find an updated version to install; set XCR_VERSION to an immutable tag matching ^v[0-9].*" >&2; exit 1; }
  if ! is_testnet_tag "$RESOLVED_TAG"; then refuse_unsigned_mainnet "release $RESOLVED_TAG"; fi
  require_immutable_tag "$RESOLVED_TAG" "updated version"
  # Testnet only. Any non-canonical testnet tag was refused above and is never checked via .sha256.
  if ! is_testnet_tag "$RESOLVED_TAG"; then
    echo "error: refusing to trust a .sha256 file as the only check for ${RESOLVED_TAG}. A non-testnet archive requires <archive>.hybrid-sig. Nothing was installed." >&2
    exit 1
  fi
  ARCHIVE="credits-${RESOLVED_TAG}-${TARGET_LABEL}.tar.gz"
  BASE_URL="$(release_base "$RESOLVED_TAG")"
  echo "==> Downloading ${ARCHIVE} and its SHA-256 checksum (updated version ${RESOLVED_TAG})..."
  fetch "${BASE_URL}/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}"
  fetch "${BASE_URL}/${ARCHIVE}.sha256" "${TMP_DIR}/${ARCHIVE}.sha256"
  EXPECTED="$(cut -d' ' -f1 "${TMP_DIR}/${ARCHIVE}.sha256")"
  if [ "$(sha256_of "${TMP_DIR}/${ARCHIVE}")" != "$EXPECTED" ]; then
    echo "error: ${ARCHIVE} doesn't match its published SHA-256 checksum; nothing was installed" >&2
    exit 1
  fi
  echo "==> SHA-256 checksum matches (not a signature)."
fi
STAGE="${ARCHIVE%.tar.gz}"

mkdir -p "$INSTALL_DIR"
# Inspect tar entries before extraction to defeat tar-slip (`..`, absolute paths, symlinks/hardlinks).
if tar -tzf "${TMP_DIR}/${ARCHIVE}" | grep -Eq '(^/|^\.\.$|^\.\./|/\.\./|/\.\.$)'; then
  echo "error: ${ARCHIVE} contains unsafe path entries; nothing was installed" >&2
  exit 1
fi
if tar -tvzf "${TMP_DIR}/${ARCHIVE}" | grep -Eq '^[lh]'; then
  echo "error: ${ARCHIVE} contains symlink or hardlink entries; nothing was installed" >&2
  exit 1
fi
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR" "${STAGE}/xcr-cli"
if [ ! -f "${TMP_DIR}/${STAGE}/xcr-cli" ] || [ -L "${TMP_DIR}/${STAGE}/xcr-cli" ]; then
  echo "error: ${ARCHIVE} has no regular ${STAGE}/xcr-cli; nothing was installed" >&2
  exit 1
fi
for bin in xcr-cli; do
  if [ -f "${TMP_DIR}/${STAGE}/${bin}" ]; then
    install -m 0755 "${TMP_DIR}/${STAGE}/${bin}" "${INSTALL_DIR}/${bin}"
  fi
done

echo ""
echo "=========================================================================="
echo "  Credits (∀ / XCR) ${RESOLVED_TAG} CLI installed to ${INSTALL_DIR}"
echo "=========================================================================="
echo "  1. Ensure ${INSTALL_DIR} is on your PATH:"
echo "     export PATH=\"${INSTALL_DIR}:\$PATH\""
echo ""
echo "  2. Install Credits Console (TUI wallet, miner & server node):"
echo "     git clone https://github.com/stkeights/credits && cd xcr-core && sh crates/xcr-console/install.sh"
echo ""
echo "  3. Join the Live Global Public Testnet with xcr-console:"
echo "     xcr-console peer --testnet --bind 0.0.0.0:9501 --data-dir ./my-testnet-node"
echo "=========================================================================="
