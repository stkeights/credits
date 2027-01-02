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

# POST-LAUNCH CHANGE IMPACT [UPGRADE-ABI-FROZEN]
# Pinned release authority keys and xcr-release-verify tag/SHA-256 hash form the bootstrap trust
# anchor for published installers; keep in lockstep with signed release manifests and key rotation
# rules. See stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md.

# Credits Desktop installer for Linux (x86_64). Windows uses install-desktop.ps1. Credits for
# macOS is coming soon: until its updated versions are published, this installer says so on a Mac. The
# macOS install steps below are kept for then.
#
# Installs one named updated version, never "the latest": the download and the updated version's signed
# manifest (desktop-update.manifest) come from
# https://github.com/stkeights/credits/releases/download/<tag>/, over HTTPS (TLS 1.2+). It is
# installed only if that manifest is signed with the authentication key and the release key this script pins, a k-of-n
# release policy (Credits Desktop is one build for every network, so it takes the Mainnet rule),
# is for this tag, and signs the download's SHA-256. The check is made by xcr-release-verify, a
# small program from an updated version of xcr-core that this script downloads and checks against the
# SHA-256 it pins. There is no fallback to an unsigned checksum: an installer that doesn't pin a
# k-of-n authority and a verifier installs nothing. Where the GitHub CLI is signed in, the
# build-provenance attestation is checked too: proof that this repository's release workflow
# built the file from the tagged commit.
#
# On macOS the updated version is the signed Credits.app (zipped). It is installed in ~/Applications (or
# XCR_APP_DIR), its code signature is checked, and `xcr-desktop` in the install directory links
# to it. Keep the app there: the in-app updater replaces the whole Credits.app bundle.
# On Linux the updated version is the `xcr-desktop` executable itself.
#
# Every updated version carries the command line tool `xcr-cli`, built from the same xcr-core as the
# app. On Linux this installer puts the copy the app carries beside `xcr-desktop`
# (`xcr-desktop --install-cli`), and app updates keep it up to date. An `xcr-cli` that
# something else installed there (such as xcr-core's installer) is left as it is.
#
# The copy of this script published with each updated version carries that updated version's tag:
#
#   curl --proto '=https' --tlsv1.2 -fsSL \
#     https://github.com/stkeights/credits/releases/download/<tag>/install-desktop.sh | bash
#
# The copy in the repository carries none and needs XCR_DESKTOP_TAG=<tag>.
#
#   XCR_DESKTOP_TAG           release to install, e.g. desktop-0.5.204 (overrides the script's own)
#   XCR_INSTALL_DIR           where to put xcr-desktop (default ~/.local/bin; on macOS a link)
#                             and, on Linux, xcr-cli
#   XCR_APP_DIR               macOS: where to put Credits.app (default ~/Applications)
#   XCR_REQUIRE_ATTESTATION   1 = refuse to install unless the attestation was checked
#   XCR_DESKTOP_RELEASE_URL   where the release's files are (default: the tag's GitHub release;
#                             file:// works too). The signed manifest is checked either way.
#   XCR_VERIFIER_URL          where xcr-release-verify is (checked against the pinned SHA-256)
#   XCR_OPEN_LINKS            0 = don't open xcr: payment links with Credits (Linux; by default
#                             the installer adds a desktop entry that does, and puts Credits in
#                             the applications menu)
set -euo pipefail

# Set by .github/workflows/release.yml in the copy attached to a release. Leave empty here.
PINNED_TAG=""

# The release authority: the keys every Credits Desktop build pins (xcr-core,
# crates/xcr-release/src/release_authority.rs, set by the key ceremony in its
# docs/KEY_CEREMONY.md). A test keeps these equal to the keys the app is built with.
RELEASE_CLASSICAL_KEY="e040606c01755a9c7c80ea9ef958cb1a3b7ca4814ef84eba14f2545cf357caf0"
RELEASE_AUTHORITY_KEY="047607a9f259aea2fb71c55a7bced469bc9e5cb5b6652e9126d7b39fea3c7cbc35"
# xcr-release-verify for Linux x86-64: the xcr-core release it is downloaded from and its SHA-256.
VERIFIER_TAG=""
VERIFIER_SHA256=""

REPO="stkeights/credits"
INSTALL_DIR="${XCR_INSTALL_DIR:-$HOME/.local/bin}"
APP_DIR="${XCR_APP_DIR:-$HOME/Applications}"
TAG="${XCR_DESKTOP_TAG:-$PINNED_TAG}"

fail() {
  echo "error: $*" >&2
  exit 1
}

if [ -z "${TAG}" ]; then
  fail "no updated version named. Run the installer published with an updated version (https://github.com/${REPO}/releases), or set XCR_DESKTOP_TAG=desktop-X.Y.N."
fi
if ! printf '%s' "${TAG}" | grep -Eq '^desktop-[0-9]+\.[0-9]+\.[0-9]+$'; then
  fail "'${TAG}' is not a Credits Desktop release tag (desktop-X.Y.N)."
fi

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  # When macOS releases are published again, these cases become
  #   Darwin:arm64) ARTIFACT="Credits-macos-aarch64.app.zip" ;;
  #   Darwin:x86_64) ARTIFACT="Credits-macos-x86_64.app.zip" ;;
  Darwin:*)
    fail "Credits for macOS is coming soon; releases are for Windows and Linux for now. To try it today, build from source: cargo install --locked --git https://github.com/${REPO}.git xcr-desktop"
    ;;
  Linux:x86_64)
    ARTIFACT="xcr-desktop-linux-x86_64"
    ;;
  *)
    fail "unsupported platform ${OS}/${ARCH}. Build from source with: cargo install --locked --git https://github.com/${REPO}.git xcr-desktop"
    ;;
esac

# Only a pinned launch key (04...) or k-of-n release policy (05...), never the all-zero
# placeholder, and a pinned verifier can check a release. Without them nothing is installed.
if ! printf '%s' "${RELEASE_AUTHORITY_KEY}" | grep -Eq '^0[45][0-9a-f]{64}$' \
   || printf '%s' "${RELEASE_AUTHORITY_KEY}" | grep -Eq '^0[45]0{64}$'; then
  fail "this installer doesn't pin the release key yet, so it can't check a signed updated version; nothing was installed. Use install-desktop.sh from an updated version (https://github.com/${REPO}/releases)."
fi
if [ -z "${VERIFIER_TAG}" ] || [ -z "${VERIFIER_SHA256}" ]; then
  fail "this installer pins the authentication key and the release key but not the xcr-release-verify program, so it can't check an updated version; nothing was installed. Use install-desktop.sh from a later tag (https://github.com/${REPO}/releases)."
fi
case "${VERIFIER_TAG}" in
  main | master | HEAD)
    fail "VERIFIER_TAG must be an immutable release tag matching ^v[0-9].*, not a branch name (main, master, HEAD); nothing was installed."
    ;;
  v[0-9]*)
    ;;
  *)
    if [ -z "${XCR_VERIFIER_URL:-}" ]; then
      fail "VERIFIER_TAG '${VERIFIER_TAG}' must match ^v[0-9].* so xcr-release-verify is downloaded from an immutable tag, not a branch; nothing was installed."
    fi
    ;;
esac
if ! printf '%s' "${VERIFIER_SHA256}" | grep -Eq '^[0-9a-f]{64}$'; then
  fail "VERIFIER_SHA256 must be a 64-character lowercase hex SHA-256 digest; nothing was installed."
fi
case "${XCR_DESKTOP_RELEASE_URL:-}" in
  */release-channels/* | *refs/heads/main* | *refs/heads/master* | *refs/heads/HEAD*)
    fail "XCR_DESKTOP_RELEASE_URL must point at an immutable release tag, not a mutable branch; nothing was installed."
    ;;
esac

BASE_URL="${XCR_DESKTOP_RELEASE_URL:-https://github.com/${REPO}/releases/download/${TAG}}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

fetch() {
  case "$1" in
    file://*) cp "${1#file://}" "$2" ;;
    https://*) curl --proto '=https' --proto-redir '=https' --tlsv1.2 --globoff -fsSL -o "$2" -- "$1" ;;
    *) fail "refusing non-HTTPS download URL: $1" ;;
  esac
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    fail "neither sha256sum nor shasum is available to check the download"
  fi
}

echo "Downloading the release verifier (xcr-release-verify, xcr-core ${VERIFIER_TAG})..."
VERIFIER="${TMP_DIR}/xcr-release-verify"
fetch "${XCR_VERIFIER_URL:-https://github.com/stkeights/credits/releases/download/${VERIFIER_TAG}/xcr-release-verify-linux-x86_64}" "${VERIFIER}"
if [ "$(sha256_of "${VERIFIER}")" != "${VERIFIER_SHA256}" ]; then
  fail "SECURITY ALERT: the downloaded xcr-release-verify doesn't match the SHA-256 pinned in this installer; nothing was installed"
fi
chmod 0700 "${VERIFIER}"

echo "Downloading ${ARTIFACT} and the signed update manifest for ${TAG}..."
fetch "${BASE_URL}/${ARTIFACT}" "${TMP_DIR}/${ARTIFACT}"
fetch "${BASE_URL}/desktop-update.manifest" "${TMP_DIR}/desktop-update.manifest"

case "${OS}:${ARCH}" in
  Darwin:arm64) VERIFY_OS=macos VERIFY_ARCH=aarch64 ;;
  Darwin:*) VERIFY_OS=macos VERIFY_ARCH=x86_64 ;;
  *) VERIFY_OS=linux VERIFY_ARCH=x86_64 ;;
esac
if ! LISTING="$("${VERIFIER}" --desktop-update "${TMP_DIR}/desktop-update.manifest" \
    --os "${VERIFY_OS}" --arch "${VERIFY_ARCH}" --tag "${TAG}" --file "${TMP_DIR}/${ARTIFACT}" --mainnet \
    --pubkey "${RELEASE_CLASSICAL_KEY}" --authority "${RELEASE_AUTHORITY_KEY}")"; then
  fail "SECURITY ALERT: ${ARTIFACT} isn't the build the release authority signed for ${TAG} (see above); nothing was installed"
fi
echo "Verified: the authentication key and the release key match for ${TAG} (sha256 $(printf '%s\n' "${LISTING}" | sed -n 's/^sha256=//p'))."

# The attestation adds where the file was built: it is signed for this repository's release
# workflow and recorded in a public transparency log.
ATTESTED=0
if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  if gh attestation verify "${TMP_DIR}/${ARTIFACT}" --repo "${REPO}" \
      --signer-workflow "${REPO}/.github/workflows/release.yml" >/dev/null; then
    ATTESTED=1
    echo "Build provenance verified: built by ${REPO}'s release workflow."
  else
    fail "SECURITY ALERT: ${ARTIFACT} has no valid build-provenance attestation from ${REPO}; nothing was installed"
  fi
fi
if [ "${ATTESTED}" -ne 1 ]; then
  if [ "${XCR_REQUIRE_ATTESTATION:-0}" = 1 ]; then
    fail "XCR_REQUIRE_ATTESTATION=1 but the attestation couldn't be checked: install the GitHub CLI (https://cli.github.com) and run 'gh auth login'"
  fi
  echo "Build provenance not checked (needs the GitHub CLI, signed in). To check it yourself,"
  echo "download ${ARTIFACT} from the release and run:"
  echo "  gh attestation verify ${ARTIFACT} --repo ${REPO}"
fi

mkdir -p "${INSTALL_DIR}"
if [ "${OS}" = Darwin ]; then
  # Unpack beside the destination, check the bundle's seal, then swap it in by rename.
  mkdir -p "${APP_DIR}"
  STAGE="$(mktemp -d "${APP_DIR}/.Credits.app.install-XXXXXX")"
  trap 'rm -rf "${TMP_DIR}" "${STAGE}"' EXIT
  ditto -x -k "${TMP_DIR}/${ARTIFACT}" "${STAGE}"
  [ -x "${STAGE}/Credits.app/Contents/MacOS/xcr-desktop" ] || fail "${ARTIFACT} holds no Credits.app"
  /usr/bin/codesign --verify --deep --strict -R '=identifier "io.github.xcr-org.credits-desktop" and anchor apple generic' "${STAGE}/Credits.app" \
    || fail "SECURITY ALERT: Credits.app's code signature doesn't verify; nothing was installed"
  APP="${APP_DIR}/Credits.app"
  if [ -e "${APP}" ]; then
    mv "${APP}" "${STAGE}/previous.app"
  fi
  mv "${STAGE}/Credits.app" "${APP}"
  ln -sfn "${APP}/Contents/MacOS/xcr-desktop" "${INSTALL_DIR}/xcr-desktop"
  echo "Installed Credits Desktop ${TAG} to ${APP} (open it from ${APP_DIR}, or run ${INSTALL_DIR}/xcr-desktop)"
else
  install -m 0755 "${TMP_DIR}/${ARTIFACT}" "${INSTALL_DIR}/xcr-desktop"
  echo "Installed Credits Desktop ${TAG} to ${INSTALL_DIR}/xcr-desktop"

  # The app carries the command line tool and puts it beside itself.
  CLI_STATUS=0
  "${INSTALL_DIR}/xcr-desktop" --install-cli || CLI_STATUS=$?
  case "${CLI_STATUS}" in
    0) ;;
    2) echo "Credits Desktop's own xcr-cli replaces it if you run: ${INSTALL_DIR}/xcr-desktop --install-cli --replace" ;;
    *) echo "The command line tool wasn't installed (exit code ${CLI_STATUS}). To add it, run: ${INSTALL_DIR}/xcr-desktop --install-cli" ;;
  esac

  # Payment links: the desktop entry (packaging/linux/xcr-credits.desktop, with Exec naming the
  # file just installed) puts Credits in the applications menu and opens `xcr:` links with it.
  # XCR_OPEN_LINKS=0 leaves links to whatever opens them now, and removes the entry an earlier
  # install made.
  APPS_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/applications"
  DESKTOP_ID="xcr-credits.desktop"
  EXE="${INSTALL_DIR}/xcr-desktop"
  if [ "${XCR_OPEN_LINKS:-1}" = 0 ]; then
    if [ -f "${APPS_DIR}/${DESKTOP_ID}" ]; then
      rm -f "${APPS_DIR}/${DESKTOP_ID}"
      if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "${APPS_DIR}" >/dev/null 2>&1 || true
      fi
      echo "Removed Credits' desktop entry: payment links no longer open in Credits."
    fi
  elif ! printf '%s' "${EXE}" | LC_ALL=C grep -Eq '^/[A-Za-z0-9._/+@ -]+$'; then
    # A desktop entry can quote a path with spaces, but not every character safely.
    echo "Payment links weren't set up: ${INSTALL_DIR} has characters a desktop entry can't hold. Install to a plain folder to have xcr: links open in Credits."
  else
    mkdir -p "${APPS_DIR}"
    ENTRY_TMP="$(mktemp "${APPS_DIR}/.${DESKTOP_ID}.XXXXXX")"
    cat > "${ENTRY_TMP}" <<ENTRY
[Desktop Entry]
Type=Application
Version=1.0
Name=Credits
GenericName=Wallet
Comment=Wallet, exchange and node for Credits (XCR)
Exec="${EXE}" %u
Terminal=false
Categories=Office;Finance;
Keywords=XCR;Credits;wallet;pay;
MimeType=x-scheme-handler/xcr;
StartupNotify=true
ENTRY
    chmod 0644 "${ENTRY_TMP}"
    mv -f "${ENTRY_TMP}" "${APPS_DIR}/${DESKTOP_ID}"
    if command -v update-desktop-database >/dev/null 2>&1; then
      update-desktop-database "${APPS_DIR}" >/dev/null 2>&1 || true
    fi
    if command -v xdg-mime >/dev/null 2>&1 && xdg-mime default "${DESKTOP_ID}" x-scheme-handler/xcr; then
      echo "xcr: payment links now open in Credits (XCR_OPEN_LINKS=0 undoes this)."
    else
      echo "Added Credits to the applications menu. To have xcr: payment links open in Credits, run: xdg-mime default ${DESKTOP_ID} x-scheme-handler/xcr"
    fi
  fi
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "${INSTALL_DIR} is not on your PATH. To run xcr-desktop and xcr-cli by name, add this to your shell profile:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
