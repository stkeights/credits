#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Credits Desktop installer for macOS (Apple Silicon & Intel) and Linux (x86_64).
#
# Installs one named release, never "the latest": the binary and its checksum come from
# https://github.com/xcr-org/xcr-desktop/releases/download/<tag>/, over HTTPS (TLS 1.2+), and
# the binary is installed only if its SHA-256 matches SHA256SUMS.txt from that release. Where
# the GitHub CLI is signed in, the binary's build-provenance attestation is checked too: proof
# that this repository's release workflow built it from the tagged commit.
#
# The copy of this script published with each release carries that release's tag:
#
#   curl --proto '=https' --tlsv1.2 -fsSL \
#     https://github.com/xcr-org/xcr-desktop/releases/download/<tag>/install-desktop.sh | bash
#
# The copy in the repository carries none and needs XCR_DESKTOP_TAG=<tag>.
#
#   XCR_DESKTOP_TAG           release to install, e.g. desktop-0.5.204 (overrides the script's own)
#   XCR_INSTALL_DIR           where to put xcr-desktop (default ~/.local/bin)
#   XCR_REQUIRE_ATTESTATION   1 = refuse to install unless the attestation was checked
set -euo pipefail

# Set by .github/workflows/release.yml in the copy attached to a release. Leave empty here.
PINNED_TAG=""

REPO="xcr-org/xcr-desktop"
INSTALL_DIR="${XCR_INSTALL_DIR:-$HOME/.local/bin}"
TAG="${XCR_DESKTOP_TAG:-$PINNED_TAG}"

fail() {
  echo "error: $*" >&2
  exit 1
}

if [ -z "${TAG}" ]; then
  fail "no release named. Run the installer published with a release (https://github.com/${REPO}/releases), or set XCR_DESKTOP_TAG=desktop-X.Y.N."
fi
if ! printf '%s' "${TAG}" | grep -Eq '^desktop-[0-9]+\.[0-9]+\.[0-9]+$'; then
  fail "'${TAG}' is not a Credits Desktop release tag (desktop-X.Y.N)."
fi

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Darwin:arm64)
    ARTIFACT="xcr-desktop-macos-aarch64"
    ;;
  Darwin:x86_64)
    ARTIFACT="xcr-desktop-macos-x86_64"
    ;;
  Linux:x86_64)
    ARTIFACT="xcr-desktop-linux-x86_64"
    ;;
  *)
    fail "unsupported platform ${OS}/${ARCH}. Build from source with: cargo install --locked --git https://github.com/${REPO}.git xcr-desktop"
    ;;
esac

BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "Downloading ${ARTIFACT} and SHA256SUMS.txt for ${TAG}..."
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL "${BASE_URL}/${ARTIFACT}" -o "${TMP_DIR}/${ARTIFACT}"
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED="$(awk -v f="${ARTIFACT}" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/SHA256SUMS.txt")"
if ! printf '%s' "${EXPECTED}" | grep -Eq '^[0-9a-f]{64}$'; then
  fail "${ARTIFACT} has no SHA-256 in SHA256SUMS.txt for ${TAG}"
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARTIFACT}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARTIFACT}" | awk '{print $1}')"
else
  fail "neither sha256sum nor shasum is available to check the download"
fi

if [ "${ACTUAL}" != "${EXPECTED}" ]; then
  fail "SECURITY ALERT: SHA-256 mismatch for ${ARTIFACT} (expected ${EXPECTED}, got ${ACTUAL}); nothing was installed"
fi
echo "SHA-256 matches SHA256SUMS.txt: ${ACTUAL}"

# The checksum file comes from the same release as the binary, so it catches a damaged or
# swapped download but not a release someone else uploaded. The attestation does: it is signed
# for this repository's release workflow and recorded in a public transparency log.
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
  echo "Build provenance not checked (needs the GitHub CLI, signed in). To check it yourself:"
  echo "  gh attestation verify ${INSTALL_DIR}/xcr-desktop --repo ${REPO}"
fi

mkdir -p "${INSTALL_DIR}"
install -m 0755 "${TMP_DIR}/${ARTIFACT}" "${INSTALL_DIR}/xcr-desktop"
echo "Installed Credits Desktop ${TAG} to ${INSTALL_DIR}/xcr-desktop"
