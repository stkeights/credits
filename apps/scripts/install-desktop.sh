#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Credits Desktop installer for macOS (Apple Silicon & Intel) and Linux (x86_64).
# Verifies HTTPS TLS 1.2+ transport and SHA-256 digest against SHA256SUMS.txt before installing.
set -euo pipefail

REPO="${XCR_DESKTOP_REPO:-xcr-org/xcr-desktop}"
INSTALL_DIR="${XCR_INSTALL_DIR:-$HOME/.local/bin}"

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
    echo "Unsupported platform ${OS}/${ARCH}. Build from source with: cargo install --git https://github.com/${REPO}.git xcr-desktop" >&2
    exit 1
    ;;
esac

BASE_URL="https://github.com/${REPO}/releases/latest/download"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "Downloading ${ARTIFACT} and SHA256SUMS.txt from ${BASE_URL}..."
curl --proto '=https' --tlsv1.2 -fsSL "${BASE_URL}/${ARTIFACT}" -o "${TMP_DIR}/${ARTIFACT}"
curl --proto '=https' --tlsv1.2 -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED="$(awk -v f="${ARTIFACT}" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/SHA256SUMS.txt")"
if [ -z "${EXPECTED}" ]; then
  echo "ERROR: ${ARTIFACT} not found in SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARTIFACT}" | awk '{print $1}')"
else
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARTIFACT}" | awk '{print $1}')"
fi

if [ "${ACTUAL}" != "${EXPECTED}" ]; then
  echo "SECURITY ALERT: SHA-256 mismatch for ${ARTIFACT} (expected ${EXPECTED}, got ${ACTUAL})" >&2
  exit 1
fi

mkdir -p "${INSTALL_DIR}"
install -m 0755 "${TMP_DIR}/${ARTIFACT}" "${INSTALL_DIR}/xcr-desktop"
echo "Installed verified Credits Desktop to ${INSTALL_DIR}/xcr-desktop (SHA-256: ${ACTUAL})"
