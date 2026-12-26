#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Install unified xcr-console (Wallet + Miner/Node tabs in one app) for the current user.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
workspace_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
cd "$workspace_root"

prefix="${PREFIX:-$HOME/.local/bin}"
target_dir="${CARGO_TARGET_DIR:-$workspace_root/target}"
src="$target_dir/release/xcr-console"

if [ "${CREDITS_SKIP_BUILD:-}" = "1" ] && [ -f "$src" ]; then
    :
else
    cargo build --release --locked -p xcr-console --bin xcr-console
fi

if [ ! -f "$src" ]; then
    printf '%s\n' "Missing release binary: ${src}" >&2
    exit 1
fi

mkdir -p "$prefix"
tmp_bin=$(mktemp "$prefix/.xcr-console.tmp.XXXXXX")
trap 'rm -f "${tmp_bin:-}"' EXIT INT TERM

cp "$src" "$tmp_bin"
chmod 755 "$tmp_bin"
mv -f "$tmp_bin" "$prefix/xcr-console"
tmp_bin=""

printf '%s\n' "Installed unified xcr-console (Wallet + Miner/Node) into ${prefix}."
for arg in "$@"; do
    if [ "$arg" = "--start" ]; then
        PATH="${prefix}:${PATH:-}" export PATH
        xcr-console start
    fi
done
