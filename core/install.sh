#!/bin/sh
# Install unified xcr-console (Wallet + Miner/Node tabs in one app) for the current user.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$script_dir"

prefix="${PREFIX:-$HOME/.local/bin}"
src="$script_dir/target/release/xcr-console"

if [ "${CREDITS_SKIP_BUILD:-}" = "1" ] && [ -f "$src" ]; then
    :
else
    cargo build --release --bin xcr-console
fi

mkdir -p "$prefix"
cp "$src" "$prefix/.xcr-console.tmp.$$"
chmod 755 "$prefix/.xcr-console.tmp.$$"
mv -f "$prefix/.xcr-console.tmp.$$" "$prefix/xcr-console"

printf '%s\n' "Installed unified xcr-console (Wallet + Miner/Node) into ${prefix}."
for arg in "$@"; do
    if [ "$arg" = "--start" ]; then
        PATH="${prefix}:${PATH:-}" export PATH
        xcr-console start
    fi
done
