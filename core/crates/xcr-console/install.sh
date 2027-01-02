#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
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

# Install Linux desktop entry + scalable Credits (∀) SVG icon for app launchers and tray menus.
xdg_data="${XDG_DATA_HOME:-$HOME/.local/share}"
apps_dir="$xdg_data/applications"
icons_dir="$xdg_data/icons/hicolor/scalable/apps"
mkdir -p "$apps_dir" "$icons_dir"

cat > "$icons_dir/xcr-credits-console.svg" <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="xcrBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0E1B34"/>
      <stop offset="100%" stop-color="#0F5C73"/>
    </linearGradient>
  </defs>
  <rect x="4" y="4" width="56" height="56" rx="13" fill="url(#xcrBg)" stroke="#38BDF8" stroke-opacity="0.45" stroke-width="2"/>
  <path d="M18 16 L32 48 L46 16 M23 30 L41 30" fill="none" stroke="#F8FAFC" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="50" cy="50" r="8" fill="#0B0F19"/>
  <circle cx="50" cy="50" r="5.5" fill="#34D399"/>
</svg>
EOF

cat > "$apps_dir/xcr-credits-console.desktop" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=Credits Console
Comment=Credits (XCR) Wallet & Background Miner
Exec=${prefix}/xcr-console --app
Icon=xcr-credits-console
Terminal=false
Categories=Finance;Utility;
StartupWMClass=CreditsConsole
EOF

printf '%s\n' "Installed unified xcr-console (Wallet + Miner/Node) into ${prefix} and desktop entry into ${apps_dir}."
for arg in "$@"; do
    if [ "$arg" = "--start" ]; then
        PATH="${prefix}:${PATH:-}" export PATH
        xcr-console start
    fi
done
