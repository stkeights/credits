#!/usr/bin/env sh
# Updates pinned 40-char `rev = "<sha>"` dependencies across sibling Credits (`XCR`) repositories
# to match the current `HEAD` commit SHA of `xcr-immutable`, `xcr-core`, `xcr-ui`, and `xcr-tui`.

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
CORE_ROOT="$(dirname -- "$SCRIPT_DIR")"
PARENT_ROOT="$(dirname -- "$CORE_ROOT")"

repo_head() {
    dir="$PARENT_ROOT/$1"
    [ -d "$dir/.git" ] || [ -f "$dir/.git" ] || return 0
    git -C "$dir" rev-parse HEAD
}

IMM_SHA="$(repo_head xcr-immutable)"
CORE_SHA="$(repo_head xcr-core)"
UI_SHA="$(repo_head xcr-ui)"
TUI_SHA="$(repo_head xcr-tui)"

if [ -n "$IMM_SHA" ] && [ -f "$CORE_ROOT/contrib/repro/xcr-immutable.rev" ]; then
    cat > "$CORE_ROOT/contrib/repro/xcr-immutable.rev" <<EOF
# Pinned xcr-immutable Git revision for reproducible builds and CI (ARCH-01 / ARCH-02).
# Must be a lowercase 40-hex commit SHA for every release tag (v*); HEAD is allowed only during
# local uncommitted development and is refused on release tags.
$IMM_SHA
EOF
fi

for repo in xcr-core xcr-gateway xcr-keys xcr-tui xcr-tui-linux xcr-tui-windows xcr-ui xcr-desktop xcr-android xcr-ios xcr-chain-review; do
    repo_dir="$PARENT_ROOT/$repo"
    [ -d "$repo_dir" ] || continue
    find "$repo_dir" -maxdepth 3 -name Cargo.toml | while IFS= read -r manifest; do
        [ -n "$IMM_SHA" ] && sed -i.bak -E "s|(git = \"https://github.com/xcr-org/xcr-immutable\.git\", )(tag|rev) = \"[^\"]+\"|\1rev = \"$IMM_SHA\"|g" "$manifest"
        [ -n "$CORE_SHA" ] && sed -i.bak -E "s|(git = \"https://github.com/xcr-org/xcr-core\.git\", )(tag|rev) = \"[^\"]+\"|\1rev = \"$CORE_SHA\"|g" "$manifest"
        [ -n "$UI_SHA" ] && sed -i.bak -E "s|(git = \"https://github.com/xcr-org/xcr-ui\.git\", )(tag|rev) = \"[^\"]+\"|\1rev = \"$UI_SHA\"|g" "$manifest"
        [ -n "$TUI_SHA" ] && sed -i.bak -E "s|(git = \"https://github.com/xcr-org/xcr-tui\.git\", )(tag|rev) = \"[^\"]+\"|\1rev = \"$TUI_SHA\"|g" "$manifest"
        rm -f "$manifest.bak"
    done
done
