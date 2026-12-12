#!/usr/bin/env sh
# Updates pinned 40-char `rev = "<sha>"` dependencies across sibling Credits (`XCR`) repositories
# to match the current `HEAD` commit SHA of `xcr-protocol` (fallback `xcr-immutable`), `xcr-core`,
# `xcr-ui` (legacy `xcr-client-shared`), `xcr-keys` (crate `xcr-operator-keys`; legacy repo name), and `xcr-console`.

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
CORE_ROOT="$(dirname -- "$SCRIPT_DIR")"
PARENT_ROOT="$(dirname -- "$CORE_ROOT")"

repo_head() {
    dir="$PARENT_ROOT/$1"
    [ -d "$dir/.git" ] || [ -f "$dir/.git" ] || return 0
    git -C "$dir" rev-parse HEAD
}

preferred_head() {
    sha="$(repo_head "$1")"
    if [ -n "$sha" ]; then
        printf '%s\n' "$sha"
    else
        repo_head "$2"
    fi
}

PROTO_SHA="$(preferred_head xcr-protocol xcr-immutable)"
CORE_SHA="$(repo_head xcr-core)"
SHARED_SHA="$(preferred_head xcr-ui xcr-client-shared)"
KEYS_SHA="$(preferred_head xcr-keys xcr-operator-keys)"
CONSOLE_SHA="$(repo_head xcr-console)"

if [ -n "$PROTO_SHA" ]; then
    for rev_name in xcr-immutable xcr-protocol; do
        rev_file="$CORE_ROOT/contrib/repro/$rev_name.rev"
        if [ -f "$rev_file" ]; then
            cat > "$rev_file" <<EOF
# Pinned $rev_name Git revision for reproducible builds and CI (ARCH-01 / ARCH-02).
# Must be a lowercase 40-hex commit SHA for every release tag (v*); HEAD is allowed only during
# local uncommitted development and is refused on release tags.
$PROTO_SHA
EOF
        fi
    done
fi

for repo in xcr-core xcr-gateway xcr-operator-keys xcr-keys xcr-console xcr-client-shared xcr-ui xcr-desktop xcr-mobile xcr-web-wallet xcr-explorer xcr-tui xcr-tui-windows xcr-tui-linux; do
    repo_dir="$PARENT_ROOT/$repo"
    [ -d "$repo_dir" ] || continue
    for sub in "$repo_dir/Cargo.toml" "$repo_dir/crates" "$repo_dir/tools" "$repo_dir/src-tauri" "$repo_dir/rust" "$repo_dir/android" "$repo_dir/ios" "$repo_dir/android/crates" "$repo_dir/ios/crates"; do
        [ -e "$sub" ] || continue
        find "$sub" -maxdepth 3 -name Cargo.toml 2>/dev/null
    done | sort -u | while IFS= read -r manifest; do
        [ -n "$PROTO_SHA" ] && sed -i.bak -E "s|(git = \"https://github.com/xcr-org/xcr-(protocol|immutable)\.git\", )(tag|rev) = \"[^\"]+\"|\1rev = \"$PROTO_SHA\"|g" "$manifest"
        [ -n "$CORE_SHA" ] && sed -i.bak -E "s|(git = \"https://github.com/xcr-org/xcr-core\.git\", )(tag|rev) = \"[^\"]+\"|\1rev = \"$CORE_SHA\"|g" "$manifest"
        [ -n "$SHARED_SHA" ] && sed -i.bak -E "s|(git = \"https://github.com/xcr-org/xcr-(client-shared|ui)\.git\", )(tag|rev) = \"[^\"]+\"|\1rev = \"$SHARED_SHA\"|g" "$manifest"
        [ -n "$KEYS_SHA" ] && sed -i.bak -E "s|(git = \"https://github.com/xcr-org/xcr-(operator-keys|keys)\.git\", )(tag|rev) = \"[^\"]+\"|\1rev = \"$KEYS_SHA\"|g" "$manifest"
        [ -n "$CONSOLE_SHA" ] && sed -i.bak -E "s|(git = \"https://github.com/xcr-org/xcr-console\.git\", )(tag|rev) = \"[^\"]+\"|\1rev = \"$CONSOLE_SHA\"|g" "$manifest"
        rm -f "$manifest.bak"
    done
done
