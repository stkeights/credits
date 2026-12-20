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

# Updates an existing `rev`/`tag`/`branch` attribute inside any inline table matching `url_re`,
# OR inserts `, rev = "<sha>"` when the inline table carries `git = "<url>"` without a `rev =`.
pin_manifest_url() { # manifest url_re sha
    manifest="$1"
    url_re="$2"
    sha="$3"
    [ -n "$sha" ] || return 0
    sed -i.bak -E \
        -e "s|(\{[^{}]*git = \"https://github\.com/xcr-org/${url_re}\.git\"[^{}]*)(rev|tag|branch) = \"[^\"]+\"|\1rev = \"${sha}\"|g" \
        -e "s|(\{[^{}]*)(rev|tag|branch) = \"[^\"]+\"([^{}]*git = \"https://github\.com/xcr-org/${url_re}\.git\"[^{}]*\})|\1rev = \"${sha}\"\3|g" \
        -e "/git = \"https:\/\/github\.com\/xcr-org\/${url_re}\.git\"/{ /rev = \"/! s|(git = \"https://github\.com/xcr-org/${url_re}\.git\")|\1, rev = \"${sha}\"|g; }" \
        "$manifest"
    rm -f "$manifest.bak"
}

for repo in xcr-core xcr-gateway xcr-operator-keys xcr-keys xcr-console xcr-client-shared xcr-ui xcr-desktop xcr-mobile xcr-web-wallet xcr-explorer xcr-tui xcr-tui-windows xcr-tui-linux; do
    repo_dir="$PARENT_ROOT/$repo"
    [ -d "$repo_dir" ] || continue
    for sub in "$repo_dir/Cargo.toml" "$repo_dir/crates" "$repo_dir/tools" "$repo_dir/src-tauri" "$repo_dir/rust" "$repo_dir/android" "$repo_dir/ios" "$repo_dir/android/crates" "$repo_dir/ios/crates"; do
        [ -e "$sub" ] || continue
        find "$sub" -maxdepth 3 -name Cargo.toml 2>/dev/null
    done | sort -u | while IFS= read -r manifest; do
        pin_manifest_url "$manifest" "xcr-(protocol|immutable)" "$PROTO_SHA"
        pin_manifest_url "$manifest" "xcr-core" "$CORE_SHA"
        pin_manifest_url "$manifest" "xcr-(client-shared|ui)" "$SHARED_SHA"
        pin_manifest_url "$manifest" "xcr-(operator-keys|keys)" "$KEYS_SHA"
        pin_manifest_url "$manifest" "xcr-console" "$CONSOLE_SHA"
    done
done
