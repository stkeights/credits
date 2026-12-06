#!/usr/bin/env sh
# Enables (or with `--disable`, removes) gitignored `.cargo/local-patch.toml` overrides across
# sibling Credits (`XCR`) repositories so local multi-repo builds use sibling checkouts offline
# while committed `Cargo.toml` manifests stay pinned to immutable `xcr-org` Git commit SHAs.

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
CORE_ROOT="$(dirname -- "$SCRIPT_DIR")"
PARENT_ROOT="$(dirname -- "$CORE_ROOT")"
DISABLE=0
if [ "${1:-}" = "--disable" ]; then
    DISABLE=1
fi

resolve_repo() {
    if [ -d "$PARENT_ROOT/$1" ]; then
        printf '%s' "$1"
    else
        printf '%s' "$2"
    fi
}

PROTO_REPO="$(resolve_repo xcr-protocol xcr-immutable)"
SHARED_REPO="$(resolve_repo xcr-client-shared xcr-ui)"

discover_entries() {
    src_repo="$1"
    src_dir="$PARENT_ROOT/$src_repo"
    [ -d "$src_dir" ] || return 1
    found=0
    for sub in "$src_dir/Cargo.toml" "$src_dir/crates"; do
        [ -e "$sub" ] || continue
        find "$sub" -maxdepth 3 -name Cargo.toml 2>/dev/null
    done | sort -u | while IFS= read -r manifest; do
        pkg="$(awk '
            /^\[/ { in_pkg = ($0 == "[package]"); next }
            in_pkg && $0 ~ /^name[[:space:]]*=[[:space:]]*"/ {
                sub(/^name[[:space:]]*=[[:space:]]*"/, "")
                sub(/".*$/, "")
                print
                exit
            }
        ' "$manifest")"
        [ -n "$pkg" ] || continue
        mdir="$(dirname -- "$manifest")"
        rel="${mdir#"$src_dir"}"
        rel="${rel#/}"
        if [ -n "$rel" ]; then
            printf '%s = { path = "../%s/%s" }\n' "$pkg" "$src_repo" "$rel"
        else
            printf '%s = { path = "../%s" }\n' "$pkg" "$src_repo"
        fi
    done
}

write_proto_entries() {
    entries="$(discover_entries "$PROTO_REPO" || true)"
    if [ -n "$entries" ]; then
        printf '%s\n' "$entries"
    else
        cat <<EOF
xcr-types = { path = "../$PROTO_REPO/crates/money/xcr-types" }
xcr-codec = { path = "../$PROTO_REPO/crates/messages/xcr-codec" }
xcr-net-protocol = { path = "../$PROTO_REPO/crates/messages/xcr-net-protocol" }
xcr-os-rng = { path = "../$PROTO_REPO/crates/crypto/xcr-os-rng" }
xcr-crypto = { path = "../$PROTO_REPO/crates/crypto/xcr-crypto" }
xcr-zk = { path = "../$PROTO_REPO/crates/proofs/xcr-zk" }
xcr-stark = { path = "../$PROTO_REPO/crates/proofs/xcr-stark" }
xcr-ponc = { path = "../$PROTO_REPO/crates/consensus/xcr-ponc" }
xcr-consensus = { path = "../$PROTO_REPO/crates/consensus/xcr-consensus" }
xcr-net-operator = { path = "../$PROTO_REPO/crates/seal/xcr-net-operator" }
xcr-state = { path = "../$PROTO_REPO/crates/ledger/xcr-state" }
xcr-contracts = { path = "../$PROTO_REPO/crates/contracts/xcr-contracts" }
xcr-request-handlers = { path = "../$PROTO_REPO/crates/contracts/xcr-request-handlers" }
EOF
    fi
}

write_core_entries() {
    cat <<'EOF'
xcr-net-socket = { path = "../xcr-core/crates/xcr-net-socket" }
xcr-p2p = { path = "../xcr-core/crates/xcr-p2p" }
xcr-wal-store = { path = "../xcr-core/crates/xcr-wal-store" }
xcr-release = { path = "../xcr-core/crates/xcr-release" }
xcr-secrets = { path = "../xcr-core/crates/xcr-secrets" }
xcr-durable-fs = { path = "../xcr-core/crates/xcr-durable-fs" }
xcr-sdk = { path = "../xcr-core/crates/xcr-sdk" }
xcr-gpu-sys = { path = "../xcr-core/crates/xcr-gpu-sys" }
xcr-node = { path = "../xcr-core/crates/xcr-node" }
xcr-headless-node = { path = "../xcr-core/crates/xcr-headless-node" }
xcr-ledger-executor = { path = "../xcr-core/crates/xcr-ledger-executor" }
xcr-self-update = { path = "../xcr-core/crates/xcr-self-update" }
xcr-wallet = { path = "../xcr-core/crates/xcr-wallet" }
xcr-cli = { path = "../xcr-core/crates/xcr-cli" }
EOF
}

write_shared_entries() {
    entries="$(discover_entries "$SHARED_REPO" || true)"
    if [ -n "$entries" ]; then
        printf '%s\n' "$entries"
    else
        cat <<EOF
$SHARED_REPO = { path = "../$SHARED_REPO/crates/$SHARED_REPO" }
xcr-mobile = { path = "../$SHARED_REPO/crates/xcr-mobile" }
xcr-multichain = { path = "../$SHARED_REPO/crates/xcr-multichain" }
EOF
    fi
}

write_tui_entries() {
    entries="$(discover_entries xcr-tui || true)"
    if [ -n "$entries" ]; then
        printf '%s\n' "$entries"
    else
        echo 'xcr-tui = { path = "../xcr-tui" }'
    fi
}

repo_uses_url() {
    repo_dir="$1"
    url="$2"
    for sub in "$repo_dir/Cargo.toml" "$repo_dir/crates" "$repo_dir/tools" "$repo_dir/src-tauri" "$repo_dir/rust"; do
        [ -e "$sub" ] || continue
        if find "$sub" -maxdepth 3 -name Cargo.toml -exec grep -Fq "$url" {} + 2>/dev/null; then
            return 0
        fi
    done
    return 1
}

apply_repo() {
    repo="$1"
    kinds="$2"
    repo_dir="$PARENT_ROOT/$repo"
    [ -d "$repo_dir" ] || return 0
    patch_file="$repo_dir/.cargo/local-patch.toml"
    if [ "$DISABLE" -eq 1 ]; then
        rm -f "$patch_file"
        echo "Removed $patch_file"
        return 0
    fi
    case "$repo" in
        xcr-tui-linux|xcr-tui-windows|xcr-chain-review) return 0 ;;
    esac

    tmp_body="$(mktemp)"
    for k in $kinds; do
        case "$k" in
            proto)
                for url in "https://github.com/xcr-org/xcr-protocol.git" "https://github.com/xcr-org/xcr-immutable.git"; do
                    if repo_uses_url "$repo_dir" "$url"; then
                        printf '[patch."%s"]\n' "$url" >> "$tmp_body"
                        write_proto_entries >> "$tmp_body"
                        echo "" >> "$tmp_body"
                    fi
                done
                ;;
            core)
                url="https://github.com/xcr-org/xcr-core.git"
                if repo_uses_url "$repo_dir" "$url"; then
                    printf '[patch."%s"]\n' "$url" >> "$tmp_body"
                    write_core_entries >> "$tmp_body"
                    echo "" >> "$tmp_body"
                fi
                ;;
            shared)
                for url in "https://github.com/xcr-org/xcr-client-shared.git" "https://github.com/xcr-org/xcr-ui.git"; do
                    if repo_uses_url "$repo_dir" "$url"; then
                        printf '[patch."%s"]\n' "$url" >> "$tmp_body"
                        write_shared_entries >> "$tmp_body"
                        echo "" >> "$tmp_body"
                    fi
                done
                ;;
            tui)
                url="https://github.com/xcr-org/xcr-tui.git"
                if repo_uses_url "$repo_dir" "$url"; then
                    printf '[patch."%s"]\n' "$url" >> "$tmp_body"
                    write_tui_entries >> "$tmp_body"
                    echo "" >> "$tmp_body"
                fi
                ;;
        esac
    done

    if [ ! -s "$tmp_body" ]; then
        rm -f "$tmp_body"
        return 0
    fi

    mkdir -p "$repo_dir/.cargo"
    {
        echo "# Generated by xcr-core/scripts/enable-local-patch.sh (gitignored)."
        echo ""
        cat "$tmp_body"
    } > "$patch_file"
    rm -f "$tmp_body"
    echo "Enabled $patch_file"
}

apply_repo xcr-core "proto"
apply_repo xcr-gateway "proto core"
apply_repo xcr-operator-keys "proto core"
apply_repo xcr-keys "proto core"
apply_repo xcr-tui "proto core"
apply_repo xcr-client-shared "proto core"
apply_repo xcr-ui "proto core"
apply_repo xcr-desktop "proto core shared"
apply_repo xcr-android "proto core shared"
apply_repo xcr-ios "proto core shared"
apply_repo xcr-web-wallet "proto core shared"
apply_repo xcr-explorer "proto core shared"
apply_repo xcr-tui-linux "proto core tui"
apply_repo xcr-tui-windows "proto core tui"
apply_repo xcr-chain-review "proto core"
