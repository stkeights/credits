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

# Signs and publishes the archive manifest (`credits-archives.manifest`) and detached
# `<archive>.hybrid-sig` files for a release of `xcr-core` (CLI, default) or `xcr-console`
# (validator/TUI node, `--console`). Run it on the machine that holds the release keys, after
# the repository's release workflow has published the release's archives:
#
#   scripts/publish-node-release.sh [--core|--console] <tag> --wallet <launch-key wallet>
#   scripts/publish-node-release.sh [--core|--console] <tag> --policy <xcrmsig1_...> --wallet <authentication-key wallet>
#   scripts/publish-node-release.sh [--core|--console] <tag> --policy <xcrmsig1_...> --manifest <file> \
#       --authorisation-keys <line,line,line> | --authorisation-keys-file <file>
#   (defaults to fault-tolerant builder quorum K(N) = min(3, (N + 1) / 2) from allowed_signers:
#    1->1, 2->1, 3->2, 4->2, 5+->3; accepts --product core|console, --repo <owner/repo>,
#    --attestations <dir>, --console-repo-dir <dir>, --min-builders <n>,
#    --ignore-dissent <builder>, and --emergency-single-builder for P0 hotfix fallback while
#    still checking >=1 local rebuild)
#
# Target alignment:
#   --core    (xcr-org/xcr-core):    linux-x86_64, windows-x86_64
#                                    (checked by scripts/install.sh and scripts/install.ps1)
#   --console (xcr-org/xcr-console): node-linux-x86_64, node-linux-aarch64, node-windows-x86_64,
#                                    and node-macos-arm64 when published
#                                    (checked by scripts/redeploy-testnet-node.sh)
#
# An updated version, once the release key exists:
# 1. For xcr-core, this script checks that the fault-tolerant quorum of listed builders reproduced
#    the files (contrib/repro/check-builds.sh). For xcr-console, it checks build-provenance
#    attestations from xcr-org/xcr-console's build.yml for that tag, cross-checks SHA256SUMS and
#    credits-archives.manifest.unsigned if present, and checks builder attestations when supplied.
# 2. Under a single pinned launch key (CLAIM-REL-05, no --policy), --wallet signs and verifies
#    the manifest directly. Under a k-of-n policy (--policy and --wallet), it approves the
#    manifest with the authentication key and stops so custodians can co-sign offline.
# 3. Each custodian approves it with their authentication key (`xcr-cli release-cosign`) and
#    sends back one line.
# 4. Run this script again with --authorisation-keys and those lines. It puts them on the
#    manifest, checks it, and publishes `credits-archives.manifest` plus `<archive>.hybrid-sig`.
#
# --signed <manifest> still publishes a manifest that was combined already. Without --policy the
# wallet signs directly under a pinned single launch key (refused once a k-of-n policy is pinned).
#
# The channel is `testnet` ONLY for canonical testnet tags matching
# `^v[0-9]+\.[0-9]+\.[0-9]+-testnet([.-][0-9A-Za-z]+)?$`, `mainnet` otherwise.
# Needs: bash, gh (signed in, with write access to the target repository), git, sha256sum (or
# shasum), ssh-keygen, python3, and xcr-cli (on PATH, or named in XCR_CLI). Run it from a clone
# of xcr-core's main. Never persists tokens to ~/.gitconfig or embeds credentials in git URLs.
set -euo pipefail

PRODUCT="core"
REPO=""
XCR_CLI="${XCR_CLI:-xcr-cli}"

[ $# -ge 1 ] || { sed -n '40,45p' "$0" >&2; exit 2; }

require_arg() {
    if [ "$2" -lt 2 ]; then
        echo "error: $1 requires an argument" >&2
        exit 2
    fi
}

require_regular_file() {
    local label="$1" path="$2"
    if [ -L "$path" ]; then
        echo "error: refusing symlink for $label: $path" >&2
        exit 1
    fi
    if [ ! -f "$path" ]; then
        echo "error: $label does not exist or is not a regular file: $path" >&2
        exit 1
    fi
}

TAG=""
CHANNEL=""
WALLET="release.wallet"
POLICY=""
SIGNED=""
MANIFEST_IN=""
AUTHORISATION_KEYS=""
AUTHORISATION_KEYS_FILE=""
MIN_BUILDERS=""
ATTESTATIONS_DIR=""
CONSOLE_REPO_DIR=""
EMERGENCY_SINGLE=0
DISSENT_FLAGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --core) PRODUCT="core"; shift ;;
        --console) PRODUCT="console"; shift ;;
        --product) require_arg "$1" $#; PRODUCT="$2"; shift 2 ;;
        --repo) require_arg "$1" $#; REPO="$2"; shift 2 ;;
        --channel) require_arg "$1" $#; CHANNEL="$2"; shift 2 ;;
        --wallet) require_arg "$1" $#; WALLET="$2"; shift 2 ;;
        --policy) require_arg "$1" $#; POLICY="$2"; shift 2 ;;
        --signed) require_arg "$1" $#; SIGNED="$2"; shift 2 ;;
        --manifest) require_arg "$1" $#; MANIFEST_IN="$2"; shift 2 ;;
        --authorisation-keys) require_arg "$1" $#; AUTHORISATION_KEYS="$2"; shift 2 ;;
        --authorisation-keys-file) require_arg "$1" $#; AUTHORISATION_KEYS_FILE="$2"; shift 2 ;;
        --attestations) require_arg "$1" $#; ATTESTATIONS_DIR="$2"; shift 2 ;;
        --console-repo-dir) require_arg "$1" $#; CONSOLE_REPO_DIR="$2"; shift 2 ;;
        --min-builders) require_arg "$1" $#; MIN_BUILDERS="$2"; shift 2 ;;
        --emergency-single-builder) EMERGENCY_SINGLE=1; shift ;;
        --ignore-dissent)
            require_arg "$1" $#
            if ! printf '%s' "$2" | grep -Eq '^[A-Za-z0-9._-]+$'; then
                echo "error: invalid builder name for --ignore-dissent: '$2'" >&2
                exit 2
            fi
            DISSENT_FLAGS+=(--ignore-dissent "$2")
            shift 2
            ;;
        -h|--help) sed -n '36,75p' "$0"; exit 0 ;;
        -*) echo "error: unknown option $1" >&2; exit 2 ;;
        *)
            if [ -z "$TAG" ]; then
                TAG="$1"
                shift
            else
                echo "error: unexpected argument $1" >&2
                exit 2
            fi
            ;;
    esac
done

[ -n "$TAG" ] || { sed -n '40,45p' "$0" >&2; exit 2; }
case "$TAG" in
    main | master | HEAD)
        echo "error: release tag '$TAG' must be an immutable tag matching ^v[0-9].*, not a branch name" >&2
        exit 2
        ;;
    *..* | */*)
        echo "error: release tag '$TAG' contains forbidden path characters" >&2
        exit 2
        ;;
esac
if ! printf '%s' "$TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$'; then
    echo "error: release tag '$TAG' must match ^v[0-9]+\\.[0-9]+\\.[0-9]+([.-][0-9A-Za-z._-]+)?$" >&2
    exit 2
fi

case "$PRODUCT" in
    core)
        [ -n "$REPO" ] || REPO="xcr-org/xcr-core"
        ;;
    console)
        [ -n "$REPO" ] || REPO="xcr-org/xcr-core"
        ;;
    *)
        echo "error: --product must be core or console, not '$PRODUCT'" >&2
        exit 2
        ;;
esac
if ! printf '%s' "$REPO" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'; then
    echo "error: --repo '$REPO' must be <owner>/<repo> with safe characters only" >&2
    exit 2
fi

if [ -n "$AUTHORISATION_KEYS" ] && [ -n "$AUTHORISATION_KEYS_FILE" ]; then
    echo "error: pass either --authorisation-keys or --authorisation-keys-file, not both" >&2
    exit 2
fi
if [ -n "$AUTHORISATION_KEYS_FILE" ]; then
    require_regular_file "--authorisation-keys-file" "$AUTHORISATION_KEYS_FILE"
    AUTHORISATION_KEYS="$(awk 'NF { gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 != "") { printf "%s%s", sep, $0; sep="," } }' "$AUTHORISATION_KEYS_FILE")"
    if [ -z "$AUTHORISATION_KEYS" ]; then
        echo "error: --authorisation-keys-file '$AUTHORISATION_KEYS_FILE' contains no authorisation keys" >&2
        exit 2
    fi
fi

is_testnet_tag() {
    printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+-testnet([.-][0-9A-Za-z]+)?$'
}

if [ -z "$CHANNEL" ]; then
    if is_testnet_tag "$TAG"; then CHANNEL=testnet; else CHANNEL=mainnet; fi
else
    CHANNEL="$(printf '%s' "$CHANNEL" | tr '[:upper:]' '[:lower:]')"
fi
case "$CHANNEL" in
    testnet | mainnet) ;;
    *) echo "error: --channel must be testnet or mainnet, not '$CHANNEL'" >&2; exit 2 ;;
esac
if [ "$CHANNEL" = "testnet" ] && ! is_testnet_tag "$TAG"; then
    echo "error: refusing --channel testnet when publishing Mainnet tag '$TAG'" >&2
    exit 2
fi
if [ "$CHANNEL" = "mainnet" ] && is_testnet_tag "$TAG"; then
    echo "error: refusing --channel mainnet when publishing testnet tag '$TAG'" >&2
    exit 2
fi

say() { printf '==> %s\n' "$*"; }

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "error: neither sha256sum nor shasum found" >&2
        exit 1
    fi
}

verify_sha256_file() {
    local dir="$1" file="$2" sha_file="$3"
    require_regular_file "archive $file" "$dir/$file"
    require_regular_file "checksum $sha_file" "$dir/$sha_file"
    local line expected listed actual
    line="$(awk 'NF { print; exit }' "$dir/$sha_file" | tr -d '\r')"
    expected="$(printf '%s\n' "$line" | awk '{ print tolower($1) }')"
    listed="$(printf '%s\n' "$line" | awk '{ print $2 }')"
    listed="${listed#\*}"
    listed="${listed#./}"
    if ! printf '%s' "$expected" | grep -Eq '^[0-9a-f]{64}$'; then
        echo "error: $sha_file does not contain a valid 64-hex SHA-256 digest" >&2
        exit 1
    fi
    if [ -n "$listed" ] && [ "$listed" != "$file" ]; then
        echo "error: $sha_file names '$listed' instead of '$file'" >&2
        exit 1
    fi
    actual="$(sha256_of "$dir/$file")"
    if [ "$actual" != "$expected" ]; then
        echo "error: $file doesn't match its .sha256 file (expected $expected, got $actual)" >&2
        exit 1
    fi
}

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SIGNERS="$SCRIPT_DIR/../contrib/repro/builders/allowed_signers"
require_regular_file "allowed_signers" "$SIGNERS"
[ -s "$SIGNERS" ] || { echo "error: $SIGNERS lists no builders" >&2; exit 2; }
LISTED_BUILDERS="$(awk '/^[[:space:]]*[^#[:space:]]/ { n++ } END { print n + 0 }' "$SIGNERS")"
[ "$LISTED_BUILDERS" -ge 1 ] || { echo "error: $SIGNERS lists no builders" >&2; exit 2; }
QUORUM=$(( (LISTED_BUILDERS + 1) / 2 ))
[ "$QUORUM" -gt 3 ] && QUORUM=3
[ "$QUORUM" -lt 1 ] && QUORUM=1

if [ -z "$MIN_BUILDERS" ]; then
    if [ "$EMERGENCY_SINGLE" -eq 1 ]; then
        MIN_BUILDERS=1
    else
        MIN_BUILDERS="$QUORUM"
    fi
fi

case "$MIN_BUILDERS" in ''|*[!0-9]*|0) echo "error: --min-builders must be at least 1" >&2; exit 2 ;; esac
if [ "$CHANNEL" = mainnet ] && [ "$MIN_BUILDERS" -lt "$QUORUM" ]; then
    if [ "$EMERGENCY_SINGLE" -eq 1 ]; then
        say "WARNING: EMERGENCY SINGLE-BUILDER OVERRIDE ACTIVE on Mainnet (normal quorum $QUORUM of $LISTED_BUILDERS -> $MIN_BUILDERS); release files must still match at least one listed builder's local rebuild byte-for-byte"
    else
        echo "error: Mainnet requires at least $QUORUM agreeing builder(s) out of $LISTED_BUILDERS listed in allowed_signers (pass --emergency-single-builder only for an audited emergency hotfix; docs/GOVERNANCE.md §7)" >&2
        exit 2
    fi
fi

WORK="$(umask 077 && mktemp -d)"
cleanup_work() {
    if [ -n "${WORK:-}" ] && [ -d "$WORK" ]; then
        rm -rf -- "$WORK"
    fi
}
trap cleanup_work EXIT

# 1. Download the release archives and verify checksums + provenance/reproducibility.
ARCHIVE_FILES=()
ARCHIVE_ARGS=()
VERIFY_TARGETS=()
VERIFY_PATHS=()
if [ "$PRODUCT" = core ]; then
    say "Downloading the xcr-core archives of $TAG from $REPO"
    gh release download "$TAG" --repo "$REPO" --dir "$WORK" \
        --pattern "credits-$TAG-*.tar.gz" --pattern "credits-$TAG-*.tar.gz.sha256" \
        --pattern "xcr-release-verify-*"
    for target in linux-x86_64 windows-x86_64; do
        name="credits-$TAG-$target.tar.gz"
        verify_sha256_file "$WORK" "$name" "$name.sha256"
        ARCHIVE_ARGS+=(--archive "$target" "$WORK/$name")
        VERIFY_TARGETS+=("$target")
        VERIFY_PATHS+=("$WORK/$name")
        ARCHIVE_FILES+=("$name")
    done

    # The archives are the ones listed builders reproduced; nothing is signed otherwise.
    say "Checking that listed builders reproduced $TAG (quorum $MIN_BUILDERS of $LISTED_BUILDERS)"
    sh "$(dirname "$0")/../contrib/repro/check-builds.sh" "$TAG" --min "$MIN_BUILDERS" "${DISSENT_FLAGS[@]}" --release-files "$WORK"
else
    say "Downloading the xcr-console archives of $TAG from $REPO"
    gh release download "$TAG" --repo "$REPO" --dir "$WORK" \
        --pattern "xcr-console-*" --pattern "credits-archives.manifest.unsigned"
    for pair in \
        "node-linux-x86_64:xcr-console-linux-x86_64.tar.gz" \
        "node-linux-aarch64:xcr-console-linux-aarch64.tar.gz" \
        "node-windows-x86_64:xcr-console-windows-x86_64.zip"; do
        target="${pair%%:*}"
        name="${pair#*:}"
        verify_sha256_file "$WORK" "$name" "$name.sha256"
        gh attestation verify "$WORK/$name" --repo "$REPO" \
            --signer-workflow "$REPO/.github/workflows/build.yml" --source-ref "refs/tags/$TAG" >/dev/null ||
            { echo "error: $name has no valid build-provenance attestation from $REPO build.yml for $TAG" >&2; exit 1; }
        ARCHIVE_ARGS+=(--archive "$target" "$WORK/$name")
        VERIFY_TARGETS+=("$target")
        VERIFY_PATHS+=("$WORK/$name")
        ARCHIVE_FILES+=("$name")
    done
    if [ -f "$WORK/xcr-console-macos-arm64.tar.gz" ]; then
        name="xcr-console-macos-arm64.tar.gz"
        verify_sha256_file "$WORK" "$name" "$name.sha256"
        gh attestation verify "$WORK/$name" --repo "$REPO" \
            --signer-workflow "$REPO/.github/workflows/build.yml" --source-ref "refs/tags/$TAG" >/dev/null ||
            { echo "error: $name has no valid build-provenance attestation from $REPO build.yml for $TAG" >&2; exit 1; }
        ARCHIVE_ARGS+=(--archive "node-macos-arm64" "$WORK/$name")
        VERIFY_TARGETS+=("node-macos-arm64")
        VERIFY_PATHS+=("$WORK/$name")
        ARCHIVE_FILES+=("$name")
    fi
    sums_file="$WORK/xcr-console-$TAG-SHA256SUMS.txt"
    if [ -e "$sums_file" ]; then
        require_regular_file "SHA256SUMS" "$sums_file"
        if awk '{
            f = $0
            sub(/^[0-9a-fA-F]+[[:space:]]+/, "", f)
            sub(/^\*/, "", f)
            print f
        }' "$sums_file" | grep -Eq '(^$|/|^\.\.$|^\.\./|/\.\./|/\.\.$|\\)'; then
            echo "error: xcr-console-$TAG-SHA256SUMS.txt contains unsafe paths" >&2
            exit 1
        fi
        if command -v sha256sum >/dev/null 2>&1; then
            (cd "$WORK" && sha256sum -c --strict --quiet "xcr-console-$TAG-SHA256SUMS.txt") ||
                { echo "error: console archives do not match xcr-console-$TAG-SHA256SUMS.txt" >&2; exit 1; }
        else
            (cd "$WORK" && shasum -a 256 -c -s "xcr-console-$TAG-SHA256SUMS.txt") ||
                { echo "error: console archives do not match xcr-console-$TAG-SHA256SUMS.txt" >&2; exit 1; }
        fi
    fi
    if [ -e "$WORK/credits-archives.manifest.unsigned" ]; then
        require_regular_file "credits-archives.manifest.unsigned" "$WORK/credits-archives.manifest.unsigned"
        grep -Fxq "tag=$TAG" "$WORK/credits-archives.manifest.unsigned" ||
            { echo "error: credits-archives.manifest.unsigned is not for $TAG" >&2; exit 1; }
        grep -Fxq "channel=$CHANNEL" "$WORK/credits-archives.manifest.unsigned" ||
            { echo "error: credits-archives.manifest.unsigned is not for channel $CHANNEL" >&2; exit 1; }
    fi
    if [ -z "$ATTESTATIONS_DIR" ] && [ -z "$CONSOLE_REPO_DIR" ] && [ -f "$SCRIPT_DIR/../crates/xcr-console/Cargo.toml" ]; then
        CONSOLE_REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
    fi
    if [ -n "$ATTESTATIONS_DIR" ]; then
        say "Checking builder attestations for $REPO $TAG (quorum $MIN_BUILDERS of $LISTED_BUILDERS)"
        sh "$(dirname "$0")/../contrib/repro/check-builds.sh" "$TAG" --product console --min "$MIN_BUILDERS" "${DISSENT_FLAGS[@]}" \
            --attestations "$ATTESTATIONS_DIR" --release-files "$WORK"
    elif [ -n "$CONSOLE_REPO_DIR" ]; then
        say "Checking builder attestations from $CONSOLE_REPO_DIR for $TAG (quorum $MIN_BUILDERS of $LISTED_BUILDERS)"
        sh "$(dirname "$0")/../contrib/repro/check-builds.sh" "$TAG" --product console --min "$MIN_BUILDERS" "${DISSENT_FLAGS[@]}" \
            --repo-dir "$CONSOLE_REPO_DIR" --release-files "$WORK"
    elif [ "$CHANNEL" = mainnet ] && [ "$EMERGENCY_SINGLE" -ne 1 ]; then
        echo "error: Mainnet xcr-console release requires builder quorum verification (--attestations <dir> or --console-repo-dir <dir>, or --emergency-single-builder for an audited hotfix)" >&2
        exit 2
    else
        say "WARNING: no builder attestation directory or xcr-console checkout supplied; relying on GitHub build-provenance attestations only (non-Mainnet / emergency override)"
    fi
fi

# 2. Approve with the authentication key, or put keyholders' authorisation keys on and publish.
MANIFEST_BASENAME="credits-archives.manifest"
CHANNEL_MANIFEST_BASENAME="$CHANNEL.manifest"
if [ "$PRODUCT" = console ]; then
    MANIFEST_BASENAME="console-archives.manifest"
    CHANNEL_MANIFEST_BASENAME="$CHANNEL-console.manifest"
fi
MANIFEST="$WORK/$MANIFEST_BASENAME"
authentication_key() {
    "$XCR_CLI" release-authority | sed -n 's/^Authentication key *: //p'
}
if [ -n "$AUTHORISATION_KEYS" ]; then
    [ -n "$POLICY" ] || { echo "error: --authorisation-keys needs --policy <xcrmsig1_...>" >&2; exit 2; }
    [ -n "$MANIFEST_IN" ] || { echo "error: --authorisation-keys needs --manifest <file>" >&2; exit 2; }
    [ -z "$SIGNED" ] || { echo "error: pass the manifest with --manifest" >&2; exit 2; }
    require_regular_file "--manifest" "$MANIFEST_IN"
    CLASSICAL="$(authentication_key)"
    [ -n "$CLASSICAL" ] || { echo "error: xcr-cli release-authority printed no authentication key" >&2; exit 1; }
    say "Putting the keyholders' authorisation keys on the manifest"
    "$XCR_CLI" release-combine --policy "$POLICY" --pubkey "$CLASSICAL" \
        --signatures "$AUTHORISATION_KEYS" --manifest "$MANIFEST_IN"
    cp -- "$MANIFEST_IN" "$MANIFEST"
elif [ -n "$SIGNED" ]; then
    require_regular_file "--signed" "$SIGNED"
    cp -- "$SIGNED" "$MANIFEST"
elif [ -n "$POLICY" ]; then
    require_regular_file "--wallet" "$WALLET"
    out="credits-archives-${PRODUCT}-${TAG}.manifest"
    "$XCR_CLI" release-archives-sign --wallet "$WALLET" --tag "$TAG" --channel "$CHANNEL" \
        --policy "$POLICY" "${ARCHIVE_ARGS[@]}" --out "$out"
    CLASSICAL="$(authentication_key)"
    say "Wrote $out. Your authentication key is on it. Next:"
    echo "    1. Send $out to the keyholders."
    echo "    2. Each one, on their own offline machine:"
    echo "       xcr-cli release-cosign --wallet <their wallet> --policy $POLICY --pubkey $CLASSICAL --manifest $out"
    echo "    3. Each sends you the line starting Authorisation key."
    echo "    4. Publish with those lines:"
    echo "       $0 --product $PRODUCT $TAG --policy $POLICY --manifest $out --authorisation-keys-file <shares.txt>"
    exit 0
else
    require_regular_file "--wallet" "$WALLET"
    "$XCR_CLI" release-archives-sign --wallet "$WALLET" --tag "$TAG" --channel "$CHANNEL" \
        "${ARCHIVE_ARGS[@]}" --out "$MANIFEST" >/dev/null
fi

# 3. Check it as an installer will: signed by the official authority, every archive.
grep -Fxq "tag=$TAG" "$MANIFEST" || { echo "error: the manifest is not for $TAG" >&2; exit 1; }
grep -Fxq "channel=$CHANNEL" "$MANIFEST" || { echo "error: the manifest is not for channel $CHANNEL" >&2; exit 1; }
VERIFY_EXTRA_ARGS=()
if [ "$CHANNEL" = mainnet ]; then
    VERIFY_EXTRA_ARGS+=(--mainnet)
fi
for idx in "${!VERIFY_TARGETS[@]}"; do
    "$XCR_CLI" release-verify "$MANIFEST" "${VERIFY_PATHS[$idx]}" --target "${VERIFY_TARGETS[$idx]}" "${VERIFY_EXTRA_ARGS[@]}"
done

# 4. Publish: credits-archives.manifest and detached <archive>.hybrid-sig on the release,
#    then (when the repository maintains a release-channels branch) update $CHANNEL.manifest.
UPLOAD_ARGS=("$MANIFEST")
for archive_name in "${ARCHIVE_FILES[@]}"; do
    sig_file="$WORK/${archive_name}.hybrid-sig"
    cp -- "$MANIFEST" "$sig_file"
    UPLOAD_ARGS+=("$sig_file")
done

say "Attaching $MANIFEST_BASENAME and .hybrid-sig files to $REPO release $TAG"
gh release upload "$TAG" --repo "$REPO" "${UPLOAD_ARGS[@]}" --clobber

if git ls-remote --exit-code --heads "https://github.com/$REPO.git" release-channels >/dev/null 2>&1; then
    say "Publishing it as $CHANNEL_MANIFEST_BASENAME on $REPO's release-channels branch"
    git clone --quiet --depth 1 --branch release-channels "https://github.com/$REPO.git" "$WORK/channels"
    cp -- "$MANIFEST" "$WORK/channels/$CHANNEL_MANIFEST_BASENAME"
    git -C "$WORK/channels" add -- "$CHANNEL_MANIFEST_BASENAME"
    git -C "$WORK/channels" commit --quiet -m "$CHANNEL ($PRODUCT): $TAG"
    git -C "$WORK/channels" push --quiet origin release-channels
else
    say "Note: $REPO has no release-channels branch; immutable release $TAG holds $MANIFEST_BASENAME."
fi
say "Done: $TAG ($PRODUCT) is signed and published on $REPO ($CHANNEL)."
