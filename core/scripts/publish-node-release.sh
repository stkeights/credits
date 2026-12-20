#!/usr/bin/env sh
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
#       --authorisation-keys <line,line,line>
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
# The channel is `testnet` for a tag that contains "testnet", `mainnet` otherwise.
# Needs: gh (signed in, with write access to the target repository), git, sha256sum, ssh-keygen,
# python3, and xcr-cli (on PATH, or named in XCR_CLI). Run it from a clone of xcr-core's main.
set -eu

PRODUCT="core"
REPO=""
XCR_CLI="${XCR_CLI:-xcr-cli}"

[ $# -ge 1 ] || { sed -n '40,45p' "$0" >&2; exit 2; }

TAG=""
CHANNEL=""
WALLET="release.wallet"
POLICY=""
SIGNED=""
MANIFEST_IN=""
AUTHORISATION_KEYS=""
MIN_BUILDERS=""
ATTESTATIONS_DIR=""
CONSOLE_REPO_DIR=""
EMERGENCY_SINGLE=0
IGNORE_DISSENT_ARGS=""
while [ $# -gt 0 ]; do
    case "$1" in
        --core) PRODUCT="core"; shift ;;
        --console) PRODUCT="console"; shift ;;
        --product) PRODUCT="$2"; shift 2 ;;
        --repo) REPO="$2"; shift 2 ;;
        --channel) CHANNEL="$2"; shift 2 ;;
        --wallet) WALLET="$2"; shift 2 ;;
        --policy) POLICY="$2"; shift 2 ;;
        --signed) SIGNED="$2"; shift 2 ;;
        --manifest) MANIFEST_IN="$2"; shift 2 ;;
        --authorisation-keys) AUTHORISATION_KEYS="$2"; shift 2 ;;
        --attestations) ATTESTATIONS_DIR="$2"; shift 2 ;;
        --console-repo-dir) CONSOLE_REPO_DIR="$2"; shift 2 ;;
        --min-builders) MIN_BUILDERS="$2"; shift 2 ;;
        --emergency-single-builder) EMERGENCY_SINGLE=1; shift ;;
        --ignore-dissent) IGNORE_DISSENT_ARGS="$IGNORE_DISSENT_ARGS $2"; shift 2 ;;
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
    v[0-9]*) ;;
    *)
        echo "error: release tag '$TAG' must match ^v[0-9].*" >&2
        exit 2
        ;;
esac

case "$PRODUCT" in
    core)
        [ -n "$REPO" ] || REPO="xcr-org/xcr-core"
        ;;
    console)
        [ -n "$REPO" ] || REPO="xcr-org/xcr-console"
        ;;
    *)
        echo "error: --product must be core or console, not '$PRODUCT'" >&2
        exit 2
        ;;
esac

if [ -z "$CHANNEL" ]; then
    case "$TAG" in *testnet*) CHANNEL=testnet ;; *) CHANNEL=mainnet ;; esac
fi

say() { printf '==> %s\n' "$*"; }

SIGNERS="$(dirname "$0")/../contrib/repro/builders/allowed_signers"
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

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

dissent_flags=""
for d in $IGNORE_DISSENT_ARGS; do
    dissent_flags="$dissent_flags --ignore-dissent $d"
done

# 1. Download the release archives and verify checksums + provenance/reproducibility.
ARCHIVE_FILES=""
if [ "$PRODUCT" = core ]; then
    say "Downloading the xcr-core archives of $TAG from $REPO"
    gh release download "$TAG" --repo "$REPO" --dir "$WORK" \
        --pattern "credits-$TAG-*.tar.gz" --pattern "credits-$TAG-*.tar.gz.sha256" \
        --pattern "xcr-release-verify-*"
    set --
    for target in linux-x86_64 windows-x86_64; do
        name="credits-$TAG-$target.tar.gz"
        [ -f "$WORK/$name" ] || { echo "error: the updated version has no $name" >&2; exit 1; }
        (cd "$WORK" && sha256sum -c --quiet "$name.sha256") ||
            { echo "error: $name doesn't match its .sha256 file" >&2; exit 1; }
        set -- "$@" --archive "$target" "$WORK/$name"
        ARCHIVE_FILES="$ARCHIVE_FILES $name"
    done

    # The archives are the ones listed builders reproduced; nothing is signed otherwise.
    say "Checking that listed builders reproduced $TAG (quorum $MIN_BUILDERS of $LISTED_BUILDERS)"
    # shellcheck disable=SC2086
    sh "$(dirname "$0")/../contrib/repro/check-builds.sh" "$TAG" --min "$MIN_BUILDERS" $dissent_flags --release-files "$WORK"
else
    say "Downloading the xcr-console archives of $TAG from $REPO"
    gh release download "$TAG" --repo "$REPO" --dir "$WORK" \
        --pattern "xcr-console-*" --pattern "credits-archives.manifest.unsigned"
    set --
    for pair in \
        "node-linux-x86_64:xcr-console-linux-x86_64.tar.gz" \
        "node-linux-aarch64:xcr-console-linux-aarch64.tar.gz" \
        "node-windows-x86_64:xcr-console-windows-x86_64.zip"; do
        target="${pair%%:*}"
        name="${pair#*:}"
        [ -f "$WORK/$name" ] || { echo "error: console release $TAG has no $name" >&2; exit 1; }
        [ -f "$WORK/$name.sha256" ] || { echo "error: console release $TAG has no $name.sha256" >&2; exit 1; }
        (cd "$WORK" && sha256sum -c --quiet "$name.sha256") ||
            { echo "error: $name doesn't match its .sha256 file" >&2; exit 1; }
        gh attestation verify "$WORK/$name" --repo "$REPO" \
            --signer-workflow "$REPO/.github/workflows/build.yml" --source-ref "refs/tags/$TAG" >/dev/null ||
            { echo "error: $name has no valid build-provenance attestation from $REPO build.yml for $TAG" >&2; exit 1; }
        set -- "$@" --archive "$target" "$WORK/$name"
        ARCHIVE_FILES="$ARCHIVE_FILES $name"
    done
    if [ -f "$WORK/xcr-console-macos-arm64.tar.gz" ]; then
        name="xcr-console-macos-arm64.tar.gz"
        [ -f "$WORK/$name.sha256" ] || { echo "error: console release $TAG has no $name.sha256" >&2; exit 1; }
        (cd "$WORK" && sha256sum -c --quiet "$name.sha256") ||
            { echo "error: $name doesn't match its .sha256 file" >&2; exit 1; }
        gh attestation verify "$WORK/$name" --repo "$REPO" \
            --signer-workflow "$REPO/.github/workflows/build.yml" --source-ref "refs/tags/$TAG" >/dev/null ||
            { echo "error: $name has no valid build-provenance attestation from $REPO build.yml for $TAG" >&2; exit 1; }
        set -- "$@" --archive "node-macos-arm64" "$WORK/$name"
        ARCHIVE_FILES="$ARCHIVE_FILES $name"
    fi
    if [ -f "$WORK/xcr-console-$TAG-SHA256SUMS.txt" ]; then
        (cd "$WORK" && sha256sum -c --strict --quiet "xcr-console-$TAG-SHA256SUMS.txt") ||
            { echo "error: console archives do not match xcr-console-$TAG-SHA256SUMS.txt" >&2; exit 1; }
    fi
    if [ -f "$WORK/credits-archives.manifest.unsigned" ]; then
        grep -qx "tag=$TAG" "$WORK/credits-archives.manifest.unsigned" ||
            { echo "error: credits-archives.manifest.unsigned is not for $TAG" >&2; exit 1; }
        grep -qx "channel=$CHANNEL" "$WORK/credits-archives.manifest.unsigned" ||
            { echo "error: credits-archives.manifest.unsigned is not for channel $CHANNEL" >&2; exit 1; }
    fi
    if [ -n "$ATTESTATIONS_DIR" ]; then
        say "Checking builder attestations for $REPO $TAG (quorum $MIN_BUILDERS of $LISTED_BUILDERS)"
        # shellcheck disable=SC2086
        sh "$(dirname "$0")/../contrib/repro/check-builds.sh" "$TAG" --product console --min "$MIN_BUILDERS" $dissent_flags \
            --attestations "$ATTESTATIONS_DIR" --release-files "$WORK"
    elif [ -n "$CONSOLE_REPO_DIR" ]; then
        say "Checking builder attestations from $CONSOLE_REPO_DIR for $TAG (quorum $MIN_BUILDERS of $LISTED_BUILDERS)"
        # shellcheck disable=SC2086
        sh "$(dirname "$0")/../contrib/repro/check-builds.sh" "$TAG" --product console --min "$MIN_BUILDERS" $dissent_flags \
            --repo-dir "$CONSOLE_REPO_DIR" --release-files "$WORK"
    fi
fi

# 2. Approve with the authentication key, or put keyholders' authorisation keys on and publish.
MANIFEST="$WORK/credits-archives.manifest"
authentication_key() {
    "$XCR_CLI" release-authority | sed -n 's/^Authentication key *: //p'
}
if [ -n "$AUTHORISATION_KEYS" ]; then
    [ -n "$POLICY" ] || { echo "error: --authorisation-keys needs --policy <xcrmsig1_...>" >&2; exit 2; }
    [ -n "$MANIFEST_IN" ] || { echo "error: --authorisation-keys needs --manifest <file>" >&2; exit 2; }
    [ -z "$SIGNED" ] || { echo "error: pass the manifest with --manifest" >&2; exit 2; }
    CLASSICAL="$(authentication_key)"
    [ -n "$CLASSICAL" ] || { echo "error: xcr-cli release-authority printed no authentication key" >&2; exit 1; }
    say "Putting the keyholders' authorisation keys on the manifest"
    "$XCR_CLI" release-combine --policy "$POLICY" --pubkey "$CLASSICAL" \
        --signatures "$AUTHORISATION_KEYS" --manifest "$MANIFEST_IN"
    cp "$MANIFEST_IN" "$MANIFEST"
elif [ -n "$SIGNED" ]; then
    cp "$SIGNED" "$MANIFEST"
elif [ -n "$POLICY" ]; then
    out="credits-archives-${PRODUCT}-${TAG}.manifest"
    "$XCR_CLI" release-archives-sign --wallet "$WALLET" --tag "$TAG" --channel "$CHANNEL" \
        --policy "$POLICY" "$@" --out "$out"
    CLASSICAL="$(authentication_key)"
    say "Wrote $out. Your authentication key is on it. Next:"
    echo "    1. Send $out to the keyholders."
    echo "    2. Each one, on their own offline machine:"
    echo "       xcr-cli release-cosign --wallet <their wallet> --policy $POLICY --pubkey $CLASSICAL --manifest $out"
    echo "    3. Each sends you the line starting Authorisation key."
    echo "    4. Publish with those lines:"
    echo "       $0 --product $PRODUCT $TAG --policy $POLICY --manifest $out --authorisation-keys <line,line,line>"
    exit 0
else
    "$XCR_CLI" release-archives-sign --wallet "$WALLET" --tag "$TAG" --channel "$CHANNEL" \
        "$@" --out "$MANIFEST" >/dev/null
fi

# 3. Check it as an installer will: signed by the official authority, every archive.
grep -qx "tag=$TAG" "$MANIFEST" || { echo "error: the manifest is not for $TAG" >&2; exit 1; }
grep -qx "channel=$CHANNEL" "$MANIFEST" || { echo "error: the manifest is not for channel $CHANNEL" >&2; exit 1; }
while [ $# -gt 0 ]; do
    "$XCR_CLI" release-verify "$MANIFEST" "$3" --target "$2"
    shift 3
done

# 4. Publish: credits-archives.manifest and detached <archive>.hybrid-sig on the release,
#    then (when the repository maintains a release-channels branch) update $CHANNEL.manifest.
UPLOAD_ARGS="$MANIFEST"
for archive_name in $ARCHIVE_FILES; do
    sig_file="$WORK/${archive_name}.hybrid-sig"
    cp "$MANIFEST" "$sig_file"
    UPLOAD_ARGS="$UPLOAD_ARGS $sig_file"
done

say "Attaching credits-archives.manifest and .hybrid-sig files to $REPO release $TAG"
# shellcheck disable=SC2086
gh release upload "$TAG" --repo "$REPO" $UPLOAD_ARGS --clobber

if git ls-remote --exit-code --heads "https://github.com/$REPO.git" release-channels >/dev/null 2>&1; then
    say "Publishing it as $CHANNEL.manifest on $REPO's release-channels branch"
    git clone --quiet --depth 1 --branch release-channels "https://github.com/$REPO.git" "$WORK/channels"
    cp "$MANIFEST" "$WORK/channels/$CHANNEL.manifest"
    git -C "$WORK/channels" add "$CHANNEL.manifest"
    git -C "$WORK/channels" commit --quiet -m "$CHANNEL: $TAG"
    git -C "$WORK/channels" push --quiet origin release-channels
else
    say "Note: $REPO has no release-channels branch; immutable release $TAG holds credits-archives.manifest."
fi
say "Done: $TAG ($PRODUCT) is signed and published on $REPO ($CHANNEL)."
