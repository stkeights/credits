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

# Signs and publishes a Credits Desktop release that CI has built.
#
# The binaries are never built on this machine. The steps of a release:
#
#   1. Bump BUILD_NUMBER (`-BumpBuild` does it), commit, and push the tag
#      `desktop-<major>.<minor>.<BUILD_NUMBER>` (e.g. `desktop-0.5.204`).
#   2. `.github/workflows/release.yml` builds the tag for Windows (Authenticode-signed with Azure
#      Artifact Signing) and Linux, attests each file's build provenance, and
#      stages a DRAFT GitHub Release with them, SHA256SUMS.txt and the installers. Nobody is
#      offered a draft.
#   3. This script, run with `-ReleaseTag desktop-X.Y.N -Policy <xcrmsig1_...>` by the holder of
#      the classical release key (`-ClassicalWallet`, default
#      `.local-secrets\release-signing-v2.wallet`), and later with `-Signed <manifest>`:
#        a. downloads the draft's files and checks them against SHA256SUMS.txt and against
#           their build-provenance attestations (built by this repository's release workflow,
#           from this tag), and then that independent builders reproduced them
#           (contrib/repro/Check-Builds.ps1, docs/REPRODUCIBLE_BUILDS.md): at least -MinBuilders
#           (default 0 -> K(N) = min(3, floor((N + 1) / 2))) builders listed in contrib/repro/builders/allowed_signers signed the same
#           SHA256SUMS on the build-attestations branch, the Linux app is byte-for-byte theirs,
#           and the Windows app is too once its Authenticode signature is removed. Nothing is
#           signed otherwise;
#        b. signs ONE `desktop-update.manifest` (`XCR_UPDATE_V1`: classical V1/V2 signatures, and
#           the quantum-safe V3 signature of the release key) with an entry per launch
#           platform: Windows x86-64
#           and Linux x86-64 (macOS is coming soon and not released yet), each with its download address inside
#           the release and its SHA-256 (`xcr-cli release-sign --artifact`), and checks every
#           file against it the way an installed app will (`xcr-cli release-verify --target`).
#           Every platform's app reads this manifest and asks its user to update. Once the release
#           key exists this is two runs: `-Policy` approves with the authentication key and stops;
#           three keyholders each run `xcr-cli release-cosign` on their own offline machine and
#           send one line back; `-Policy` again with `-AuthorisationKeys` those three lines puts
#           them on the manifest and carries on with c. `-Signed` still publishes a manifest that
#           was combined already.
#        c. attaches the manifest to the release and publishes it;
#        d. does not commit an executable or a binaries branch. Pass -ManifestBranch only if a
#           maintainer has deliberately named a branch that should receive the manifest. The
#           default is to skip that step.
#
# -HandoverFromOldKey signs with the retired `.local-secrets\release-signing.wallet` instead. Use
# it exactly once: for the first release that pins a new key, so apps that still trust the old
# key accept it. After that, every release is signed with the new key.
#
# -ProtocolVersion and -RequiredByEpoch go into the manifest's protocol lines, signed under
# `XCR.DESKTOP.UPDATE_MANIFEST.V2` alongside the usual V1 signature, with the same key. Apps show
# "Required before epoch N" next to the update when -RequiredByEpoch is set. Leave both alone for
# an ordinary release: protocol version 1, no required epoch.

param(
    # The release to sign and publish, as tagged: desktop-<major>.<minor>.<BUILD_NUMBER>.
    [ValidatePattern('^(desktop-\d+\.\d+\.\d+)?$')]
    [string]$ReleaseTag = "",
    # Adds one to BUILD_NUMBER and stops, so the bump can be committed and tagged.
    [switch]$BumpBuild,
    [switch]$HandoverFromOldKey,
    [ValidateRange(1, 65535)]
    [int]$ProtocolVersion = 1,
    # Epoch by which this release must be installed. Empty means none.
    [ValidatePattern('^\d*$')]
    [string]$RequiredByEpoch = "",
    [string]$Notes = "Latest Credits Desktop improvements & security updates",
    # The release key's policy text (xcrmsig1_...) from the key ceremony.
    [string]$Policy = "",
    # The three authorisation keys the keyholders sent back, comma-separated. With -Policy, puts
    # them on desktop-update-<tag>.manifest and publishes.
    [string]$AuthorisationKeys = "",
    # A manifest that was already combined: check and publish it.
    [string]$Signed = "",
    # The classical release wallet. Empty means .local-secrets\release-signing-v2.wallet.
    [string]$ClassicalWallet = "",
    # Empty skips committing a manifest branch. There is no binaries branch.
    [string]$ManifestBranch = "",
    # Repositories that carry that branch. xcr-core's copy is the one 0.4.x apps read; keep it
    # until no 0.4.x installs remain.
    [string[]]$ManifestRepos = @("xcr-org/xcr-apps", "xcr-org/xcr-core"),
    # Where the release keys live; defaults to this checkout's .local-secrets.
    [string]$SecretsDir = "",
    # How many agreeing builders are required. 0 (default) computes the fault-tolerant quorum
    # K(N) = min(3, floor((N + 1) / 2)) from contrib/repro/builders/allowed_signers (1->1, 2->1,
    # 3->2, 4->2, 5+->3; xcr-core docs/GOVERNANCE.md §7).
    [ValidateRange(0, 99)]
    [int]$MinBuilders = 0,
    # Explicit emergency fallback lowering the quorum floor to 1 for urgent hotfixes while still
    # requiring >=1 listed builder's local rebuild to match every release file byte-for-byte.
    [switch]$EmergencySingleBuilder,
    # Explicitly exclude a broken or compromised dissenting builder (logged loudly; never counted).
    [string[]]$IgnoreDissent = @(),
    # Optional pinned 40-hex xcr-core commit SHA when no local sibling ../xcr-core checkout exists.
    [ValidatePattern('^([0-9a-f]{40})?$')]
    [string]$CoreRev = ""
)

$ErrorActionPreference = "Stop"
$DesktopRoot = Split-Path -Parent $PSScriptRoot
$WorkspaceRoot = Split-Path -Parent (Split-Path -Parent $DesktopRoot)
Set-Location $WorkspaceRoot
$Repo = "xcr-org/xcr-apps"
$ReleaseWorkflow = "$Repo/.github/workflows/release.yml"

$BuildNumFile = Join-Path $DesktopRoot "BUILD_NUMBER"
if (-not (Test-Path $BuildNumFile)) {
    throw "Missing workspace BUILD_NUMBER file at $BuildNumFile"
}

if ($BumpBuild) {
    $Next = [uint64]([System.IO.File]::ReadAllText($BuildNumFile).Trim()) + 1
    [System.IO.File]::WriteAllText($BuildNumFile, "$Next`n")
    $RawCargo = [System.IO.File]::ReadAllText((Join-Path $WorkspaceRoot "Cargo.toml"))
    $VerMatch = [regex]::Match($RawCargo, 'version\s*=\s*"(\d+\.\d+)(?:\.\d+)?"')
    if (-not $VerMatch.Success) { throw "Couldn't read the version from Cargo.toml" }
    $NextTag = "desktop-$($VerMatch.Groups[1].Value).$Next"
    Write-Host "Bumped BUILD_NUMBER -> $Next. Next:" -ForegroundColor Cyan
    Write-Host "  git commit -am `"chore(release): build $Next`""
    Write-Host "  git push origin main"
    Write-Host "  git tag $NextTag; git push origin $NextTag"
    Write-Host "  (wait for the Release Credits Desktop workflow to stage the draft)"
    Write-Host "  apps\desktop\scripts\publish-desktop-release.ps1 -ReleaseTag $NextTag"
    return
}

if ($ReleaseTag -eq "") { throw "Name the release to sign: -ReleaseTag desktop-X.Y.N (or -BumpBuild to start one)" }
if (-not (Get-Command gh.exe -ErrorAction SilentlyContinue)) {
    throw "The GitHub CLI (gh) is needed to fetch the draft release, check its attestations and publish it: https://cli.github.com"
}

# Runs a native command and stops the script if it fails.
function Invoke-Checked([string]$What, [scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)" }
}

# ---- The tag: which commit, which build, which version string the app reports.
Invoke-Checked "git fetch of tag $ReleaseTag" { & git fetch --quiet origin "refs/tags/${ReleaseTag}:refs/tags/${ReleaseTag}" }
$TagCommit = (& git rev-parse --verify "refs/tags/$ReleaseTag^{commit}").Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $TagCommit -notmatch '^[0-9a-f]{40}$') { throw "Tag $ReleaseTag doesn't exist on origin" }
$TagParts = $ReleaseTag.Substring("desktop-".Length) -split '\.'
$SemVerSeries = "$($TagParts[0]).$($TagParts[1])"
$BuildNum = [uint64]$TagParts[2]
$TaggedBuild = ((& git show "${TagCommit}:apps/desktop/BUILD_NUMBER") -join "").Trim()
if ($LASTEXITCODE -ne 0 -or $TaggedBuild -ne "$BuildNum") {
    throw "Tag $ReleaseTag names build $BuildNum but BUILD_NUMBER at that commit is '$TaggedBuild'"
}
# The same string build.rs compiles into the app: <major>.<minor>.<build>.<first 7 of the commit>.
$FullVersion = "$SemVerSeries.$BuildNum.$($TagCommit.Substring(0, 7))"

if ($SecretsDir -eq "") { $SecretsDir = Join-Path $WorkspaceRoot ".local-secrets" }
$CurrentKeyWallet = if ($ClassicalWallet -ne "") { $ClassicalWallet } else { Join-Path $SecretsDir "release-signing-v2.wallet" }
$OldKeyWallet = Join-Path $SecretsDir "release-signing.wallet"
$SigningWallet = if ($HandoverFromOldKey) { $OldKeyWallet } else { $CurrentKeyWallet }
foreach ($w in @($CurrentKeyWallet, $SigningWallet)) {
    if (-not (Test-Path $w)) { throw "Missing offline release signing key at $w" }
}

# Reads the authentication key (64 hex) and the 66-hex key out of `xcr-cli release-keygen`
# (`Key custodian authentication key`) or `xcr-cli release-authority` (`Release key`).
function Read-ReleaseKeys([string[]]$Lines) {
    $Classical = ""
    $QuantumSafe = ""
    foreach ($Line in $Lines) {
        if ($Line -match '^Authentication key\s*:\s*([0-9a-f]{64})\s*$') { $Classical = $Matches[1] }
        if ($Line -match '^(?:Key custodian authentication key|Core maintainer authentication key|Keyholder authentication key|Release key)\s*:\s*([0-9a-f]{66})\s*$') { $QuantumSafe = $Matches[1] }
    }
    if ($Classical -eq "" -or $QuantumSafe -eq "") { throw "Couldn't read both release keys (is this xcr-cli older than the quantum-safe release authority?)" }
    return @{ Classical = $Classical; QuantumSafe = $QuantumSafe }
}

# ---- a. Fetch what CI built, and check it is what CI built.
$StageDir = Join-Path $WorkspaceRoot "target\release\desktop-publish\$ReleaseTag"
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

# One entry per platform in the signed manifest. Windows is the manifest's primary entry (the
# only one 0.4.x apps read); the others ride on `--artifact`. The manifest format has no entry
# for Linux on ARM, so release.yml doesn't build one. macOS is not a launch platform: when it
# ships, add back the entries macos-aarch64 / macos_aarch64 / Credits-macos-aarch64.app.zip and
# macos-x86_64 / macos_x86_64 / Credits-macos-x86_64.app.zip (built by macos-build.yml).
$Platforms = @(
    @{ Target = "windows-x86_64"; Key = "windows_x86_64"; File = "xcr-desktop-windows-x86_64.exe" },
    @{ Target = "linux-x86_64"; Key = "linux_x86_64"; File = "xcr-desktop-linux-x86_64" }
)
$ReleaseBase = "https://github.com/$Repo/releases/download/$ReleaseTag"
foreach ($P in $Platforms) {
    $P.Path = Join-Path $StageDir $P.File
    $P.Url = "$ReleaseBase/$($P.File)"
}
$Binaries = @($Platforms | ForEach-Object { $_.File })
$PublishedExePath = $Platforms[0].Path
$DownloadUrl = $Platforms[0].Url
# What installed apps accept (crates/xcr-desktop/src/updater.rs): nothing smaller than this, and
# no download larger than MAX_UPDATE_DOWNLOAD_BYTES.
$MinUpdateBytes = 500000
$MaxUpdateBytes = 512MB

Write-Host "Downloading the CI-built files of $ReleaseTag..." -ForegroundColor Cyan
Invoke-Checked "gh release download (has the release workflow finished staging $ReleaseTag?)" {
    & gh.exe release download $ReleaseTag --repo $Repo --dir $StageDir --clobber
}

$Sums = @{}
foreach ($Line in [System.IO.File]::ReadAllLines((Join-Path $StageDir "SHA256SUMS.txt"))) {
    if ($Line -match '^([0-9a-f]{64})\s+\*?(\S+)\s*$') { $Sums[$Matches[2]] = $Matches[1] }
}
foreach ($Name in ($Binaries + @("install-desktop.sh", "install-desktop.ps1"))) {
    $Path = Join-Path $StageDir $Name
    if (-not (Test-Path $Path)) { throw "The release has no $Name" }
    $Actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
    if (-not $Sums.ContainsKey($Name) -or $Sums[$Name] -ne $Actual) {
        throw "SHA-256 of $Name ($Actual) isn't the one in SHA256SUMS.txt ($($Sums[$Name])); refusing to sign"
    }
    # Signed for this repository's release workflow, run for this tag, at the tagged commit.
    Invoke-Checked "Build-provenance check of $Name" {
        & gh.exe attestation verify $Path --repo $Repo --signer-workflow $ReleaseWorkflow --source-ref "refs/tags/$ReleaseTag" --source-digest $TagCommit
    }
}
Write-Host "All files in the updated version match SHA256SUMS.txt and their build-provenance attestations." -ForegroundColor Green

# Listed builders reproduced the apps (docs/REPRODUCIBLE_BUILDS.md); nothing is signed otherwise.
. (Join-Path $DesktopRoot "contrib\repro\Check-Builds.ps1")
$QuorumInfo = Get-XcrBuilderQuorum
$EffectiveMin = if ($MinBuilders -gt 0) { $MinBuilders } elseif ($EmergencySingleBuilder) { 1 } else { $QuorumInfo.Quorum }
if ($EffectiveMin -lt $QuorumInfo.Quorum) {
    if ($EmergencySingleBuilder) {
        Write-Warning "EMERGENCY SINGLE-BUILDER OVERRIDE ACTIVE (normal quorum $($QuorumInfo.Quorum) of $($QuorumInfo.Listed) -> $EffectiveMin); release files must still match at least one listed builder's local rebuild byte-for-byte."
    } else {
        throw "Requires at least $($QuorumInfo.Quorum) agreeing builder(s) out of $($QuorumInfo.Listed) listed in allowed_signers (pass -EmergencySingleBuilder only for an audited emergency hotfix; xcr-core docs/GOVERNANCE.md §7)."
    }
}
Write-Host "Checking that listed builders reproduced $ReleaseTag (quorum $EffectiveMin of $($QuorumInfo.Listed))..." -ForegroundColor Cyan
Assert-ReproducedRelease -Tag $ReleaseTag -ReleaseDir $StageDir -Min $EffectiveMin -IgnoreDissent $IgnoreDissent

# The manifest signs each file's SHA-256, which fixes its exact bytes and so its size. Apps also
# refuse a download outside these bounds, so a file outside them could never be installed.
foreach ($P in $Platforms) {
    $P.Size = (Get-Item -LiteralPath $P.Path).Length
    if ($P.Size -lt $MinUpdateBytes -or $P.Size -gt $MaxUpdateBytes) {
        throw "$($P.File) is $($P.Size) bytes; installed apps only accept $MinUpdateBytes to $MaxUpdateBytes bytes"
    }
    Write-Host ("  {0,-16} {1,-34} {2,12:N0} bytes  sha256 {3}" -f $P.Target, $P.File, $P.Size, $Sums[$P.File])
}

# ---- b. Sign the manifest.
$SiblingCore = if (Test-Path (Join-Path (Split-Path -Parent $WorkspaceRoot) "xcr-core\Cargo.toml")) {
    Join-Path (Split-Path -Parent $WorkspaceRoot) "xcr-core"
} else {
    Join-Path (Split-Path -Parent $WorkspaceRoot) "credit"
}
$CliExe = if (Test-Path (Join-Path $SiblingCore "Cargo.toml")) {
    & cargo build --release --locked --manifest-path (Join-Path $SiblingCore "Cargo.toml") -p xcr-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build xcr-cli in sibling core repo failed" }
    Join-Path $SiblingCore "target\release\xcr-cli.exe"
} else {
    $PinnedCoreRev = $CoreRev
    if ($PinnedCoreRev -eq "" -and (Test-Path (Join-Path $WorkspaceRoot "Cargo.lock"))) {
        $LockRaw = [System.IO.File]::ReadAllText((Join-Path $WorkspaceRoot "Cargo.lock"))
        $CoreMatch = [regex]::Match($LockRaw, 'git\+https://github\.com/xcr-org/xcr-core\.git[^#"]*#([0-9a-f]{40})')
        if ($CoreMatch.Success) { $PinnedCoreRev = $CoreMatch.Groups[1].Value }
    }
    if ($PinnedCoreRev -notmatch '^[0-9a-f]{40}$') {
        throw "No local sibling xcr-core checkout found and no pinned 40-hex xcr-core rev in Cargo.lock; check out sibling ../xcr-core or pass -CoreRev <40-hex-sha> (unpinned branch installs are forbidden)."
    }
    $ToolsDir = Join-Path $WorkspaceRoot "target\release\core-cli"
    & cargo install --locked --root $ToolsDir --git https://github.com/xcr-org/xcr-core.git --rev $PinnedCoreRev xcr-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo install xcr-cli at pinned rev $PinnedCoreRev failed" }
    Join-Path $ToolsDir "bin\xcr-cli.exe"
}

$ManifestPath = Join-Path $StageDir "desktop-update.manifest"

# The release being shipped must pin the current keys, or it could never be updated again. Both
# are pinned in xcr-protocol (`xcr-protocol/crates/messages/xcr-wire-protocol/src/release_wire/authority.rs`),
# which the app and this xcr-cli are built from: the classical key and the quantum-safe key. An
# update is refused unless it is signed with both.
$PinnedKeys = Read-ReleaseKeys (& $CliExe release-authority)
if ($LASTEXITCODE -ne 0) { throw "Couldn't read the pinned release authority" }
$CurrentKeys = Read-ReleaseKeys (& $CliExe release-keygen --wallet $CurrentKeyWallet)
if ($LASTEXITCODE -ne 0) { throw "Couldn't read the current release key" }
if ($CurrentKeys.Classical -ne $PinnedKeys.Classical) {
    throw "xcr-protocol (xcr-protocol/crates/messages/xcr-wire-protocol/src/release_wire/authority.rs) pins classical key $($PinnedKeys.Classical) but release-signing-v2.wallet is $($CurrentKeys.Classical); refusing to ship a build that pins the wrong key"
}
if ($PinnedKeys.QuantumSafe -match '^0[45]0{64}$') {
    throw "xcr-protocol (xcr-protocol/crates/messages/xcr-wire-protocol/src/release_wire/authority.rs) still pins the placeholder quantum-safe key. Pin OFFICIAL_RELEASE_AUTHORITY_KEY_HEX to $($CurrentKeys.QuantumSafe), tag xcr-protocol and xcr-core, and build the release from that tag: an app built with the placeholder could never be updated again."
}
# Installed apps and installers take an update under a pinned launch key (04...) or a k-of-n
# release policy (05...), never an all-zero placeholder or malformed key.
if ($PinnedKeys.QuantumSafe -notmatch '^0[45][0-9a-f]{64}$' -or $PinnedKeys.QuantumSafe -match '^0[45]0{64}$') {
    throw "xcr-protocol (xcr-protocol/crates/messages/xcr-wire-protocol/src/release_wire/authority.rs) pins an invalid quantum-safe release key ($($PinnedKeys.QuantumSafe)). Pin a valid launch (04...) or k-of-n (05...) release key, tag xcr-protocol and xcr-core, and build the release from that tag."
}
if ($AuthorisationKeys -ne "") {
    if ($Policy -eq "" -or $Signed -ne "") {
        throw "Finishing an updated version takes -Policy and -AuthorisationKeys, and not -Signed."
    }
} elseif (($Policy -eq "") -eq ($Signed -eq "")) {
    throw "Run with -Policy <xcrmsig1_...> to approve with your authentication key. When three keyholders have replied, run it again with -Policy and -AuthorisationKeys <line,line,line>."
}
if ($HandoverFromOldKey) {
    Write-Host "Handover release: signed with the old key, pins the new key $($PinnedKeys.Classical)" -ForegroundColor Yellow
}

# release-sign signs the V1 digest and the V2 digest (all fields, protocol lines included) with
# the classical wallet; the policy's members then sign the digest that covers every platform.
$ProtocolArgs = @()
if ($ProtocolVersion -ne 1) { $ProtocolArgs += @("--protocol-version", "$ProtocolVersion") }
if ($RequiredByEpoch -ne "") { $ProtocolArgs += @("--required-by-epoch", $RequiredByEpoch) }
# Every platform other than Windows: `--artifact <target> <url> <file>`.
$ArtifactArgs = @()
foreach ($P in ($Platforms | Select-Object -Skip 1)) { $ArtifactArgs += @("--artifact", $P.Target, $P.Url, $P.Path) }
$ToCosign = Join-Path $WorkspaceRoot "desktop-update-$ReleaseTag.manifest"
if ($AuthorisationKeys -ne "") {
    if (-not (Test-Path -LiteralPath $ToCosign)) {
        throw "No $ToCosign. Approve it first with -Policy, then come back with the three authorisation keys."
    }
    Invoke-Checked "release-combine" {
        & $CliExe release-combine --policy $Policy --pubkey $PinnedKeys.Classical --signatures $AuthorisationKeys --manifest $ToCosign
    }
    $ManifestText = [System.IO.File]::ReadAllText($ToCosign)
} elseif ($Policy -ne "") {
    $ManifestText = (& $CliExe release-sign --wallet $SigningWallet --policy $Policy --bundle $PublishedExePath --param $FullVersion --value $BuildNum --query $DownloadUrl --memo $Notes @ProtocolArgs @ArtifactArgs) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw "release-sign --policy failed" }
    [System.IO.File]::WriteAllText($ToCosign, ($ManifestText.Trim() + "`n"))
    Write-Host ""
    Write-Host "Wrote $ToCosign. Your authentication key is on it. Next:" -ForegroundColor Green
    Write-Host "  1. Send desktop-update-$ReleaseTag.manifest to three keyholders."
    Write-Host "  2. Each one, on their own offline machine:"
    Write-Host "     xcr-cli release-cosign --wallet <their wallet> --policy $Policy --pubkey $($PinnedKeys.Classical) --manifest desktop-update-$ReleaseTag.manifest"
    Write-Host "  3. Each sends you the line starting Authorisation key."
    Write-Host "  4. Publish with those three lines:"
    Write-Host "     apps\desktop\scripts\publish-desktop-release.ps1 -ReleaseTag $ReleaseTag -Policy $Policy -AuthorisationKeys <line,line,line>"
    return
} else {
    $ManifestText = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $Signed))
}
$FormattedManifest = ($ManifestText.Trim() + "`n")

# The manifest must say exactly what was asked for: this build, this binary, this address, and
# signed protocol lines, or the app couldn't warn anyone before an activation.
$ManifestLines = $FormattedManifest -split "`n"
$Needs = @("version=$FullVersion", "build_number=$BuildNum", "protocol_version=$ProtocolVersion")
foreach ($P in $Platforms) { $Needs += @("$($P.Key)_url=$($P.Url)", "$($P.Key)_sha256=$($Sums[$P.File])") }
foreach ($Need in $Needs) {
    if ($ManifestLines -notcontains $Need) { throw "Signed manifest doesn't say $Need" }
}
$EpochLines = @($ManifestLines | Where-Object { $_ -like "required_by_epoch=*" })
$ExpectedEpochLines = if ($RequiredByEpoch -ne "") { @("required_by_epoch=$([uint64]$RequiredByEpoch)") } else { @() }
if (($EpochLines -join ",") -ne ($ExpectedEpochLines -join ",")) {
    throw "Signed manifest's required epoch ($($EpochLines -join ', ')) isn't what was asked for ($RequiredByEpoch)"
}
if (-not ($ManifestLines | Where-Object { $_ -match '^schnorr_sig_v2=[0-9a-f]{128}$' })) {
    throw "Signed manifest has no V2 signature"
}
if (-not ($ManifestLines | Where-Object { $_ -match '^hybrid_sig_v3=[0-9a-f]+$' })) {
    throw "Signed manifest has no quantum-safe V3 signature; apps would refuse it"
}
[System.IO.File]::WriteAllText($ManifestPath, $FormattedManifest)

# Check the manifest and binary exactly as an installed app will: against the pinned release
# authority, classical and quantum-safe signatures both. A handover release is signed with the
# retired wallet for apps that still pin the old classical key and check nothing else, so there
# is no current authority to check it against.
if (-not $HandoverFromOldKey) {
    foreach ($P in $Platforms) {
        & $CliExe release-verify $ManifestPath $P.Path --target $P.Target
        if ($LASTEXITCODE -ne 0) { throw "The signed manifest doesn't verify against the release authority for $($P.Target); refusing to publish it" }
    }
}

# ---- c. Attach the manifest and publish the release. From here on the release is public and
# is what releases/latest points at.
Write-Host "Publishing GitHub Release $ReleaseTag..." -ForegroundColor Cyan
Invoke-Checked "Upload of desktop-update.manifest" { & gh.exe release upload $ReleaseTag $ManifestPath --repo $Repo --clobber }
Invoke-Checked "Publishing the release" { & gh.exe release edit $ReleaseTag --repo $Repo --draft=false --latest }

# An app that reads the manifest next will fetch these addresses, so they have to answer first.
$Probe = Join-Path $StageDir "published-check.bin"
foreach ($P in $Platforms) {
    Invoke-Checked "Download of the published file from $($P.Url)" {
        & curl.exe --proto "=https" --proto-redir "=https" --tlsv1.2 -fsSL --retry 5 --retry-delay 3 --max-time 300 $P.Url -o $Probe
    }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $Probe).Hash.ToLowerInvariant() -ne $Sums[$P.File]) {
        throw "The published file at $($P.Url) isn't the one that was signed; not updating the manifest branch"
    }
    Remove-Item -Force $Probe
}

# ---- d. Point installed apps at it: commit the manifest, and only the manifest, on top of the
# manifest branch. An ordinary commit and an ordinary push: nothing already on the branch is
# removed or rewritten, so an app that read the previous manifest a moment ago still finds the
# file that manifest names.
function Publish-ManifestToBranch([string]$TargetRepo) {
    $Work = Join-Path $StageDir ("branch-" + ($TargetRepo -replace '[^A-Za-z0-9]', '-'))
    if (Test-Path $Work) { Remove-Item -Recurse -Force $Work }
    # The staging clone has none of this repo's settings, so lend it gh's GitHub login. Skip
    # the binaries already on the branch: only the manifest is needed.
    $Cred = @("-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential")
    Invoke-Checked "Clone of $TargetRepo $ManifestBranch" {
        & git @Cred clone --quiet --depth 1 --filter=blob:none --no-checkout --single-branch --branch $ManifestBranch "https://github.com/$TargetRepo.git" $Work
    }
    Invoke-Checked "Sparse checkout in $TargetRepo" { & git -C $Work sparse-checkout set --no-cone "/desktop-update.manifest" }
    Invoke-Checked "Checkout of $ManifestBranch in $TargetRepo" { & git @Cred -C $Work checkout --quiet $ManifestBranch }
    Copy-Item -Force $ManifestPath (Join-Path $Work "desktop-update.manifest")
    Invoke-Checked "git add in $TargetRepo" { & git -C $Work add --sparse "desktop-update.manifest" }
    & git -C $Work diff --cached --quiet
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  $TargetRepo $ManifestBranch already has this manifest"
    } else {
        Invoke-Checked "Commit in $TargetRepo" {
            & git -C $Work -c user.name="Sam Keightley" -c user.email="288668458+OctoKeights@users.noreply.github.com" commit --quiet -m "release(desktop): signed manifest for Credits Desktop $FullVersion"
        }
        Invoke-Checked "Push to $TargetRepo $ManifestBranch" { & git @Cred -C $Work push --quiet origin "HEAD:refs/heads/$ManifestBranch" }
        Write-Host "  $TargetRepo $ManifestBranch now serves $FullVersion"
    }
    Remove-Item -Recurse -Force $Work
}

if ($ManifestBranch -ne "") {
    Write-Host "Publishing the signed manifest to the $ManifestBranch branch..." -ForegroundColor Cyan
    foreach ($TargetRepo in $ManifestRepos) { Publish-ManifestToBranch $TargetRepo }
}

Write-Host ""
Write-Host "================================================================" -ForegroundColor Green
Write-Host "  Signed Credits Desktop Release Published ($FullVersion)!" -ForegroundColor Green
Write-Host "  Release      : https://github.com/$Repo/releases/tag/$ReleaseTag"
Write-Host "  Manifest     : $ManifestPath"
foreach ($P in $Platforms) { Write-Host ("  {0,-13}: {1}" -f $P.Target, $P.Url) }
Write-Host "  Protocol     : $ProtocolVersion$(if ($RequiredByEpoch -ne '') { ", required before epoch $RequiredByEpoch" } else { '' })"
Write-Host "================================================================" -ForegroundColor Green
