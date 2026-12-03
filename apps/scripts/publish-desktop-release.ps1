# SPDX-License-Identifier: Apache-2.0

# 1-Command Signed Release Publisher for Credits Desktop
# Uses dot-separated artifact versioning (`<major>.<minor>.<build>.<short_sha>`, e.g. `0.4.113.fe2b71f`),
# builds `xcr-desktop.exe`, signs `desktop-update.manifest` (`XCR_UPDATE_V1`) using your
# private offline `.local-secrets\release-signing-v2.wallet`, updates your local install, and
# publishes both assets to the HTTPS distribution branch (`desktop-binaries`) and GitHub Releases.
#
# -HandoverFromOldKey signs with the retired `.local-secrets\release-signing.wallet` instead. Use
# it exactly once: for the first release that pins the new key, so apps that still trust the old
# key accept it. After that, every release is signed with the new key.
#
# -ProtocolVersion and -RequiredByEpoch go into the manifest's protocol lines, signed under
# `XCR.DESKTOP.UPDATE_MANIFEST.V2` alongside the usual V1 signature, with the same key. Apps show
# "Required before epoch N" next to the update when -RequiredByEpoch is set. Leave both alone for
# an ordinary release: protocol version 1, no required epoch.

param(
    [switch]$BumpBuild,
    [switch]$SignGitHubRelease,
    [switch]$HandoverFromOldKey,
    [ValidateRange(1, 65535)]
    [int]$ProtocolVersion = 1,
    # Epoch by which this release must be installed. Empty means none.
    [ValidatePattern('^\d*$')]
    [string]$RequiredByEpoch = "",
    [string]$Notes = "Latest Credits Desktop improvements & security updates",
    [string]$ReleaseTag = "v0.4.0-testnet",
    [string]$BinaryDistBranch = "desktop-binaries",
    # Where the release keys live; defaults to this checkout's .local-secrets.
    [string]$SecretsDir = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$CargoToml = Join-Path $RepoRoot "Cargo.toml"
$RawCargo = [System.IO.File]::ReadAllText($CargoToml)
$VerMatch = [regex]::Match($RawCargo, 'version\s*=\s*"(\d+\.\d+)(?:\.\d+)?"')
$SemVerSeries = if ($VerMatch.Success) { $VerMatch.Groups[1].Value } else { "0.4" }

$BuildNumFile = Join-Path $RepoRoot "BUILD_NUMBER"
if (-not (Test-Path $BuildNumFile)) {
    throw "Missing workspace BUILD_NUMBER file at $BuildNumFile"
}
$BuildNum = [uint64]([System.IO.File]::ReadAllText($BuildNumFile).Trim())
if ($BumpBuild -and -not $SignGitHubRelease) {
    $BuildNum = $BuildNum + 1
    [System.IO.File]::WriteAllText($BuildNumFile, "$BuildNum`n")
    Write-Host "Bumped BUILD_NUMBER -> $BuildNum (commit before releasing so HEAD SHA matches exact source)" -ForegroundColor Cyan
}

$ShortSha = (& git rev-parse --short=7 HEAD).Trim().ToLowerInvariant()
$FullVersion = "$SemVerSeries.$BuildNum.$ShortSha"

if ($SecretsDir -eq "") { $SecretsDir = Join-Path $RepoRoot ".local-secrets" }
$CurrentKeyWallet = Join-Path $SecretsDir "release-signing-v2.wallet"
$OldKeyWallet = Join-Path $SecretsDir "release-signing.wallet"
$SigningWallet = if ($HandoverFromOldKey) { $OldKeyWallet } else { $CurrentKeyWallet }
foreach ($w in @($CurrentKeyWallet, $SigningWallet)) {
    if (-not (Test-Path $w)) { throw "Missing offline release signing key at $w" }
}

# Reads the two release keys out of `xcr-cli release-keygen` / `xcr-cli release-authority`:
# the classical key (64 hex) and the quantum-safe key (66 hex).
function Read-ReleaseKeys([string[]]$Lines) {
    $Classical = ""
    $QuantumSafe = ""
    foreach ($Line in $Lines) {
        if ($Line -match '^Release Signing PubKey\s*:\s*([0-9a-f]{64})\s*$') { $Classical = $Matches[1] }
        if ($Line -match '^Quantum-Safe Key\s*:\s*([0-9a-f]{66})\s*$') { $QuantumSafe = $Matches[1] }
    }
    if ($Classical -eq "" -or $QuantumSafe -eq "") { throw "Couldn't read both release keys (is this xcr-cli older than the quantum-safe release authority?)" }
    return @{ Classical = $Classical; QuantumSafe = $QuantumSafe }
}

$StageDir = Join-Path $RepoRoot "target\release\desktop-publish"
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

$PublishedExeName = "xcr-desktop-windows-x86_64.exe"
$PublishedExePath = Join-Path $StageDir $PublishedExeName
$DownloadUrl = if ($SignGitHubRelease) {
    "https://github.com/xcr-org/xcr-desktop/releases/download/$ReleaseTag/$PublishedExeName"
} else {
    "https://raw.githubusercontent.com/xcr-org/xcr-desktop/$BinaryDistBranch/$PublishedExeName"
}

$SiblingCore = if (Test-Path (Join-Path (Split-Path -Parent $RepoRoot) "xcr-core\Cargo.toml")) {
    Join-Path (Split-Path -Parent $RepoRoot) "xcr-core"
} else {
    Join-Path (Split-Path -Parent $RepoRoot) "credit"
}
$CliExe = if (Test-Path (Join-Path $SiblingCore "Cargo.toml")) {
    & cargo build --release --manifest-path (Join-Path $SiblingCore "Cargo.toml") -p xcr-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build xcr-cli in sibling core repo failed" }
    Join-Path $SiblingCore "target\release\xcr-cli.exe"
} elseif (Get-Command xcr-cli.exe -ErrorAction SilentlyContinue) {
    (Get-Command xcr-cli.exe).Source
} else {
    $ToolsDir = Join-Path $RepoRoot "target\release\core-cli"
    & cargo install --root $ToolsDir --git https://github.com/xcr-org/xcr-core.git xcr-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo install xcr-cli failed" }
    Join-Path $ToolsDir "bin\xcr-cli.exe"
}

if ($SignGitHubRelease) {
    Write-Host "Downloading CI-built release binary from $DownloadUrl ..." -ForegroundColor Cyan
    & curl.exe -fsSL --max-time 120 $DownloadUrl -o $PublishedExePath
    if ($LASTEXITCODE -ne 0) { throw "Failed to download $DownloadUrl (wait for GitHub Actions release workflow to finish)" }
} else {
    Write-Host "Building release binary xcr-desktop ($FullVersion)..." -ForegroundColor Cyan
    & cargo build --release -p xcr-desktop
    if ($LASTEXITCODE -ne 0) { throw "cargo build xcr-desktop failed" }
    $BuiltDesktop = Join-Path $RepoRoot "target\release\xcr-desktop.exe"
    Copy-Item -Force $BuiltDesktop $PublishedExePath
}

$ManifestPath = Join-Path $StageDir "desktop-update.manifest"

# The release being shipped must pin the current keys, or it could never be updated again. Both
# are pinned in xcr-core (`crates/xcr-sdk/src/release_authority.rs`), which the app and this
# xcr-cli are built from: the classical key and the quantum-safe key. An update is refused unless
# it is signed with both.
$PinnedKeys = Read-ReleaseKeys (& $CliExe release-authority)
if ($LASTEXITCODE -ne 0) { throw "Couldn't read the pinned release authority" }
$CurrentKeys = Read-ReleaseKeys (& $CliExe release-keygen --wallet $CurrentKeyWallet)
if ($LASTEXITCODE -ne 0) { throw "Couldn't read the current release key" }
if ($CurrentKeys.Classical -ne $PinnedKeys.Classical) {
    throw "xcr-core pins classical key $($PinnedKeys.Classical) but release-signing-v2.wallet is $($CurrentKeys.Classical); refusing to ship a build that pins the wrong key"
}
if ($PinnedKeys.QuantumSafe.StartsWith("04") -and $CurrentKeys.QuantumSafe -ne $PinnedKeys.QuantumSafe) {
    throw "xcr-core pins quantum-safe key $($PinnedKeys.QuantumSafe) but release-signing-v2.wallet is $($CurrentKeys.QuantumSafe); refusing to ship a build that pins the wrong key"
}
if ($PinnedKeys.QuantumSafe.StartsWith("05")) {
    throw "xcr-core pins a k-of-n release policy. Sign with `xcr-cli release-sign --policy`, then `release-cosign` by k members and `release-combine`, and publish that manifest; this script signs as a single signer."
}
if ($HandoverFromOldKey) {
    Write-Host "Handover release: signed with the old key, pins the new key $($PinnedKeys.Classical)" -ForegroundColor Yellow
}

# release-sign signs the V1 digest and the V2 digest (all fields, protocol lines included) with
# the same wallet. The defaults need no flags; anything else is passed through.
$ProtocolArgs = @()
if ($ProtocolVersion -ne 1) { $ProtocolArgs += @("--protocol-version", "$ProtocolVersion") }
if ($RequiredByEpoch -ne "") { $ProtocolArgs += @("--required-by-epoch", $RequiredByEpoch) }
$ManifestText = (& $CliExe release-sign --wallet $SigningWallet --bundle $PublishedExePath --param $FullVersion --value $BuildNum --query $DownloadUrl --memo $Notes @ProtocolArgs) -join "`n"
if ($LASTEXITCODE -ne 0) {
    if ($ProtocolArgs.Count -gt 0) { throw "release-sign failed (does this xcr-cli take --protocol-version / --required-by-epoch?)" }
    throw "release-sign failed"
}
$FormattedManifest = ($ManifestText.Trim() + "`n")

# Every release must carry signed protocol lines matching what was asked for, or the app
# couldn't warn anyone before an activation.
$ManifestLines = $FormattedManifest -split "`n"
if ($ManifestLines -notcontains "protocol_version=$ProtocolVersion") {
    throw "Signed manifest doesn't say protocol_version=$ProtocolVersion"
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
    & $CliExe release-verify $ManifestPath $PublishedExePath
}
if ((-not $HandoverFromOldKey) -and $LASTEXITCODE -ne 0) { throw "The signed manifest doesn't verify against the release authority; refusing to publish it" }

if (-not $SignGitHubRelease) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "install-desktop.ps1")
    if ($BinaryDistBranch -ne "") {
        Write-Host "Publishing signed binary & manifest ($FullVersion) to HTTPS distribution branch ($BinaryDistBranch)..." -ForegroundColor Cyan
        $RemoteUrl = (& git remote get-url origin).Trim()
        $RepoSshCmd = (& git config --get core.sshCommand)
        $StageGitDir = Join-Path $StageDir ".git"
        if (Test-Path $StageGitDir) { Remove-Item -Recurse -Force $StageGitDir }
        $env:GIT_AUTHOR_NAME = "Sam Keightley"
        $env:GIT_AUTHOR_EMAIL = "288668458+OctoKeights@users.noreply.github.com"
        $env:GIT_COMMITTER_NAME = "Sam Keightley"
        $env:GIT_COMMITTER_EMAIL = "288668458+OctoKeights@users.noreply.github.com"
        $env:TZ = "UTC0"
        $ts = [DateTimeOffset]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss+00:00")
        $env:GIT_AUTHOR_DATE = $ts
        $env:GIT_COMMITTER_DATE = $ts
        $LegacyAlias = "credit-desktop-windows-x86_64.exe"
        Copy-Item -Force $PublishedExePath (Join-Path $StageDir $LegacyAlias)
        & git -C $StageDir init -b $BinaryDistBranch | Out-Null
        if ($RepoSshCmd) { & git -C $StageDir config core.sshCommand $RepoSshCmd }
        & git -C $StageDir add $PublishedExeName $LegacyAlias "desktop-update.manifest"
        & git -C $StageDir commit -m "release(desktop): signed Credits Desktop $FullVersion" | Out-Null
        # The staging repo has none of this repo's settings, so lend it gh's GitHub login when there is one.
        $CredArgs = if (Get-Command gh.exe -ErrorAction SilentlyContinue) { @("-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential") } else { @() }
        & git @CredArgs --git-dir=$StageGitDir push -f $RemoteUrl "HEAD:refs/heads/$BinaryDistBranch"
        # Mirror manifest & binary to xcr-org/xcr-core desktop-binaries so pre-split Desktop installs auto-update seamlessly via GitHub redirect:
        & git @CredArgs --git-dir=$StageGitDir push -f "https://github.com/xcr-org/xcr-core.git" "HEAD:refs/heads/$BinaryDistBranch"
        Remove-Item -Recurse -Force $StageGitDir
    }
}

if ((-not $SignGitHubRelease) -and (Get-Command gh.exe -ErrorAction SilentlyContinue)) {
    Write-Host "Uploading signed Desktop binary & manifest to GitHub Release $ReleaseTag..." -ForegroundColor Cyan
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & gh.exe release view $ReleaseTag *>$null
    $relExists = ($LASTEXITCODE -eq 0)
    if (-not $relExists) {
        & gh.exe release create $ReleaseTag --title "Credits (XCR) $ReleaseTag" --notes $Notes $PublishedExePath $ManifestPath
    } else {
        & gh.exe release upload $ReleaseTag $PublishedExePath $ManifestPath --clobber
    }
    $ghCode = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($ghCode -ne 0) {
        Write-Warning "gh release upload skipped ($ghCode) - HTTPS CDN branch ($BinaryDistBranch) is live"
    }
}

Write-Host ""
Write-Host "================================================================" -ForegroundColor Green
Write-Host "  Signed Credits Desktop Release Ready ($FullVersion)!" -ForegroundColor Green
Write-Host "  Manifest     : $ManifestPath"
Write-Host "  Staged Binary: $PublishedExePath"
Write-Host "  Download URL : $DownloadUrl"
Write-Host "  Protocol     : $ProtocolVersion$(if ($RequiredByEpoch -ne '') { ", required before epoch $RequiredByEpoch" } else { '' })"
Write-Host "================================================================" -ForegroundColor Green
