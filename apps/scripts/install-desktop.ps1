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

# 1-Click Installer for Credits Desktop (Wallet & Automatic Background Miner)
# Puts `xcr-desktop.exe` into `%LOCALAPPDATA%\Programs\Credits` and creates Desktop & Start Menu
# shortcuts (with optional Start-on-Login).
#
# Every release also carries the command line tool `xcr-cli.exe`, built from the same xcr-core as
# the app. The app puts it beside itself (`xcr-desktop.exe --install-cli`), this installer adds
# that folder to your user PATH, and app updates keep the tool up to date.
#
# Where the binary comes from:
#
# - A named release (`-ReleaseTag desktop-X.Y.N`, `$env:XCR_DESKTOP_TAG`, or the tag written into
#   the copy of this script published with each release). Downloaded over HTTPS from
#   https://github.com/xcr-org/xcr-desktop/releases/download/<tag>/ and installed only if its
#   SHA-256 matches both `SHA256SUMS.txt` and the signed `desktop-update.manifest` of that
#   release. Where `xcr-cli` is installed, the manifest's release-authority signatures (classical
#   and quantum-safe) are checked; where the GitHub CLI is signed in, so is the binary's
#   build-provenance attestation. Never "the latest": the tag is always named.
#
#       irm https://github.com/xcr-org/xcr-desktop/releases/download/<tag>/install-desktop.ps1 | iex
#
# - Or, with no tag and run from a checkout of this repository, your own build of the sources
#   (`cargo build --release --locked -p xcr-desktop`).

param(
    [switch]$AutoStartOnLogin,
    [ValidatePattern('^(desktop-\d+\.\d+\.\d+)?$')]
    [string]$ReleaseTag = "",
    # Refuse to install unless the build-provenance attestation was checked.
    [switch]$RequireAttestation
)

$ErrorActionPreference = "Stop"

# Set by .github/workflows/release.yml in the copy attached to a release. Leave empty here.
$PinnedTag = ""

$Repo = "xcr-org/xcr-desktop"
$ExeAsset = "xcr-desktop-windows-x86_64.exe"

if ($ReleaseTag -eq "" -and $env:XCR_DESKTOP_TAG) { $ReleaseTag = $env:XCR_DESKTOP_TAG }
if ($ReleaseTag -eq "") { $ReleaseTag = $PinnedTag }
if ($ReleaseTag -ne "" -and $ReleaseTag -notmatch '^desktop-\d+\.\d+\.\d+$') {
    throw "'$ReleaseTag' is not a Credits Desktop release tag (desktop-X.Y.N)"
}

$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\Credits"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$DownloadDir = $null
if ($ReleaseTag -ne "") {
    if (-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
        throw "Release binaries are built for 64-bit x86 Windows. Build from source instead: cargo build --release --locked -p xcr-desktop"
    }
    $BaseUrl = "https://github.com/$Repo/releases/download/$ReleaseTag"
    $DownloadDir = Join-Path ([System.IO.Path]::GetTempPath()) ("xcr-desktop-install-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $DownloadDir | Out-Null
    $BuiltExe = Join-Path $DownloadDir $ExeAsset
    $SumsPath = Join-Path $DownloadDir "SHA256SUMS.txt"
    $ManifestPath = Join-Path $DownloadDir "desktop-update.manifest"

    Write-Host "Downloading Credits Desktop $ReleaseTag..." -ForegroundColor Cyan
    foreach ($Pair in @(@($ExeAsset, $BuiltExe), @("SHA256SUMS.txt", $SumsPath), @("desktop-update.manifest", $ManifestPath))) {
        & curl.exe --proto "=https" --proto-redir "=https" --tlsv1.2 -fsSL --max-time 300 "$BaseUrl/$($Pair[0])" -o $Pair[1]
        if ($LASTEXITCODE -ne 0) { throw "Couldn't download $($Pair[0]) for $ReleaseTag from $BaseUrl" }
    }

    $Actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $BuiltExe).Hash.ToLowerInvariant()

    # 1. The release's checksum list.
    $Expected = ""
    foreach ($Line in [System.IO.File]::ReadAllLines($SumsPath)) {
        if ($Line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$' -and $Matches[2].Trim() -eq $ExeAsset) { $Expected = $Matches[1].ToLowerInvariant() }
    }
    if ($Expected -eq "") { throw "$ExeAsset has no SHA-256 in SHA256SUMS.txt for $ReleaseTag" }
    if ($Actual -ne $Expected) { throw "SECURITY ALERT: SHA-256 mismatch for $ExeAsset (SHA256SUMS.txt says $Expected, got $Actual); nothing was installed" }

    # 2. The signed manifest names the same binary: the same digest, and the same build as the tag.
    $ManifestLines = [System.IO.File]::ReadAllLines($ManifestPath)
    $ManifestSha = ""
    $ManifestBuild = ""
    foreach ($Line in $ManifestLines) {
        if ($Line -match '^windows_x86_64_sha256=([0-9a-f]{64})\s*$') { $ManifestSha = $Matches[1] }
        if ($Line -match '^build_number=(\d+)\s*$') { $ManifestBuild = $Matches[1] }
    }
    if ($ManifestSha -ne $Actual) { throw "SECURITY ALERT: desktop-update.manifest signs $ManifestSha but $ExeAsset is $Actual; nothing was installed" }
    if ($ManifestBuild -ne ($ReleaseTag -split '\.')[-1]) { throw "SECURITY ALERT: desktop-update.manifest is for build $ManifestBuild, not $ReleaseTag; nothing was installed" }
    Write-Host "SHA-256 matches SHA256SUMS.txt and the release manifest: $Actual"

    # 3. The release authority's signatures on that manifest (classical and quantum-safe), against
    #    the keys compiled into xcr-cli: the one an earlier install put beside the app, else one on
    #    PATH. The installed app checks the same on every update.
    $CliPath = Join-Path $InstallDir "xcr-cli.exe"
    if (-not (Test-Path -LiteralPath $CliPath)) {
        $CliPath = (Get-Command xcr-cli.exe -ErrorAction SilentlyContinue).Source
    }
    if ($CliPath) {
        & $CliPath release-verify $ManifestPath $BuiltExe
        if ($LASTEXITCODE -ne 0) { throw "SECURITY ALERT: desktop-update.manifest isn't signed by the release authority; nothing was installed" }
        Write-Host "Release authority signatures verified."
    } else {
        Write-Host "Release authority signatures not checked (xcr-cli isn't installed). To check them yourself:"
        Write-Host "  xcr-cli release-verify desktop-update.manifest $ExeAsset"
    }

    # 4. Build provenance: this repository's release workflow built this file from the tag.
    $Attested = $false
    if (Get-Command gh.exe -ErrorAction SilentlyContinue) {
        $PrevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & gh.exe auth status *> $null
        $SignedIn = ($LASTEXITCODE -eq 0)
        if ($SignedIn) {
            & gh.exe attestation verify $BuiltExe --repo $Repo --signer-workflow "$Repo/.github/workflows/release.yml" *> $null
            $AttestCode = $LASTEXITCODE
        }
        $ErrorActionPreference = $PrevEap
        if ($SignedIn) {
            if ($AttestCode -ne 0) { throw "SECURITY ALERT: $ExeAsset has no valid build-provenance attestation from $Repo; nothing was installed" }
            $Attested = $true
            Write-Host "Build provenance verified: built by $Repo's release workflow."
        }
    }
    if (-not $Attested) {
        if ($RequireAttestation) { throw "-RequireAttestation was given but the attestation couldn't be checked: install the GitHub CLI (https://cli.github.com) and run 'gh auth login'" }
        Write-Host "Build provenance not checked (needs the GitHub CLI, signed in). To check it yourself:"
        Write-Host "  gh attestation verify $ExeAsset --repo $Repo"
    }
} else {
    if (-not $PSScriptRoot) {
        throw "No release named. Run the installer published with a release (https://github.com/$Repo/releases), or set `$env:XCR_DESKTOP_TAG = 'desktop-X.Y.N' first."
    }
    $RepoRoot = Split-Path -Parent $PSScriptRoot
    if (-not (Test-Path (Join-Path $RepoRoot "Cargo.toml"))) {
        throw "No release named and $RepoRoot isn't a checkout of xcr-desktop. Pass -ReleaseTag desktop-X.Y.N."
    }
    $BuiltExe = Join-Path $RepoRoot "target\release\xcr-desktop.exe"
    if (-not (Test-Path $BuiltExe)) {
        Write-Host "Building Credits Desktop native application..." -ForegroundColor Cyan
        Push-Location $RepoRoot
        try {
            & cargo build --release --locked -p xcr-desktop
            if ($LASTEXITCODE -ne 0) { throw "cargo build -p xcr-desktop failed" }
        } finally {
            Pop-Location
        }
    }
}

$TargetExe = Join-Path $InstallDir "xcr-desktop.exe"
Get-ChildItem -Path $InstallDir -Filter "*desktop*.old" -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-Item -Force $_.FullName -ErrorAction SilentlyContinue
}
if (Test-Path $TargetExe) {
    try {
        Copy-Item -Force $BuiltExe $TargetExe -ErrorAction Stop
    } catch {
        # Windows allows renaming an in-use executable on NTFS using a unique timestamped `.old`:
        $UniqueOld = Join-Path $InstallDir "xcr-desktop.exe.$((Get-Date).Ticks).old"
        Move-Item -Force $TargetExe $UniqueOld
        Copy-Item -Force $BuiltExe $TargetExe
    }
} else {
    Copy-Item -Force $BuiltExe $TargetExe
}
if ($DownloadDir) { Remove-Item -Recurse -Force $DownloadDir -ErrorAction SilentlyContinue }

# The command line tool: the app writes the copy it carries beside itself. It is a windowed app,
# so Start-Process waits for it and reads its exit code.
$CliExe = Join-Path $InstallDir "xcr-cli.exe"
$CliRun = Start-Process -FilePath $TargetExe -ArgumentList "--install-cli" -Wait -PassThru -WindowStyle Hidden
switch ($CliRun.ExitCode) {
    0 { $CliNote = $CliExe }
    2 { $CliNote = "left the existing $CliExe as it is (run 'xcr-desktop.exe --install-cli --replace' to replace it)" }
    3 { $CliNote = "not in this build (release builds carry it)" }
    default { $CliNote = "not installed (exit code $($CliRun.ExitCode)); run '$TargetExe --install-cli' to add it" }
}

# Put the app's folder on the user PATH, so `xcr-cli` works in any new terminal. The registry
# value is read and written unexpanded, so entries such as %USERPROFILE%\bin stay as they are.
$EnvKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
try {
    $UserPath = [string]$EnvKey.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $Entries = @($UserPath -split ';' | Where-Object { $_ -ne "" })
    $OnPath = $Entries | Where-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') -ieq $InstallDir.TrimEnd('\') }
    if (-not $OnPath) {
        $EnvKey.SetValue("Path", (($Entries + $InstallDir) -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
        # Setting any user variable through .NET tells open programs (Explorer, and so new
        # terminals) that the environment changed; this one is set and removed straight away.
        [Environment]::SetEnvironmentVariable("CREDITS_INSTALLER_REFRESH", "1", "User")
        [Environment]::SetEnvironmentVariable("CREDITS_INSTALLER_REFRESH", $null, "User")
        $PathNote = "added $InstallDir to your PATH (open a new terminal to use xcr-cli)"
    } else {
        $PathNote = "$InstallDir is on your PATH"
    }
} finally {
    $EnvKey.Close()
}
if (-not (($env:Path -split ';') -contains $InstallDir)) { $env:Path = "$env:Path;$InstallDir" }

$WshShell = New-Object -ComObject WScript.Shell

# 1. Desktop Shortcut
$DesktopPath = [Environment]::GetFolderPath("Desktop")
$DesktopLnk = $WshShell.CreateShortcut((Join-Path $DesktopPath "Credits Wallet & Miner.lnk"))
$DesktopLnk.TargetPath = $TargetExe
$DesktopLnk.WorkingDirectory = $InstallDir
$DesktopLnk.Description = "Credits (XCR) - Wallet & Automatic Background Earner"
$DesktopLnk.Save()

# 2. Start Menu Shortcut
$StartMenuDir = Join-Path ([Environment]::GetFolderPath("StartMenu")) "Programs\Credits"
New-Item -ItemType Directory -Force -Path $StartMenuDir | Out-Null
$StartLnk = $WshShell.CreateShortcut((Join-Path $StartMenuDir "Credits Wallet & Miner.lnk"))
$StartLnk.TargetPath = $TargetExe
$StartLnk.WorkingDirectory = $InstallDir
$StartLnk.Description = "Credits (XCR) - Wallet & Automatic Background Earner"
$StartLnk.Save()

if ($AutoStartOnLogin) {
    $StartupDir = [Environment]::GetFolderPath("Startup")
    $StartupLnk = $WshShell.CreateShortcut((Join-Path $StartupDir "Credits Wallet & Miner.lnk"))
    $StartupLnk.TargetPath = $TargetExe
    $StartupLnk.WorkingDirectory = $InstallDir
    $StartupLnk.Save()
}

Write-Host ""
Write-Host "================================================================" -ForegroundColor Green
Write-Host "  Credits Desktop Installed Successfully!" -ForegroundColor Green
Write-Host "  App Binary : $TargetExe"
Write-Host "  xcr-cli    : $CliNote"
Write-Host "  PATH       : $PathNote"
if ($ReleaseTag -ne "") { Write-Host "  Release    : $ReleaseTag" }
Write-Host "  Shortcut   : Desktop -> 'Credits Wallet & Miner'"
Write-Host "================================================================" -ForegroundColor Green
