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
## :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 ##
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

# POST-LAUNCH CHANGE IMPACT [UPGRADE-ABI-FROZEN]
# Pinned release authority keys and xcr-release-verify tag/SHA-256 hash form the bootstrap trust
# anchor for published installers; keep in lockstep with signed release manifests and key rotation
# rules. See stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md.

# 1-Click Installer for Credits Desktop (Wallet & Automatic Background Earner)
# Puts `xcr-desktop.exe` into `%LOCALAPPDATA%\Programs\Credits` and creates Desktop & Start Menu
# shortcuts (with optional Start-on-Login).
#
# Every release also carries the command line tool `xcr-cli.exe`, built from the same xcr-core as
# the app. The app puts it beside itself (`xcr-desktop.exe --install-cli`), this installer adds
# that folder to your user PATH, and app updates keep the tool up to date.
#
# Where the binary comes from:
#
# - A named updated version (`-ReleaseTag desktop-X.Y.N`, `$env:XCR_DESKTOP_TAG`, or the tag written into
#   the copy of this script published with each updated version). Downloaded over HTTPS from
#   https://github.com/stkeights/credits/releases/download/<tag>/ and installed only if the
#   updated version's `desktop-update.manifest` is signed with the authentication key and the release key this script pins (a
#   k-of-n release policy: Credits Desktop is one build for every network, so it takes the
#   Mainnet rule), is for this tag, and signs the download's SHA-256. `xcr-release-verify.exe`, a
#   small program from an updated version of xcr-core that this script downloads and checks against the
#   SHA-256 it pins, makes that check. There is no fallback to an unsigned checksum: an
#   installer that doesn't pin a k-of-n authority and a verifier installs nothing. Where the
#   GitHub CLI is signed in, the binary's build-provenance attestation is checked too. Never
#   "the latest": the tag is always named.
#
#       irm https://github.com/stkeights/credits/releases/download/<tag>/install-desktop.ps1 | iex
#
# - Or, with no tag and run from a checkout of this repository, your own build of the sources
#   (`cargo build --release --locked -p xcr-desktop`).
#
# Payment links: the installer registers the `xcr` URL protocol for you alone
# (HKCU\Software\Classes\xcr, no administrator rights), so `xcr:` links (the website's "Open in
# Credits", links in emails and chats) start `"xcr-desktop.exe" "<link>"`, and the app hands the
# link to its open window. `-NoLinks` leaves links to whatever opens them now, and removes the
# registration an earlier install made.
#
# Uninstall: run a downloaded copy with `-Uninstall`. It removes what the installer added (the
# app and xcr-cli in %LOCALAPPDATA%\Programs\Credits, the shortcuts, the PATH entry and the
# `xcr` link registration) and never your wallet, which stays in %APPDATA%\Credits.

param(
    [switch]$AutoStartOnLogin,
    [ValidatePattern('^(?-i)(desktop-\d+\.\d+\.\d+)?$')]
    [string]$ReleaseTag = "",
    # Refuse to install unless the build-provenance attestation was checked.
    [switch]$RequireAttestation,
    # Don't open xcr: payment links with Credits (and remove an earlier install's registration).
    [switch]$NoLinks,
    # Remove Credits Desktop (not your wallet) instead of installing it.
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

# Set by .github/workflows/release.yml in the copy attached to a release. Leave empty here.
$PinnedTag = ""

# The release authority: the keys every Credits Desktop build pins (xcr-core,
# crates/xcr-release/src/release_authority.rs, set by the key ceremony in its
# docs/KEY_CEREMONY.md). A test keeps these equal to the keys the app is built with.
$ReleaseClassicalKey = "e040606c01755a9c7c80ea9ef958cb1a3b7ca4814ef84eba14f2545cf357caf0"
$ReleaseAuthorityKey = "047607a9f259aea2fb71c55a7bced469bc9e5cb5b6652e9126d7b39fea3c7cbc35"
# xcr-release-verify.exe: the xcr-core release it is downloaded from and its SHA-256.
$VerifierTag = ""
$VerifierSha256 = ""

$Repo = "stkeights/credits"
$ExeAsset = "xcr-desktop-windows-x86_64.exe"

if ($ReleaseTag -eq "" -and $env:XCR_DESKTOP_TAG) { $ReleaseTag = $env:XCR_DESKTOP_TAG }
if ($ReleaseTag -eq "") { $ReleaseTag = $PinnedTag }
if ($ReleaseTag -ne "" -and $ReleaseTag -cnotmatch '^desktop-\d+\.\d+\.\d+$') {
    throw "'$ReleaseTag' is not a Credits Desktop release tag (desktop-X.Y.N)"
}

$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\Credits"
$TargetExe = Join-Path $InstallDir "xcr-desktop.exe"
$ShortcutName = "Credits.lnk"
$LegacyShortcutName = "Credits Wallet & Miner.lnk"

# The `xcr` URL protocol, for this user only. Windows runs the command with the link as %1.
$LinkKeyPath = "Software\Classes\xcr"

function Test-CreditsOwnsLinks([string]$Exe) {
    $Key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("$LinkKeyPath\shell\open\command")
    if (-not $Key) { return $false }
    try { $Command = [string]$Key.GetValue("") } finally { $Key.Close() }
    return $Command.StartsWith("`"$Exe`"", [StringComparison]::OrdinalIgnoreCase)
}

function Register-CreditsLinks([string]$Exe) {
    $Root = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($LinkKeyPath)
    try {
        $Root.SetValue("", "URL:Credits payment request")
        $Root.SetValue("URL Protocol", "")
        $Icon = $Root.CreateSubKey("DefaultIcon")
        try { $Icon.SetValue("", "`"$Exe`",0") } finally { $Icon.Close() }
        $Command = $Root.CreateSubKey("shell\open\command")
        try { $Command.SetValue("", "`"$Exe`" `"%1`"") } finally { $Command.Close() }
    } finally {
        $Root.Close()
    }
}

# Removes the registration only if it opens this copy of Credits: another app's stays.
function Unregister-CreditsLinks([string]$Exe) {
    if (Test-CreditsOwnsLinks $Exe) {
        [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($LinkKeyPath, $false)
        return $true
    }
    return $false
}

if ($Uninstall) {
    $Running = Get-Process -Name "xcr-desktop" -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and ($_.Path -ieq $TargetExe) }
    if ($Running) { throw "Credits is open. Close it (and stop earning if it is running in the background), then run the uninstaller again." }

    $null = Unregister-CreditsLinks $TargetExe
    foreach ($Lnk in @(
        (Join-Path ([Environment]::GetFolderPath("Desktop")) $ShortcutName),
        (Join-Path ([Environment]::GetFolderPath("Startup")) $ShortcutName),
        (Join-Path ([Environment]::GetFolderPath("Desktop")) $LegacyShortcutName),
        (Join-Path ([Environment]::GetFolderPath("Startup")) $LegacyShortcutName)
    )) {
        Remove-Item -LiteralPath $Lnk -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath("StartMenu")) "Programs\Credits") -Recurse -Force -ErrorAction SilentlyContinue

    # Take the app's folder off the user PATH, leaving every other entry as it was written.
    $EnvKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
    try {
        $UserPath = [string]$EnvKey.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $Entries = @($UserPath -split ';' | Where-Object { $_ -ne "" })
        $Kept = @($Entries | Where-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') -ine $InstallDir.TrimEnd('\') })
        if ($Kept.Count -ne $Entries.Count) {
            $EnvKey.SetValue("Path", ($Kept -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
            [Environment]::SetEnvironmentVariable("CREDITS_INSTALLER_REFRESH", "1", "User")
            [Environment]::SetEnvironmentVariable("CREDITS_INSTALLER_REFRESH", $null, "User")
        }
    } finally {
        $EnvKey.Close()
    }

    if (Test-Path -LiteralPath $InstallDir) {
        foreach ($Name in @("xcr-desktop.exe", "xcr-cli.exe")) {
            Remove-Item -LiteralPath (Join-Path $InstallDir $Name) -Force -ErrorAction SilentlyContinue
        }
        Get-ChildItem -LiteralPath $InstallDir -Filter "*.old" -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
        }
        if (-not (Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue)) {
            Remove-Item -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Host ""
    Write-Host "Credits Desktop is uninstalled." -ForegroundColor Green
    Write-Host "Your wallet is still in $(Join-Path $env:APPDATA 'Credits'). Keep it, or your recovery phrase, to open it again."
    return
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$DownloadDir = $null
if ($ReleaseTag -ne "") {
    if (-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
        throw "Release binaries are built for 64-bit x86 Windows. Build from source instead: cargo build --release --locked -p xcr-desktop"
    }
    # Only a pinned launch key (04...) or k-of-n release policy (05...), never the all-zero
    # placeholder, and a pinned verifier can check a release. Without them nothing is installed.
    if ($ReleaseAuthorityKey -cnotmatch '^0[45][0-9a-f]{64}$' -or $ReleaseAuthorityKey -cmatch '^0[45]0{64}$') {
        throw "This installer doesn't pin the release key yet, so it can't check a signed updated version; nothing was installed. Use install-desktop.ps1 from an updated version (https://github.com/$Repo/releases)."
    }
    if ($VerifierTag -eq "" -or $VerifierSha256 -eq "") {
        throw "This installer pins the authentication key and the release key but not the xcr-release-verify program, so it can't check an updated version; nothing was installed. Use install-desktop.ps1 from a later tag (https://github.com/$Repo/releases)."
    }
    if ($VerifierTag -ieq "main" -or $VerifierTag -ieq "master" -or $VerifierTag -ieq "HEAD" -or $VerifierTag -cnotmatch '^v[0-9]') {
        throw "VerifierTag '$VerifierTag' must be an immutable release tag matching ^v[0-9].* (not a branch name main, master, or HEAD). Nothing was installed."
    }
    if ($VerifierSha256 -cnotmatch '^[0-9a-f]{64}$') {
        throw "VerifierSha256 must be a 64-character lowercase hex SHA-256 digest; nothing was installed."
    }
    $BaseUrl = "https://github.com/$Repo/releases/download/$ReleaseTag"
    $SystemCurl = Join-Path $env:SystemRoot "System32\curl.exe"
    if (-not (Test-Path -LiteralPath $SystemCurl)) {
        throw "System32\curl.exe was not found under SystemRoot ($env:SystemRoot)"
    }
    $DownloadDir = Join-Path $InstallDir (".install-stage-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $DownloadDir | Out-Null
    $BuiltExe = Join-Path $DownloadDir $ExeAsset
    $ManifestPath = Join-Path $DownloadDir "desktop-update.manifest"
    $Verifier = Join-Path $DownloadDir "xcr-release-verify.exe"

    # 1. The verifier, checked against the SHA-256 pinned above.
    Write-Host "Downloading the release verifier (xcr-release-verify, xcr-core $VerifierTag)..." -ForegroundColor Cyan
    $VerifierUrl = "https://github.com/stkeights/credits/releases/download/$VerifierTag/xcr-release-verify-windows-x86_64.exe"
    & $SystemCurl --proto "=https" --proto-redir "=https" --tlsv1.2 -fsSL --max-time 300 $VerifierUrl -o $Verifier
    if ($LASTEXITCODE -ne 0) { throw "Couldn't download xcr-release-verify from $VerifierUrl" }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $Verifier).Hash.ToLowerInvariant() -cne $VerifierSha256) {
        throw "SECURITY ALERT: the downloaded xcr-release-verify.exe doesn't match the SHA-256 pinned in this installer; nothing was installed"
    }

    # 2. The build and the release's signed update manifest.
    Write-Host "Downloading Credits Desktop $ReleaseTag..." -ForegroundColor Cyan
    foreach ($Pair in @(@($ExeAsset, $BuiltExe), @("desktop-update.manifest", $ManifestPath))) {
        & $SystemCurl --proto "=https" --proto-redir "=https" --tlsv1.2 -fsSL --max-time 300 "$BaseUrl/$($Pair[0])" -o $Pair[1]
        if ($LASTEXITCODE -ne 0) { throw "Couldn't download $($Pair[0]) for $ReleaseTag from $BaseUrl" }
    }

    # 3. The release authority's signatures (classical and k-of-n quantum-safe), that the
    #    manifest is this tag's, and that it signs this file. The installed app checks the same
    #    on every update.
    $Listing = & $Verifier --desktop-update $ManifestPath --os windows --arch x86_64 --tag $ReleaseTag --file $BuiltExe --mainnet --pubkey $ReleaseClassicalKey --authority $ReleaseAuthorityKey
    if ($LASTEXITCODE -ne 0) { throw "SECURITY ALERT: $ExeAsset isn't the build the release authority signed for $ReleaseTag (see above); nothing was installed" }
    $Signed = ($Listing | Where-Object { $_ -like "sha256=*" } | Select-Object -First 1)
    Write-Host "Verified: the authentication key and the release key match for $ReleaseTag ($Signed)."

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
        throw "No updated version named. Run the installer published with an updated version (https://github.com/$Repo/releases), or set `$env:XCR_DESKTOP_TAG = 'desktop-X.Y.N' first."
    }
    $DesktopRoot = Split-Path -Parent $PSScriptRoot
    $WorkspaceRoot = Split-Path -Parent (Split-Path -Parent $DesktopRoot)
    if (-not (Test-Path (Join-Path $WorkspaceRoot "Cargo.toml"))) {
        throw "No release named and $WorkspaceRoot isn't a checkout of xcr-apps. Pass -ReleaseTag desktop-X.Y.N."
    }
    $BuiltExe = Join-Path $WorkspaceRoot "target\release\xcr-desktop.exe"
    if (-not (Test-Path $BuiltExe)) {
        Write-Host "Building Credits Desktop native application..." -ForegroundColor Cyan
        Push-Location $WorkspaceRoot
        try {
            & cargo build --release --locked -p xcr-desktop
            if ($LASTEXITCODE -ne 0) { throw "cargo build -p xcr-desktop failed" }
        } finally {
            Pop-Location
        }
    }
}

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
$DesktopLnk = $WshShell.CreateShortcut((Join-Path $DesktopPath $ShortcutName))
$DesktopLnk.TargetPath = $TargetExe
$DesktopLnk.WorkingDirectory = $InstallDir
$DesktopLnk.Description = "Credits (XCR) - Wallet & Automatic Background Earner"
$DesktopLnk.Save()

# 2. Start Menu Shortcut
$StartMenuDir = Join-Path ([Environment]::GetFolderPath("StartMenu")) "Programs\Credits"
New-Item -ItemType Directory -Force -Path $StartMenuDir | Out-Null
$StartLnk = $WshShell.CreateShortcut((Join-Path $StartMenuDir $ShortcutName))
$StartLnk.TargetPath = $TargetExe
$StartLnk.WorkingDirectory = $InstallDir
$StartLnk.Description = "Credits (XCR) - Wallet & Automatic Background Earner"
$StartLnk.Save()

if ($AutoStartOnLogin) {
    $StartupDir = [Environment]::GetFolderPath("Startup")
    $StartupLnk = $WshShell.CreateShortcut((Join-Path $StartupDir $ShortcutName))
    $StartupLnk.TargetPath = $TargetExe
    $StartupLnk.WorkingDirectory = $InstallDir
    $StartupLnk.Save()
}

# 4. Payment links (see the top of this script).
if ($NoLinks) {
    if (Unregister-CreditsLinks $TargetExe) { $LinkNote = "no longer open in Credits (-NoLinks)" } else { $LinkNote = "left as they are (-NoLinks)" }
} else {
    Register-CreditsLinks $TargetExe
    $LinkNote = "xcr: links open in Credits (-NoLinks undoes this)"
}

Write-Host ""
Write-Host "================================================================" -ForegroundColor Green
Write-Host "  Credits Desktop Installed Successfully!" -ForegroundColor Green
Write-Host "  App Binary : $TargetExe"
Write-Host "  xcr-cli    : $CliNote"
Write-Host "  PATH       : $PathNote"
Write-Host "  Pay links  : $LinkNote"
if ($ReleaseTag -ne "") { Write-Host "  Release    : $ReleaseTag" }
Write-Host "  Shortcut   : Desktop -> 'Credits'"
Write-Host "================================================================" -ForegroundColor Green
