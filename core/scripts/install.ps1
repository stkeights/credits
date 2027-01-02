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

# Credits (∀ / XCR) — Zero-Dependency Binary Installer (Windows x86_64)
# Usage: take the copy of this script from a release tag, read it, then run it (README.md):
#   Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/stkeights/credits/<tag>/scripts/install.ps1 -OutFile install.ps1
#   $env:XCR_VERSION = "<tag>"; powershell -ExecutionPolicy Bypass -File .\install.ps1
#
# Installs xcr-cli.exe from the updated version named in $env:XCR_VERSION. That tag is immutable:
# it must match ^v[0-9].* and must not be a branch name (main, master, or HEAD). This script does not
# follow the release-channels branch and does not ask GitHub which updated version is "latest".
# For the live 60-FPS terminal wallet, miner, and server node (`xcr-console.exe`), see https://github.com/stkeights/credits.
#
# What it checks. Each updated version has a signed archive manifest (XCR_ARCHIVES_V1): every archive's
# name and SHA-256, the tag and the channel, approved with the authentication key and the release key.
# The manifest is checked by xcr-release-verify.exe, downloaded from the immutable tag in $VerifierTag
# and checked against the SHA-256 pinned below, with the authentication key and the release key pinned
# below. A manifest or archive that fails is refused and nothing is installed. $VerifierTag must match
# ^v[0-9].* as well (main, master, and HEAD are refused) whenever the verifier is taken from GitHub.
#
# Until the release key is pinned there is no authorisation key to check. For a testnet
# updated version (the tag contains "testnet" and matches ^v[0-9].*) the script then says so and
# checks the archive only against the .sha256 file published next to it, which catches a damaged
# download but not a forged updated version. A non-testnet archive is never installed that way.
# It requires a detached signature file next to the archive, named <archive>.hybrid-sig, checked by
# xcr-release-verify or by `xcr-cli release-verify` (xcr-console has no such check and cannot clear
# the install). The keys are the ones already pinned in this script; it does not embed another public
# key. A fresh machine with no verifier, or a script whose release key is still the placeholder,
# stops with exit code 1 instead of trusting the .sha256 file.
# ($env:XCR_CHANNEL = "mainnet", or a tag without "testnet" in it, the rule release.yml uses, is that case.)
#
# Settings: $env:XCR_VERSION (an immutable tag), $env:XCR_CHANNEL (testnet or mainnet), $env:XCR_INSTALL_DIR.
# For tests: $env:XCR_RELEASE_URL, a directory URL holding the release files and its
# credits-archives.manifest, and $env:XCR_VERIFIER_URL, the verifier's URL. Neither can make an
# unsigned archive pass: the verifier is checked against its pinned SHA-256 either way.
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo       = "stkeights/credits"
$Tag        = if ($env:XCR_VERSION) { $env:XCR_VERSION } else { "" }
$Channel    = if ($env:XCR_CHANNEL) { $env:XCR_CHANNEL } else { "testnet" }
$InstallDir = if ($env:XCR_INSTALL_DIR) { $env:XCR_INSTALL_DIR } else { Join-Path $HOME ".credits\bin" }
$Target     = "windows-x86_64"

# The release authority (crates/xcr-release/src/release_authority.rs; a test keeps these equal).
$ReleaseClassicalKey = "e040606c01755a9c7c80ea9ef958cb1a3b7ca4814ef84eba14f2545cf357caf0"
$ReleaseAuthorityKey = "047607a9f259aea2fb71c55a7bced469bc9e5cb5b6652e9126d7b39fea3c7cbc35"
# xcr-release-verify.exe: the release it is downloaded from and its SHA-256
# (docs/RELEASE_AND_OPERATIONS.md, "Signed release archives").
$VerifierTag    = "v0.5.10"
$VerifierSha256 = "fb7bf1ed47675f103a688d3b11a69760197ed18a05710ccd7487940cf27b08c8"

# A tag, channel or file name is letters, digits, '.', '_' and '-' only.
function Test-Plain([string]$Name) { return $Name -cmatch '^[A-Za-z0-9_][A-Za-z0-9._-]*$' }
# True ONLY for canonical testnet release tags (^v[0-9]+\.[0-9]+\.[0-9]+-testnet([.-][0-9A-Za-z]+)?$).
# Rejects loose substring spoofing such as `v1.0.0-not-testnet` (`SC-HIGH-01`).
function Test-TestnetTag([string]$Name) {
    return $Name -cmatch '^v[0-9]+\.[0-9]+\.[0-9]+-testnet([.-][0-9A-Za-z]+)?$'
}
# An immutable release tag matches ^v[0-9].* and is not a branch name.
function Test-ImmutableTag([string]$Name) {
    return ($Name -cmatch '^v[0-9]') -and ($Name -cne "main") -and ($Name -cne "master") -and ($Name -cne "HEAD")
}
function Assert-ImmutableTag([string]$Name, [string]$Label) {
    if (-not (Test-ImmutableTag $Name)) {
        throw "$Label '$Name' must be an immutable release tag matching ^v[0-9].* . Refusing branch names main, master, and HEAD. Nothing was installed."
    }
}
function Test-ReleaseUrlIsBranch {
    $Url = [string]$env:XCR_RELEASE_URL
    return ($Url -like "*/release-channels/*") -or ($Url -like "*refs/heads/main*") -or ($Url -like "*refs/heads/master*") -or ($Url -like "*refs/heads/HEAD*")
}
if (-not (Test-Plain $Channel)) { throw "XCR_CHANNEL '$Channel' is not a channel name" }
$Channel = $Channel.ToLowerInvariant()
if ($Channel -cne "testnet" -and $Channel -cne "mainnet") {
    throw "XCR_CHANNEL '$Channel' must be 'testnet' or 'mainnet'"
}
if ($Tag -and -not (Test-Plain $Tag)) { throw "XCR_VERSION '$Tag' is not a tag" }

function Get-Url([string]$Url, [string]$OutFile) {
    if ($Url.StartsWith("file://")) {
        Copy-Item -Force ([Uri]$Url).LocalPath $OutFile
        return
    }
    $Current = $Url
    for ($Hop = 0; $Hop -le 5; $Hop++) {
        if (-not $Current.StartsWith("https://")) {
            throw "Refusing non-HTTPS download URL: $Current"
        }
        $Req = [System.Net.HttpWebRequest]::Create($Current)
        $Req.AllowAutoRedirect = $false
        $Req.Timeout = 30000
        $Req.ReadWriteTimeout = 30000
        $Req.UserAgent = "Credits-Installer/1.0"
        $Resp = $Req.GetResponse()
        try {
            $Code = [int]$Resp.StatusCode
            if ($Code -ge 300 -and $Code -lt 400) {
                $Loc = $Resp.Headers["Location"]
                if (-not $Loc) { throw "Redirect from $Current missing Location header" }
                $Current = ([Uri]::new([Uri]$Current, $Loc)).AbsoluteUri
                continue
            }
            $InStream = $Resp.GetResponseStream()
            try {
                $OutStream = [System.IO.File]::Create($OutFile)
                try { $InStream.CopyTo($OutStream) } finally { $OutStream.Dispose() }
            } finally { $InStream.Dispose() }
            return
        } finally {
            $Resp.Close()
        }
    }
    throw "Too many HTTPS redirects fetching $Url"
}
function Get-Sha256([string]$Path) { return (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant() }
function Get-ReleaseBase([string]$ReleaseTag) {
    if ($env:XCR_RELEASE_URL) { return $env:XCR_RELEASE_URL }
    return "https://github.com/$Repo/releases/download/$ReleaseTag"
}
function Get-ManifestUrl {
    if ($env:XCR_RELEASE_URL) { return "$($env:XCR_RELEASE_URL)/credits-archives.manifest" }
    if (Test-ImmutableTag $Tag) { return "https://github.com/$Repo/releases/download/$Tag/credits-archives.manifest" }
    throw "Set XCR_VERSION to an immutable release tag matching ^v[0-9].* . This installer does not follow a branch."
}

$Pinned = ($ReleaseAuthorityKey.Length -gt 2 -and ($ReleaseAuthorityKey.Substring(2) -match '[^0]'))

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("xcr_install_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    if ($Pinned) {
        if (-not $VerifierTag -or -not $VerifierSha256) {
            throw "This installer pins the authentication key and the release key but not the xcr-release-verify program, so it can't check an updated version. Nothing was installed. Use the install.ps1 of a later tag (https://github.com/$Repo/releases)."
        }
        if ($VerifierTag -eq "main" -or $VerifierTag -eq "master" -or $VerifierTag -eq "HEAD" -or ($VerifierTag -cnotmatch '^v[0-9]' -and -not $env:XCR_VERIFIER_URL)) {
            throw "VerifierTag '$VerifierTag' must be an immutable release tag matching ^v[0-9].* (not a branch name main, master, or HEAD). Nothing was installed."
        }
        if ($Tag) {
            Assert-ImmutableTag $Tag "XCR_VERSION"
        } elseif ((-not $env:XCR_RELEASE_URL) -or (Test-ReleaseUrlIsBranch)) {
            throw "Set XCR_VERSION to an immutable release tag matching ^v[0-9].* (for example v1.2.3-testnet). This installer does not follow branch names (main, master, HEAD) or the release-channels branch. Nothing was installed."
        }
        $Verifier = Join-Path $TmpDir "xcr-release-verify.exe"
        Write-Host "==> Downloading the release verifier (xcr-release-verify, $VerifierTag)..."
        $VerifierUrl = if ($env:XCR_VERIFIER_URL) { $env:XCR_VERIFIER_URL } else { "https://github.com/$Repo/releases/download/$VerifierTag/xcr-release-verify-$Target.exe" }
        Get-Url $VerifierUrl $Verifier
        if ((Get-Sha256 $Verifier) -ne $VerifierSha256) {
            throw "The downloaded xcr-release-verify.exe doesn't match the SHA-256 pinned in this installer; nothing was installed."
        }

        $Manifest = Join-Path $TmpDir "manifest"
        Write-Host "==> Downloading the signed archive manifest..."
        Get-Url (Get-ManifestUrl) $Manifest
        # Checked with the tag asked for, or else the channel asked for.
        $Expect = if ($Tag) { @("--tag", $Tag) } else { @("--channel", $Channel) }
        $Keys = @("--pubkey", $ReleaseClassicalKey, "--authority", $ReleaseAuthorityKey)
        $Listing = & $Verifier $Manifest --target $Target @Expect @Keys
        if ($LASTEXITCODE -ne 0) { throw "The archive manifest was refused (see above); nothing was installed." }
        $ResolvedTag = ($Listing | Where-Object { $_ -like "tag=*" } | Select-Object -First 1).Substring(4)
        $Archive     = ($Listing | Where-Object { $_ -like "file=*" } | Select-Object -First 1).Substring(5)
        if (-not (Test-Plain $ResolvedTag) -or -not (Test-Plain $Archive)) { throw "Unexpected verifier output." }
        Assert-ImmutableTag $ResolvedTag "The signed manifest tag"

        $ArchivePath = Join-Path $TmpDir $Archive
        Write-Host "==> Downloading $Archive..."
        Get-Url "$(Get-ReleaseBase $ResolvedTag)/$Archive" $ArchivePath
        # Mainnet accepts a pinned launch key. A k-of-n policy, once pinned, does not.
        $Mainnet = if ($Channel -ceq "mainnet" -or -not (Test-TestnetTag $ResolvedTag)) { @("--mainnet") } else { @() }
        & $Verifier $Manifest --target $Target @Expect --archive $ArchivePath @Mainnet @Keys | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "$Archive doesn't match the signed manifest; nothing was installed." }
        # Non-testnet archives publish <archive>.hybrid-sig beside the archive. The signed manifest
        # above is what xcr-release-verify checks. When the detached file is there, the same verifier
        # and the same pinned keys must accept it. A missing file is not a pass on a sibling .sha256.
        if ($Channel -ceq "mainnet" -or -not (Test-TestnetTag $ResolvedTag)) {
            $SigPath = "$ArchivePath.hybrid-sig"
            $GotSig = $false
            try {
                Get-Url "$(Get-ReleaseBase $ResolvedTag)/$Archive.hybrid-sig" $SigPath
                $GotSig = $true
            } catch {}
            if ($GotSig) {
                & $Verifier $SigPath --target $Target @Expect --archive $ArchivePath @Mainnet @Keys | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "$Archive.hybrid-sig was refused by xcr-release-verify; nothing was installed." }
            }
        }
        Write-Host "==> Verified: the authentication key and the release key match."
    } else {
        # Mainnet fails closed: no pinned key means no verified signature, so nothing is installed.
        # A non-testnet archive needs <archive>.hybrid-sig. A .sha256 file from the same URL is not enough.
        function Stop-UnsignedMainnet([string]$What) {
            # Like every refusal here, a terminating error: exit code 1 under -File.
            $VerifierNote = "No verifier binary (xcr-release-verify, xcr-cli, or xcr-console) is available on this machine. Refusing to install a non-testnet archive on a SHA-256 file from the same URL."
            foreach ($Cmd in @("xcr-release-verify", "xcr-release-verify.exe", "xcr-cli", "xcr-cli.exe", "xcr-console", "xcr-console.exe")) {
                if (Get-Command $Cmd -ErrorAction SilentlyContinue) {
                    $VerifierNote = "A verifier binary is on this machine, but the release authority key is not pinned yet, so <archive>.hybrid-sig cannot be accepted. Refusing to install on a SHA-256 file from the same URL."
                    break
                }
            }
            throw "$What is a Mainnet updated version, and Mainnet installs one only when the authentication key and the release key both match. This installer doesn't pin the release key yet, so it can't check one. Nothing was installed. Use the install.ps1 of a later tag, or build from source. A non-testnet archive requires the detached signature file <archive>.hybrid-sig next to the archive, checked with the keys already pinned in this script (it does not embed another public key). $VerifierNote"
        }
        if ($Tag -eq "main" -or $Tag -eq "master" -or $Tag -eq "HEAD") {
            throw "XCR_VERSION '$Tag' is a branch name. Release installs require an immutable tag matching ^v[0-9].* . Nothing was installed."
        }
        if ($Channel -eq "mainnet") { Stop-UnsignedMainnet "Channel mainnet" }
        if ($Tag -and -not (Test-TestnetTag $Tag)) { Stop-UnsignedMainnet "Updated version $Tag" }
        if ($Tag) {
            Assert-ImmutableTag $Tag "XCR_VERSION"
        } elseif ((-not $env:XCR_RELEASE_URL) -or (Test-ReleaseUrlIsBranch)) {
            throw "Set XCR_VERSION to an immutable release tag matching ^v[0-9].* (for example v1.2.3-testnet). This installer does not follow branch names (main, master, HEAD) or the release-channels branch. Nothing was installed."
        }
        Write-Warning "The Credits release key is not pinned yet, so this installer can't check an updated version. The archive is checked only against the SHA-256 file published next to it: that catches a damaged download, not a forged updated version. Testnet only: a Mainnet updated version is refused until the key is pinned."
        $ResolvedTag = $Tag
        if (-not $ResolvedTag -and $env:XCR_RELEASE_URL) {
            try {
                $Manifest = Join-Path $TmpDir "manifest"
                Get-Url (Get-ManifestUrl) $Manifest
                $Line = Get-Content $Manifest | Where-Object { $_ -like "tag=*" } | Select-Object -First 1
                if ($Line) { $ResolvedTag = $Line.Substring(4) }
            } catch {}
        }
        if (-not (Test-Plain $ResolvedTag)) { throw "Couldn't find an updated version to install; set XCR_VERSION to an immutable tag matching ^v[0-9].* ." }
        if (-not (Test-TestnetTag $ResolvedTag)) { Stop-UnsignedMainnet "Release $ResolvedTag" }
        Assert-ImmutableTag $ResolvedTag "Release"
        # Testnet only. A tag without "testnet" was refused above and is not checked with this file.
        $Archive     = "credits-$ResolvedTag-$Target.tar.gz"
        $ArchivePath = Join-Path $TmpDir $Archive
        $ShaPath     = Join-Path $TmpDir "$Archive.sha256"
        $BaseUrl     = Get-ReleaseBase $ResolvedTag
        Write-Host "==> Downloading $Archive and its SHA-256 checksum (updated version $ResolvedTag)..."
        Get-Url "$BaseUrl/$Archive" $ArchivePath
        Get-Url "$BaseUrl/$Archive.sha256" $ShaPath
        $ExpectedSha = ((Get-Content -Raw $ShaPath).Trim() -split '\s+')[0].ToLowerInvariant()
        $ActualSha   = Get-Sha256 $ArchivePath
        if ($ExpectedSha -ne $ActualSha) {
            throw "$Archive doesn't match its published SHA-256 checksum (expected $ExpectedSha, got $ActualSha); nothing was installed."
        }
        Write-Host "==> SHA-256 checksum matches (not a signature): $ActualSha"
    }
    $Stage = $Archive -replace '\.tar\.gz$', ''

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $TarEntries = & tar.exe -tzf $ArchivePath
    if ($LASTEXITCODE -ne 0) { throw "Failed to inspect archive $Archive; nothing was installed." }
    foreach ($Entry in $TarEntries) {
        $Norm = $Entry.Replace('\', '/')
        if ($Norm.StartsWith('/') -or $Norm -match '^[A-Za-z]:' -or $Norm -eq '..' -or $Norm.StartsWith('../') -or $Norm.EndsWith('/..') -or $Norm.Contains('/../')) {
            throw "$Archive contains unsafe path entry '$Entry'; nothing was installed."
        }
    }
    $TarVerbose = & tar.exe -tvzf $ArchivePath
    if ($LASTEXITCODE -ne 0) { throw "Failed to verify archive entries of $Archive; nothing was installed." }
    foreach ($Line in $TarVerbose) {
        if ($Line -match '^[lh]') {
            throw "$Archive contains symlink or hardlink entry; nothing was installed."
        }
    }
    & tar.exe -xzf $ArchivePath -C $TmpDir "$Stage/xcr-cli.exe"
    if ($LASTEXITCODE -ne 0) { throw "Failed to extract $Archive; nothing was installed." }
    $ExtractedBin = Join-Path (Join-Path $TmpDir $Stage) "xcr-cli.exe"
    if (-not (Test-Path -LiteralPath $ExtractedBin) -or ((Get-Item -LiteralPath $ExtractedBin).Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw "$Archive has no regular $Stage\xcr-cli.exe; nothing was installed."
    }
    foreach ($bin in @("xcr-cli.exe")) {
        $SrcBin = Join-Path (Join-Path $TmpDir $Stage) $bin
        if (Test-Path $SrcBin) {
            Copy-Item -Force $SrcBin (Join-Path $InstallDir $bin)
        }
    }

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $Parts = @($UserPath -split ';' | Where-Object { $_ -ne '' })
    if ($Parts -notcontains $InstallDir) {
        [Environment]::SetEnvironmentVariable("Path", (($Parts + $InstallDir) -join ';'), "User")
        $EnvParts = @($env:Path -split ';' | Where-Object { $_ -ne '' })
        if ($EnvParts -notcontains $InstallDir) {
            $env:Path = (($EnvParts + $InstallDir) -join ';')
        }
    }

    Write-Host ""
    Write-Host "=========================================================================="
    Write-Host "  Credits (∀ / XCR) $ResolvedTag CLI installed to $InstallDir"
    Write-Host "=========================================================================="
    Write-Host "  1. Check an updated version's manifest yourself, offline:"
    Write-Host "     xcr-cli release-verify --manifest credits-archives.manifest"
    Write-Host ""
    Write-Host "  2. Install Credits Console (TUI wallet, miner & server node):"
    Write-Host "     git clone https://github.com/stkeights/credits; cd xcr-core; .\crates\xcr-console\install.ps1"
    Write-Host ""
    Write-Host "  3. Join the Live Global Public Testnet with xcr-console:"
    Write-Host "     xcr-console peer --testnet --bind 0.0.0.0:9501 --data-dir .\my-testnet-node"
    Write-Host "=========================================================================="
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
