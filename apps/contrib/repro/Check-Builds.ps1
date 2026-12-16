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

# The keyholders' check that independent builders reproduced a Credits Desktop release, for
# scripts/publish-desktop-release.ps1 (it dot-sources this file). The same checks as
# contrib/repro/check-builds.sh, in PowerShell, so the release can be signed on Windows without
# sh or Python (docs/REPRODUCIBLE_BUILDS.md):
#
#   . contrib\repro\Check-Builds.ps1
#   Assert-ReproducedRelease -Tag desktop-0.5.204 -ReleaseDir <downloaded files>
#
# 1. Reads <tag>\<builder>\SHA256SUMS and .sig from the `build-attestations` branch of origin (or
#    -AttestationsDir) and checks each signature with ssh-keygen against
#    contrib\repro\builders\allowed_signers, in the namespace "xcr-build".
# 2. Computes fault-tolerant quorum K(N) = min(3, floor((N + 1) / 2)) across N listed builders
#    (1->1, 2->1, 3->2, 4->2, 5+->3; fails closed on N = 0) when -Min is 0 (auto), groups valid
#    signatures by SHA256SUMS hash (never blindly trusting the first alphabetical builder), and
#    halts on disagreement unless excluded with -IgnoreDissent.
# 3. Checks xcr-desktop-linux-x86_64 byte for byte, and xcr-desktop-windows-x86_64.exe once its
#    Authenticode signature is removed (Get-XcrBuildHash).
# It throws on anything else, so nothing is signed.

# The SHA-256 of a file as it was built: for a Windows PE file, without its Authenticode signature
# (the certificate table cut off, its header entry and the PE checksum cleared, padded to a
# multiple of 8 bytes); any other file as it is. Same as contrib/repro/strip-authenticode.py and
# `xcr-release-verify --build-sums`.
function Get-XcrBuildHash([string]$Path) {
    [byte[]]$b = [System.IO.File]::ReadAllBytes($Path)
    if ($b.Length -ge 64 -and $b[0] -eq 0x4D -and $b[1] -eq 0x5A) {
        [long]$pe = [BitConverter]::ToUInt32($b, 60)
        if ($pe + 24 -le $b.Length -and $b[$pe] -eq 0x50 -and $b[$pe + 1] -eq 0x45 -and $b[$pe + 2] -eq 0 -and $b[$pe + 3] -eq 0) {
            [long]$opt = $pe + 24
            [int]$magic = [BitConverter]::ToUInt16($b, [int]$opt)
            [long]$dirs = switch ($magic) { 0x10b { $opt + 96 } 0x20b { $opt + 112 } default { -1 } }
            if ($dirs -lt 0 -or $b.Length -lt $dirs) { throw "${Path}: the PE header is damaged or of an unknown kind" }
            [long]$count = [BitConverter]::ToUInt32($b, [int]($dirs - 4))
            [long]$length = $b.Length
            [Array]::Clear($b, [int]($opt + 64), 4)
            if ($count -gt 4) {
                [long]$entry = $dirs + 32
                if ($entry + 8 -gt $b.Length) { throw "${Path}: the PE header is damaged" }
                [long]$offset = [BitConverter]::ToUInt32($b, [int]$entry)
                [long]$size = [BitConverter]::ToUInt32($b, [int]($entry + 4))
                if ($size -ne 0) {
                    if (($offset % 8) -ne 0 -or ($offset + $size) -ne $b.Length -or $offset -lt ($entry + 8)) {
                        throw "${Path}: the certificate table is not at the end of the file"
                    }
                    $length = $offset
                }
                [Array]::Clear($b, [int]$entry, 8)
            }
            [long]$padded = [long]([Math]::Ceiling($length / 8.0)) * 8
            $out = New-Object byte[] $padded
            [Array]::Copy($b, $out, $length)
            $b = $out
        }
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($b)) -replace '-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

# Reads "<hash>  <path>" lines into a table.
function Read-XcrSums([string]$Path) {
    $sums = @{}
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        if ($line -notmatch '^([0-9a-f]{64})  ([A-Za-z0-9._/-]+)$') { throw "$Path is not a SHA256SUMS from contrib/repro" }
        $sums[$Matches[2]] = $Matches[1]
    }
    return $sums
}

function Get-XcrBuilderQuorum {
    param(
        [string]$Signers = (Join-Path $PSScriptRoot "builders\allowed_signers")
    )
    $listed = @(Get-Content -LiteralPath $Signers -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*[^#\s]' }).Count
    if ($listed -eq 0) { throw "$Signers lists no builders yet, so no release can be shown to be reproduced" }
    $quorum = [Math]::Min(3, [Math]::Max(1, [int][Math]::Floor(($listed + 1) / 2.0)))
    return [PSCustomObject]@{ Listed = $listed; Quorum = $quorum }
}

function Assert-ReproducedRelease {
    param(
        [Parameter(Mandatory)] [string]$Tag,
        [Parameter(Mandatory)] [string]$ReleaseDir,
        [int]$Min = 0,
        [string[]]$IgnoreDissent = @(),
        [string]$AttestationsDir = "",
        [string]$Signers = (Join-Path $PSScriptRoot "builders\allowed_signers")
    )
    if ($Min -lt 0) { throw "-Min must be 0 (auto) or at least 1" }
    $sshKeygen = Get-Command ssh-keygen.exe -ErrorAction SilentlyContinue
    if (-not $sshKeygen) { $sshKeygen = Get-Command ssh-keygen -ErrorAction SilentlyContinue }
    if (-not $sshKeygen) { throw "ssh-keygen is needed to check the builders' signatures (Windows: Settings > Apps > Optional features > OpenSSH Client)" }
    $qInfo = Get-XcrBuilderQuorum -Signers $Signers
    $listedCount = $qInfo.Listed
    if ($Min -eq 0) { $Min = $qInfo.Quorum }

    $work = Join-Path ([System.IO.Path]::GetTempPath()) ("xcr-builds-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        if ($AttestationsDir -eq "") {
            $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
            & git -C $repoRoot fetch --quiet origin build-attestations
            if ($LASTEXITCODE -ne 0) { throw "can't fetch the build-attestations branch of origin" }
            $zip = Join-Path $work "att.zip"
            & git -C $repoRoot archive --format=zip -o $zip FETCH_HEAD $Tag 2>$null
            if ($LASTEXITCODE -ne 0) { throw "no builder has published a build of $Tag yet" }
            $AttestationsDir = Join-Path $work "att"
            Expand-Archive -LiteralPath $zip -DestinationPath $AttestationsDir
        }
        $tagDir = Join-Path $AttestationsDir $Tag
        if (-not (Test-Path -LiteralPath $tagDir)) { throw "no builder has published a build of $Tag yet ($tagDir is missing)" }

        $byHash = @{}
        $ignoredSeen = @()
        foreach ($dir in Get-ChildItem -Directory -LiteralPath $tagDir) {
            $sums = Join-Path $dir.FullName "SHA256SUMS"
            $sig = "$sums.sig"
            if (-not (Test-Path -LiteralPath $sums) -or -not (Test-Path -LiteralPath $sig)) {
                Write-Host "    $($dir.Name): no SHA256SUMS with a signature; not counted"
                continue
            }
            # stdin is the file's exact bytes, which a PowerShell pipe would not keep.
            $p = Start-Process -FilePath $sshKeygen.Source -NoNewWindow -Wait -PassThru `
                -ArgumentList @("-Y", "verify", "-f", "`"$Signers`"", "-I", $dir.Name, "-n", "xcr-build", "-s", "`"$sig`"") `
                -RedirectStandardInput $sums -RedirectStandardOutput (Join-Path $work "out.txt") -RedirectStandardError (Join-Path $work "err.txt")
            if ($p.ExitCode -ne 0) {
                Write-Host "    $($dir.Name): signature not valid for a listed builder; not counted"
                continue
            }
            $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $sums).Hash.ToLowerInvariant()
            if ($IgnoreDissent -contains $dir.Name) {
                Write-Warning "$($dir.Name): valid signature on SHA256SUMS $h (excluded via -IgnoreDissent; not counted)"
                $ignoredSeen += $dir.Name
                continue
            }
            Write-Host "    $($dir.Name): valid signature on SHA256SUMS $h"
            if (-not $byHash.ContainsKey($h)) { $byHash[$h] = @() }
            $byHash[$h] += [PSCustomObject]@{ Name = $dir.Name; File = $sums }
        }
        if ($byHash.Count -eq 0) {
            throw "0 valid build(s) of $Tag; at least $Min are needed"
        }

        # Select the hash backed by the most agreeing builders (ties ordered deterministically by hash).
        $ranked = $byHash.GetEnumerator() | Sort-Object -Property @{ Expression = { $_.Value.Count }; Descending = $true }, @{ Expression = { $_.Key }; Descending = $false }
        $best = $ranked | Select-Object -First 1
        $agreed = $best.Key
        $count = $best.Value.Count
        $agreedFile = $best.Value[0].File
        $disagree = @()
        foreach ($entry in ($ranked | Select-Object -Skip 1)) {
            foreach ($b in $entry.Value) { $disagree += $b.Name }
        }
        if ($disagree.Count -gt 0) {
            throw "the builds of $Tag don't agree ($($disagree -join ', ')); find out why before signing anything (or pass -IgnoreDissent <builder> to exclude a broken/compromised builder)"
        }
        if ($count -lt $Min) { throw "$count valid build(s) of $Tag; at least $Min are needed" }
        Write-Host "$count of $listedCount listed builder(s) agree on SHA256SUMS $agreed (quorum $Min)" -ForegroundColor Green
        if ($ignoredSeen.Count -gt 0) {
            Write-Warning "Excluded dissenting builder(s) via -IgnoreDissent: $($ignoredSeen -join ', ')"
        }

        $expected = Read-XcrSums $agreedFile
        foreach ($name in @("xcr-desktop-linux-x86_64", "xcr-desktop-windows-x86_64.exe")) {
            $file = Join-Path $ReleaseDir $name
            if (-not (Test-Path -LiteralPath $file)) { throw "the updated version has no $name" }
            if (-not $expected.ContainsKey($name)) { throw "the builders' SHA256SUMS lists no $name" }
            $got = Get-XcrBuildHash $file
            if ($got -ne $expected[$name]) { throw "$name is not the reproduced build: $got, builders got $($expected[$name])" }
            Write-Host "    $name = reproduced build $got"
        }
    } finally {
        Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
    }
}
